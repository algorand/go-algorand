// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// This file is part of go-algorand
//
// go-algorand is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// go-algorand is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with go-algorand.  If not, see <https://www.gnu.org/licenses/>.

package blockdb

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/data/basics"
)

// The certspans table holds byte ranges that repeat across many stored
// certs. Each cert vote carries the sender's sig.p2 and sig.p2s, which are
// the same in every vote the sender casts within one key dilution batch,
// while the window codec only removes repeats within one window. When the
// compression window is > 0, Writer.BlockPut cuts these ranges out of the
// encoded cert and refers to a certspans row holding them instead, and
// Reader.blockGetEncoded splices them back, so callers always see the
// canonical cert bytes.
//
// Stored certdata form, which then goes through the window codec:
//
//	certSpanMarker, certSpanVersion
//	uvarint nrefs
//	nrefs x (uvarint gap, uvarint id)
//	body
//
// body is the canonical cert with each referenced span cut out, and gap is
// the number of body bytes between the end of the previous span (or the
// start of body) and this span. A span is the adjacent "p2" and "p2s"
// key/value pairs of a vote's sig map, msgp keys included, and a row stores
// it verbatim. Spans are located by msgp field name and stored as opaque
// bytes, so expanding a cert does not depend on the cert schema or on field
// widths.
//
// Row lifetime: a row's rnd is the round of the block whose transaction
// inserted it, and rows are never updated. A cert at round r refers only to
// rows with rnd + certSpanReuseRounds > r, so once the earliest remaining
// block is at least rnd + certSpanReuseRounds no cert refers to the row and
// pruneCertSpans deletes it. Ids come from AUTOINCREMENT, so a committed id
// names the same bytes until BlockResetDB drops the table.

// certSpanMarker starts every shrunk cert. 0xc1 is the one byte msgpack
// never uses, so it cannot begin a canonical cert.
const certSpanMarker = 0xc1

const certSpanVersion = 1

// certSpanReuseRounds is how many rounds a row can be referred to after the
// round that inserted it. A sender that keeps voting gets a new row this
// often; a longer span saves those rows but keeps rows longer on nodes that
// delete old blocks.
const certSpanReuseRounds = 4096

// certSpanSchema indexes rnd because pruneCertSpans runs after every block
// queue flush and spanWriter.load after every restart or Writer.Reset, and
// an archival node's table only grows.
var certSpanSchema = []string{
	`CREATE TABLE IF NOT EXISTS certspans (
		id integer primary key autoincrement,
		rnd integer not null,
		data blob not null)`,
	`CREATE INDEX IF NOT EXISTS certspans_rnd ON certspans(rnd)`,
}

func tableExists(tx *sql.Tx, name string) (bool, error) {
	var n int
	err := tx.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", name).Scan(&n)
	return n > 0, err
}

// pruneCertSpans deletes the rows that no cert from the earliest remaining
// block on can refer to. It deletes nothing when the blocks table is empty,
// since MIN(rnd) is then NULL.
func pruneCertSpans(tx *sql.Tx) error {
	ok, err := tableExists(tx, "certspans")
	if err != nil {
		return fmt.Errorf("blockdb: look up certspans: %w", err)
	}
	if !ok {
		return nil
	}
	_, err = tx.Exec("DELETE FROM certspans WHERE rnd <= (SELECT MIN(rnd) FROM blocks) - ?", certSpanReuseRounds)
	if err != nil {
		return fmt.Errorf("blockdb: prune certspans: %w", err)
	}
	return nil
}

// findCertSpans returns the [start, end) offsets in cert of each
// vote's adjacent "p2" and "p2s" key/value pairs, in increasing order.
// Equivocation votes, and any sig map in which p2 is not immediately
// followed by p2s, stay in the body.
func findCertSpans(cert []byte) (spans [][2]int, err error) {
	nfields, _, b, err := msgp.ReadMapHeaderBytes(cert)
	if err != nil {
		return nil, err
	}
	for range nfields {
		var key []byte
		key, b, err = msgp.ReadMapKeyZC(b)
		if err != nil {
			return nil, err
		}
		if string(key) != "vote" {
			if b, err = msgp.Skip(b); err != nil {
				return nil, err
			}
			continue
		}
		var nvotes int
		nvotes, _, b, err = msgp.ReadArrayHeaderBytes(b)
		if err != nil {
			return nil, err
		}
		for range nvotes {
			var vfields int
			vfields, _, b, err = msgp.ReadMapHeaderBytes(b)
			if err != nil {
				return nil, err
			}
			for range vfields {
				key, b, err = msgp.ReadMapKeyZC(b)
				if err != nil {
					return nil, err
				}
				if string(key) == "sig" {
					b, spans, err = findSigSpan(cert, b, spans)
				} else {
					b, err = msgp.Skip(b)
				}
				if err != nil {
					return nil, err
				}
			}
		}
	}
	return spans, nil
}

// findSigSpan reads one OneTimeSignature map from b, the tail of cert, and
// appends the span covering its "p2" and "p2s" key/value pairs when they
// are adjacent.
func findSigSpan(cert, b []byte, spans [][2]int) ([]byte, [][2]int, error) {
	off := func(rest []byte) int { return len(cert) - len(rest) }
	n, _, b, err := msgp.ReadMapHeaderBytes(b)
	if err != nil {
		return nil, nil, err
	}
	p2Start, p2End := -1, -1
	for range n {
		keyStart := off(b)
		var key []byte
		key, b, err = msgp.ReadMapKeyZC(b)
		if err != nil {
			return nil, nil, err
		}
		if b, err = msgp.Skip(b); err != nil {
			return nil, nil, err
		}
		switch string(key) {
		case "p2":
			p2Start, p2End = keyStart, off(b)
		case "p2s":
			if p2Start >= 0 && p2End == keyStart {
				spans = append(spans, [2]int{p2Start, off(b)})
			}
		}
	}
	return b, spans, nil
}

type spanEntry struct {
	id  int64
	rnd basics.Round
}

// spanWriter is the Writer's certspans state. cache maps span bytes to the
// newest row holding them, so reusing a row costs no SQL. cache may name
// rows inserted by a transaction that was later rolled back, so
// Writer.Reset drops it.
type spanWriter struct {
	cache     map[string]spanEntry // nil until loaded by load
	nextEvict basics.Round
}

func (s *spanWriter) reset() {
	s.cache = nil
}

// load creates the table if needed and fills cache with the rows a cert at
// round r may still refer to, so a restarted Writer reuses them.
func (s *spanWriter) load(tx *sql.Tx, r basics.Round) error {
	for _, stmt := range certSpanSchema {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("blockdb: create certspans: %w", err)
		}
	}
	rows, err := tx.Query("SELECT id, rnd, data FROM certspans WHERE rnd >= ?", uint64((r + 1).SubSaturate(certSpanReuseRounds)))
	if err != nil {
		return err
	}
	defer rows.Close()
	cache := make(map[string]spanEntry)
	for rows.Next() {
		var e spanEntry
		var data []byte
		if err := rows.Scan(&e.id, &e.rnd, &data); err != nil {
			return err
		}
		if old, ok := cache[string(data)]; !ok || old.rnd < e.rnd {
			cache[string(data)] = e
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.cache = cache
	s.nextEvict = r
	return nil
}

// ref returns the id of a row holding span that a cert at round r may refer
// to: a cached row with rnd + certSpanReuseRounds > r, or else a new row.
// pruneCertSpans never deletes such a cached row, because it only deletes
// rows with rnd + certSpanReuseRounds <= the earliest remaining round,
// which is below r.
func (s *spanWriter) ref(tx *sql.Tx, r basics.Round, span []byte) (int64, error) {
	if e, ok := s.cache[string(span)]; ok && e.rnd+certSpanReuseRounds > r {
		return e.id, nil
	}
	res, err := tx.Exec("INSERT INTO certspans (rnd, data) VALUES (?, ?)", uint64(r), span)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	s.cache[string(span)] = spanEntry{id: id, rnd: r}
	return id, nil
}

// shrink returns the stored form of the canonical cert bytes for round r,
// inserting certspans rows in tx as needed. A cert with no spans, such as
// an empty genesis cert, is returned unchanged. So is a cert the span finder
// cannot parse: the parse error is dropped and the canonical cert is stored,
// which reads accept as well.
func (s *spanWriter) shrink(tx *sql.Tx, r basics.Round, cert []byte) ([]byte, error) {
	spans, err := findCertSpans(cert)
	if err != nil || len(spans) == 0 {
		return cert, nil
	}
	if s.cache == nil {
		if err := s.load(tx, r); err != nil {
			return nil, fmt.Errorf("blockdb: load certspans: %w", err)
		}
	}
	// Drop entries that can no longer be reused, which bounds the cache to
	// the senders seen in the last certSpanReuseRounds rounds.
	if r >= s.nextEvict {
		for k, e := range s.cache {
			if e.rnd+certSpanReuseRounds <= r {
				delete(s.cache, k)
			}
		}
		s.nextEvict = r + certSpanReuseRounds/4
	}

	out := make([]byte, 0, len(cert))
	out = append(out, certSpanMarker, certSpanVersion)
	out = binary.AppendUvarint(out, uint64(len(spans)))
	prev := 0
	for _, sp := range spans {
		id, err := s.ref(tx, r, cert[sp[0]:sp[1]])
		if err != nil {
			return nil, fmt.Errorf("blockdb: certspans row for round %d: %w", r, err)
		}
		out = binary.AppendUvarint(out, uint64(sp[0]-prev))
		out = binary.AppendUvarint(out, uint64(id))
		prev = sp[1]
	}
	prev = 0
	for _, sp := range spans {
		out = append(out, cert[prev:sp[0]]...)
		prev = sp[1]
	}
	return append(out, cert[prev:]...), nil
}

var errBadShrunkCert = errors.New("blockdb: malformed shrunk cert")

// expandCert returns the canonical bytes of a stored cert, reading the
// certspans rows it refers to in one query. Certs that are not shrunk are
// returned unchanged. A cert holds at most bounds.MaxVoteThreshold
// (7750) votes, below the 32766 parameters the bundled SQLite allows per
// statement.
func expandCert(tx *sql.Tx, c []byte) ([]byte, error) {
	if len(c) == 0 || c[0] != certSpanMarker {
		return c, nil
	}
	if len(c) < 2 || c[1] != certSpanVersion {
		return nil, errors.New("blockdb: unsupported shrunk cert version")
	}
	p := c[2:]
	nrefs, k := binary.Uvarint(p)
	// Each ref takes at least two bytes, so this bounds the allocations below.
	if k <= 0 || nrefs == 0 || nrefs > uint64(len(p)) {
		return nil, errBadShrunkCert
	}
	p = p[k:]
	gaps := make([]uint64, nrefs)
	ids := make([]any, nrefs)
	for i := range gaps {
		gap, k1 := binary.Uvarint(p)
		if k1 <= 0 {
			return nil, errBadShrunkCert
		}
		id, k2 := binary.Uvarint(p[k1:])
		if k2 <= 0 || id > math.MaxInt64 {
			return nil, errBadShrunkCert
		}
		p = p[k1+k2:]
		gaps[i], ids[i] = gap, int64(id)
	}
	body := p

	rows, err := tx.Query("SELECT id, data FROM certspans WHERE id IN (?"+strings.Repeat(",?", len(ids)-1)+")", ids...)
	if err != nil {
		return nil, fmt.Errorf("blockdb: read certspans: %w", err)
	}
	defer rows.Close()
	data := make(map[int64][]byte, len(ids))
	for rows.Next() {
		var id int64
		var b []byte
		if err := rows.Scan(&id, &b); err != nil {
			return nil, fmt.Errorf("blockdb: read certspans: %w", err)
		}
		data[id] = b
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("blockdb: read certspans: %w", err)
	}

	size := len(body)
	for _, id := range ids {
		b, ok := data[id.(int64)]
		if !ok {
			return nil, fmt.Errorf("blockdb: certspans row %d not found", id)
		}
		size += len(b)
	}
	if size > agreement.CertificateMaxSize() {
		return nil, errBadShrunkCert
	}
	out := make([]byte, 0, size)
	pos := uint64(0)
	for i, gap := range gaps {
		if gap > uint64(len(body))-pos {
			return nil, errBadShrunkCert
		}
		out = append(out, body[pos:pos+gap]...)
		out = append(out, data[ids[i].(int64)]...)
		pos += gap
	}
	return append(out, body[pos:]...), nil
}
