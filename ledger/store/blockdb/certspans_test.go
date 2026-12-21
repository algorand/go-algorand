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
	"maps"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	storetesting "github.com/algorand/go-algorand/ledger/store/testing"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/db"
)

// testVoter is a cert vote sender with the sig.p2 and sig.p2s of its
// current key dilution batch.
type testVoter struct {
	addr basics.Address
	sig  crypto.OneTimeSignature // only PK2 and PK2Sig are used
}

func newTestVoter() *testVoter {
	v := &testVoter{}
	crypto.RandBytes(v.addr[:])
	v.rollover()
	return v
}

// rollover moves v to a new key dilution batch.
func (v *testVoter) rollover() {
	crypto.RandBytes(v.sig.PK2[:])
	crypto.RandBytes(v.sig.PK2Sig[:])
}

func newTestVoters(n int) []*testVoter {
	vs := make([]*testVoter, n)
	for i := range vs {
		vs[i] = newTestVoter()
	}
	return vs
}

// certWithVotes returns a cert for rnd with one vote from each voter. Every
// field other than the voters' addresses, sig.p2 and sig.p2s is random.
func certWithVotes(rnd basics.Round, voters []*testVoter) agreement.Certificate {
	c := agreement.Certificate{Round: rnd, Step: 2}
	crypto.RandBytes(c.Proposal.BlockDigest[:])
	// agreement does not export the vote type, so grow the slice in place.
	c.Votes = slices.Grow(c.Votes, len(voters))[:len(voters)]
	for i, v := range voters {
		vote := &c.Votes[i]
		vote.Sender = v.addr
		crypto.RandBytes(vote.Cred.Proof[:])
		crypto.RandBytes(vote.Sig.Sig[:])
		crypto.RandBytes(vote.Sig.PK[:])
		crypto.RandBytes(vote.Sig.PK1Sig[:])
		vote.Sig.PK2 = v.sig.PK2
		vote.Sig.PK2Sig = v.sig.PK2Sig
	}
	return c
}

// addEquivocationVote appends an equivocation vote from v to c, with v's
// sig.p2 and sig.p2s in both signatures.
func addEquivocationVote(c *agreement.Certificate, v *testVoter) {
	n := len(c.EquivocationVotes)
	c.EquivocationVotes = slices.Grow(c.EquivocationVotes, 1)[:n+1]
	e := &c.EquivocationVotes[n]
	e.Sender = v.addr
	crypto.RandBytes(e.Cred.Proof[:])
	for i := range e.Sigs {
		crypto.RandBytes(e.Sigs[i].Sig[:])
		crypto.RandBytes(e.Sigs[i].PK[:])
		crypto.RandBytes(e.Sigs[i].PK1Sig[:])
		e.Sigs[i].PK2 = v.sig.PK2
		e.Sigs[i].PK2Sig = v.sig.PK2Sig
		crypto.RandBytes(e.Proposals[i].BlockDigest[:])
	}
}

func testBlock(rnd basics.Round) bookkeeping.Block {
	b := randomBlock(rnd).block
	b.CurrentProtocol = protocol.ConsensusCurrentVersion
	return b
}

// certSpanIDs returns the ids of the certspans rows in ascending order.
func certSpanIDs(t *testing.T, tx *sql.Tx) []int64 {
	rows, err := tx.Query("SELECT id FROM certspans ORDER BY id")
	require.NoError(t, err)
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		require.NoError(t, rows.Scan(&id))
		ids = append(ids, id)
	}
	require.NoError(t, rows.Err())
	return ids
}

// rawCertData returns round rnd's certdata as the Writer stored it: after
// undoing the window codec, but before expanding the cert.
func rawCertData(t *testing.T, tx *sql.Tx, rnd basics.Round) []byte {
	has, err := tableHasColumn(tx, "blocks", "window_start")
	require.NoError(t, err)
	if has {
		_, c, err := blockGetEncodedWindowed(tx, rnd, false)
		require.NoError(t, err)
		return c
	}
	var c []byte
	require.NoError(t, tx.QueryRow("SELECT certdata FROM blocks WHERE rnd=?", rnd).Scan(&c))
	return c
}

// certSpanDB is a block DB with an empty-cert genesis block at round 0 and
// a Store writing at the given window.
type certSpanDB struct {
	t     *testing.T
	tx    *sql.Tx
	store *Store
	certs map[basics.Round][]byte // canonical cert bytes by round
}

func newCertSpanDB(t *testing.T, window uint64) *certSpanDB {
	dbs, _ := storetesting.DbOpenTest(t, true)
	storetesting.SetDbLogging(t, dbs)
	t.Cleanup(func() { dbs.Close() })
	tx, err := dbs.Wdb.Handle.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { tx.Rollback() })

	require.NoError(t, BlockInit(tx, []bookkeeping.Block{testBlock(0)}, window))
	store, err := NewStore(tx, window)
	require.NoError(t, err)
	t.Cleanup(store.Close)
	return &certSpanDB{t: t, tx: tx, store: store, certs: map[basics.Round][]byte{0: protocol.Encode(&agreement.Certificate{})}}
}

// put appends round rnd with a vote from each voter.
func (d *certSpanDB) put(rnd basics.Round, voters []*testVoter) {
	cert := certWithVotes(rnd, voters)
	blk := testBlock(rnd)
	require.NoError(d.t, d.store.BlockPut(d.tx, &blk, &cert))
	d.certs[rnd] = protocol.Encode(&cert)
}

// fill appends filler rounds first to last (see walkFillBlk), standing for
// blocks whose certs have no votes, and resets the window encoders, which
// did not see them.
func (d *certSpanDB) fill(first, last basics.Round) {
	require.NoError(d.t, insertFillerRounds(d.tx, first, last))
	d.store.blk.Reset()
	d.store.cert.Reset()
}

// check reads every round in [from, to] through a fresh Reader, so the
// certspans rows come from the DB rather than a cache, and through the
// Store's Reader.
func (d *certSpanDB) check(from, to basics.Round) {
	fresh, err := NewReader(d.tx)
	require.NoError(d.t, err)
	for _, r := range []*Reader{fresh, d.store.Reader} {
		for rnd := from; rnd <= to; rnd++ {
			_, cert, err := r.BlockGetEncodedCert(d.tx, rnd)
			require.NoError(d.t, err, "round %d", rnd)
			require.Equal(d.t, d.certs[rnd], cert, "round %d", rnd)
			_, c, err := r.BlockGetCert(d.tx, rnd)
			require.NoError(d.t, err, "round %d", rnd)
			require.Equal(d.t, cert, protocol.Encode(&c), "round %d", rnd)
		}
	}
}

// TestCertSpansRoundTrip writes certs whose voters overlap from round to
// round, with one voter moving to a new key dilution batch partway through,
// and checks that every cert reads back bit for bit at each window size,
// that with window > 0 each distinct (sig.p2, sig.p2s) pair is stored once,
// and that with window 0 certs are stored canonically.
func TestCertSpansRoundTrip(t *testing.T) {
	partitiontest.PartitionTest(t)

	for _, window := range blockDBTestWindows {
		t.Run(strconv.FormatUint(window, 10), func(t *testing.T) {
			d := newCertSpanDB(t, window)
			voters := newTestVoters(6)
			for rnd := basics.Round(1); rnd <= 12; rnd++ {
				// Round 1 inserts rows 1-4 for voters 1-4, round 2 row 5
				// for voter 5, round 3 row 6 for voter 0, and round 9 row 7
				// for voter 0's new pair.
				if rnd == 9 {
					voters[0].rollover()
				}
				start := int(rnd) % 3
				d.put(rnd, voters[start:start+4])
			}
			d.check(0, 12)
			if window == 0 {
				ok, err := tableExists(d.tx, "certspans")
				require.NoError(t, err)
				require.False(t, ok)
				require.Equal(t, d.certs[5], rawCertData(t, d.tx, 5))
				return
			}
			require.Equal(t, []int64{1, 2, 3, 4, 5, 6, 7}, certSpanIDs(t, d.tx))

			// The genesis cert has no votes and stays canonical.
			require.Equal(t, d.certs[0], rawCertData(t, d.tx, 0))
			raw := rawCertData(t, d.tx, 5)
			require.Equal(t, []byte{certSpanMarker, certSpanVersion, 4}, raw[:3])
			// Each of the 4 spans is "p2" (3 bytes), a 32-byte bin (34),
			// "p2s" (4) and a 64-byte bin (66), and each is replaced by a
			// 2-byte gap and a 1-byte id.
			require.Len(t, raw, len(d.certs[5])+3-4*(3+34+4+66)+4*3)
		})
	}
}

// TestCertSpansReuseAndPrune checks the certSpanReuseRounds boundary on
// both sides: a row inserted at round 1 is reused by the cert at round
// certSpanReuseRounds but not by the one at certSpanReuseRounds+1, and
// BlockForgetBefore deletes it only once the earliest remaining round is
// past certSpanReuseRounds.
func TestCertSpansReuseAndPrune(t *testing.T) {
	partitiontest.PartitionTest(t)

	const k = certSpanReuseRounds
	d := newCertSpanDB(t, 1)
	a, b := newTestVoter(), newTestVoter()
	d.put(1, []*testVoter{a})
	d.fill(2, k-1)
	d.put(k, []*testVoter{a})
	require.Equal(t, []int64{1}, certSpanIDs(t, d.tx))
	d.put(k+1, []*testVoter{a, b})
	require.Equal(t, []int64{1, 2, 3}, certSpanIDs(t, d.tx))

	// The cert at round k refers to row 1, so row 1 stays while round k
	// does.
	require.NoError(t, BlockForgetBefore(d.tx, k))
	require.Equal(t, []int64{1, 2, 3}, certSpanIDs(t, d.tx))
	d.check(k, k+1)
	require.NoError(t, BlockForgetBefore(d.tx, k+1))
	require.Equal(t, []int64{2, 3}, certSpanIDs(t, d.tx))
	d.check(k+1, k+1)

	d.put(k+2, []*testVoter{a, b})
	require.Equal(t, []int64{2, 3}, certSpanIDs(t, d.tx))
	d.check(k+1, k+2)

	// Once every row is pruned, AUTOINCREMENT gives the next row id 4; a
	// plain rowid table would hand out id 1 again.
	d.fill(k+3, 2*k+2)
	require.NoError(t, BlockForgetBefore(d.tx, 2*k+2))
	require.Equal(t, []int64{}, certSpanIDs(t, d.tx))
	d.put(2*k+3, []*testVoter{a})
	require.Equal(t, []int64{4}, certSpanIDs(t, d.tx))
	d.check(2*k+3, 2*k+3)
}

// TestCertSpansCatchup runs a catchpoint catchup over a DB with certspans
// rows and then appends through the Store, reset as the ledger's reload
// after a catchup resets it. BlockCompleteCatchup must delete the rows that
// no cert from the first staged round on can refer to and keep the others.
func TestCertSpansCatchup(t *testing.T) {
	partitiontest.PartitionTest(t)

	// The catchup stages rounds k+1 to k+4 and the Store then appends
	// rounds k+5 to k+9.
	const k = certSpanReuseRounds
	d := newCertSpanDB(t, 4)
	// old votes in round 1 and gets row 1, which no cert from round k+1 on
	// may refer to. recent first votes in round 9 and gets row 2, which
	// certs up to round k+8 may refer to.
	old, recent := newTestVoter(), newTestVoter()
	for rnd := basics.Round(1); rnd <= 9; rnd++ {
		switch rnd {
		case 1:
			d.put(rnd, []*testVoter{old})
		case 9:
			d.put(rnd, []*testVoter{recent})
		default:
			d.put(rnd, nil)
		}
	}
	require.Equal(t, []int64{1, 2}, certSpanIDs(t, d.tx))

	// Stage the tip first and then the earlier rounds, as the catchpoint
	// catchup service does.
	for rnd := basics.Round(k + 4); rnd >= k+1; rnd-- {
		cert := certWithVotes(rnd, []*testVoter{recent})
		if rnd == k+4 {
			require.NoError(t, BlockStartCatchupStaging(d.tx, testBlock(rnd), cert))
		} else {
			require.NoError(t, BlockPutStaging(d.tx, testBlock(rnd), cert))
		}
		d.certs[rnd] = protocol.Encode(&cert)
	}
	require.NoError(t, BlockCompleteCatchup(d.tx))
	require.Equal(t, []int64{2}, certSpanIDs(t, d.tx))

	d.store.Reset()
	for rnd := basics.Round(k + 5); rnd <= k+9; rnd++ {
		d.put(rnd, []*testVoter{recent, old})
	}
	d.check(k+1, k+9)
	// The reset Writer reuses row 2 for recent through round k+8, inserts
	// row 3 for old at round k+5, and row 4 for recent at round k+9.
	require.Equal(t, []int64{2, 3, 4}, certSpanIDs(t, d.tx))
}

// TestCertSpansRestartRollback checks that a new Store reuses the rows an
// earlier one wrote, and that Writer.Reset after a rolled-back transaction
// keeps the Writer from referring to an id that the rollback returned to
// SQLite.
func TestCertSpansRestartRollback(t *testing.T) {
	partitiontest.PartitionTest(t)

	dbs, _ := storetesting.DbOpenTest(t, true)
	storetesting.SetDbLogging(t, dbs)
	defer dbs.Close()

	voters := newTestVoters(4)
	certs := map[basics.Round][]byte{}
	put := func(tx *sql.Tx, s *Store, rnd basics.Round, vs []*testVoter) {
		cert := certWithVotes(rnd, vs)
		blk := testBlock(rnd)
		require.NoError(t, s.BlockPut(tx, &blk, &cert))
		certs[rnd] = protocol.Encode(&cert)
	}

	tx, err := dbs.Wdb.Handle.Begin()
	require.NoError(t, err)
	require.NoError(t, BlockInit(tx, []bookkeeping.Block{testBlock(0)}, 4))
	s1, err := NewStore(tx, 4)
	require.NoError(t, err)
	for rnd := basics.Round(1); rnd <= 5; rnd++ {
		put(tx, s1, rnd, voters)
	}
	require.Equal(t, []int64{1, 2, 3, 4}, certSpanIDs(t, tx))
	require.NoError(t, tx.Commit())
	s1.Close()

	// A restarted Writer loads its cache from the table: no new rows.
	tx, err = dbs.Wdb.Handle.Begin()
	require.NoError(t, err)
	s2, err := NewStore(tx, 4)
	require.NoError(t, err)
	defer s2.Close()
	put(tx, s2, 6, voters)
	require.Equal(t, []int64{1, 2, 3, 4}, certSpanIDs(t, tx))
	require.NoError(t, tx.Commit())

	// A transaction inserts row 5 for newcomer and is rolled back.
	newcomer := newTestVoter()
	tx, err = dbs.Wdb.Handle.Begin()
	require.NoError(t, err)
	put(tx, s2, 7, append(slices.Clone(voters), newcomer))
	require.Equal(t, []int64{1, 2, 3, 4, 5}, certSpanIDs(t, tx))
	require.NoError(t, tx.Rollback())
	s2.Reset()

	// SQLite hands out id 5 again, now to other, which comes before
	// newcomer in the cert. Without the Reset, s2's Writer would still
	// refer to newcomer's pair as id 5.
	other := newTestVoter()
	tx, err = dbs.Wdb.Handle.Begin()
	require.NoError(t, err)
	defer tx.Rollback()
	put(tx, s2, 7, append(slices.Clone(voters), other, newcomer))
	require.Equal(t, []int64{1, 2, 3, 4, 5, 6}, certSpanIDs(t, tx))

	r, err := NewReader(tx)
	require.NoError(t, err)
	for rnd := basics.Round(1); rnd <= 7; rnd++ {
		_, cert, err := r.BlockGetEncodedCert(tx, rnd)
		require.NoError(t, err, "round %d", rnd)
		require.Equal(t, certs[rnd], cert, "round %d", rnd)
	}
}

// TestCertSpansTurnedOff checks that certs written with window > 0, and so
// with the certspans table, stay readable after a Store reopens with window
// 0, that the new rows are stored canonically, and that BlockResetDB drops
// the table.
func TestCertSpansTurnedOff(t *testing.T) {
	partitiontest.PartitionTest(t)

	d := newCertSpanDB(t, 4)
	voters := newTestVoters(3)
	for rnd := basics.Round(1); rnd <= 3; rnd++ {
		d.put(rnd, voters)
	}
	require.Equal(t, []int64{1, 2, 3}, certSpanIDs(t, d.tx))

	off, err := NewStore(d.tx, 0)
	require.NoError(t, err)
	defer off.Close()
	d.store = off
	for rnd := basics.Round(4); rnd <= 5; rnd++ {
		d.put(rnd, voters)
	}
	d.check(0, 5)
	require.Equal(t, []int64{1, 2, 3}, certSpanIDs(t, d.tx))
	require.Equal(t, d.certs[5], rawCertData(t, d.tx, 5))

	require.NoError(t, BlockResetDB(d.tx))
	ok, err := tableExists(d.tx, "certspans")
	require.NoError(t, err)
	require.False(t, ok)
}

// TestCertSpansMalformed checks that truncated or inconsistent shrunk certs
// produce errors, not panics or wrong bytes, and that a cert the span finder
// cannot parse is stored as is.
func TestCertSpansMalformed(t *testing.T) {
	partitiontest.PartitionTest(t)

	d := newCertSpanDB(t, 1)
	d.put(1, newTestVoters(2))
	raw := rawCertData(t, d.tx, 1)

	for i := 1; i < len(raw); i++ {
		out, err := expandCert(d.tx, raw[:i])
		if err == nil {
			// A cut inside the body still splices; it must not reproduce
			// the cert.
			require.NotEqual(t, d.certs[1], out)
		}
	}
	_, err := expandCert(d.tx, []byte{certSpanMarker, certSpanVersion, 1, 0, 0x7f})
	require.ErrorContains(t, err, "certspans row 127 not found")
	_, err = expandCert(d.tx, []byte{certSpanMarker, certSpanVersion + 1})
	require.ErrorContains(t, err, "unsupported shrunk cert version")
	_, err = expandCert(d.tx, []byte{certSpanMarker, certSpanVersion, 2, 0, 1})
	require.ErrorIs(t, err, errBadShrunkCert)

	// {"vote": 1}: valid msgp whose vote field is not an array.
	unparsed := []byte{0x81, 0xa4, 'v', 'o', 't', 'e', 0x01}
	_, err = findCertSpans(unparsed)
	require.Error(t, err)
	stored, err := d.store.spans.shrink(d.tx, 2, unparsed)
	require.NoError(t, err)
	require.Equal(t, unparsed, stored)
	out, err := expandCert(d.tx, stored)
	require.NoError(t, err)
	require.Equal(t, unparsed, out)
	require.Equal(t, []int64{1, 2}, certSpanIDs(t, d.tx))
}

// benchCert builds a 141-vote cert, about the number of votes in a mainnet
// cert, and a Store whose Writer cache already holds its spans.
func benchCert(b *testing.B) (*sql.Tx, *Store, []byte, []byte) {
	dbs, _ := storetesting.DbOpenTest(b, true)
	b.Cleanup(func() { dbs.Close() })
	tx, err := dbs.Wdb.Handle.Begin()
	require.NoError(b, err)
	b.Cleanup(func() { tx.Rollback() })
	require.NoError(b, BlockInit(tx, nil, 1))
	s, err := NewStore(tx, 1)
	require.NoError(b, err)
	cert := certWithVotes(1000, newTestVoters(141))
	cb := protocol.Encode(&cert)
	shrunk, err := s.spans.shrink(tx, 1000, cb)
	require.NoError(b, err)
	out, err := expandCert(tx, shrunk)
	require.NoError(b, err)
	require.Equal(b, cb, out)
	return tx, s, cb, shrunk
}

func BenchmarkCertSpansShrink(b *testing.B) {
	tx, s, cb, _ := benchCert(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.spans.shrink(tx, 1000, cb); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCertSpansExpand(b *testing.B) {
	tx, _, _, shrunk := benchCert(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := expandCert(tx, shrunk); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCertDecode is the msgp decode of the same cert into an
// agreement.Certificate, which every BlockGetCert already pays, for scale.
func BenchmarkCertDecode(b *testing.B) {
	_, _, cb, _ := benchCert(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var c agreement.Certificate
		if err := protocol.Decode(cb, &c); err != nil {
			b.Fatal(err)
		}
	}
}

// fuzzCertSpans returns a transaction on a fresh block DB, a spanWriter on
// it, and encoded seed certs whose spans the spanWriter has already stored.
func fuzzCertSpans(f *testing.F) (*sql.Tx, *spanWriter, [][]byte) {
	dbs, _ := storetesting.DbOpenTest(f, true)
	f.Cleanup(dbs.Close)
	tx, err := dbs.Wdb.Handle.Begin()
	require.NoError(f, err)
	f.Cleanup(func() { tx.Rollback() })
	require.NoError(f, BlockInit(tx, nil, 0))

	voters := newTestVoters(3)
	var certs [][]byte
	for n := range len(voters) + 1 {
		c := certWithVotes(1, voters[:n])
		certs = append(certs, protocol.Encode(&c))
	}
	c := certWithVotes(1, voters)
	addEquivocationVote(&c, voters[0])
	certs = append(certs, protocol.Encode(&c))

	s := &spanWriter{}
	for _, c := range certs {
		_, err := s.shrink(tx, 1, c)
		require.NoError(f, err)
	}
	return tx, s, certs
}

// FuzzCertSpansShrink checks that expandCert(shrink(b)) == b, where b is
// either the fuzzed bytes or, when they decode as an agreement.Certificate,
// that cert's canonical encoding. shrink must return bytes that the span
// finder rejects unchanged. Canonical certs never start with
// certSpanMarker, so the round trip is not checked for inputs that do.
func FuzzCertSpansShrink(f *testing.F) {
	partitiontest.PartitionTest(f)
	tx, s, certs := fuzzCertSpans(f)
	for _, c := range certs {
		f.Add(c)
	}
	f.Add([]byte{0x81, 0xa4, 'v', 'o', 't', 'e', 0x01})

	rnd := basics.Round(1)
	f.Fuzz(func(t *testing.T, data []byte) {
		inputs := [][]byte{data}
		var cert agreement.Certificate
		if protocol.Decode(data, &cert) == nil {
			inputs = append(inputs, protocol.Encode(&cert))
		}
		for _, in := range inputs {
			rnd++
			stored, err := s.shrink(tx, rnd, in)
			require.NoError(t, err)
			if _, ferr := findCertSpans(in); ferr != nil {
				require.Equal(t, in, stored)
			}
			if len(in) > 0 && in[0] == certSpanMarker {
				continue
			}
			out, err := expandCert(tx, stored)
			require.NoError(t, err)
			require.Equal(t, in, out)
		}
	})
}

// FuzzExpandCert checks that expandCert on arbitrary bytes returns without
// panicking and allocates no more than CertificateMaxSize plus a bounded
// amount per input byte.
func FuzzExpandCert(f *testing.F) {
	partitiontest.PartitionTest(f)
	tx, s, certs := fuzzCertSpans(f)
	for _, c := range certs {
		stored, err := s.shrink(tx, 1, c)
		require.NoError(f, err)
		f.Add(stored)
	}
	f.Add([]byte{certSpanMarker, certSpanVersion, 0xff, 0xff, 0xff, 0xff, 0x0f})

	maxSize := agreement.CertificateMaxSize()
	f.Fuzz(func(t *testing.T, data []byte) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		out, err := expandCert(tx, data)
		runtime.ReadMemStats(&after)
		if err == nil {
			require.LessOrEqual(t, len(out), max(maxSize, len(data)))
		}
		// Per ref, expandCert keeps a gap, a boxed id, and a query
		// parameter; database/sql copies the parameters again.
		require.LessOrEqual(t, after.TotalAlloc-before.TotalAlloc, uint64(maxSize+512*len(data)+1<<20))
	})
}

// TestCertSpansWalk compares a block DB against a model through random
// sequences of puts, voter key rollovers, commits, rollbacks followed by
// Reset, restarts with a new window (0 turns certspans off),
// BlockForgetBefore,
// catchpoint catchups, and jumps of more than certSpanReuseRounds rounds.
// After every step it checks that:
//
//	(a) every retained round returns exactly the block and cert bytes that
//	    were written, through the Store's Reader (filler rounds from a jump
//	    are checked at both ends);
//	(b) no certspans row has rnd <= earliest - certSpanReuseRounds, where
//	    earliest is the earliest retained round;
//	(c) no two certspans rows that a cert at the last written round may
//	    reuse hold the same data;
//	(d) a retained cert at round r refers only to rows with
//	    rnd + certSpanReuseRounds > r, which (b) relies on.
func TestCertSpansWalk(t *testing.T) {
	partitiontest.PartitionTest(t)

	rapid.Check(t, func(rt *rapid.T) {
		dbs, _ := storetesting.DbOpenTest(t, true)
		defer dbs.Close()
		window := rapid.SampledFrom([]uint64{1, 4}).Draw(rt, "window")
		w := &certSpanWalk{
			t:      t,
			window: window,
			align:  window,
			dbs:    dbs,
			voters: newTestVoters(6),
		}
		w.begin()
		defer func() { w.tx.Rollback() }()
		genesis := testBlock(0)
		require.NoError(t, BlockInit(w.tx, []bookkeeping.Block{genesis}, w.window))
		store, err := NewStore(w.tx, w.window)
		require.NoError(t, err)
		w.store = store
		defer func() { w.store.Close() }()
		w.cur = walkModel{
			rounds: map[basics.Round]walkRow{0: {protocol.Encode(&genesis), walkFillCert}},
			next:   1,
		}
		w.commit()
		rt.Repeat(rapid.StateMachineActions(w))
	})
}

type certSpanWalk struct {
	t      *testing.T
	window uint64
	// align is the largest window used so far. Rows written at any window
	// used so far start no frame before a multiple of align.
	align  uint64
	dbs    db.Pair
	tx     *sql.Tx
	store  *Store
	voters []*testVoter

	cur, committed walkModel
}

type walkRow struct{ blk, cert []byte }

// walkModel is what the block DB should hold: the rows written through
// BlockPut or catchup staging, and the filler rounds written by a jump.
type walkModel struct {
	rounds   map[basics.Round]walkRow
	fill     [][2]basics.Round // inclusive ranges
	earliest basics.Round
	next     basics.Round
}

func (m walkModel) clone() walkModel {
	m.rounds = maps.Clone(m.rounds)
	m.fill = slices.Clone(m.fill)
	return m
}

func (m *walkModel) forget(rnd basics.Round) {
	for r := range m.rounds {
		if r < rnd {
			delete(m.rounds, r)
		}
	}
	m.fill = slices.DeleteFunc(m.fill, func(f [2]basics.Round) bool { return f[1] < rnd })
	m.earliest = rnd
}

// Filler rows are inserted directly with fixed contents, which costs one
// statement for thousands of rounds. A filler round stands for a block
// whose cert has no votes, which BlockPut would store without touching
// certspans or the Writer's cache.
var (
	walkFillBlk  = protocol.Encode(&bookkeeping.Block{})
	walkFillCert = protocol.Encode(&agreement.Certificate{})
)

// insertFillerRounds inserts filler rows for rounds first to last.
func insertFillerRounds(tx *sql.Tx, first, last basics.Round) error {
	_, err := tx.Exec(`WITH RECURSIVE r(n) AS (SELECT ? UNION ALL SELECT n+1 FROM r WHERE n < ?)
		INSERT INTO blocks (rnd, proto, hdrdata, blkdata, certdata) SELECT n, '', ?, ?, ? FROM r`,
		uint64(first), uint64(last), walkFillBlk, walkFillBlk, walkFillCert)
	return err
}

func (w *certSpanWalk) begin() {
	tx, err := w.dbs.Wdb.Handle.Begin()
	require.NoError(w.t, err)
	w.tx = tx
}

func (w *certSpanWalk) commit() {
	require.NoError(w.t, w.tx.Commit())
	w.committed = w.cur.clone()
	w.begin()
}

func (w *certSpanWalk) drawCert(t *rapid.T, rnd basics.Round) agreement.Certificate {
	idx := rapid.SliceOfNDistinct(rapid.IntRange(0, len(w.voters)-1), 0, len(w.voters), rapid.ID[int]).Draw(t, "voters")
	vs := make([]*testVoter, len(idx))
	for i, j := range idx {
		vs[i] = w.voters[j]
	}
	cert := certWithVotes(rnd, vs)
	if rapid.IntRange(0, 4).Draw(t, "equivocation") == 0 {
		addEquivocationVote(&cert, w.voters[rapid.IntRange(0, len(w.voters)-1).Draw(t, "equivocator")])
	}
	return cert
}

// Put appends up to six rounds.
func (w *certSpanWalk) Put(t *rapid.T) {
	for range rapid.IntRange(1, 6).Draw(t, "rounds") {
		rnd := w.cur.next
		cert := w.drawCert(t, rnd)
		blk := testBlock(rnd)
		require.NoError(t, w.store.BlockPut(w.tx, &blk, &cert))
		w.cur.rounds[rnd] = walkRow{protocol.Encode(&blk), protocol.Encode(&cert)}
		w.cur.next++
	}
}

func (w *certSpanWalk) Rollover(t *rapid.T) {
	w.voters[rapid.IntRange(0, len(w.voters)-1).Draw(t, "voter")].rollover()
}

func (w *certSpanWalk) Commit(t *rapid.T) {
	w.commit()
}

func (w *certSpanWalk) Rollback(t *rapid.T) {
	require.NoError(t, w.tx.Rollback())
	w.store.Reset()
	w.cur = w.committed.clone()
	w.begin()
}

// Restart commits and replaces the Store, with a window that may differ
// from the last one, including 0, as an operator may change it between
// runs.
func (w *certSpanWalk) Restart(t *rapid.T) {
	w.commit()
	w.store.Close()
	w.window = rapid.SampledFrom([]uint64{0, 1, 4}).Draw(t, "window")
	w.align = max(w.align, w.window)
	store, err := NewStore(w.tx, w.window)
	require.NoError(t, err)
	w.store = store
}

// Forget deletes blocks before a round that starts a window for every
// window used so far, as the ledger's retention does.
// Half the time it picks the first round at which some certspans row may
// be pruned, so the prune boundary is exercised.
func (w *certSpanWalk) Forget(t *rapid.T) {
	if w.cur.next-w.cur.earliest < 2 {
		t.Skip("nothing to forget")
	}
	rnd := rapid.Uint64Range(uint64(w.cur.earliest)+1, uint64(w.cur.next)-1).Draw(t, "forget")
	if ok, err := tableExists(w.tx, "certspans"); err == nil && ok && rapid.Bool().Draw(t, "boundary") {
		var bounds []uint64
		rows, err := w.tx.Query("SELECT DISTINCT rnd + ? FROM certspans WHERE rnd + ? > ? AND rnd + ? < ?",
			certSpanReuseRounds, certSpanReuseRounds, uint64(w.cur.earliest), certSpanReuseRounds, uint64(w.cur.next))
		require.NoError(t, err)
		for rows.Next() {
			var b uint64
			require.NoError(t, rows.Scan(&b))
			bounds = append(bounds, b)
		}
		require.NoError(t, rows.Close())
		if len(bounds) > 0 {
			rnd = rapid.SampledFrom(bounds).Draw(t, "bound")
		}
	}
	rnd -= rnd % w.align
	if basics.Round(rnd) <= w.cur.earliest {
		t.Skip("no window boundary to forget before")
	}
	require.NoError(t, BlockForgetBefore(w.tx, basics.Round(rnd)))
	w.cur.forget(basics.Round(rnd))
}

// Catchup replaces the blocks with up to four staged rounds past the
// latest one, and resets the Writer, as the ledger's reload after a
// catchpoint catchup does.
func (w *certSpanWalk) Catchup(t *rapid.T) {
	if rapid.IntRange(0, 3).Draw(t, "catchup") != 0 {
		t.Skip("catchups are rare")
	}
	staged := rapid.IntRange(1, 4).Draw(t, "staged")
	first := w.cur.next + basics.Round(rapid.IntRange(0, 10).Draw(t, "gap"))
	tip := first + basics.Round(staged-1)
	rounds := map[basics.Round]walkRow{}
	for rnd := tip; rnd >= first; rnd-- {
		cert := w.drawCert(t, rnd)
		blk := testBlock(rnd)
		if rnd == tip {
			require.NoError(t, BlockStartCatchupStaging(w.tx, blk, cert))
		} else {
			require.NoError(t, BlockPutStaging(w.tx, blk, cert))
		}
		rounds[rnd] = walkRow{protocol.Encode(&blk), protocol.Encode(&cert)}
	}
	require.NoError(t, BlockCompleteCatchup(w.tx))
	w.store.Reset()
	w.cur = walkModel{rounds: rounds, earliest: first, next: tip + 1}
}

// Jump inserts about certSpanReuseRounds filler rounds. Half the time it
// picks the count so that the next round is within one round of the end of
// some certspans row's reuse span, so the reuse boundary is exercised.
// Only the window encoders are reset, since the filler rows are not
// written through them.
func (w *certSpanWalk) Jump(t *rapid.T) {
	if rapid.IntRange(0, 3).Draw(t, "jump") != 0 {
		t.Skip("jumps are rare")
	}
	n := uint64(rapid.IntRange(certSpanReuseRounds-2, certSpanReuseRounds+1).Draw(t, "filler"))
	if ok, err := tableExists(w.tx, "certspans"); err == nil && ok && rapid.Bool().Draw(t, "toRow") {
		var bases []uint64
		rows, err := w.tx.Query("SELECT DISTINCT rnd FROM certspans WHERE rnd + ? > ?", certSpanReuseRounds+1, uint64(w.cur.next))
		require.NoError(t, err)
		for rows.Next() {
			var b uint64
			require.NoError(t, rows.Scan(&b))
			bases = append(bases, b)
		}
		require.NoError(t, rows.Close())
		if len(bases) > 0 {
			target := rapid.SampledFrom(bases).Draw(t, "base") + certSpanReuseRounds - 1 + uint64(rapid.IntRange(0, 2).Draw(t, "delta"))
			if target <= uint64(w.cur.next) {
				t.Skip("row too young to jump to")
			}
			n = target - uint64(w.cur.next)
		}
	}
	first, last := w.cur.next, w.cur.next+basics.Round(n-1)
	require.NoError(t, insertFillerRounds(w.tx, first, last))
	w.store.blk.Reset()
	w.store.cert.Reset()
	w.cur.fill = append(w.cur.fill, [2]basics.Round{first, last})
	w.cur.next = last + 1
}

// shrunkCertIDs returns the certspans ids that a stored cert refers to.
func shrunkCertIDs(t *rapid.T, c []byte) []any {
	if len(c) == 0 || c[0] != certSpanMarker {
		return nil
	}
	p := c[2:]
	nrefs, k := binary.Uvarint(p)
	require.Positive(t, k)
	p = p[k:]
	ids := make([]any, nrefs)
	for i := range ids {
		_, k1 := binary.Uvarint(p)
		id, k2 := binary.Uvarint(p[k1:])
		require.Positive(t, k1)
		require.Positive(t, k2)
		ids[i] = id
		p = p[k1+k2:]
	}
	return ids
}

func (w *certSpanWalk) Check(t *rapid.T) {
	next, err := BlockNext(w.tx)
	require.NoError(t, err)
	require.Equal(t, w.cur.next, next)
	earliest, err := BlockEarliest(w.tx)
	require.NoError(t, err)
	require.Equal(t, w.cur.earliest, earliest)

	// (a)
	for rnd, row := range w.cur.rounds {
		blk, cert, err := w.store.BlockGetEncodedCert(w.tx, rnd)
		require.NoError(t, err, "round %d", rnd)
		require.Equal(t, row.blk, blk, "round %d", rnd)
		require.Equal(t, row.cert, cert, "round %d", rnd)
	}
	for _, f := range w.cur.fill {
		for _, rnd := range []basics.Round{max(f[0], w.cur.earliest), f[1]} {
			blk, cert, err := w.store.BlockGetEncodedCert(w.tx, rnd)
			require.NoError(t, err, "filler round %d", rnd)
			require.Equal(t, walkFillBlk, blk, "filler round %d", rnd)
			require.Equal(t, walkFillCert, cert, "filler round %d", rnd)
		}
	}

	ok, err := tableExists(w.tx, "certspans")
	require.NoError(t, err)
	if !ok {
		return
	}
	// (d)
	for rnd := range w.cur.rounds {
		_, stored, err := blockGetEncodedWindowed(w.tx, rnd, false)
		require.NoError(t, err, "round %d", rnd)
		ids := shrunkCertIDs(t, stored)
		if len(ids) == 0 {
			continue
		}
		var n int
		require.NoError(t, w.tx.QueryRow("SELECT count(*) FROM certspans WHERE rnd + ? <= ? AND id IN (?"+
			strings.Repeat(",?", len(ids)-1)+")", append([]any{certSpanReuseRounds, uint64(rnd)}, ids...)...).Scan(&n))
		require.Zero(t, n, "round %d refers to rows it may not reuse", rnd)
	}
	// (b)
	var n int
	require.NoError(t, w.tx.QueryRow("SELECT count(*) FROM certspans WHERE rnd <= ?",
		int64(w.cur.earliest)-certSpanReuseRounds).Scan(&n))
	require.Zero(t, n, "rows that no retained cert may refer to")
	// (c), at the last written round, whose reusable rows include those
	// reusable at the next one.
	require.NoError(t, w.tx.QueryRow(`SELECT count(*) FROM
		(SELECT data FROM certspans WHERE rnd > ? GROUP BY data HAVING count(*) > 1)`,
		int64(w.cur.next)-1-certSpanReuseRounds).Scan(&n))
	require.Zero(t, n, "spans held by more than one reusable row")
}
