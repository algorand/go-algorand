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

package stateproof

import (
	"encoding/binary"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/protocol"
)

// verifiedSigs holds signatures that have passed verification. A participant's
// signature is usually verified once when it arrives as gossip and adds to a
// Prover, and then again in every state proof that reveals it: when a
// transaction pool admits the proof, each time the pool evaluates it again, and
// when a block that contains it is validated.
//
// It is sized for the signatures of two intervals, each from at most
// VotersAllocBound participants. When more provers are kept because proofs
// fall behind, an evicted signature is simply verified again.
//
// Callers must pass only keys of the trusted participants: Verify checks the
// reveals against the participants commitment before it verifies any
// signature, and a Prover takes the key from its participant list. Otherwise
// anyone could add signatures made with keys of their own and evict the
// participants' signatures.
var verifiedSigs = makeSigCache(2 * VotersAllocBound)

// sigCache is a set of sigCacheKeys of bounded size. Once it is full, adding a
// key evicts the oldest one.
type sigCache struct {
	mu   deadlock.Mutex
	keys map[crypto.Digest]struct{}
	ring []crypto.Digest
	next int
}

func makeSigCache(size int) *sigCache {
	return &sigCache{
		keys: make(map[crypto.Digest]struct{}, size),
		ring: make([]crypto.Digest, 0, size),
	}
}

func (c *sigCache) contains(key crypto.Digest) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.keys[key]
	return ok
}

func (c *sigCache) add(key crypto.Digest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.keys[key]; ok || cap(c.ring) == 0 {
		return
	}
	if len(c.ring) < cap(c.ring) {
		c.ring = append(c.ring, key)
	} else {
		delete(c.keys, c.ring[c.next])
		c.ring[c.next] = key
		c.next = (c.next + 1) % cap(c.ring)
	}
	c.keys[key] = struct{}{}
}

// sigCacheKey identifies everything a merklesignature verification depends on:
// the participant's key, the round, the message and the whole signature. The
// fixed-size fields come first, so the encoding of the signature that follows
// cannot be confused with any of them.
func sigCacheKey(pk *merklesignature.Verifier, round uint64, data MessageHash, sig *merklesignature.Signature) crypto.Digest {
	eb := protocol.GetEncodingBuf()
	buf := append(eb.Bytes(), pk.Commitment[:]...)
	buf = binary.LittleEndian.AppendUint64(buf, pk.KeyLifetime)
	buf = binary.LittleEndian.AppendUint64(buf, round)
	buf = append(buf, data[:]...)
	buf = sig.MarshalMsg(buf)
	key := crypto.Hash(buf)
	protocol.PutEncodingBuf(eb.Update(buf))
	return key
}

// verifySignature returns what pk.VerifyBytes(round, data[:], sig) returns, but
// verifies a signature only the first time it is seen. Verification depends on
// nothing outside the key, so a hit cannot change the result. Failures are not
// remembered: they would be keyed by arbitrary bytes and only evict signatures
// that verified.
func verifySignature(pk *merklesignature.Verifier, round uint64, data MessageHash, sig *merklesignature.Signature) error {
	key := sigCacheKey(pk, round, data, sig)
	if verifiedSigs.contains(key) {
		return nil
	}
	if err := pk.VerifyBytes(round, data[:], sig); err != nil {
		return err
	}
	verifiedSigs.add(key)
	return nil
}
