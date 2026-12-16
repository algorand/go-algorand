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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestSigCacheEvictsOldest(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	a := require.New(t)

	c := makeSigCache(2)
	k1, k2, k3 := crypto.Hash([]byte{1}), crypto.Hash([]byte{2}), crypto.Hash([]byte{3})

	c.add(k1)
	c.add(k2)
	c.add(k2) // already present: neither added again nor counted towards eviction
	a.True(c.contains(k1))
	a.True(c.contains(k2))

	c.add(k3)
	a.False(c.contains(k1))
	a.True(c.contains(k2))
	a.True(c.contains(k3))
	a.Len(c.keys, 2)
}

// A remembered signature passes only for the exact key, round and message it
// was verified with, and a signature that fails is not remembered.
func TestVerifySignatureRemembersOnlySuccess(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	a := require.New(t)

	round := uint64(stateProofIntervalForTests)
	key := generateTestSigner(0, round*4+1, stateProofIntervalForTests, a)
	pk := key.GetVerifier()
	data := testMessage("sigcache").IntoStateProofMessageHash()
	sig, err := key.GetSigner(round).SignBytes(data[:])
	a.NoError(err)

	a.False(verifiedSigs.contains(sigCacheKey(pk, round, data, &sig)))
	a.NoError(verifySignature(pk, round, data, &sig))
	a.True(verifiedSigs.contains(sigCacheKey(pk, round, data, &sig)))
	a.NoError(verifySignature(pk, round, data, &sig))

	// The remembered signature does not pass for another message, round or key.
	other := testMessage("another message").IntoStateProofMessageHash()
	a.ErrorIs(verifySignature(pk, round, other, &sig), merklesignature.ErrSignatureSchemeVerificationFailed)
	a.ErrorIs(verifySignature(pk, 2*round, data, &sig), merklesignature.ErrSignatureSchemeVerificationFailed)
	otherKey := generateTestSigner(0, round*4+1, stateProofIntervalForTests, a)
	a.ErrorIs(verifySignature(otherKey.GetVerifier(), round, data, &sig), merklesignature.ErrSignatureSchemeVerificationFailed)

	// None of the failures was remembered.
	a.False(verifiedSigs.contains(sigCacheKey(pk, round, other, &sig)))
	a.False(verifiedSigs.contains(sigCacheKey(pk, 2*round, data, &sig)))
	a.False(verifiedSigs.contains(sigCacheKey(otherKey.GetVerifier(), round, data, &sig)))

	// Nor does a signature that differs from the remembered one in any byte.
	altered := sig
	altered.Signature = append(crypto.Falcon1024Signature(nil), sig.Signature...)
	altered.Signature[len(altered.Signature)-1] ^= 1
	a.ErrorIs(verifySignature(pk, round, data, &altered), merklesignature.ErrSignatureSchemeVerificationFailed)
	a.False(verifiedSigs.contains(sigCacheKey(pk, round, data, &altered)))
}

// A state proof whose reveals carry a key that is not a participant's, with
// valid signatures under that key, is rejected before any of its signatures is
// verified, so none of them is remembered.
func TestVerifyDoesNotRememberUnknownKeys(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	a := require.New(t)

	p := generateProofForTesting(a, false)
	round := uint64(stateProofIntervalForTests)
	key := generateTestSigner(0, round*4+1, stateProofIntervalForTests, a)
	pk := key.GetVerifier()
	sig, err := key.GetSigner(round).SignBytes(p.data[:])
	a.NoError(err)
	a.NoError(pk.VerifyBytes(round, p.data[:], &sig))

	sProof := p.sp
	sProof.Reveals = make(map[uint64]Reveal, len(p.sp.Reveals))
	for pos, r := range p.sp.Reveals {
		r.Part.PK = *pk
		r.SigSlot.Sig = sig
		sProof.Reveals[pos] = r
	}

	verifier, err := MkVerifier(p.partCommitment, p.provenWeight, stateProofStrengthTargetForTests)
	a.NoError(err)
	a.ErrorIs(verifier.Verify(stateProofIntervalForTests, p.data, &sProof), merklearray.ErrRootMismatch)
	a.False(verifiedSigs.contains(sigCacheKey(pk, round, p.data, &sig)))
}

// Signatures a Prover has verified are not verified again by a state proof
// that reveals them, and that proof still verifies.
func TestVerifyUsesSignaturesVerifiedByProver(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	a := require.New(t)

	p := generateProofForTesting(a, false)
	sProof := p.sp
	for _, r := range sProof.Reveals {
		a.True(verifiedSigs.contains(sigCacheKey(&r.Part.PK, stateProofIntervalForTests, p.data, &r.SigSlot.Sig)))
	}

	verifier, err := MkVerifier(p.partCommitment, p.provenWeight, stateProofStrengthTargetForTests)
	a.NoError(err)
	a.NoError(verifier.Verify(stateProofIntervalForTests, p.data, &sProof))
}
