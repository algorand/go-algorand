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

package transactions

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data/basics"
	basics_testing "github.com/algorand/go-algorand/data/basics/testing"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

// TestSigSchemesMatchTestSchemes keeps the scheme table and the schemes that
// tests exercise in step, so that every scheme gets tested.
func TestSigSchemesMatchTestSchemes(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// SigSchemeTests holds the signing schemes, so it lacks only ls.
	require.Len(t, sigSchemes, len(basics_testing.SigSchemeTests)+1)
	for _, ts := range basics_testing.SigSchemeTests {
		require.True(t, SigSchemeSupported(ts.Scheme), ts.Name)
	}
	require.True(t, SigSchemeSupported(protocol.SigSchemeLogicSig))
	for tag, s := range sigSchemes {
		if tag == protocol.SigSchemeLogicSig {
			require.Nil(t, s.verifier)
		} else {
			require.NotNil(t, s.verifier, tag)
		}
		require.NotNil(t, s.enabled, tag)
		require.NotNil(t, s.maxPublicKeySize, tag)
		require.NotNil(t, s.maxSignatureSize, tag)
	}
	require.False(t, SigSchemeSupported(protocol.SigScheme{'x', '1'}))
}

// TestSigSchemeBoundsCoverSchemes guards against a scheme's size bounds being smaller
// than a real public key or signature from it.
func TestSigSchemeBoundsCoverSchemes(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	var msg Transaction
	for _, ts := range basics_testing.SigSchemeTests {
		acct := basics_testing.MakeSaltedKeySigTestAccount(t, 1, ts.Scheme)
		sig, err := acct.Signer.Sign(msg)
		require.NoError(t, err)

		scheme := sigSchemes[ts.Scheme]
		require.LessOrEqual(t, len(acct.PublicKey), scheme.maxPublicKeySize(), ts.Name)
		require.LessOrEqual(t, len(sig), scheme.maxSignatureSize(), ts.Name)
	}
}

// TestSigSchemeByteFees pins each scheme's fee under both pricings: the fixed
// surcharges of v43, where Falcon-1024 is live, and the per-byte charge of
// EnableSigSchemeByteFees.
func TestSigSchemeByteFees(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	fixed := config.Consensus[protocol.ConsensusV43]
	perByte := config.Consensus[protocol.ConsensusFuture]
	require.False(t, fixed.EnableSigSchemeByteFees)
	require.True(t, perByte.EnableSigSchemeByteFees)
	require.Equal(t, basics.Micros(100), perByte.PerByteTxnSurcharge)

	// Each per-byte fee is 100 micros for every byte of public key and maximum
	// signature beyond 64, rounded to the nearest 50_000.
	for _, tc := range []struct {
		scheme         protocol.SigScheme
		fixed, perByte basics.Micros
	}{
		{protocol.SigSchemeFalcon1024, 2e6, 300_000}, // 1793 + 1423 - 64 = 3152 bytes: 315_200
		{protocol.SigSchemeFalcon512, 1e6, 150_000},  // 897 + 713 - 64 = 1546 bytes: 154_600
		{protocol.SigSchemeMLDSA44, 2e6, 350_000},    // 1312 + 2420 - 64 = 3668 bytes: 366_800
		{protocol.SigSchemeMLDSA65, 3e6, 500_000},    // 1952 + 3309 - 64 = 5197 bytes: 519_700
		{protocol.SigSchemeMLDSA87, 4e6, 700_000},    // 2592 + 4627 - 64 = 7155 bytes: 715_500
		{protocol.SigSchemeEd25519, 0, 0},            // 32 + 64 - 64 = 32 bytes: 3_200
		{protocol.SigSchemeLogicSig, 0, 0},           // exempt
	} {
		require.Equal(t, tc.fixed, SigSchemeFeeContribution(fixed, tc.scheme), tc.scheme)
		require.Equal(t, tc.perByte, SigSchemeFeeContribution(perByte, tc.scheme), tc.scheme)
	}

	require.Zero(t, SigSchemeFeeContribution(perByte, protocol.SigScheme{'x', '1'}))
}

func TestRoundToSigSchemeFeeStep(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for in, want := range map[basics.Micros]basics.Micros{
		0:      0,
		24_999: 0,
		25_000: 50_000, // halves round up
		50_000: 50_000,
		74_999: 50_000,
		75_000: 100_000,
		// Saturates rather than wrapping to zero.
		math.MaxUint64: math.MaxUint64 / 50_000 * 50_000,
	} {
		require.Equal(t, want, roundToSigSchemeFeeStep(in), in)
	}
}

// TestSigSchemeLogicSigFee pins the ls scheme's lack of a surcharge. An ls
// account costs a hash plus AVM execution, both of which are priced or
// constrained anyway. Charging a Falcon-style surcharge would make the
// off-curve form more expensive than the on-curve SignedTxn.Lsig form it exists
// to replace.
func TestSigSchemeLogicSigFee(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for proto, params := range config.Consensus {
		require.Zero(t, SigSchemeFeeContribution(params, protocol.SigSchemeLogicSig), proto)
	}
}
