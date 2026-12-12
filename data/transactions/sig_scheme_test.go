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

// TestSigCostFees pins each scheme's fee under both pricings: the fixed
// surcharges of v43, where Falcon-1024 is live, and the bytes and opcode budget
// of SigCostPricingEnabled.
func TestSigCostFees(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	fixed := config.Consensus[protocol.ConsensusV43]
	future := config.Consensus[protocol.ConsensusFuture]
	require.False(t, fixed.SigCostPricingEnabled())
	require.True(t, future.SigCostPricingEnabled())
	require.Equal(t, basics.Micros(100), future.PerByteTxnSurcharge)
	// Opcode budget costs what a LogicSig's min fee buys it for.
	require.Equal(t, basics.Micros(50), future.PerSigOpBudgetSurcharge)
	require.EqualValues(t, 1e6/future.LogicSigMaxCost, future.PerSigOpBudgetSurcharge)

	// A fee is 100 micros for every byte of public key and maximum signature
	// beyond 64, plus 50 for every unit of opcode budget beyond Ed25519's
	// (1722 for a 256-byte message, 1902 for 4096 bytes), rounded to the
	// nearest 50_000. Falcon takes less budget than Ed25519, and salted Ed25519
	// the same, so they pay only for their bytes. Every scheme needs a row.
	covered := make(map[protocol.SigScheme]bool)
	for _, tc := range []struct {
		scheme                 protocol.SigScheme
		fixed, msg256, msg4096 basics.Micros
	}{
		// 1793 + 1423 - 64 = 3152 bytes: 315_200
		{protocol.SigSchemeFalcon1024, 2e6, 300_000, 300_000},
		// 897 + 713 - 64 = 1546 bytes: 154_600
		{protocol.SigSchemeFalcon512, 1e6, 150_000, 150_000},
		// 1312 + 2420 - 64 = 3668 bytes: 366_800
		// 256: 3720 - 1722 = 1998 units: 99_900, 466_700 in all
		// 4096: 4020 - 1902 = 2118 units: 105_900, 472_700 in all
		{protocol.SigSchemeMLDSA44, 2e6, 450_000, 450_000},
		// 1952 + 3309 - 64 = 5197 bytes: 519_700
		// 256: 5870 - 1722 = 4148 units: 207_400, 727_100 in all
		// 4096: 6170 - 1902 = 4268 units: 213_400, 733_100 in all
		{protocol.SigSchemeMLDSA65, 3e6, 750_000, 750_000},
		// 2592 + 4627 - 64 = 7155 bytes: 715_500
		// 256: 9320 - 1722 = 7598 units: 379_900, 1_095_400 in all
		// 4096: 9620 - 1902 = 7718 units: 385_900, 1_101_400 in all
		{protocol.SigSchemeMLDSA87, 4e6, 1_100_000, 1_100_000},
		// 32 + 64 - 64 = 32 bytes: 3_200
		{protocol.SigSchemeEd25519, 0, 0, 0},
		// 33 + 64 - 64 = 33 bytes: 3_300
		// 256: 2362 - 1722 = 640 units: 32_000, 35_300 in all
		// 4096: 2422 - 1902 = 520 units: 26_000, 29_300 in all
		{protocol.SigSchemeSecp256k1, 0, 50_000, 50_000},
		// 33 bytes: 3_300
		// 256: 4622 - 1722 = 2900 units: 145_000, 148_300 in all
		// 4096: 4682 - 1902 = 2780 units: 139_000, 142_300 in all
		{protocol.SigSchemeSecp256r1, 0, 150_000, 150_000},
		{protocol.SigSchemeLogicSig, 0, 0, 0},
	} {
		covered[tc.scheme] = true
		require.Equal(t, tc.fixed, SigSchemeFeeContribution(fixed, tc.scheme, 256), tc.scheme)
		require.Equal(t, tc.msg256, SigSchemeFeeContribution(future, tc.scheme, 256), tc.scheme)
		require.Equal(t, tc.msg4096, SigSchemeFeeContribution(future, tc.scheme, 4096), tc.scheme)
	}
	for scheme := range sigSchemes {
		require.True(t, covered[scheme], "%s has no expected fee", scheme)
	}

	// The fees above hold for every message up to 5504 bytes, which is longer
	// than most transactions. ML-DSA-44 is the first to change: at 5505 bytes,
	// 4135 - 1971 = 2164 units add 108_200, for 475_000 in all.
	for n := 0; n <= 5504; n++ {
		for scheme := range sigSchemes {
			require.Equal(t, SigSchemeFeeContribution(future, scheme, 256), SigSchemeFeeContribution(future, scheme, n), "%s %d", scheme, n)
		}
	}
	require.Equal(t, basics.Micros(500_000), SigSchemeFeeContribution(future, protocol.SigSchemeMLDSA44, 5505))
	// ECDSA's sha256 charges 1 unit per 64 bytes, less than Ed25519's 3, so its
	// budget beyond Ed25519's, and its fee, falls as the message grows. At 6849
	// bytes, secp256k1's 33 bytes and 2358 + 108 - (1710 + 324) = 432 units
	// cost 3_300 + 21_600 = 24_900. At 15169 bytes, secp256r1's cost 3_300 +
	// (4618 + 238 - (1710 + 714)) * 50 = 124_900.
	require.Equal(t, basics.Micros(50_000), SigSchemeFeeContribution(future, protocol.SigSchemeSecp256k1, 6848))
	require.Zero(t, SigSchemeFeeContribution(future, protocol.SigSchemeSecp256k1, 6849))
	require.Equal(t, basics.Micros(150_000), SigSchemeFeeContribution(future, protocol.SigSchemeSecp256r1, 15168))
	require.Equal(t, basics.Micros(100_000), SigSchemeFeeContribution(future, protocol.SigSchemeSecp256r1, 15169))

	require.Zero(t, SigSchemeFeeContribution(future, protocol.SigScheme{'x', '1'}, 256))
	_, ok := SigSchemeCost(protocol.SigScheme{'x', '1'}, 256)
	require.False(t, ok)
	_, ok = SigSchemeCost(protocol.SigSchemeLogicSig, 256)
	require.False(t, ok)
}

// TestSigSchemeCost pins each scheme's cost, which the rounded fees of
// TestSigCostFees can hide: bytes of public key and maximum signature, and
// opcode budget for 0- and 4096-byte messages. TestSigSchemeOpBudget in
// data/transactions/logic checks the budgets of the schemes that have an
// opcode against it.
func TestSigSchemeCost(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	covered := make(map[protocol.SigScheme]bool)
	for _, tc := range []struct {
		scheme                     protocol.SigScheme
		bytes, budget0, budget4096 int
	}{
		{protocol.SigSchemeFalcon1024, 3216, 1410, 1730},
		{protocol.SigSchemeFalcon512, 1610, 690, 1010},
		{protocol.SigSchemeMLDSA44, 3732, 3700, 4020},
		{protocol.SigSchemeMLDSA65, 5261, 5850, 6170},
		{protocol.SigSchemeMLDSA87, 7219, 9300, 9620},
		{protocol.SigSchemeEd25519, 96, 1710, 1902},
		{protocol.SigSchemeSecp256k1, 97, 2358, 2422},
		{protocol.SigSchemeSecp256r1, 97, 4618, 4682},
	} {
		covered[tc.scheme] = true
		cost, ok := SigSchemeCost(tc.scheme, 0)
		require.True(t, ok, tc.scheme)
		require.Equal(t, SigCost{Bytes: tc.bytes, OpBudget: tc.budget0}, cost, tc.scheme)
		cost, ok = SigSchemeCost(tc.scheme, 4096)
		require.True(t, ok, tc.scheme)
		require.Equal(t, SigCost{Bytes: tc.bytes, OpBudget: tc.budget4096}, cost, tc.scheme)
	}
	for scheme := range sigSchemes {
		if _, ok := SigSchemeCost(scheme, 0); ok {
			require.True(t, covered[scheme], "%s has no expected cost", scheme)
		}
	}
	require.Equal(t, SigCost{Bytes: 64, OpBudget: 1710}, Ed25519SigCost(0))
	require.Equal(t, SigCost{Bytes: 64, OpBudget: 1902}, Ed25519SigCost(4096))
}

// TestSigCostFeeContribution checks that bytes and opcode budget have separate
// allowances, that the allowance applies once to the summed cost of several
// signatures, and that their fee is at least that of each.
func TestSigCostFeeContribution(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	const msgLen = 256
	ed := Ed25519SigCost(msgLen)
	require.Equal(t, SigCost{Bytes: 64, OpBudget: 1722}, ed)
	require.Zero(t, SigCostFeeContribution(proto, ed, msgLen))

	// Budget below the allowance does not offset bytes above it, nor the other
	// way around.
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, SigCost{Bytes: 64 + 1000, OpBudget: 0}, msgLen))
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, SigCost{Bytes: 0, OpBudget: 1722 + 2000}, msgLen))
	require.Equal(t, basics.Micros(200_000), SigCostFeeContribution(proto, SigCost{Bytes: 64 + 1000, OpBudget: 1722 + 2000}, msgLen))

	// The allowance covers one signature. Two salted Ed25519 signatures add
	// 192 - 64 = 128 bytes and 3444 - 1722 = 1722 units: 12_800 + 86_100 =
	// 98_900, which rounds up although each alone rounds to zero. Two ML-DSA-65
	// signatures add 10522 - 64 = 10458 bytes and 11740 - 1722 = 10018 units:
	// 1_045_800 + 500_900 = 1_546_700.
	edSalted, ok := SigSchemeCost(protocol.SigSchemeEd25519, msgLen)
	require.True(t, ok)
	require.Zero(t, SigCostFeeContribution(proto, edSalted, msgLen))
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, edSalted.Add(edSalted), msgLen))
	m6, ok := SigSchemeCost(protocol.SigSchemeMLDSA65, msgLen)
	require.True(t, ok)
	require.Equal(t, basics.Micros(1_550_000), SigCostFeeContribution(proto, m6.Add(m6), msgLen))

	// Under fixed pricing the cost is not charged.
	require.Zero(t, SigCostFeeContribution(config.Consensus[protocol.ConsensusV43], SigCost{Bytes: 1e6, OpBudget: 1e6}, msgLen))

	var costs []SigCost
	for scheme := range sigSchemes {
		if cost, ok := SigSchemeCost(scheme, msgLen); ok {
			costs = append(costs, cost)
		}
	}
	costs = append(costs, ed)
	for _, a := range costs {
		for _, b := range costs {
			sum := SigCostFeeContribution(proto, a.Add(b), msgLen)
			require.GreaterOrEqual(t, sum, SigCostFeeContribution(proto, a, msgLen), "%v + %v", a, b)
			require.GreaterOrEqual(t, sum, SigCostFeeContribution(proto, b, msgLen), "%v + %v", a, b)
		}
	}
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
		require.Zero(t, SigSchemeFeeContribution(params, protocol.SigSchemeLogicSig, 256), proto)
	}
}
