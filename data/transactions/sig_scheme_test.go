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

	// SigSchemeTests holds the signing schemes. ls and ms have no signing key.
	require.Len(t, sigSchemes, len(basics_testing.SigSchemeTests)+2)
	for _, ts := range basics_testing.SigSchemeTests {
		require.True(t, SigSchemeSupported(ts.Scheme), ts.Name)
	}
	require.True(t, SigSchemeSupported(protocol.SigSchemeLogicSig))
	require.True(t, SigSchemeSupported(protocol.SigSchemeMultisig))
	for tag, s := range sigSchemes {
		if tag == protocol.SigSchemeLogicSig || tag == protocol.SigSchemeMultisig {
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

// TestSigCostFees pins the fixed v43 surcharges and the cost-based vFuture fees.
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

	// ML-DSA-44 exceeds the Ed25519SigCost(256) allowance by 3668 bytes and
	// 1998 budget units. Its 366_800 + 99_900 micros round to 450_000.
	covered := make(map[protocol.SigScheme]bool)
	for _, tc := range []struct {
		scheme                 protocol.SigScheme
		fixed, msg256, msg4096 basics.Micros
	}{
		{protocol.SigSchemeFalcon1024, 2e6, 300_000, 300_000},
		{protocol.SigSchemeFalcon512, 1e6, 150_000, 150_000},
		{protocol.SigSchemeMLDSA44, 2e6, 450_000, 450_000},
		{protocol.SigSchemeMLDSA65, 3e6, 750_000, 750_000},
		{protocol.SigSchemeMLDSA87, 4e6, 1_100_000, 1_100_000},
		{protocol.SigSchemeEd25519, 0, 0, 0},
		{protocol.SigSchemeSecp256k1, 0, 50_000, 50_000},
		{protocol.SigSchemeSecp256r1, 0, 150_000, 150_000},
		{protocol.SigSchemeLogicSig, 0, 0, 0},
		{protocol.SigSchemeMultisig, 0, 0, 0}, // The tag alone has no cost.
	} {
		covered[tc.scheme] = true
		require.Equal(t, tc.fixed, SigSchemeFeeContribution(fixed, tc.scheme, 256), tc.scheme)
		require.Equal(t, tc.msg256, SigSchemeFeeContribution(future, tc.scheme, 256), tc.scheme)
		require.Equal(t, tc.msg4096, SigSchemeFeeContribution(future, tc.scheme, 4096), tc.scheme)
	}
	for scheme := range sigSchemes {
		require.True(t, covered[scheme], "%s has no expected fee", scheme)
	}

	// ML-DSA-44 reaches the rounding midpoint of 475_000 micros at 5505 bytes.
	for n := 0; n <= 5504; n++ {
		for scheme := range sigSchemes {
			require.Equal(t, SigSchemeFeeContribution(future, scheme, 256), SigSchemeFeeContribution(future, scheme, n), "%s %d", scheme, n)
		}
	}
	require.Equal(t, basics.Micros(500_000), SigSchemeFeeContribution(future, protocol.SigSchemeMLDSA44, 5505))

	// Falcon's lower base cost offsets its higher per-chunk cost until
	// enough chunks accumulate to push the surcharge up a step.
	require.Equal(t, basics.Micros(300_000), SigSchemeFeeContribution(future, protocol.SigSchemeFalcon1024, 15808))
	require.Equal(t, basics.Micros(350_000), SigSchemeFeeContribution(future, protocol.SigSchemeFalcon1024, 15809))

	// At these boundaries ECDSA's cheaper hashing would otherwise bring
	// the surcharge below a rounding midpoint.
	require.Equal(t, basics.Micros(50_000), SigSchemeFeeContribution(future, protocol.SigSchemeSecp256k1, 6848))
	require.Equal(t, basics.Micros(50_000), SigSchemeFeeContribution(future, protocol.SigSchemeSecp256k1, 6849))
	require.Equal(t, basics.Micros(150_000), SigSchemeFeeContribution(future, protocol.SigSchemeSecp256r1, 15168))
	require.Equal(t, basics.Micros(150_000), SigSchemeFeeContribution(future, protocol.SigSchemeSecp256r1, 15169))

	require.Zero(t, SigSchemeFeeContribution(fixed, protocol.SigScheme{'x', '1'}, 256))
	require.Zero(t, SigSchemeFeeContribution(future, protocol.SigScheme{'x', '1'}, 256))
	_, ok := SigSchemeCost(protocol.SigScheme{'x', '1'}, 256)
	require.False(t, ok)
	_, ok = SigSchemeCost(protocol.SigSchemeLogicSig, 256)
	require.False(t, ok)
	_, ok = SigSchemeCost(protocol.SigSchemeMultisig, 256)
	require.False(t, ok)
}

// TestSigSchemeCost catches changes to byte counts and budgets that fee rounding can hide.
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
		require.Equal(t, SigCost{Bytes: tc.bytes, OpBudget: tc.budget0, BaseOpBudget: tc.budget0}, cost, tc.scheme)
		cost, ok = SigSchemeCost(tc.scheme, 4096)
		require.True(t, ok, tc.scheme)
		require.Equal(t, SigCost{Bytes: tc.bytes, OpBudget: tc.budget4096, BaseOpBudget: tc.budget0}, cost, tc.scheme)
	}
	for scheme := range sigSchemes {
		if _, ok := SigSchemeCost(scheme, 0); ok {
			require.True(t, covered[scheme], "%s has no expected cost", scheme)
		}
	}
	require.Equal(t, SigCost{Bytes: 64, OpBudget: 1710, BaseOpBudget: 1710}, Ed25519SigCost(0))
	require.Equal(t, SigCost{Bytes: 64, OpBudget: 1902, BaseOpBudget: 1710}, Ed25519SigCost(4096))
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
	require.Equal(t, SigCost{Bytes: 64, OpBudget: 1722, BaseOpBudget: 1710}, ed)
	require.Zero(t, SigCostFeeContribution(proto, ed, msgLen))

	// Budget below the allowance does not offset bytes above it, nor the other
	// way around.
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, SigCost{Bytes: 64 + 1000, OpBudget: 0}, msgLen))
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, SigCost{Bytes: 0, OpBudget: 1722 + 2000}, msgLen))
	require.Equal(t, basics.Micros(200_000), SigCostFeeContribution(proto, SigCost{Bytes: 64 + 1000, OpBudget: 1722 + 2000}, msgLen))

	// With one shared allowance, two salted Ed25519 signatures round up from
	// 98_900 to 100_000 micros even though each alone rounds to zero.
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

func TestSummedSigCostByMessageLength(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	pairFee := func(second protocol.SigScheme, n int) basics.Micros {
		t.Helper()
		k1, ok := SigSchemeCost(protocol.SigSchemeSecp256k1, n)
		require.True(t, ok)
		other, ok := SigSchemeCost(second, n)
		require.True(t, ok)
		return SigCostFeeContribution(proto, k1.Add(other), n)
	}

	// Two ECDSA checks cost two units per chunk, below Ed25519's three.
	// The combined surcharge would fall at 1665 bytes without the floor.
	require.Equal(t, basics.Micros(300_000), pairFee(protocol.SigSchemeSecp256r1, 1664))
	require.Equal(t, basics.Micros(300_000), pairFee(protocol.SigSchemeSecp256r1, 1665))

	// Together, secp256k1 and ML-DSA-44 cost six units per chunk and pay
	// for three. Their surcharge crosses 625_000 micros at chunk 208.
	require.Equal(t, basics.Micros(600_000), pairFee(protocol.SigSchemeMLDSA44, 13248))
	require.Equal(t, basics.Micros(650_000), pairFee(protocol.SigSchemeMLDSA44, 13249))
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
