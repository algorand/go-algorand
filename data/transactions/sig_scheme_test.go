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

// TestSigCostFees pins the legacy v43 surcharges and the vFuture fees.
func TestSigCostFees(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	fixed := config.Consensus[protocol.ConsensusV43]
	future := config.Consensus[protocol.ConsensusFuture]
	require.False(t, fixed.SigCostPricingEnabled())
	require.True(t, future.SigCostPricingEnabled())
	require.Equal(t, basics.Micros(100), future.PerByteTxnSurcharge)
	require.Equal(t, basics.Micros(50), future.PerSigOpBudgetSurcharge)

	// ML-DSA-44 exceeds the allowance by 3668 bytes and 1998 budget units.
	// Its 366_800 + 99_900 micros round to 450_000.
	covered := make(map[protocol.SigScheme]bool)
	for _, tc := range []struct {
		scheme            protocol.SigScheme
		legacy, surcharge basics.Micros
	}{
		{protocol.SigSchemeFalcon1024, 2e6, 300_000},
		{protocol.SigSchemeFalcon512, 1e6, 150_000},
		{protocol.SigSchemeMLDSA44, 2e6, 450_000},
		{protocol.SigSchemeMLDSA65, 3e6, 750_000},
		{protocol.SigSchemeMLDSA87, 4e6, 1_100_000},
		{protocol.SigSchemeEd25519, 0, 0},
		{protocol.SigSchemeSecp256k1, 0, 50_000},
		{protocol.SigSchemeSecp256r1, 0, 150_000},
		{protocol.SigSchemeLogicSig, 0, 0},
	} {
		covered[tc.scheme] = true
		require.Equal(t, tc.legacy, SigSchemeFeeContribution(fixed, tc.scheme), tc.scheme)
		require.Equal(t, tc.surcharge, SigSchemeFeeContribution(future, tc.scheme), tc.scheme)
	}
	for scheme := range sigSchemes {
		require.True(t, covered[scheme], "%s has no expected fee", scheme)
	}

	unknown := protocol.SigScheme{'x', '1'}
	require.Zero(t, SigSchemeFeeContribution(fixed, unknown))
	require.Zero(t, SigSchemeFeeContribution(future, unknown))
	_, ok := SigSchemeCost(unknown)
	require.False(t, ok)
	_, ok = SigSchemeCost(protocol.SigSchemeLogicSig)
	require.False(t, ok)
}

// TestSigSchemeCost pins the fee inputs independently of AVM opcode costs.
// A change to either input may be invisible after rounding a single signature.
func TestSigSchemeCost(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	expected := map[protocol.SigScheme]SigCost{
		protocol.SigSchemeFalcon1024: {Bytes: 3216, OpBudget: 1430},
		protocol.SigSchemeFalcon512:  {Bytes: 1610, OpBudget: 710},
		protocol.SigSchemeMLDSA44:    {Bytes: 3732, OpBudget: 3720},
		protocol.SigSchemeMLDSA65:    {Bytes: 5261, OpBudget: 5870},
		protocol.SigSchemeMLDSA87:    {Bytes: 7219, OpBudget: 9320},
		protocol.SigSchemeEd25519:    {Bytes: 96, OpBudget: 1722},
		protocol.SigSchemeSecp256k1:  {Bytes: 97, OpBudget: 2362},
		protocol.SigSchemeSecp256r1:  {Bytes: 97, OpBudget: 4622},
	}
	for _, ts := range basics_testing.SigSchemeTests {
		require.Contains(t, expected, ts.Scheme)
		cost, ok := SigSchemeCost(ts.Scheme)
		require.True(t, ok, ts.Name)
		require.Equal(t, expected[ts.Scheme], cost, ts.Name)
	}
	require.Equal(t, SigCost{Bytes: 64, OpBudget: 1722}, Ed25519SigCost())
}

// TestSigCostFeeContribution checks that bytes and opcode budget have separate
// allowances, that the allowance applies once to the summed cost of several
// signatures, and that their fee is at least that of each.
func TestSigCostFeeContribution(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	ed := Ed25519SigCost()
	require.Zero(t, SigCostFeeContribution(proto, ed))

	// Budget below the allowance does not offset bytes above it, nor the other
	// way around.
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, SigCost{Bytes: 64 + 1000, OpBudget: 0}))
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, SigCost{Bytes: 0, OpBudget: 1722 + 2000}))
	require.Equal(t, basics.Micros(200_000), SigCostFeeContribution(proto, SigCost{Bytes: 64 + 1000, OpBudget: 1722 + 2000}))

	// With one shared allowance, two salted Ed25519 signatures round up from
	// 98_900 to 100_000 micros even though each alone rounds to zero.
	edSalted, ok := SigSchemeCost(protocol.SigSchemeEd25519)
	require.True(t, ok)
	require.Zero(t, SigCostFeeContribution(proto, edSalted))
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, edSalted.Add(edSalted)))
	m6, ok := SigSchemeCost(protocol.SigSchemeMLDSA65)
	require.True(t, ok)
	require.Equal(t, basics.Micros(1_550_000), SigCostFeeContribution(proto, m6.Add(m6)))

	// A mixed pair shares the same single allowance and rounding step.
	k1, ok := SigSchemeCost(protocol.SigSchemeSecp256k1)
	require.True(t, ok)
	m4, ok := SigSchemeCost(protocol.SigSchemeMLDSA44)
	require.True(t, ok)
	require.Equal(t, SigCost{Bytes: 3829, OpBudget: 6082}, k1.Add(m4))
	require.Equal(t, basics.Micros(600_000), SigCostFeeContribution(proto, k1.Add(m4)))

	// Under fixed pricing the cost is not charged.
	require.Zero(t, SigCostFeeContribution(config.Consensus[protocol.ConsensusV43], SigCost{Bytes: 1e6, OpBudget: 1e6}))

	var costs []SigCost
	for scheme := range sigSchemes {
		if cost, ok := SigSchemeCost(scheme); ok {
			costs = append(costs, cost)
		}
	}
	costs = append(costs, ed)
	for _, a := range costs {
		for _, b := range costs {
			sum := SigCostFeeContribution(proto, a.Add(b))
			require.GreaterOrEqual(t, sum, SigCostFeeContribution(proto, a), "%v + %v", a, b)
			require.GreaterOrEqual(t, sum, SigCostFeeContribution(proto, b), "%v + %v", a, b)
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
		require.Zero(t, SigSchemeFeeContribution(params, protocol.SigSchemeLogicSig), proto)
	}
}
