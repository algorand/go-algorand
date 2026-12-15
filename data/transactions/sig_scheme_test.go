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

// TestSigCostFees pins Falcon-1024's surcharge in v42 and v43 and every
// scheme's surcharge in vFuture.
func TestSigCostFees(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	unknown := protocol.SigScheme{'x', '1'}
	for _, version := range []protocol.ConsensusVersion{protocol.ConsensusV42, protocol.ConsensusV43} {
		proto := config.Consensus[version]
		require.Zero(t, proto.SigCostVersion, version)
		require.Equal(t, basics.Micros(2e6), SigSchemeFeeContribution(proto, protocol.SigSchemeFalcon1024), version)
		require.Zero(t, SigSchemeFeeContribution(proto, unknown), version)
	}

	future := config.Consensus[protocol.ConsensusFuture]
	require.Equal(t, uint64(1), future.SigCostVersion)
	require.Equal(t, basics.Micros(100), future.PerByteTxnSurcharge)
	require.Equal(t, basics.Micros(50), future.PerSigOpBudgetSurcharge)

	// ML-DSA-44 exceeds the allowance by 3668 bytes and 1998 budget units.
	// Its surcharge is 366_800 + 99_900 = 466_700 micros.
	expected := map[protocol.SigScheme]basics.Micros{
		protocol.SigSchemeFalcon1024: 315_200,
		protocol.SigSchemeFalcon512:  154_600,
		protocol.SigSchemeMLDSA44:    466_700,
		protocol.SigSchemeMLDSA65:    727_100,
		protocol.SigSchemeMLDSA87:    1_095_400,
		protocol.SigSchemeEd25519:    3_200,
		protocol.SigSchemeSecp256k1:  13_300,
		protocol.SigSchemeSecp256r1:  53_800,
		protocol.SigSchemeLogicSig:   0,
		protocol.SigSchemeMultisig:   0, // The tag alone has no cost.
	}
	for scheme := range sigSchemes {
		require.Contains(t, expected, scheme)
		require.Equal(t, expected[scheme], SigSchemeFeeContribution(future, scheme), scheme)
	}

	require.Zero(t, SigSchemeFeeContribution(future, unknown))
	_, ok := SigSchemeCost(future, unknown)
	require.False(t, ok)
	_, ok = SigSchemeCost(future, protocol.SigSchemeLogicSig)
	require.False(t, ok)
	_, ok = SigSchemeCost(future, protocol.SigSchemeMultisig)
	require.False(t, ok)

	// The version selects the pricing model independently of either rate.
	bytesOnly := future
	bytesOnly.PerSigOpBudgetSurcharge = 0
	require.Equal(t, basics.Micros(366_800), SigSchemeFeeContribution(bytesOnly, protocol.SigSchemeMLDSA44))
	fixed := future
	fixed.SigCostVersion = 0
	require.Equal(t, basics.Micros(2e6), SigSchemeFeeContribution(fixed, protocol.SigSchemeFalcon1024))
	_, ok = SigSchemeCost(fixed, protocol.SigSchemeFalcon1024)
	require.False(t, ok)
}

// TestSigSchemeCost pins the version 1 fee inputs independently of AVM costs.
// A budget below the allowance still counts when signatures are combined.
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
		protocol.SigSchemeSecp256k1:  {Bytes: 97, OpBudget: 1922},
		protocol.SigSchemeSecp256r1:  {Bytes: 97, OpBudget: 2732},
	}
	proto := config.ConsensusParams{SigCostVersion: 1}
	require.Len(t, sigOpBudgets[1], len(expected))
	for scheme, want := range expected {
		cost, ok := SigSchemeCost(proto, scheme)
		require.True(t, ok, scheme)
		require.Equal(t, want, cost, scheme)
	}
}

// TestSigCostFeeContribution checks that the byte and verification allowances
// apply separately and only once to the summed cost of all signatures.
func TestSigCostFeeContribution(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	ed := SigCost{Bytes: 64, OpBudget: 1722}
	require.Zero(t, SigCostFeeContribution(proto, ed))

	// Budget below the allowance does not offset bytes above it, nor the other
	// way around.
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, SigCost{Bytes: 64 + 1000, OpBudget: 0}))
	require.Equal(t, basics.Micros(100_000), SigCostFeeContribution(proto, SigCost{Bytes: 0, OpBudget: 1722 + 2000}))
	require.Equal(t, basics.Micros(200_000), SigCostFeeContribution(proto, SigCost{Bytes: 64 + 1000, OpBudget: 1722 + 2000}))

	// A second salted Ed25519 signature pays for all 96 bytes and 1722 units.
	edSalted, ok := SigSchemeCost(proto, protocol.SigSchemeEd25519)
	require.True(t, ok)
	require.Equal(t, basics.Micros(3_200), SigCostFeeContribution(proto, edSalted))
	require.Equal(t, basics.Micros(98_900), SigCostFeeContribution(proto, edSalted.Add(edSalted)))

	// A mixed pair also shares one allowance.
	k1, ok := SigSchemeCost(proto, protocol.SigSchemeSecp256k1)
	require.True(t, ok)
	m4, ok := SigSchemeCost(proto, protocol.SigSchemeMLDSA44)
	require.True(t, ok)
	require.Equal(t, SigCost{Bytes: 3829, OpBudget: 5642}, k1.Add(m4))
	require.Equal(t, basics.Micros(572_500), SigCostFeeContribution(proto, k1.Add(m4)))

	// Overflow in one component must not affect the other.
	require.Equal(t, SigCost{Bytes: math.MaxInt, OpBudget: 1722}, ed.Add(SigCost{Bytes: math.MaxInt}))
	require.Equal(t, SigCost{Bytes: 64, OpBudget: math.MaxInt}, ed.Add(SigCost{OpBudget: math.MaxInt}))

	// v43's per-byte surcharge does not apply to signatures.
	require.Zero(t, SigCostFeeContribution(config.Consensus[protocol.ConsensusV43], SigCost{Bytes: 1e6, OpBudget: 1e6}))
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
