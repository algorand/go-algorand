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

package simulation_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	basics_testing "github.com/algorand/go-algorand/data/basics/testing"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger/simulation"
	simulationtesting "github.com/algorand/go-algorand/ledger/simulation/testing"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestHybridFees(t *testing.T) {
	partitiontest.PartitionTest(t)

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	var keys [3]basics_testing.SaltedKeySigTestAccount
	policy := transactions.HybridPolicy{Threshold: 2, Members: make([]transactions.HybridMember, len(keys))}
	// These seeds yield ascending raw addresses.
	for i, seed := range [...]byte{2, 3, 1} {
		keys[i] = basics_testing.MakeSaltedKeySigTestAccount(t, seed, protocol.SigSchemeEd25519)
		policy.Members[i].Address = keys[i].Address
	}
	pk, err := policy.Encode()
	require.NoError(t, err)
	salt, root, err := basics.CanonicalAddressSalt(protocol.SigSchemeHybrid, pk)
	require.NoError(t, err)
	hs := transactions.SaltedKeySig{Scheme: protocol.SigSchemeHybrid, Salt: salt, PublicKey: pk}
	sign := func(msg crypto.Hashable, n int) transactions.SaltedKeySig {
		t.Helper()
		slots := make([]transactions.SaltedKeySig, len(keys))
		for i, k := range keys[:n] {
			sig, err := k.Signer.Sign(msg)
			require.NoError(t, err)
			slots[i] = transactions.SaltedKeySig{Scheme: k.Scheme, Salt: k.Salt, PublicKey: k.PublicKey, Signature: sig}
		}
		proof := hs
		sig, err := transactions.EncodeHybridProof(slots)
		require.NoError(t, err)
		proof.Signature = sig
		return proof
	}
	sponsor := env.Accounts[0]
	env.TransferAlgos(sponsor.Addr, root, 1_000_000)
	sim := simulation.MakeSimulator(env.Ledger, false)
	simulate := func(group ...transactions.SignedTxn) simulation.TxnGroupResult {
		t.Helper()
		result, err := sim.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{group}, AllowEmptySignatures: true})
		require.NoError(t, err)
		return result.TxnGroups[0]
	}

	payment := env.TxnInfo.NewTxn(txntest.Txn{Type: protocol.PaymentTx, Sender: root, Receiver: sponsor.Addr, Fee: 1111})
	ops, err := logic.AssembleStringWithVersion("int 1", 2)
	require.NoError(t, err)
	for _, delegated := range []bool{false, true} {
		stxn := payment.SignedTxn()
		var msg crypto.Hashable = stxn.Txn
		proof := &stxn.SKsig
		if delegated {
			stxn.Lsig.Logic = ops.Program
			msg = logic.SKsigDelegatedProgram{Addr: root, Program: ops.Program}
			proof = &stxn.Lsig.SKsig
		}
		*proof = sign(msg, 2)
		result := simulate(stxn)
		require.Empty(t, result.FailureMessage)
		require.Equal(t, basics.Micros(1_110_700), result.GroupUsage)
		require.EqualValues(t, 1111, result.GroupFeesPaid.Raw)

		*proof = sign(msg, 3)
		result = simulate(stxn)
		require.Contains(t, result.FailureMessage, "fees is less than")
		require.Equal(t, basics.Micros(1_206_400), result.GroupUsage)

		// Usage still reports the price of a decodable proof below the threshold.
		for _, invalid := range []struct {
			proof transactions.SaltedKeySig
			usage basics.Micros
		}{{transactions.SaltedKeySig{Scheme: hs.Scheme}, 1e6}, {hs, 1e6}, {sign(msg, 1), 1_015_000}} {
			*proof = invalid.proof
			result = simulate(stxn)
			require.NotEmpty(t, result.FailureMessage)
			require.Equal(t, simulation.TxnPath{0}, result.FailedAt)
			require.Equal(t, invalid.usage, result.GroupUsage)
			require.EqualValues(t, 1111, result.GroupFeesPaid.Raw)
		}
	}

	// The sponsor pays 3,111 for both outer transactions and a zero-fee
	// inner payment. A third approval leaves too little credit for it.
	payment.Fee = 0
	app := env.TxnInfo.NewTxn(txntest.Txn{
		Type: protocol.ApplicationCallTx, Sender: sponsor.Addr, Fee: 3111,
		ApprovalProgram: `itxn_begin
int pay
itxn_field TypeEnum
txn Sender
itxn_field Receiver
int 0
itxn_field Fee
itxn_submit
int 1`,
	})
	group := txntest.Group(&payment, &app)
	group[1] = group[1].Txn.Sign(sponsor.Sk)
	group[0].SKsig = sign(group[0].Txn, 2)
	result := simulate(group...)
	require.Empty(t, result.FailureMessage)
	require.Equal(t, basics.Micros(3_110_700), result.GroupUsage)
	require.EqualValues(t, 3111, result.GroupFeesPaid.Raw)
	require.Len(t, result.Txns[1].Txn.EvalDelta.InnerTxns, 1)

	group[0].SKsig = sign(group[0].Txn, 3)
	result = simulate(group...)
	require.Contains(t, result.FailureMessage, "too small")
	require.Equal(t, simulation.TxnPath{1}, result.FailedAt)
}
