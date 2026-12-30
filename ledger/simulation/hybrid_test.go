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
	"fmt"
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

func hybridFixture(t *testing.T) (basics.Address, transactions.SaltedKeySig, func(crypto.Hashable, int, int) transactions.SaltedKeySig) {
	t.Helper()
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
	sign := func(msg crypto.Hashable, selected, signed int) transactions.SaltedKeySig {
		t.Helper()
		slots := make([]transactions.SaltedKeySig, len(keys))
		// Select A and C before adding the surplus member B.
		for n, i := range []int{0, 2, 1}[:selected] {
			k := keys[i]
			slots[i] = transactions.SaltedKeySig{Scheme: k.Scheme, Salt: k.Salt, PublicKey: k.PublicKey}
			if n < signed {
				sig, err := k.Signer.Sign(msg)
				require.NoError(t, err)
				slots[i].Signature = sig
			}
		}
		proof := hs
		sig, err := transactions.EncodeHybridProof(slots)
		require.NoError(t, err)
		proof.Signature = sig
		return proof
	}
	return root, hs, sign
}

func TestHybridFees(t *testing.T) {
	partitiontest.PartitionTest(t)

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()
	root, hs, sign := hybridFixture(t)
	sponsor := env.Accounts[0]
	env.TransferAlgos(sponsor.Addr, root, 1_000_000)
	sim := simulation.MakeSimulator(env.Ledger, true)
	simulate := func(allow bool, group ...transactions.SignedTxn) simulation.TxnGroupResult {
		t.Helper()
		result, err := sim.Simulate(simulation.Request{
			TxnGroups: [][]transactions.SignedTxn{group}, AllowEmptySignatures: allow,
			TraceConfig: simulation.ExecTraceConfig{Enable: true},
		})
		require.NoError(t, err)
		return result.TxnGroups[0]
	}

	payment := env.TxnInfo.NewTxn(txntest.Txn{Type: protocol.PaymentTx, Sender: root, Receiver: sponsor.Addr, Fee: 1111})
	ops, err := logic.AssembleStringWithVersion("arg 0; len", 2)
	require.NoError(t, err)
	for _, delegated := range []bool{false, true} {
		stxn := payment.SignedTxn()
		var msg crypto.Hashable = stxn.Txn
		proof := &stxn.SKsig
		if delegated {
			stxn.Lsig.Logic = ops.Program
			stxn.Lsig.Args = [][]byte{{1}}
			msg = logic.SKsigDelegatedProgram{Addr: root, Program: ops.Program}
			proof = &stxn.Lsig.SKsig
		}
		for signed := 0; signed <= 2; signed++ {
			*proof = sign(msg, 2, signed)
			for _, allow := range []bool{false, true} {
				result := simulate(allow, stxn)
				if !allow && signed < 2 {
					require.NotEmpty(t, result.FailureMessage)
					require.Equal(t, simulation.TxnPath{0}, result.FailedAt)
					continue
				}
				require.Empty(t, result.FailureMessage)
				require.Equal(t, basics.Micros(1_110_700), result.GroupUsage)
				require.EqualValues(t, 1111, result.GroupFeesPaid.Raw)
				require.Equal(t, stxn, result.Txns[0].Txn.SignedTxn)
				if delegated {
					require.Equal(t, 2, result.Txns[0].LogicSigBudgetConsumed)
					require.Len(t, result.Txns[0].Trace.LogicSigTrace, 2)
				}
			}

			low := stxn
			low.Txn.Fee.Raw--
			if !delegated {
				low.SKsig = sign(low.Txn, 2, signed)
			}
			result := simulate(true, low)
			require.Contains(t, result.FailureMessage, "fees is less than")
			require.Equal(t, basics.Micros(1_110_700), result.GroupUsage)
			require.EqualValues(t, 1110, result.GroupFeesPaid.Raw)
		}

		*proof = sign(msg, 3, 2)
		result := simulate(true, stxn)
		require.Contains(t, result.FailureMessage, "fees is less than")
		require.Equal(t, basics.Micros(1_206_400), result.GroupUsage)

		// Usage still reports the price of a decodable proof below the threshold.
		for _, invalid := range []struct {
			proof transactions.SaltedKeySig
			usage basics.Micros
			want  string
		}{
			{transactions.SaltedKeySig{Scheme: hs.Scheme}, 1e6, "invalid hs policy"},
			{hs, 1e6, "validation failed: empty hs proof"},
			{sign(msg, 1, 1), 1_015_000, "validation failed: hs weight 1 below threshold 2"},
		} {
			*proof = invalid.proof
			result = simulate(true, stxn)
			require.Contains(t, result.FailureMessage, invalid.want)
			require.Equal(t, simulation.TxnPath{0}, result.FailedAt)
			require.Equal(t, invalid.usage, result.GroupUsage)
			require.EqualValues(t, 1111, result.GroupFeesPaid.Raw)
			require.Zero(t, result.Txns[0].LogicSigBudgetConsumed)
		}

		// A bad approval or authorizer does not change the price of the selection.
		*proof = sign(transactions.Transaction{}, 2, 1)
		result = simulate(true, stxn)
		require.Contains(t, result.FailureMessage, "validation failed: hs slot 0")
		require.Equal(t, simulation.TxnPath{0}, result.FailedAt)
		require.Equal(t, basics.Micros(1_110_700), result.GroupUsage)
		require.Zero(t, result.Txns[0].LogicSigBudgetConsumed)

		*proof = sign(msg, 2, 1)
		stxn.AuthAddr = sponsor.Addr
		result = simulate(true, stxn)
		require.Contains(t, result.FailureMessage, "authorizer mismatch")
		require.Equal(t, simulation.TxnPath{0}, result.FailedAt)
		require.Equal(t, basics.Micros(1_110_700), result.GroupUsage)
		require.Zero(t, result.Txns[0].LogicSigBudgetConsumed)

		stxn.AuthAddr = root
		require.Contains(t, simulate(true, stxn).FailureMessage, "AuthAddr must be different from Sender")
		stxn.AuthAddr = basics.Address{}
		if delegated {
			stxn.Lsig.Sig[0] = 1
		} else {
			stxn.Sig[0] = 1
		}
		require.NotEmpty(t, simulate(true, stxn).FailureMessage)
	}

	reject, err := logic.AssembleStringWithVersion("int 0", 2)
	require.NoError(t, err)
	rejected := payment.SignedTxn()
	rejected.Lsig.Logic = reject.Program
	rejected.Lsig.SKsig = sign(logic.SKsigDelegatedProgram{Addr: root, Program: reject.Program}, 2, 1)
	result := simulate(true, rejected)
	require.Contains(t, result.FailureMessage, "rejected")
	require.Equal(t, simulation.TxnPath{0}, result.FailedAt)
	require.Len(t, result.Txns[0].Trace.LogicSigTrace, 2)

	// Two planned transactions share a single rounding of 2,412.8 microAlgos.
	first, second := payment, payment
	first.Fee, second.Fee = 0, 2413
	pair := txntest.Group(&first, &second)
	pair[0].SKsig = sign(pair[0].Txn, 3, 0)
	pair[1].SKsig = sign(pair[1].Txn, 3, 1)
	result = simulate(true, pair...)
	require.Empty(t, result.FailureMessage)
	require.Equal(t, basics.Micros(2_412_800), result.GroupUsage)
	pair[1].SKsig = sign(pair[0].Txn, 3, 1)
	result = simulate(true, pair...)
	require.NotEmpty(t, result.FailureMessage)
	require.Equal(t, simulation.TxnPath{1}, result.FailedAt)
	require.EqualValues(t, 2413, result.GroupFeesPaid.Raw)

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
	for signed := 0; signed <= 2; signed++ {
		group[0].SKsig = sign(group[0].Txn, 2, signed)
		result := simulate(true, group...)
		require.Empty(t, result.FailureMessage)
		require.Equal(t, basics.Micros(3_110_700), result.GroupUsage)
		require.EqualValues(t, 3111, result.GroupFeesPaid.Raw)
		require.Len(t, result.Txns[1].Txn.EvalDelta.InnerTxns, 1)
	}

	group[0].SKsig = sign(group[0].Txn, 3, 2)
	result = simulate(true, group...)
	require.Contains(t, result.FailureMessage, "too small")
	require.Equal(t, simulation.TxnPath{1}, result.FailedAt)
}

func TestHybridFixSigners(t *testing.T) {
	partitiontest.PartitionTest(t)

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()
	root, _, sign := hybridFixture(t)
	sender, other := env.Accounts[0], env.Accounts[1]
	sim := simulation.MakeSimulator(env.Ledger, false)

	// A static rekey and an inner rekey both need to take effect before
	// comparing the authorizer with the root used for delegation.
	appID := env.CreateApp(other.Addr, simulationtesting.AppParams{
		ApprovalProgram: `#pragma version 9
txn ApplicationID
bz end
itxn_begin
int pay
itxn_field TypeEnum
txn Accounts 1
itxn_field Sender
txn ApplicationArgs 0
itxn_field RekeyTo
int 0
itxn_field Fee
itxn_submit
end:
int 1`,
		ClearStateProgram: "#pragma version 9\nint 1",
	})
	ops, err := logic.AssembleStringWithVersion("int 1", 2)
	require.NoError(t, err)
	msg := logic.SKsigDelegatedProgram{Addr: root, Program: ops.Program}
	for _, dynamic := range []bool{false, true} {
		for _, target := range []basics.Address{root, other.Addr} {
			rekey := env.TxnInfo.NewTxn(txntest.Txn{
				Type: protocol.PaymentTx, Sender: sender.Addr, Receiver: sender.Addr, RekeyTo: target,
			})
			payment := env.TxnInfo.NewTxn(txntest.Txn{
				Type: protocol.PaymentTx, Sender: sender.Addr, Receiver: other.Addr, Fee: 1111,
			})
			txns := []*txntest.Txn{&rekey}
			if dynamic {
				rekey.RekeyTo = appID.Address()
				call := env.TxnInfo.NewTxn(txntest.Txn{
					Type: protocol.ApplicationCallTx, Sender: other.Addr, ApplicationID: appID, Fee: 2000,
					Accounts: []basics.Address{sender.Addr}, ApplicationArgs: [][]byte{target[:]},
				})
				txns = append(txns, &call)
			}
			group := txntest.Group(append(txns, &payment)...)
			group[0] = group[0].Txn.Sign(sender.Sk)
			if dynamic {
				group[1] = group[1].Txn.Sign(other.Sk)
			}
			i := len(group) - 1
			group[i].Lsig.Logic = ops.Program
			group[i].Lsig.SKsig = sign(msg, 2, 1)
			req := simulation.Request{TxnGroups: [][]transactions.SignedTxn{group}, AllowEmptySignatures: true, FixSigners: true}
			result, err := sim.Simulate(req)
			require.NoError(t, err)
			g := result.TxnGroups[0]
			require.Zero(t, group[i].AuthAddr)
			require.Equal(t, group[i], g.Txns[i].Txn.SignedTxn)
			require.Equal(t, target, g.Txns[i].FixedSigner)
			if target != root {
				require.Contains(t, g.FailureMessage, "authorizer mismatch")
				require.Equal(t, simulation.TxnPath{i}, g.FailedAt)
				require.Nil(t, result.Block)
				continue
			}
			require.Empty(t, g.FailureMessage)
			require.Equal(t, group[i].Lsig, result.Block.Block().Payset[i].Lsig)

			// A complete proof cannot opt into signer correction.
			group[i].Lsig.SKsig = sign(msg, 2, 2)
			result, err = sim.Simulate(req)
			require.NoError(t, err)
			g = result.TxnGroups[0]
			require.NotEmpty(t, g.FailureMessage)
			require.Equal(t, simulation.TxnPath{i}, g.FailedAt)
			require.Zero(t, g.Txns[i].FixedSigner)
		}
	}
}

// A program's escrow account can be rekeyed to an account that delegates the
// same program. The sender is then the address that check substitutes.
func TestDelegatedPlaceholderEscrowSender(t *testing.T) {
	partitiontest.PartitionTest(t)

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()
	_, _, sign := hybridFixture(t)
	key := basics_testing.MakeSaltedKeySigTestAccount(t, 1, protocol.SigSchemeEd25519)
	sim := simulation.MakeSimulator(env.Ledger, false)
	for i, placeholder := range []transactions.SaltedKeySig{
		sign(nil, 2, 0),
		{Scheme: key.Scheme, Salt: key.Salt, PublicKey: key.PublicKey},
	} {
		program := logic.MustAssemble(fmt.Sprintf("#pragma version 2\nint %d", i+1))
		escrow := basics.Address(logic.HashProgram(program))
		env.TransferAlgos(env.Accounts[0].Addr, escrow, 1_000_000)
		payment := txntest.Txn{Type: protocol.PaymentTx, Sender: escrow, Receiver: escrow, RekeyTo: placeholder.Address()}
		rekey := env.TxnInfo.NewTxn(payment).SignedTxn()
		rekey.Lsig.Logic = program
		env.Txn(rekey)

		payment.Fee = 1111
		stxn := env.TxnInfo.NewTxn(payment).SignedTxn()
		stxn.AuthAddr = placeholder.Address()
		stxn.Lsig = transactions.LogicSig{Logic: program, SKsig: placeholder}
		result, err := sim.Simulate(simulation.Request{
			TxnGroups: [][]transactions.SignedTxn{{stxn}}, AllowEmptySignatures: true,
		})
		require.NoError(t, err)
		require.Empty(t, result.TxnGroups[0].FailureMessage)
	}
}
