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
	"bytes"
	"fmt"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/avm-abi/apps"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/config/bounds"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/ledger/simulation"
	simulationtesting "github.com/algorand/go-algorand/ledger/simulation/testing"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func setUint(u uint64) basics.ValueDelta {
	return basics.ValueDelta{Action: basics.SetUintAction, Uint: u}
}

func setBytes(b string) basics.ValueDelta {
	return basics.ValueDelta{Action: basics.SetBytesAction, Bytes: b}
}

func deleteValue() basics.ValueDelta {
	return basics.ValueDelta{Action: basics.DeleteAction}
}

func balanceOverride(addr basics.Address, microAlgos uint64) simulation.StateOverrides {
	return simulation.StateOverrides{
		Accounts: map[basics.Address]simulation.AccountOverride{
			addr: {Balance: &basics.MicroAlgos{Raw: microAlgos}},
		},
	}
}

func TestStateOverrideBalanceFundsNewAccount(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	var seed crypto.Seed
	crypto.RandBytes(seed[:])
	senderSk := crypto.GenerateSignatureSecrets(seed)
	sender := basics.Address(senderSk.SignatureVerifier)
	receiver := env.Accounts[1]

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender,
		Receiver: receiver.Addr,
		Amount:   1_000_000,
	}).Txn().Sign(senderSk)

	s := simulation.MakeSimulator(env.Ledger, false)

	// Without the override, the unfunded sender cannot pay
	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "overspend")

	const overrideBalance = 10_000_000
	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: balanceOverride(sender, overrideBalance),
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	delta := result.Block.Delta()
	senderData, ok := delta.Accts.GetData(sender)
	require.True(t, ok)
	require.Equal(t, overrideBalance-txn.Txn.Amount.Raw-txn.Txn.Fee.Raw, senderData.MicroAlgos.Raw)

	receiverData, ok := delta.Accts.GetData(receiver.Addr)
	require.True(t, ok)
	require.Equal(t, receiver.AcctData.MicroAlgos.Raw+txn.Txn.Amount.Raw, receiverData.MicroAlgos.Raw)

	// The real ledger is unaffected
	acct, _, _, err := env.Ledger.LookupAccount(env.Ledger.Latest(), sender)
	require.NoError(t, err)
	require.Zero(t, acct.MicroAlgos.Raw)
}

func TestStateOverrideBalanceDecrease(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	receiver := env.Accounts[1]

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender.Addr,
		Receiver: receiver.Addr,
		Amount:   1_000_000,
	}).Txn().Sign(sender.Sk)

	result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: balanceOverride(sender.Addr, 500_000),
	})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "overspend")
	require.Equal(t, simulation.TxnPath{0}, result.TxnGroups[0].FailedAt)
}

func TestStateOverrideCombinedBalanceOverflow(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	totals, err := env.Ledger.Totals(env.Ledger.Latest())
	require.NoError(t, err)
	balance := basics.MicroAlgos{Raw: math.MaxUint64 - totals.All().Raw + 1}
	var addr basics.Address
	crypto.RandBytes(addr[:])
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   env.Accounts[0].Addr,
		Receiver: env.Accounts[1].Addr,
		Amount:   1,
	}).Txn().Sign(env.Accounts[0].Sk)

	for _, status := range []basics.Status{basics.Online, basics.Offline, basics.NotParticipating} {
		t.Run(status.String(), func(t *testing.T) {
			// Each status total fits, but their combined balance overflows by one.
			_, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
				TxnGroups: [][]transactions.SignedTxn{{txn}},
				StateOverrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
					addr: {Balance: &balance, Status: &status},
				}},
			})
			require.ErrorAs(t, err, &simulation.InvalidRequestError{})
			require.ErrorContains(t, err, "account balances overflow ledger totals")
		})
	}
}

func TestStateOverrideBalanceLimit(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender.Addr,
		Receiver: env.Accounts[1].Addr,
		Amount:   1,
	}).Txn().Sign(sender.Sk)

	// The largest balance that fits in the ledger totals leaves no room for the rewards credited
	// in the simulated round, which the evaluator cannot handle
	rnd := env.Ledger.Latest()
	totals, err := env.Ledger.Totals(rnd)
	require.NoError(t, err)
	acct, _, err := env.Ledger.LookupWithoutRewards(rnd, sender.Addr)
	require.NoError(t, err)
	proto := env.TxnInfo.CurrentProtocolParams()
	aMoney, _ := acct.Money(proto.RewardUnit, totals.RewardsLevel)
	balance := basics.MicroAlgos{Raw: math.MaxUint64 - totals.All().Raw + aMoney.Raw}

	_, err = simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
			sender.Addr: {Balance: &balance},
		}},
	})
	require.ErrorAs(t, err, &simulation.InvalidRequestError{})
	require.ErrorContains(t, err, "exceeds maximum")
}

func TestStateOverrideRewardsPoolBalance(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender.Addr,
		Receiver: env.Accounts[1].Addr,
		Amount:   1,
	}).Txn().Sign(sender.Sk)

	hdr, err := env.Ledger.BlockHdr(env.Ledger.Latest())
	require.NoError(t, err)
	proto := env.TxnInfo.CurrentProtocolParams()

	simulate := func(balance basics.MicroAlgos) error {
		_, simErr := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
			TxnGroups: [][]transactions.SignedTxn{{txn}},
			StateOverrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
				hdr.RewardsPool: {Balance: &balance},
			}},
		})
		return simErr
	}

	// The evaluator requires the rewards pool to keep its minimum balance
	err = simulate(basics.MicroAlgos{Raw: proto.MinBalance - 1})
	require.ErrorAs(t, err, &simulation.InvalidRequestError{})
	require.ErrorContains(t, err, "overflowed subtracting rewards")

	// Leave room for the rewards that the simulated round may withdraw
	require.NoError(t, simulate(basics.MicroAlgos{Raw: proto.MinBalance + hdr.RewardsRate + hdr.RewardsResidue}))
}

func TestStateOverrideRewards(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTestAtGenesis(t)
	defer env.Close()

	// The genesis block pays 2 microAlgos per reward unit per round, and a balance below
	// proto.RewardUnit earns nothing. Emptied to the minimum balance, the ledger holds a single
	// reward unit, so the simulated block advances the rewards level.
	proto := env.TxnInfo.CurrentProtocolParams()
	minBalance := basics.MicroAlgos{Raw: proto.MinBalance}
	oneUnit := basics.MicroAlgos{Raw: proto.RewardUnit + 2*proto.MinTxnFee}
	sender := env.Accounts[0]
	accounts := make(map[basics.Address]simulation.AccountOverride)
	for _, account := range env.Accounts {
		accounts[account.Addr] = simulation.AccountOverride{Balance: &minBalance}
	}
	accounts[sender.Addr] = simulation.AccountOverride{Balance: &oneUnit}

	amount := proto.MinTxnFee
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender.Addr,
		Receiver: env.Accounts[1].Addr,
		Amount:   amount,
	}).Txn().Sign(sender.Sk)

	result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{Accounts: accounts},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	// The block advances the rewards level, and the sender's rewards come from its overridden
	// balance and rewards base
	block := result.Block.Block()
	require.Equal(t, uint64(2), block.RewardsRate)
	require.Equal(t, uint64(2), block.RewardsLevel)
	applyData := result.TxnGroups[0].Txns[0].Txn.ApplyData
	require.Equal(t, uint64(2), applyData.SenderRewards.Raw)
	senderData, ok := result.Block.Delta().Accts.GetData(sender.Addr)
	require.True(t, ok)
	require.Equal(t, oneUnit.Raw+applyData.SenderRewards.Raw-amount-txn.Txn.Fee.Raw, senderData.MicroAlgos.Raw)
}

func TestStateOverrideBalanceVisibleToAVM(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	const overrideBalance = 123_456_789

	fee := env.TxnInfo.CurrentProtocolParams().MinTxnFee
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:   protocol.ApplicationCallTx,
		Sender: sender.Addr,
		// The fee has already been deducted when the program runs
		ApprovalProgram: fmt.Sprintf(`#pragma version 8
txn Sender
balance
int %d
==`, overrideBalance-fee),
		ClearStateProgram: `#pragma version 8
int 1`,
	}).Txn().Sign(sender.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "rejected by ApprovalProgram")

	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: balanceOverride(sender.Addr, overrideBalance),
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
}

func assemble(t *testing.T, source string) []byte {
	t.Helper()
	ops, err := logic.AssembleString(source)
	require.NoError(t, err)
	return ops.Program
}

func TestStateOverrideCreateApp(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	caller := env.Accounts[1]
	proto := env.TxnInfo.CurrentProtocolParams()

	// Advance the txn counter so there is an unused ID available for the new app
	env.TransferAlgos(creator.Addr, caller.Addr, 1)
	aidx := basics.AppIndex(env.TxnInfo.LatestHeader.TxnCounter)
	globalSchema := basics.StateSchema{NumUint: 1, NumByteSlice: 1}

	// The creator's minimum balance includes the new app, and the app account's includes its box
	creatorData, _, err := env.Ledger.LookupWithoutRewards(env.Ledger.Latest(), creator.Addr)
	require.NoError(t, err)
	creatorData.TotalAppParams++
	creatorData.TotalAppSchema = creatorData.TotalAppSchema.AddSchema(globalSchema)
	creatorMinBalance := creatorData.MinBalance(&proto).Raw
	appAcctMinBalance := ledgercore.AccountData{
		AccountBaseData: ledgercore.AccountBaseData{TotalBoxes: 1, TotalBoxBytes: uint64(len("box") + len("boxval"))},
	}.MinBalance(&proto).Raw

	approval := assemble(t, fmt.Sprintf(`#pragma version 8
global CurrentApplicationID
app_params_get AppCreator
assert
addr %[1]s
==
assert

byte "counter"
app_global_get
int 41
==
assert

byte "name"
app_global_get
byte "hello"
==
assert

byte "box"
box_get
assert
byte "boxval"
==
assert

addr %[1]s
min_balance
int %[2]d
==
assert

global CurrentApplicationAddress
min_balance
int %[3]d
==
assert

byte "counter"
int 42
app_global_put

byte "box"
byte "newval"
box_put

int 1`, creator.Addr, creatorMinBalance, appAcctMinBalance))
	clear := assemble(t, "#pragma version 8\nint 1")

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.ApplicationCallTx,
		Sender:        caller.Addr,
		ApplicationID: aidx,
		Accounts:      []basics.Address{creator.Addr},
		Boxes:         []transactions.BoxRef{{Index: 0, Name: []byte("box")}},
	}).Txn().Sign(caller.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	// Without the override, the app does not exist
	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.NotEmpty(t, result.TxnGroups[0].FailureMessage)

	result, err = s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				aidx.Address(): {Balance: &basics.MicroAlgos{Raw: appAcctMinBalance}},
			},
			Apps: map[basics.AppIndex]simulation.AppOverride{
				aidx: {
					Creator:           creator.Addr,
					ApprovalProgram:   approval,
					ClearStateProgram: clear,
					GlobalStateSchema: &globalSchema,
					GlobalDelta: basics.StateDelta{
						"counter": setUint(41),
						"name":    setBytes("hello"),
					},
					BoxDelta: basics.StateDelta{"box": setBytes("boxval")},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	evalDelta := result.TxnGroups[0].Txns[0].Txn.EvalDelta
	require.Equal(t, basics.StateDelta{
		"counter": {Action: basics.SetUintAction, Uint: 42},
	}, evalDelta.GlobalDelta)
	boxKey := apps.MakeBoxKey(uint64(aidx), "box")
	require.Equal(t, []byte("newval"), result.Block.Delta().KvMods[boxKey].Data)

	// The real ledger is unaffected
	_, exists, err := env.Ledger.GetCreatorForRound(env.Ledger.Latest(), basics.CreatableIndex(aidx), basics.AppCreatable)
	require.NoError(t, err)
	require.False(t, exists)
	value, err := env.Ledger.LookupKv(env.Ledger.Latest(), boxKey)
	require.NoError(t, err)
	require.Nil(t, value)
}

func TestStateOverrideExistingApp(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	aidx := env.CreateApp(creator.Addr, simulationtesting.AppParams{
		ApprovalProgram: `#pragma version 8
txn ApplicationID
bz end

byte "x"
app_global_get
int 7
==
assert

byte "b"
box_get
assert
byte "v"
==
assert

byte "b"
box_del
assert

end:
int 1`,
		ClearStateProgram: "#pragma version 8\nint 1",
		GlobalStateSchema: basics.StateSchema{NumUint: 1},
	})

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.ApplicationCallTx,
		Sender:        creator.Addr,
		ApplicationID: aidx,
		Boxes:         []transactions.BoxRef{{Index: 0, Name: []byte("b")}},
	}).Txn().Sign(creator.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "assert failed")

	result, err = s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				aidx.Address(): {Balance: &basics.MicroAlgos{Raw: 1_000_000}},
			},
			Apps: map[basics.AppIndex]simulation.AppOverride{
				aidx: {
					GlobalDelta: basics.StateDelta{"x": setUint(7)},
					BoxDelta:    basics.StateDelta{"b": setBytes("v")},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	// Deleting the overridden box releases the box bookkeeping it added to the app account
	appAcct, ok := result.Block.Delta().Accts.GetData(aidx.Address())
	require.True(t, ok)
	require.Zero(t, appAcct.TotalBoxes)
	require.Zero(t, appAcct.TotalBoxBytes)
}

func TestStateOverrideAppValidation(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	other := env.Accounts[1]
	aidx := env.CreateApp(creator.Addr, simulationtesting.AppParams{
		ApprovalProgram:   "#pragma version 8\nint 1",
		ClearStateProgram: "#pragma version 8\nint 1",
		GlobalStateSchema: basics.StateSchema{NumUint: 1},
	})
	// Advance the txn counter so there is an unused ID available for a new app
	env.TransferAlgos(creator.Addr, other.Addr, 1)
	newAidx := basics.AppIndex(env.TxnInfo.LatestHeader.TxnCounter)
	program := assemble(t, "#pragma version 8\nint 1")

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   creator.Addr,
		Receiver: other.Addr,
	}).Txn().Sign(creator.Sk)

	testCases := []struct {
		name          string
		aidx          basics.AppIndex
		override      simulation.AppOverride
		expectedError string
	}{
		{
			name:          "zero app ID",
			aidx:          0,
			override:      simulation.AppOverride{Creator: creator.Addr, ApprovalProgram: program, ClearStateProgram: program},
			expectedError: "app ID must be non-zero",
		},
		{
			name:          "new app ID just above txn counter",
			aidx:          newAidx + 1,
			override:      simulation.AppOverride{Creator: creator.Addr, ApprovalProgram: program, ClearStateProgram: program},
			expectedError: "which may be assigned during simulation",
		},
		{
			name:          "new app ID at end of reserved range",
			aidx:          newAidx + 1000,
			override:      simulation.AppOverride{Creator: creator.Addr, ApprovalProgram: program, ClearStateProgram: program},
			expectedError: "which may be assigned during simulation",
		},
		{
			name:          "app ID above MaxInt64",
			aidx:          math.MaxInt64 + 1,
			override:      simulation.AppOverride{Creator: creator.Addr, ApprovalProgram: program, ClearStateProgram: program},
			expectedError: "exceeds maximum",
		},
		{
			name:          "new app without creator",
			aidx:          newAidx,
			override:      simulation.AppOverride{ApprovalProgram: program, ClearStateProgram: program},
			expectedError: "creator is required",
		},
		{
			name:          "new app without programs",
			aidx:          newAidx,
			override:      simulation.AppOverride{Creator: creator.Addr},
			expectedError: "approval and clear state programs are required",
		},
		{
			name:          "change creator",
			aidx:          aidx,
			override:      simulation.AppOverride{Creator: other.Addr},
			expectedError: "cannot be changed",
		},
		{
			name: "global state exceeds schema",
			aidx: aidx,
			override: simulation.AppOverride{GlobalDelta: basics.StateDelta{
				"a": setUint(1),
				"b": setUint(2),
			}},
			expectedError: "global state: {NumUint:2 NumByteSlice:0} exceeds schema",
		},
		{
			name: "global set uint with bytes",
			aidx: aidx,
			override: simulation.AppOverride{GlobalDelta: basics.StateDelta{
				"a": {Action: basics.SetUintAction, Uint: 1, Bytes: "x"},
			}},
			expectedError: "set uint action must not have bytes",
		},
		{
			name: "global set bytes with uint",
			aidx: aidx,
			override: simulation.AppOverride{
				GlobalStateSchema: &basics.StateSchema{NumByteSlice: 1},
				GlobalDelta: basics.StateDelta{
					"a": {Action: basics.SetBytesAction, Bytes: "x", Uint: 1},
				},
			},
			expectedError: "set bytes action must not have a uint",
		},
		{
			name: "global delete with value",
			aidx: aidx,
			override: simulation.AppOverride{GlobalDelta: basics.StateDelta{
				"a": {Action: basics.DeleteAction, Uint: 1},
			}},
			expectedError: "delete action must not have a value",
		},
		{
			name: "global invalid action",
			aidx: aidx,
			override: simulation.AppOverride{GlobalDelta: basics.StateDelta{
				"a": {Action: 9},
			}},
			expectedError: "invalid action 9",
		},
		{
			name:          "delete missing global key",
			aidx:          aidx,
			override:      simulation.AppOverride{GlobalDelta: basics.StateDelta{"missing": deleteValue()}},
			expectedError: "key does not exist",
		},
		{
			name:          "delete missing box",
			aidx:          aidx,
			override:      simulation.AppOverride{BoxDelta: basics.StateDelta{"missing": deleteValue()}},
			expectedError: "box does not exist",
		},
		{
			name:          "set box to uint",
			aidx:          aidx,
			override:      simulation.AppOverride{BoxDelta: basics.StateDelta{"a": setUint(1)}},
			expectedError: "box values must be bytes",
		},
		{
			name:          "empty box name",
			aidx:          aidx,
			override:      simulation.AppOverride{BoxDelta: basics.StateDelta{"": setBytes("")}},
			expectedError: "box name must not be empty",
		},
		{
			name:          "box too large",
			aidx:          aidx,
			override:      simulation.AppOverride{BoxDelta: basics.StateDelta{"a": setBytes(string(make([]byte, bounds.MaxBoxSize+1)))}},
			expectedError: "size 32769 exceeds maximum 32768",
		},
	}

	s := simulation.MakeSimulator(env.Ledger, false)

	for _, validAidx := range []basics.AppIndex{newAidx, newAidx + 1001, math.MaxInt64} {
		result, err := s.Simulate(simulation.Request{
			TxnGroups: [][]transactions.SignedTxn{{txn}},
			StateOverrides: simulation.StateOverrides{
				Apps: map[basics.AppIndex]simulation.AppOverride{
					validAidx: {
						Creator: creator.Addr, ApprovalProgram: program, ClearStateProgram: program,
						BoxDelta: basics.StateDelta{"a": setBytes(string(make([]byte, bounds.MaxBoxSize)))},
					},
				},
			},
		})
		require.NoError(t, err, "app ID %d", validAidx)
		require.Empty(t, result.TxnGroups[0].FailureMessage, "app ID %d", validAidx)
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Simulate(simulation.Request{
				TxnGroups: [][]transactions.SignedTxn{{txn}},
				StateOverrides: simulation.StateOverrides{
					Apps: map[basics.AppIndex]simulation.AppOverride{tc.aidx: tc.override},
				},
			})
			require.ErrorAs(t, err, &simulation.InvalidRequestError{})
			require.ErrorContains(t, err, tc.expectedError)
		})
	}
}

func TestStateOverrideBoxAccessFlags(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	otherCreator := env.Accounts[1]
	caller := env.Accounts[2]

	// Advance the txn counter so there are unused IDs available for new apps
	env.TransferAlgos(creator.Addr, caller.Addr, 1)
	env.TransferAlgos(creator.Addr, caller.Addr, 1)
	ownerAidx := basics.AppIndex(env.TxnInfo.LatestHeader.TxnCounter)
	callerAidx := ownerAidx - 1

	clear := assemble(t, "#pragma version 13\nint 1")
	readProgram := assemble(t, fmt.Sprintf(`#pragma version 13
int %d
byte "shared"
app_box_get
assert
byte "old"
==`, ownerAidx))
	writeProgram := assemble(t, fmt.Sprintf(`#pragma version 13
int %d
byte "shared"
byte "new"
app_box_put
int 1`, ownerAidx))

	newTxn := func() transactions.SignedTxn {
		return env.TxnInfo.NewTxn(txntest.Txn{
			Type:          protocol.ApplicationCallTx,
			Sender:        caller.Addr,
			ApplicationID: callerAidx,
			ForeignApps:   []basics.AppIndex{ownerAidx},
			Boxes:         []transactions.BoxRef{{Index: 1, Name: []byte("shared")}},
		}).Txn().Sign(caller.Sk)
	}

	boxKey := apps.MakeBoxKey(uint64(ownerAidx), "shared")
	yes := true

	testCases := []struct {
		name           string
		callerCreator  basics.Address
		callerProgram  []byte
		owner          simulation.AppOverride
		expectedFailed string
		expectedBox    []byte
	}{
		{
			name:           "family write without FamilyBoxAccess",
			callerCreator:  creator.Addr,
			callerProgram:  writeProgram,
			expectedFailed: fmt.Sprintf("family app %d may not write box of %d", callerAidx, ownerAidx),
		},
		{
			name:          "family write with FamilyBoxAccess",
			callerCreator: creator.Addr,
			callerProgram: writeProgram,
			owner:         simulation.AppOverride{FamilyBoxAccess: &yes},
			expectedBox:   []byte("new"),
		},
		{
			name:           "foreign read without ForeignBoxReads",
			callerCreator:  otherCreator.Addr,
			callerProgram:  readProgram,
			expectedFailed: fmt.Sprintf("foreign app %d may not read box of %d", callerAidx, ownerAidx),
		},
		{
			name:          "foreign read with ForeignBoxReads",
			callerCreator: otherCreator.Addr,
			callerProgram: readProgram,
			owner:         simulation.AppOverride{ForeignBoxReads: &yes},
		},
		{
			name:           "foreign write with ForeignBoxReads",
			callerCreator:  otherCreator.Addr,
			callerProgram:  writeProgram,
			owner:          simulation.AppOverride{ForeignBoxReads: &yes},
			expectedFailed: fmt.Sprintf("foreign app %d may not write box of %d", callerAidx, ownerAidx),
		},
	}

	s := simulation.MakeSimulator(env.Ledger, false)
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			owner := tc.owner
			owner.Creator = creator.Addr
			owner.ApprovalProgram = clear
			owner.ClearStateProgram = clear
			owner.BoxDelta = basics.StateDelta{"shared": setBytes("old")}

			result, err := s.Simulate(simulation.Request{
				TxnGroups: [][]transactions.SignedTxn{{newTxn()}},
				StateOverrides: simulation.StateOverrides{
					Accounts: map[basics.Address]simulation.AccountOverride{
						ownerAidx.Address(): {Balance: &basics.MicroAlgos{Raw: 1_000_000}},
					},
					Apps: map[basics.AppIndex]simulation.AppOverride{
						ownerAidx: owner,
						callerAidx: {
							Creator:           tc.callerCreator,
							ApprovalProgram:   tc.callerProgram,
							ClearStateProgram: clear,
						},
					},
				},
			})
			require.NoError(t, err)
			if tc.expectedFailed != "" {
				require.Contains(t, result.TxnGroups[0].FailureMessage, tc.expectedFailed)
				return
			}
			require.Empty(t, result.TxnGroups[0].FailureMessage)
			if tc.expectedBox != nil {
				require.Equal(t, tc.expectedBox, result.Block.Delta().KvMods[boxKey].Data)
			}
		})
	}
}

func TestStateOverrideDeleteState(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	proto := env.TxnInfo.CurrentProtocolParams()

	// After deleting box "x", only box "y" (1 byte name + 3 byte value) remains
	appAcctMinBalance := ledgercore.AccountData{
		AccountBaseData: ledgercore.AccountBaseData{TotalBoxes: 1, TotalBoxBytes: 4},
	}.MinBalance(&proto).Raw

	aidx := env.CreateApp(creator.Addr, simulationtesting.AppParams{
		ApprovalProgram: fmt.Sprintf(`#pragma version 8
txn ApplicationID
bz create
txn NumAppArgs
bnz setup

// "a" and box "x" must be gone, while "b" and box "y" remain
int 0
byte "a"
app_global_get_ex
bury 1
!
assert
int 0
byte "b"
app_global_get_ex
assert
int 2
==
assert
byte "x"
box_len
bury 1
!
assert
byte "y"
box_len
assert
int 3
==
assert
global CurrentApplicationAddress
min_balance
int %d
==
return

setup:
byte "x"
int 4
box_create
assert
byte "y"
int 3
box_create
return

create:
byte "a"
int 1
app_global_put
byte "b"
int 2
app_global_put
int 1`, appAcctMinBalance),
		ClearStateProgram: "#pragma version 8\nint 1",
		GlobalStateSchema: basics.StateSchema{NumUint: 2},
	})
	env.TransferAlgos(creator.Addr, aidx.Address(), 1_000_000)
	boxRefs := []transactions.BoxRef{{Index: 0, Name: []byte("x")}, {Index: 0, Name: []byte("y")}}
	env.Txn(env.TxnInfo.NewTxn(txntest.Txn{
		Type:            protocol.ApplicationCallTx,
		Sender:          creator.Addr,
		ApplicationID:   aidx,
		ApplicationArgs: [][]byte{[]byte("setup")},
		Boxes:           boxRefs,
	}).SignedTxn())

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.ApplicationCallTx,
		Sender:        creator.Addr,
		ApplicationID: aidx,
		Boxes:         boxRefs,
	}).Txn().Sign(creator.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "assert failed")

	deleteOverride := func(override simulation.AppOverride) simulation.StateOverrides {
		return simulation.StateOverrides{Apps: map[basics.AppIndex]simulation.AppOverride{aidx: override}}
	}

	result, err = s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: deleteOverride(simulation.AppOverride{
			GlobalDelta: basics.StateDelta{"a": deleteValue()},
			BoxDelta:    basics.StateDelta{"x": deleteValue()},
		}),
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	// The real ledger is unaffected
	value, err := env.Ledger.LookupKv(env.Ledger.Latest(), apps.MakeBoxKey(uint64(aidx), "x"))
	require.NoError(t, err)
	require.NotNil(t, value)
}

// TestStateOverridesDoNotModifyLedger simulates a transaction that modifies every kind of
// overridden state, and checks that the real ledger is unchanged afterwards.
func TestStateOverridesDoNotModifyLedger(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	caller := env.Accounts[1]
	sponsor := env.Accounts[2]
	proto := env.TxnInfo.CurrentProtocolParams()

	// An existing app with global state, local state and a box on the real ledger
	aidx := env.CreateApp(creator.Addr, simulationtesting.AppParams{
		ApprovalProgram: `#pragma version 8
txn ApplicationID
bz create
txn OnCompletion
int OptIn
==
bnz optin
byte "x"
int 4
box_create
return
optin:
int 0
byte "l"
int 7
app_local_put
int 1
return
create:
byte "a"
int 1
app_global_put
int 1`,
		ClearStateProgram: "#pragma version 8\nint 1",
		GlobalStateSchema: basics.StateSchema{NumUint: 1},
		LocalStateSchema:  basics.StateSchema{NumUint: 1},
	})
	env.OptIntoApp(caller.Addr, aidx)
	env.TransferAlgos(creator.Addr, aidx.Address(), 1_000_000)
	env.Txn(env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.ApplicationCallTx,
		Sender:        creator.Addr,
		ApplicationID: aidx,
		Boxes:         []transactions.BoxRef{{Index: 0, Name: []byte("x")}},
	}).SignedTxn())
	newAidx := basics.AppIndex(env.TxnInfo.LatestHeader.TxnCounter)

	addrs := []basics.Address{creator.Addr, caller.Addr, sponsor.Addr, aidx.Address(), newAidx.Address()}
	boxKeys := []string{
		apps.MakeBoxKey(uint64(aidx), "x"),
		apps.MakeBoxKey(uint64(aidx), "y"),
		apps.MakeBoxKey(uint64(newAidx), "n"),
	}

	type ledgerSnapshot struct {
		Latest    basics.Round
		Totals    ledgercore.AccountTotals
		Accounts  []ledgercore.AccountData
		App       ledgercore.AppResource
		Local     ledgercore.AppResource
		AppExists bool
		NewExists bool
		Boxes     [][]byte
	}
	// The ledger may return its own maps, slices and pointers, so copy them. Otherwise a snapshot
	// would change along with the ledger.
	lookupApp := func(rnd basics.Round, addr basics.Address) ledgercore.AppResource {
		t.Helper()
		res, err := env.Ledger.LookupApplication(rnd, addr, aidx)
		require.NoError(t, err)
		if res.AppParams != nil {
			params := res.AppParams.Clone()
			res.AppParams = &params
		}
		if res.AppLocalState != nil {
			local := res.AppLocalState.Clone()
			res.AppLocalState = &local
		}
		return res
	}
	snapshot := func() ledgerSnapshot {
		t.Helper()
		var snap ledgerSnapshot
		var err error
		snap.Latest = env.Ledger.Latest()
		snap.Totals, err = env.Ledger.Totals(snap.Latest)
		require.NoError(t, err)
		for _, addr := range addrs {
			acct, _, err := env.Ledger.LookupWithoutRewards(snap.Latest, addr)
			require.NoError(t, err)
			snap.Accounts = append(snap.Accounts, acct)
		}
		snap.App = lookupApp(snap.Latest, creator.Addr)
		snap.Local = lookupApp(snap.Latest, caller.Addr)
		_, snap.AppExists, err = env.Ledger.GetCreatorForRound(snap.Latest, basics.CreatableIndex(aidx), basics.AppCreatable)
		require.NoError(t, err)
		_, snap.NewExists, err = env.Ledger.GetCreatorForRound(snap.Latest, basics.CreatableIndex(newAidx), basics.AppCreatable)
		require.NoError(t, err)
		for _, key := range boxKeys {
			value, err := env.Ledger.LookupKv(snap.Latest, key)
			require.NoError(t, err)
			snap.Boxes = append(snap.Boxes, bytes.Clone(value))
		}
		return snap
	}
	before := snapshot()
	require.True(t, before.AppExists)
	require.False(t, before.NewExists)
	require.Equal(t, basics.TealKeyValue{"a": {Type: basics.TealUintType, Uint: 1}}, before.App.AppParams.GlobalState)
	require.Equal(t, basics.TealKeyValue{"l": {Type: basics.TealUintType, Uint: 7}}, before.Local.AppLocalState.KeyValue)

	// Replace the app's program with one that modifies global state, local state, both boxes, and
	// pays the caller from the app account
	mutatingProgram := assemble(t, `#pragma version 8
byte "a"
int 99
app_global_put
int 0
byte "l"
int 98
app_local_put
byte "y"
byte "zzz"
box_put
byte "x"
int 0
byte "xx"
box_replace
byte "x"
box_del
assert
itxn_begin
int pay
itxn_field TypeEnum
txn Sender
itxn_field Receiver
int 5000
itxn_field Amount
itxn_submit
int 1`)
	clear := assemble(t, "#pragma version 8\nint 1")
	newSchema := basics.StateSchema{NumUint: 1}
	largerSchema := basics.StateSchema{NumUint: 2}
	version := uint64(3)
	yes := true
	balance := func(microAlgos uint64) simulation.AccountOverride {
		return simulation.AccountOverride{Balance: &basics.MicroAlgos{Raw: microAlgos}}
	}

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.ApplicationCallTx,
		Sender:        caller.Addr,
		ApplicationID: aidx,
		Fee:           2 * proto.MinTxnFee,
		Boxes:         []transactions.BoxRef{{Index: 0, Name: []byte("x")}, {Index: 0, Name: []byte("y")}},
	}).Txn().Sign(caller.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)
	result, err := s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				creator.Addr: balance(50_000_000),
				caller.Addr: {
					Balance: &basics.MicroAlgos{Raw: 40_000_000},
					Apps:    map[basics.AppIndex]simulation.AppLocalStateOverride{aidx: {Schema: &largerSchema}},
				},
				sponsor.Addr:      balance(30_000_000),
				aidx.Address():    balance(20_000_000),
				newAidx.Address(): balance(10_000_000),
			},
			Apps: map[basics.AppIndex]simulation.AppOverride{
				aidx: {
					ApprovalProgram: mutatingProgram,
					// Room for a new key
					GlobalStateSchema: &largerSchema,
					Version:           &version,
					SizeSponsor:       &sponsor.Addr,
					ForeignBoxReads:   &yes,
					FamilyBoxAccess:   &yes,
					GlobalDelta:       basics.StateDelta{"a": setUint(5), "b": setUint(6)},
					LocalDeltas:       map[basics.Address]basics.StateDelta{caller.Addr: {"l": setUint(8), "m": setUint(9)}},
					BoxDelta:          basics.StateDelta{"y": setBytes("yyy")},
				},
				newAidx: {
					Creator:           creator.Addr,
					ApprovalProgram:   clear,
					ClearStateProgram: clear,
					GlobalStateSchema: &newSchema,
					BoxDelta:          basics.StateDelta{"n": setBytes("new")},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	// The simulation really did modify the overridden state
	delta := result.Block.Delta()
	require.Equal(t, []byte("zzz"), delta.KvMods[boxKeys[1]].Data)
	require.Nil(t, delta.KvMods[boxKeys[0]].Data)
	require.Contains(t, delta.KvMods, boxKeys[0])
	require.Len(t, result.TxnGroups[0].Txns[0].Txn.EvalDelta.InnerTxns, 1)

	// But the real ledger did not change
	require.Equal(t, before, snapshot())

	// And the overrides do not leak into later simulations: the app's real program runs, and
	// fails because box "x" already exists
	result, err = s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "rejected by ApprovalProgram")
	require.Equal(t, before, snapshot())
}

func TestStateOverrideAssetHolding(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	holder := env.Accounts[1]
	aidx := env.CreateAsset(creator.Addr, basics.AssetParams{Total: 1_000, Freeze: creator.Addr})
	realHolder, _, err := env.Ledger.LookupWithoutRewards(env.Ledger.Latest(), holder.Addr)
	require.NoError(t, err)

	// The holder is not opted in, so cannot send the asset
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.AssetTransferTx,
		Sender:        holder.Addr,
		AssetReceiver: creator.Addr,
		XferAsset:     aidx,
		AssetAmount:   100,
	}).Txn().Sign(holder.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, fmt.Sprintf("asset %d missing from %s", aidx, holder.Addr))

	holding := func(amount uint64, frozen *bool) simulation.StateOverrides {
		return simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				holder.Addr: {Assets: map[basics.AssetIndex]simulation.AssetHoldingOverride{
					aidx: {Amount: &amount, Frozen: frozen},
				}},
			},
		}
	}

	// Overriding the holding opts the holder in
	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: holding(500, nil),
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	delta := result.Block.Delta()
	holderHolding, ok := delta.Accts.GetAssetHolding(holder.Addr, aidx)
	require.True(t, ok)
	require.Equal(t, uint64(400), holderHolding.Holding.Amount)
	holderData, ok := delta.Accts.GetData(holder.Addr)
	require.True(t, ok)
	require.Equal(t, realHolder.TotalAssets+1, holderData.TotalAssets)

	// The overridden amount is respected
	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: holding(50, nil),
	})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "underflow")

	// As is the frozen flag
	yes := true
	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: holding(500, &yes),
	})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "frozen")

	// The real ledger is unaffected
	res, err := env.Ledger.LookupAsset(env.Ledger.Latest(), holder.Addr, aidx)
	require.NoError(t, err)
	require.Nil(t, res.AssetHolding)
	acct, _, err := env.Ledger.LookupWithoutRewards(env.Ledger.Latest(), holder.Addr)
	require.NoError(t, err)
	require.Equal(t, realHolder, acct)
}

func TestStateOverrideExistingAsset(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	caller := env.Accounts[1]
	aidx := env.CreateAsset(creator.Addr, basics.AssetParams{Total: 1_000, UnitName: "old"})

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:   protocol.ApplicationCallTx,
		Sender: caller.Addr,
		ApprovalProgram: fmt.Sprintf(`#pragma version 8
int %[1]d
asset_params_get AssetUnitName
assert
byte "new"
==
assert
int %[1]d
asset_params_get AssetTotal
assert
int 7
==
assert
int %[1]d
asset_params_get AssetManager
assert
addr %[2]s
==`, aidx, caller.Addr),
		ClearStateProgram: "#pragma version 8\nint 1",
		ForeignAssets:     []basics.AssetIndex{aidx},
	}).Txn().Sign(caller.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "assert failed")

	unitName := "new"
	total := uint64(7)
	result, err = s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Assets: map[basics.AssetIndex]simulation.AssetOverride{
				aidx: {UnitName: &unitName, Total: &total, Manager: &caller.Addr},
			},
		},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
}

func TestStateOverrideCreateAsset(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	receiver := env.Accounts[1]

	// Advance the txn counter so there is an unused ID available for the new asset
	env.TransferAlgos(creator.Addr, receiver.Addr, 1)
	aidx := basics.AssetIndex(env.TxnInfo.LatestHeader.TxnCounter)
	realCreator, _, err := env.Ledger.LookupWithoutRewards(env.Ledger.Latest(), creator.Addr)
	require.NoError(t, err)

	// The creator holds the total, and sends some to the receiver, which is opted in by override
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.AssetTransferTx,
		Sender:        creator.Addr,
		AssetReceiver: receiver.Addr,
		XferAsset:     aidx,
		AssetAmount:   300,
	}).Txn().Sign(creator.Sk)

	total := uint64(1_000)
	result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				receiver.Addr: {Assets: map[basics.AssetIndex]simulation.AssetHoldingOverride{aidx: {}}},
			},
			Assets: map[basics.AssetIndex]simulation.AssetOverride{
				aidx: {Creator: creator.Addr, Total: &total},
			},
		},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	delta := result.Block.Delta()
	creatorHolding, ok := delta.Accts.GetAssetHolding(creator.Addr, aidx)
	require.True(t, ok)
	require.Equal(t, uint64(700), creatorHolding.Holding.Amount)
	receiverHolding, ok := delta.Accts.GetAssetHolding(receiver.Addr, aidx)
	require.True(t, ok)
	require.Equal(t, uint64(300), receiverHolding.Holding.Amount)
	creatorData, ok := delta.Accts.GetData(creator.Addr)
	require.True(t, ok)
	require.Equal(t, realCreator.TotalAssetParams+1, creatorData.TotalAssetParams)
	require.Equal(t, realCreator.TotalAssets+1, creatorData.TotalAssets)

	// The real ledger is unaffected
	_, exists, err := env.Ledger.GetCreatorForRound(env.Ledger.Latest(), basics.CreatableIndex(aidx), basics.AssetCreatable)
	require.NoError(t, err)
	require.False(t, exists)
}

// TestStateOverrideCreatablesAboveTxnCounter checks that evaluation finds overridden resources
// whose IDs are too high to have been assigned by a block.
func TestStateOverrideCreatablesAboveTxnCounter(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	user := env.Accounts[1]
	txnCounter := env.TxnInfo.LatestHeader.TxnCounter
	aidx := basics.AppIndex(txnCounter + 1_000_000)
	assetID := basics.AssetIndex(txnCounter + 2_000_000)

	// Check global state, the sender's local state, and the sender's asset holding
	program := assemble(t, fmt.Sprintf(`#pragma version 8
byte "g"; app_global_get; int 1; ==; assert
txn Sender; byte "l"; app_local_get; int 2; ==; assert
txn Sender; int %d; asset_holding_get AssetBalance; assert; int 3; ==`, assetID))
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.ApplicationCallTx,
		Sender:        user.Addr,
		ApplicationID: aidx,
		ForeignAssets: []basics.AssetIndex{assetID},
	}).Txn().Sign(user.Sk)

	total, amount := uint64(1_000), uint64(3)
	schema := basics.StateSchema{NumUint: 1}
	result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				user.Addr: {
					Assets: map[basics.AssetIndex]simulation.AssetHoldingOverride{assetID: {Amount: &amount}},
					Apps:   map[basics.AppIndex]simulation.AppLocalStateOverride{aidx: {}},
				},
			},
			Assets: map[basics.AssetIndex]simulation.AssetOverride{
				assetID: {Creator: creator.Addr, Total: &total},
			},
			Apps: map[basics.AppIndex]simulation.AppOverride{
				aidx: {
					Creator:           creator.Addr,
					ApprovalProgram:   program,
					ClearStateProgram: program,
					GlobalStateSchema: &schema,
					LocalStateSchema:  &schema,
					GlobalDelta:       basics.StateDelta{"g": setUint(1)},
					LocalDeltas:       map[basics.Address]basics.StateDelta{user.Addr: {"l": setUint(2)}},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
}

// TestStateOverrideUnstorableIDs checks that an unrelated override does not change the result of
// looking up app and asset IDs above math.MaxInt64, which the ledger's database cannot look up.
func TestStateOverrideUnstorableIDs(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	receiver := env.Accounts[1]
	call := func(id uint64, source string) txntest.Txn {
		return txntest.Txn{
			Type:              protocol.ApplicationCallTx,
			ApprovalProgram:   "#pragma version 8\n" + fmt.Sprintf(source, id),
			ClearStateProgram: "#pragma version 8\nint 1",
			ForeignApps:       []basics.AppIndex{basics.AppIndex(id)},
			ForeignAssets:     []basics.AssetIndex{basics.AssetIndex(id)},
		}
	}
	for name, tc := range map[string]struct {
		txn func(id uint64) txntest.Txn
		// failure is part of the failure message, or empty if the transaction succeeds
		failure string
	}{
		"app opted in": {txn: func(id uint64) txntest.Txn {
			return call(id, "txn Sender; int %d; app_opted_in; !")
		}},
		"new app account opted in": {txn: func(id uint64) txntest.Txn {
			return call(id, "global CurrentApplicationAddress; int %d; app_opted_in; !")
		}},
		"app local state": {txn: func(id uint64) txntest.Txn {
			return call(id, `txn Sender; int %d; byte "k"; app_local_get_ex`)
		}, failure: "has not opted in to app"},
		"asset holding": {txn: func(id uint64) txntest.Txn {
			return call(id, "txn Sender; int %d; asset_holding_get AssetBalance; !; assert; !")
		}},
		"asset transfer": {txn: func(id uint64) txntest.Txn {
			return txntest.Txn{
				Type:          protocol.AssetTransferTx,
				XferAsset:     basics.AssetIndex(id),
				AssetAmount:   1,
				AssetReceiver: receiver.Addr,
			}
		}, failure: "missing from"},
	} {
		for _, id := range []uint64{math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
			t.Run(fmt.Sprintf("%s %d", name, id), func(t *testing.T) {
				txn := tc.txn(id)
				txn.Sender = sender.Addr
				stxn := env.TxnInfo.NewTxn(txn).Txn().Sign(sender.Sk)
				simulate := func(overrides simulation.StateOverrides) string {
					result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
						TxnGroups:      [][]transactions.SignedTxn{{stxn}},
						StateOverrides: overrides,
					})
					require.NoError(t, err)
					return result.TxnGroups[0].FailureMessage
				}
				expected := simulate(simulation.StateOverrides{})
				if tc.failure == "" {
					require.Empty(t, expected)
				} else {
					require.Contains(t, expected, tc.failure)
				}
				require.Equal(t, expected, simulate(balanceOverride(receiver.Addr, 1_000_000)))
			})
		}
	}
}

// TestStateOverrideFutureAppAccountHolding checks that evaluation finds an overridden asset holding
// of the account of an app that is created during simulation.
func TestStateOverrideFutureAppAccountHolding(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	assetID := env.CreateAsset(creator.Addr, basics.AssetParams{Total: 1_000})
	// The simulated transaction creates the app, which is assigned the next ID
	newApp := basics.AppIndex(env.TxnInfo.LatestHeader.TxnCounter + 1)

	program := fmt.Sprintf(`#pragma version 8
global CurrentApplicationID; int %d; ==; assert
global CurrentApplicationAddress; int %d; asset_holding_get AssetBalance; assert; int 5; ==`, newApp, assetID)
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:              protocol.ApplicationCallTx,
		Sender:            creator.Addr,
		ApprovalProgram:   program,
		ClearStateProgram: "#pragma version 8\nint 1",
		ForeignAssets:     []basics.AssetIndex{assetID},
	}).Txn().Sign(creator.Sk)

	amount := uint64(5)
	result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				newApp.Address(): {Assets: map[basics.AssetIndex]simulation.AssetHoldingOverride{assetID: {Amount: &amount}}},
			},
		},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
}

func TestStateOverrideAssetValidation(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	other := env.Accounts[1]
	aidx := env.CreateAsset(creator.Addr, basics.AssetParams{Total: 1})
	appIdx := env.CreateApp(creator.Addr, simulationtesting.AppParams{
		ApprovalProgram:   "#pragma version 8\nint 1",
		ClearStateProgram: "#pragma version 8\nint 1",
	})
	env.TransferAlgos(creator.Addr, other.Addr, 1)
	newAidx := basics.AssetIndex(env.TxnInfo.LatestHeader.TxnCounter)
	txnCounter := env.TxnInfo.LatestHeader.TxnCounter
	program := assemble(t, "#pragma version 8\nint 1")

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   creator.Addr,
		Receiver: other.Addr,
	}).Txn().Sign(creator.Sk)

	testCases := []struct {
		name          string
		overrides     simulation.StateOverrides
		expectedError string
	}{
		{
			name:          "zero ID",
			overrides:     simulation.StateOverrides{Assets: map[basics.AssetIndex]simulation.AssetOverride{0: {Creator: creator.Addr}}},
			expectedError: "asset ID must be non-zero",
		},
		{
			name:          "ID too large",
			overrides:     simulation.StateOverrides{Assets: map[basics.AssetIndex]simulation.AssetOverride{math.MaxInt64 + 1: {Creator: creator.Addr}}},
			expectedError: "exceeds maximum",
		},
		{
			name:          "reserved ID",
			overrides:     simulation.StateOverrides{Assets: map[basics.AssetIndex]simulation.AssetOverride{basics.AssetIndex(txnCounter + 1): {Creator: creator.Addr}}},
			expectedError: "may be assigned during simulation",
		},
		{
			name:          "missing creator",
			overrides:     simulation.StateOverrides{Assets: map[basics.AssetIndex]simulation.AssetOverride{newAidx: {}}},
			expectedError: "creator is required",
		},
		{
			name:          "change creator",
			overrides:     simulation.StateOverrides{Assets: map[basics.AssetIndex]simulation.AssetOverride{aidx: {Creator: other.Addr}}},
			expectedError: "cannot be changed",
		},
		{
			name:          "existing app ID",
			overrides:     simulation.StateOverrides{Assets: map[basics.AssetIndex]simulation.AssetOverride{basics.AssetIndex(appIdx): {Creator: creator.Addr}}},
			expectedError: "an app exists with that ID",
		},
		{
			name: "new app ID",
			overrides: simulation.StateOverrides{
				Apps: map[basics.AppIndex]simulation.AppOverride{
					basics.AppIndex(newAidx): {Creator: creator.Addr, ApprovalProgram: program, ClearStateProgram: program},
				},
				Assets: map[basics.AssetIndex]simulation.AssetOverride{newAidx: {Creator: creator.Addr}},
			},
			expectedError: "an app exists with that ID",
		},
		{
			name: "app with existing asset ID",
			overrides: simulation.StateOverrides{Apps: map[basics.AppIndex]simulation.AppOverride{
				basics.AppIndex(aidx): {Creator: creator.Addr, ApprovalProgram: program, ClearStateProgram: program},
			}},
			expectedError: "an asset exists with that ID",
		},
		{
			name: "holding of missing asset",
			overrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
				other.Addr: {Assets: map[basics.AssetIndex]simulation.AssetHoldingOverride{newAidx: {}}},
			}},
			expectedError: "asset does not exist",
		},
		{
			name: "holding ID too large",
			overrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
				other.Addr: {Assets: map[basics.AssetIndex]simulation.AssetHoldingOverride{math.MaxInt64 + 1: {}}},
			}},
			expectedError: "asset ID 9223372036854775808 exceeds maximum",
		},
		{
			name: "local state ID too large",
			overrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
				other.Addr: {Apps: map[basics.AppIndex]simulation.AppLocalStateOverride{math.MaxInt64 + 1: {}}},
			}},
			expectedError: "app ID 9223372036854775808 exceeds maximum",
		},
	}

	s := simulation.MakeSimulator(env.Ledger, false)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Simulate(simulation.Request{
				TxnGroups:      [][]transactions.SignedTxn{{txn}},
				StateOverrides: tc.overrides,
			})
			require.ErrorAs(t, err, &simulation.InvalidRequestError{})
			require.ErrorContains(t, err, tc.expectedError)
		})
	}
}

func TestStateOverrideLocalState(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	caller := env.Accounts[1]
	aidx := env.CreateApp(creator.Addr, simulationtesting.AppParams{
		ApprovalProgram: `#pragma version 8
txn ApplicationID
bz end
txn OnCompletion
int OptIn
==
bnz end
txn Sender
byte "x"
app_local_get
int 7
==
assert
txn Sender
byte "x"
int 8
app_local_put
end:
int 1`,
		ClearStateProgram: "#pragma version 8\nint 1",
		LocalStateSchema:  basics.StateSchema{NumUint: 1},
	})

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.ApplicationCallTx,
		Sender:        caller.Addr,
		ApplicationID: aidx,
	}).Txn().Sign(caller.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	// The caller is not opted in
	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "has not opted in")

	localOverride := func(override simulation.AppLocalStateOverride) simulation.StateOverrides {
		return simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				caller.Addr: {Apps: map[basics.AppIndex]simulation.AppLocalStateOverride{aidx: override}},
			},
		}
	}

	// Opting in by override is not enough, as "x" is not set
	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: localOverride(simulation.AppLocalStateOverride{}),
	})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "assert failed")

	// A local delta on the app sets "x" for the account opted in by its account override
	overrides := localOverride(simulation.AppLocalStateOverride{})
	overrides.Apps = map[basics.AppIndex]simulation.AppOverride{
		aidx: {LocalDeltas: map[basics.Address]basics.StateDelta{caller.Addr: {"x": setUint(7)}}},
	}
	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: overrides,
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
	require.Equal(t, basics.StateDelta{"x": {Action: basics.SetUintAction, Uint: 8}},
		result.TxnGroups[0].Txns[0].Txn.EvalDelta.LocalDeltas[0])

	// Once really opted in, an override can opt the caller back out
	env.OptIntoApp(caller.Addr, aidx)
	txn = env.TxnInfo.NewTxn(txntest.Txn{
		Type:          protocol.ApplicationCallTx,
		Sender:        caller.Addr,
		ApplicationID: aidx,
	}).Txn().Sign(caller.Sk)
	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: localOverride(simulation.AppLocalStateOverride{OptOut: true}),
	})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "has not opted in")
}

// localUintsApp sets local uints with keys "0", "1", ... in the sender's local state, as many as
// its first argument, and approves every OnCompletion.
var localUintsApp = simulationtesting.AppParams{
	ApprovalProgram: `#pragma version 8
txn NumAppArgs
bz end
int 0
store 0
loop:
load 0
txna ApplicationArgs 0
btoi
<
bz end
txn Sender
load 0
int 48 // ASCII "0"
+
itob
extract 7 1
load 0
app_local_put
load 0
int 1
+
store 0
b loop
end:
int 1`,
	ClearStateProgram: "#pragma version 8\nint 1",
	LocalStateSchema:  basics.StateSchema{NumUint: 2},
}

func TestStateOverrideLocalSchemaLimits(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	optedIn := env.Accounts[1]
	notOptedIn := env.Accounts[2]
	// The app, and so the local state of optedIn, allows 2 uints
	aidx := env.CreateApp(creator.Addr, localUintsApp)
	env.OptIntoApp(optedIn.Addr, aidx)

	uints := func(n uint64) *basics.StateSchema { return &basics.StateSchema{NumUint: n} }
	accountSchema := func(n uint64) map[basics.Address]simulation.AccountOverride {
		return map[basics.Address]simulation.AccountOverride{
			optedIn.Addr: {Apps: map[basics.AppIndex]simulation.AppLocalStateOverride{aidx: {Schema: uints(n)}}},
		}
	}
	appOverride := func(app simulation.AppOverride) map[basics.AppIndex]simulation.AppOverride {
		return map[basics.AppIndex]simulation.AppOverride{aidx: app}
	}

	testCases := []struct {
		name      string
		overrides simulation.StateOverrides
		// optIn makes notOptedIn opt in during simulation. Otherwise optedIn calls the app.
		optIn bool
		// limit is the number of local uints the sender may hold
		limit uint64
	}{
		{
			name:      "account schema larger than app's",
			overrides: simulation.StateOverrides{Accounts: accountSchema(4)},
			limit:     4,
		},
		{
			name:      "account schema smaller than app's",
			overrides: simulation.StateOverrides{Accounts: accountSchema(1)},
			limit:     1,
		},
		{
			name:      "app schema raised after opt in",
			overrides: simulation.StateOverrides{Apps: appOverride(simulation.AppOverride{LocalStateSchema: uints(4)})},
			limit:     2,
		},
		{
			name:      "app schema lowered after opt in",
			overrides: simulation.StateOverrides{Apps: appOverride(simulation.AppOverride{LocalStateSchema: uints(1)})},
			limit:     2,
		},
		{
			// The keys that fit in the limit already exist, so calls only overwrite them
			name: "account schema filled by local deltas",
			overrides: simulation.StateOverrides{
				Accounts: accountSchema(3),
				Apps: appOverride(simulation.AppOverride{LocalDeltas: map[basics.Address]basics.StateDelta{
					optedIn.Addr: {"0": setUint(100), "1": setUint(100), "2": setUint(100)},
				}}),
			},
			limit: 3,
		},
		{
			name:      "opt in under raised app schema",
			overrides: simulation.StateOverrides{Apps: appOverride(simulation.AppOverride{LocalStateSchema: uints(4)})},
			optIn:     true,
			limit:     4,
		},
		{
			name:      "opt in under lowered app schema",
			overrides: simulation.StateOverrides{Apps: appOverride(simulation.AppOverride{LocalStateSchema: uints(1)})},
			optIn:     true,
			limit:     1,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			simulate := func(numUints uint64) simulation.TxnGroupResult {
				call := env.TxnInfo.NewTxn(txntest.Txn{
					Type:            protocol.ApplicationCallTx,
					Sender:          optedIn.Addr,
					ApplicationID:   aidx,
					ApplicationArgs: [][]byte{{byte(numUints)}},
				})
				sk := optedIn.Sk
				if tc.optIn {
					call.Sender = notOptedIn.Addr
					call.OnCompletion = transactions.OptInOC
					sk = notOptedIn.Sk
				}
				result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
					TxnGroups:      [][]transactions.SignedTxn{{call.Txn().Sign(sk)}},
					StateOverrides: tc.overrides,
				})
				require.NoError(t, err)
				return result.TxnGroups[0]
			}

			group := simulate(tc.limit)
			require.Empty(t, group.FailureMessage)
			require.Len(t, group.Txns[0].Txn.EvalDelta.LocalDeltas[0], int(tc.limit))

			require.Contains(t, simulate(tc.limit+1).FailureMessage,
				fmt.Sprintf("store integer count %d exceeds schema integer count %d", tc.limit+1, tc.limit))
		})
	}
}

// TestStateOverrideLocalSchemaRelease checks that leaving an app releases the minimum balance of
// the account's own local schema, and that opting back in uses the app's.
func TestStateOverrideLocalSchemaRelease(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	caller := env.Accounts[1]
	aidx := env.CreateApp(creator.Addr, localUintsApp)
	env.OptIntoApp(caller.Addr, aidx)

	proto := env.TxnInfo.CurrentProtocolParams()
	accountSchema := basics.StateSchema{NumUint: 4}
	released := proto.AppFlatOptInMinBalance + accountSchema.MinBalance(proto.BalanceRequirements()).Raw

	for _, oc := range []transactions.OnCompletion{transactions.CloseOutOC, transactions.ClearStateOC} {
		t.Run(oc.String(), func(t *testing.T) {
			leave := env.TxnInfo.NewTxn(txntest.Txn{
				Type:          protocol.ApplicationCallTx,
				Sender:        caller.Addr,
				ApplicationID: aidx,
				OnCompletion:  oc,
			})
			simulate := func(balance uint64, second txntest.Txn) string {
				first := leave
				second = env.TxnInfo.NewTxn(second)
				txntest.Group(&first, &second)
				result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
					TxnGroups: [][]transactions.SignedTxn{{first.Txn().Sign(caller.Sk), second.Txn().Sign(caller.Sk)}},
					StateOverrides: simulation.StateOverrides{
						Accounts: map[basics.Address]simulation.AccountOverride{
							caller.Addr: {
								Balance: &basics.MicroAlgos{Raw: balance},
								Apps:    map[basics.AppIndex]simulation.AppLocalStateOverride{aidx: {Schema: &accountSchema}},
							},
						},
					},
				})
				require.NoError(t, err)
				return result.TxnGroups[0].FailureMessage
			}

			// The caller starts at its minimum balance plus fees, and can spend exactly what
			// leaving the app releases
			minBalance := proto.MinBalance + released + 2*proto.MinTxnFee
			pay := txntest.Txn{Type: protocol.PaymentTx, Sender: caller.Addr, Receiver: creator.Addr, Amount: released}
			require.Empty(t, simulate(minBalance, pay))
			pay.Amount = released + 1
			require.Contains(t, simulate(minBalance, pay), "below min")

			optIn := txntest.Txn{
				Type:            protocol.ApplicationCallTx,
				Sender:          caller.Addr,
				ApplicationID:   aidx,
				OnCompletion:    transactions.OptInOC,
				ApplicationArgs: [][]byte{{2}},
			}
			require.Empty(t, simulate(minBalance, optIn))
			optIn.ApplicationArgs = [][]byte{{3}}
			require.Contains(t, simulate(minBalance, optIn), "store integer count 3 exceeds schema integer count 2")
		})
	}
}

func TestStateOverrideLocalStateValidation(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	optedIn := env.Accounts[1].Addr
	other := env.Accounts[2].Addr
	aidx := env.CreateApp(creator.Addr, simulationtesting.AppParams{
		ApprovalProgram:   "#pragma version 8\nint 1",
		ClearStateProgram: "#pragma version 8\nint 1",
		LocalStateSchema:  basics.StateSchema{NumUint: 1},
	})
	env.OptIntoApp(optedIn, aidx)

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   creator.Addr,
		Receiver: other,
	}).Txn().Sign(creator.Sk)

	testCases := []struct {
		name          string
		addr          basics.Address
		aidx          basics.AppIndex
		override      *simulation.AppLocalStateOverride
		delta         basics.StateDelta
		expectedError string
	}{
		{
			name:          "missing app",
			addr:          other,
			aidx:          aidx + 1_000_000,
			override:      &simulation.AppLocalStateOverride{},
			expectedError: "app does not exist",
		},
		{
			name:          "opt out when not opted in",
			addr:          other,
			aidx:          aidx,
			override:      &simulation.AppLocalStateOverride{OptOut: true},
			expectedError: "account is not opted in",
		},
		{
			name: "opt out and modify schema",
			addr: optedIn,
			aidx: aidx,
			override: &simulation.AppLocalStateOverride{
				OptOut: true,
				Schema: &basics.StateSchema{},
			},
			expectedError: "cannot be both modified and opted out",
		},
		{
			name:          "delta for account not opted in",
			addr:          other,
			aidx:          aidx,
			delta:         basics.StateDelta{"a": setUint(1)},
			expectedError: "account is not opted in",
		},
		{
			name:          "delta for account opted out by override",
			addr:          optedIn,
			aidx:          aidx,
			override:      &simulation.AppLocalStateOverride{OptOut: true},
			delta:         basics.StateDelta{"a": setUint(1)},
			expectedError: "account is not opted in",
		},
		{
			name:          "exceeds schema",
			addr:          optedIn,
			aidx:          aidx,
			delta:         basics.StateDelta{"a": setUint(1), "b": setUint(1)},
			expectedError: "exceeds schema",
		},
		{
			name:          "shrunk schema",
			addr:          optedIn,
			aidx:          aidx,
			override:      &simulation.AppLocalStateOverride{Schema: &basics.StateSchema{}},
			delta:         basics.StateDelta{"a": setUint(1)},
			expectedError: "exceeds schema",
		},
		{
			name:          "invalid action",
			addr:          optedIn,
			aidx:          aidx,
			delta:         basics.StateDelta{"a": {Action: 9}},
			expectedError: "invalid action 9",
		},
		{
			name:          "delete missing key",
			addr:          optedIn,
			aidx:          aidx,
			delta:         basics.StateDelta{"missing": deleteValue()},
			expectedError: "key does not exist",
		},
	}

	s := simulation.MakeSimulator(env.Ledger, false)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var overrides simulation.StateOverrides
			if tc.override != nil {
				overrides.Accounts = map[basics.Address]simulation.AccountOverride{
					tc.addr: {Apps: map[basics.AppIndex]simulation.AppLocalStateOverride{tc.aidx: *tc.override}},
				}
			}
			if tc.delta != nil {
				overrides.Apps = map[basics.AppIndex]simulation.AppOverride{
					tc.aidx: {LocalDeltas: map[basics.Address]basics.StateDelta{tc.addr: tc.delta}},
				}
			}
			_, err := s.Simulate(simulation.Request{
				TxnGroups:      [][]transactions.SignedTxn{{txn}},
				StateOverrides: overrides,
			})
			require.ErrorAs(t, err, &simulation.InvalidRequestError{})
			require.ErrorContains(t, err, tc.expectedError)
		})
	}

	// The schema from the account override is checked against the result of the local delta
	_, err := s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				optedIn: {Apps: map[basics.AppIndex]simulation.AppLocalStateOverride{
					aidx: {Schema: &basics.StateSchema{NumUint: 2}},
				}},
			},
			Apps: map[basics.AppIndex]simulation.AppOverride{
				aidx: {LocalDeltas: map[basics.Address]basics.StateDelta{
					optedIn: {"a": setUint(1), "b": setUint(2)},
				}},
			},
		},
	})
	require.NoError(t, err)
}

func TestStateOverrideAuthAddr(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	signer := env.Accounts[1]
	receiver := env.Accounts[2]

	payment := func() txntest.Txn {
		return env.TxnInfo.NewTxn(txntest.Txn{
			Type:     protocol.PaymentTx,
			Sender:   sender.Addr,
			Receiver: receiver.Addr,
			Amount:   1,
		})
	}
	rekeyedTxn := payment().Txn().Sign(signer.Sk)
	rekeyedTxn.AuthAddr = signer.Addr
	ownTxn := payment().Txn().Sign(sender.Sk)
	authOverride := func(addr basics.Address) simulation.StateOverrides {
		return simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
			sender.Addr: {AuthAddr: &addr},
		}}
	}

	s := simulation.MakeSimulator(env.Ledger, false)

	// Without the override, the sender is not rekeyed
	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{rekeyedTxn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "should have been authorized by")

	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{rekeyedTxn}},
		StateOverrides: authOverride(signer.Addr),
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	// Once rekeyed, the sender's own signature is not enough
	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{ownTxn}},
		StateOverrides: authOverride(signer.Addr),
	})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "should have been authorized by")

	// Fixing signers uses the overridden auth addr
	unsigned := payment().SignedTxn()
	result, err = s.Simulate(simulation.Request{
		TxnGroups:            [][]transactions.SignedTxn{{unsigned}},
		AllowEmptySignatures: true,
		FixSigners:           true,
		StateOverrides:       authOverride(signer.Addr),
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
	require.Equal(t, signer.Addr, result.TxnGroups[0].Txns[0].FixedSigner)

	// The zero address undoes a real rekey
	env.Rekey(sender.Addr, signer.Addr)
	ownTxn = payment().Txn().Sign(sender.Sk)
	result, err = s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{ownTxn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "should have been authorized by")

	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{ownTxn}},
		StateOverrides: authOverride(basics.Address{}),
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
}

func TestStateOverrideAccountParamsVisibleToAVM(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	authAddr := env.Accounts[1].Addr

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:   protocol.ApplicationCallTx,
		Sender: sender.Addr,
		ApprovalProgram: fmt.Sprintf(`#pragma version 11
txn Sender
acct_params_get AcctAuthAddr
assert
addr %s
==
assert
txn Sender
acct_params_get AcctIncentiveEligible
assert
assert
txn Sender
acct_params_get AcctLastProposed
assert
int 11
==
assert
txn Sender
acct_params_get AcctLastHeartbeat
assert
int 12
==`, authAddr),
		ClearStateProgram: "#pragma version 11\nint 1",
	})
	// The sender is rekeyed, so the auth addr must sign
	stxn := txn.Txn().Sign(env.Accounts[1].Sk)
	stxn.AuthAddr = authAddr

	yes := true
	lastProposed := basics.Round(11)
	lastHeartbeat := basics.Round(12)
	result, err := simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{stxn}},
		StateOverrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
			sender.Addr: {
				AuthAddr:          &authAddr,
				IncentiveEligible: &yes,
				LastProposed:      &lastProposed,
				LastHeartbeat:     &lastHeartbeat,
			},
		}},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
}

func TestStateOverrideAccountStatus(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]

	// Going offline is only allowed for an account that is not NotParticipating
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:   protocol.KeyRegistrationTx,
		Sender: sender.Addr,
	}).Txn().Sign(sender.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)
	notParticipating := basics.NotParticipating
	result, err := s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
			sender.Addr: {Status: &notParticipating},
		}},
	})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "cannot change online/offline status of non-participating account")

	invalid := basics.Status(9)
	_, err = s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
			sender.Addr: {Status: &invalid},
		}},
	})
	require.ErrorAs(t, err, &simulation.InvalidRequestError{})
	require.ErrorContains(t, err, "status 9 is not valid")
}

// TestStateOverrideNotParticipating checks that an account overridden to be NotParticipating is not
// left with keys that the simulated block would expire, which would change the participating total.
func TestStateOverrideNotParticipating(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()
	env.AdvanceRounds(5)

	sender := env.Accounts[0]
	voteID, expired := crypto.OneTimeSignatureVerifier{1}, basics.Round(1)
	dilution := uint64(1)
	pay := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender.Addr,
		Receiver: sender.Addr,
	}).Txn().Sign(sender.Sk)

	notParticipating, offline := basics.NotParticipating, basics.Offline
	simulate := func(addr basics.Address, override simulation.AccountOverride) (simulation.Result, error) {
		return simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
			TxnGroups:      [][]transactions.SignedTxn{{pay}},
			StateOverrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{addr: override}},
		})
	}

	for _, override := range []simulation.AccountOverride{
		{Status: &notParticipating, VoteID: &voteID, VoteLastValid: &expired},
		{Status: &notParticipating, VoteKeyDilution: &dilution},
	} {
		_, err := simulate(sender.Addr, override)
		require.ErrorAs(t, err, &simulation.InvalidRequestError{})
		require.ErrorContains(t, err, "is NotParticipating, so it cannot have participation keys")
	}
	// The fee sink is already NotParticipating
	_, err := simulate(env.FeeSinkAccount.Addr, simulation.AccountOverride{VoteID: &voteID, VoteLastValid: &expired})
	require.ErrorAs(t, err, &simulation.InvalidRequestError{})
	require.ErrorContains(t, err, "is NotParticipating, so it cannot have participation keys")

	// Give the account expired keys on the ledger. They do not outlive the override.
	env.Txn(env.TxnInfo.NewTxn(txntest.Txn{
		Type:            protocol.KeyRegistrationTx,
		Sender:          sender.Addr,
		VotePK:          voteID,
		SelectionPK:     crypto.VRFVerifier{2},
		StateProofPK:    merklesignature.Commitment{3},
		VoteFirst:       1,
		VoteLast:        env.TxnInfo.LatestRound() + 2,
		VoteKeyDilution: dilution,
	}).Txn().Sign(sender.Sk))
	env.AdvanceRounds(1)
	result, err := simulate(sender.Addr, simulation.AccountOverride{Status: &offline})
	require.NoError(t, err)
	require.Contains(t, result.Block.Block().ExpiredParticipationAccounts, sender.Addr)
	result, err = simulate(sender.Addr, simulation.AccountOverride{Status: &notParticipating})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
	require.NotContains(t, result.Block.Block().ExpiredParticipationAccounts, sender.Addr)
	acct, ok := result.Block.Delta().Accts.GetData(sender.Addr)
	require.True(t, ok)
	require.Equal(t, basics.NotParticipating, acct.Status)
	require.Equal(t, basics.VotingData{}, acct.VotingData)
}

// TestStateOverrideProgramLimits checks that overridden programs must be ones that the ledger could
// hold under some protocol, whatever the app's extra pages.
func TestStateOverrideProgramLimits(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	small := assemble(t, "#pragma version 8\nint 1")
	aidx := env.CreateApp(creator.Addr, simulationtesting.AppParams{ApprovalProgram: small, ClearStateProgram: small})
	// sized returns a program of n bytes that approves
	sized := func(n int) []byte {
		program := assemble(t, "#pragma version 8\nint 1\nreturn")
		return append(program, bytes.Repeat([]byte{0x43}, n-len(program))...) // return
	}

	limit := bounds.MaxAvailableAppProgramLen
	for version, proto := range config.Consensus {
		pages := 1 + proto.MaxAbsoluteExtraProgramPages
		require.LessOrEqual(t, pages*proto.MaxAppProgramLen, limit, version)
		require.LessOrEqual(t, pages*proto.MaxAppTotalProgramLen, limit, version)
	}

	// The second intcblock is only executed by jumping into the constants of the first
	overlapping := []byte{8,
		0x20, 3, 0x20, 1, 1, // intcblock 32 1 1
		0x42, 0xff, 0xfa, // b -6, which is the second constant block
	}

	simulate := func(override simulation.AppOverride) (simulation.Result, error) {
		call := env.TxnInfo.NewTxn(txntest.Txn{
			Type:          protocol.ApplicationCallTx,
			Sender:        creator.Addr,
			ApplicationID: aidx,
			// Raise the I/O budget, which large programs use
			Boxes: make([]transactions.BoxRef, 8),
		}).Txn().Sign(creator.Sk)
		return simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
			TxnGroups:      [][]transactions.SignedTxn{{call}},
			StateOverrides: simulation.StateOverrides{Apps: map[basics.AppIndex]simulation.AppOverride{aidx: override}},
		})
	}

	for _, override := range []simulation.AppOverride{
		{ApprovalProgram: sized(limit - len(small))},
		{ClearStateProgram: sized(limit - len(small))},
		{ApprovalProgram: sized(limit / 2), ClearStateProgram: sized(limit / 2)},
	} {
		result, err := simulate(override)
		require.NoError(t, err)
		require.Empty(t, result.TxnGroups[0].FailureMessage)
	}

	for _, tc := range []struct {
		name          string
		override      simulation.AppOverride
		expectedError string
	}{
		{"approval", simulation.AppOverride{ApprovalProgram: sized(limit - len(small) + 1)}, "programs total 16385 bytes, which exceeds maximum 16384"},
		{"clear state", simulation.AppOverride{ClearStateProgram: sized(limit - len(small) + 1)}, "programs total 16385 bytes, which exceeds maximum 16384"},
		{"total", simulation.AppOverride{ApprovalProgram: sized(limit / 2), ClearStateProgram: sized(limit/2 + 1)}, "programs total 16385 bytes, which exceeds maximum 16384"},
		{"overlapping approval", simulation.AppOverride{ApprovalProgram: overlapping}, "approval program: pc=  6 back branch target 3 is not an aligned instruction"},
		{"overlapping clear state", simulation.AppOverride{ClearStateProgram: overlapping}, "clear state program: pc=  6 back branch target 3 is not an aligned instruction"},
		{"empty", simulation.AppOverride{ApprovalProgram: []byte{}}, "approval program: invalid program (empty)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := simulate(tc.override)
			require.ErrorAs(t, err, &simulation.InvalidRequestError{})
			require.ErrorContains(t, err, tc.expectedError)
		})
	}

	// Before version 4, a program's static cost is limited by the budget of the group that creates
	// it, which is unknown, so a program that exceeds the budget of a single call is accepted.
	costly := append([]byte{3}, bytes.Repeat([]byte{0x81, 1, 0x48}, 400)...) // pushint 1; pop
	costly = append(costly, 0x81, 1)
	result, err := simulate(simulation.AppOverride{ApprovalProgram: costly})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "cost budget exceeded")
}

func TestStateOverrideExtraProgramPagesLimit(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	creator := env.Accounts[0]
	program := "#pragma version 8\nint 1"
	aidx := env.CreateApp(creator.Addr, simulationtesting.AppParams{ApprovalProgram: program, ClearStateProgram: program})
	update := env.TxnInfo.NewTxn(txntest.Txn{
		Type:              protocol.ApplicationCallTx,
		Sender:            creator.Addr,
		ApplicationID:     aidx,
		OnCompletion:      transactions.UpdateApplicationOC,
		ApprovalProgram:   program,
		ClearStateProgram: program,
	}).Txn().Sign(creator.Sk)
	simulate := func(extraPages uint32) (simulation.Result, error) {
		return simulation.MakeSimulator(env.Ledger, false).Simulate(simulation.Request{
			TxnGroups: [][]transactions.SignedTxn{{update}},
			StateOverrides: simulation.StateOverrides{
				Accounts: balanceOverride(creator.Addr, 1_000_000_000_000_000).Accounts,
				Apps:     map[basics.AppIndex]simulation.AppOverride{aidx: {ExtraProgramPages: &extraPages}},
			},
		})
	}
	result, err := simulate(math.MaxUint32 - 1)
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	_, err = simulate(math.MaxUint32)
	require.ErrorAs(t, err, &simulation.InvalidRequestError{})
	require.ErrorContains(t, err, "extra program pages 4294967295 exceeds maximum 4294967294")
}

func TestStateOverrideOnlineStakeVisibleToAVM(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	voter := env.Accounts[1].Addr
	var newVoter basics.Address
	crypto.RandBytes(newVoter[:])

	proto := env.TxnInfo.CurrentProtocolParams()
	start := env.Ledger.Latest()
	brnd := agreement.BalanceRound(start+1, proto)
	realVoter, err := env.Ledger.LookupAgreement(brnd, voter)
	require.NoError(t, err)
	realCirculation, err := env.Ledger.OnlineCirculation(brnd, start+1)
	require.NoError(t, err)

	const voterBalance = 5_000_000_000
	const newVoterBalance = 7_000_000_000
	expectedStake := realCirculation.Raw - realVoter.VotingStake().Raw + voterBalance + newVoterBalance

	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:   protocol.ApplicationCallTx,
		Sender: sender.Addr,
		ApprovalProgram: fmt.Sprintf(`#pragma version 11
addr %[1]s
voter_params_get VoterBalance
assert
int %[2]d
==
assert
addr %[3]s
voter_params_get VoterBalance
assert
int %[4]d
==
assert
online_stake
int %[5]d
==`, voter, voterBalance, newVoter, newVoterBalance, expectedStake),
		ClearStateProgram: "#pragma version 11\nint 1",
		Accounts:          []basics.Address{voter, newVoter},
	}).Txn().Sign(sender.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "assert failed")

	online := basics.Online
	voteLast := basics.Round(100_000)
	result, err = s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{Accounts: map[basics.Address]simulation.AccountOverride{
			voter:    {Balance: &basics.MicroAlgos{Raw: voterBalance}},
			newVoter: {Balance: &basics.MicroAlgos{Raw: newVoterBalance}, Status: &online, VoteLastValid: &voteLast},
		}},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	// The real ledger is unaffected
	data, err := env.Ledger.LookupAgreement(brnd, voter)
	require.NoError(t, err)
	require.Equal(t, realVoter, data)
	circulation, err := env.Ledger.OnlineCirculation(brnd, start+1)
	require.NoError(t, err)
	require.Equal(t, realCirculation, circulation)
}

func TestStateOverrideBlockVisibleToAVM(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()
	// Ensure there is an earlier round available to the block opcode
	env.AdvanceRounds(2)

	sender := env.Accounts[0]
	feeSink := env.Accounts[1].Addr
	proposer := env.Accounts[2].Addr
	prevProposer := env.Accounts[3].Addr
	start := env.Ledger.Latest()
	realHdr, err := env.Ledger.BlockHdr(start)
	require.NoError(t, err)

	var seed committee.Seed
	crypto.RandBytes(seed[:])
	timestamp := int64(1_700_000_000)
	prevTimestamp := int64(1_600_000_000)
	feesCollected := basics.MicroAlgos{Raw: 1_234}
	bonus := basics.MicroAlgos{Raw: 5_678}
	payout := basics.MicroAlgos{Raw: 9_012}
	overrides := simulation.StateOverrides{Blocks: map[basics.Round]simulation.BlockOverride{
		start: {
			TimeStamp:      &timestamp,
			Seed:           &seed,
			Proposer:       &proposer,
			FeeSink:        &feeSink,
			FeesCollected:  &feesCollected,
			Bonus:          &bonus,
			ProposerPayout: &payout,
		},
		start - 1: {TimeStamp: &prevTimestamp, Proposer: &prevProposer},
	}}

	appCall := env.TxnInfo.NewTxn(txntest.Txn{
		Type:   protocol.ApplicationCallTx,
		Sender: sender.Addr,
		ApprovalProgram: fmt.Sprintf(`#pragma version 11
int %[1]d
block BlkTimestamp
int %[2]d
==
assert
global LatestTimestamp
int %[2]d
==
assert
int %[1]d
block BlkSeed
byte 0x%[3]x
==
assert
int %[1]d
block BlkProposer
addr %[4]s
==
assert
int %[1]d
block BlkFeeSink
addr %[5]s
==
assert
int %[1]d
block BlkFeesCollected
int %[6]d
==
assert
int %[1]d
block BlkBonus
int %[7]d
==
assert
int %[1]d
block BlkProposerPayout
int %[8]d
==
assert
int %[9]d
block BlkTimestamp
int %[10]d
==
assert
int %[9]d
block BlkProposer
addr %[11]s
==`, start, timestamp, seed[:], proposer, feeSink, feesCollected.Raw, bonus.Raw, payout.Raw,
			start-1, prevTimestamp, prevProposer),
		ClearStateProgram: "#pragma version 11\nint 1",
	})
	// Make the start round available to the block opcode
	appCall.FirstValid = start + 1
	txn := appCall.Txn().Sign(sender.Sk)

	s := simulation.MakeSimulator(env.Ledger, false)

	result, err := s.Simulate(simulation.Request{TxnGroups: [][]transactions.SignedTxn{{txn}}})
	require.NoError(t, err)
	require.Contains(t, result.TxnGroups[0].FailureMessage, "assert failed")

	result, err = s.Simulate(simulation.Request{
		TxnGroups:      [][]transactions.SignedTxn{{txn}},
		StateOverrides: overrides,
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)

	// The simulated block follows from the overridden start round header
	proto := env.TxnInfo.CurrentProtocolParams()
	block := result.Block.Block()
	require.GreaterOrEqual(t, block.TimeStamp, timestamp)
	require.LessOrEqual(t, block.TimeStamp, timestamp+proto.MaxTimestampIncrement)
	require.Equal(t, feeSink, block.FeeSink)
	feeSinkData, ok := result.Block.Delta().Accts.GetData(feeSink)
	require.True(t, ok)
	require.Equal(t, env.Accounts[1].AcctData.MicroAlgos.Raw+txn.Txn.Fee.Raw, feeSinkData.MicroAlgos.Raw)

	// The real ledger is unaffected
	hdr, err := env.Ledger.BlockHdr(start)
	require.NoError(t, err)
	require.Equal(t, realHdr, hdr)
}

func TestStateOverrideBlockValidation(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	// The start round must not be genesis: the round before it is overridden below, and
	// bookkeeping.NextBonus ignores the genesis block's Bonus when computing round 1's
	env.AdvanceRounds(1)

	sender := env.Accounts[0]
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender.Addr,
		Receiver: sender.Addr,
	}).Txn().Sign(sender.Sk)

	start := env.Ledger.Latest()
	negative := int64(-1)
	zero := int64(0)
	huge := int64(math.MaxInt64)
	hugeBonus := basics.MicroAlgos{Raw: math.MaxUint64}
	cases := []struct {
		name     string
		blocks   map[basics.Round]simulation.BlockOverride
		expected string
	}{
		{"future round", map[basics.Round]simulation.BlockOverride{start + 1: {TimeStamp: &zero}}, "after the start round"},
		{"negative timestamp", map[basics.Round]simulation.BlockOverride{start: {TimeStamp: &negative}}, "must not be negative"},
		{"huge timestamp", map[basics.Round]simulation.BlockOverride{start: {TimeStamp: &huge}}, "exceeds maximum"},
		{"huge bonus", map[basics.Round]simulation.BlockOverride{start: {Bonus: &hugeBonus}}, "payout overflowed"},
	}
	s := simulation.MakeSimulator(env.Ledger, false)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Simulate(simulation.Request{
				TxnGroups:      [][]transactions.SignedTxn{{txn}},
				StateOverrides: simulation.StateOverrides{Blocks: tc.blocks},
			})
			require.ErrorAs(t, err, &simulation.InvalidRequestError{})
			require.ErrorContains(t, err, tc.expected)
		})
	}

	// No later timestamp is derived from a round before the start round, so its timestamp is
	// not bounded
	require.NotZero(t, start)
	_, err := s.Simulate(simulation.Request{
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Blocks: map[basics.Round]simulation.BlockOverride{start - 1: {TimeStamp: &huge}},
		},
	})
	require.NoError(t, err)
}

func TestStateOverridePastRound(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()

	sender := env.Accounts[0]
	receiver := env.Accounts[1]
	// Leave a round before the latest one to simulate from
	env.AdvanceRounds(2)
	latest := env.Ledger.Latest()
	start := latest - 1

	const amount = uint64(1_000_000)
	txn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender.Addr,
		Receiver: receiver.Addr,
		Amount:   amount,
	}).Txn().Sign(sender.Sk)

	// The override leaves exactly the minimum balance, so the sender's balance afterwards shows
	// which round's state the override was applied to
	proto := env.TxnInfo.CurrentProtocolParams()
	balance := basics.MicroAlgos{Raw: amount + txn.Txn.Fee.Raw + proto.MinBalance}
	s := simulation.MakeSimulator(env.Ledger, false)
	result, err := s.Simulate(simulation.Request{
		Round:     start,
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Accounts: map[basics.Address]simulation.AccountOverride{
				sender.Addr: {Balance: &balance},
			},
		},
	})
	require.NoError(t, err)
	require.Empty(t, result.TxnGroups[0].FailureMessage)
	require.Equal(t, start, result.LastRound)
	senderData, ok := result.Block.Delta().Accts.GetData(sender.Addr)
	require.True(t, ok)
	require.Equal(t, proto.MinBalance, senderData.MicroAlgos.Raw)

	// Block overrides are validated against the requested round, not the latest one
	timestamp := int64(1_700_000_000)
	_, err = s.Simulate(simulation.Request{
		Round:     start,
		TxnGroups: [][]transactions.SignedTxn{{txn}},
		StateOverrides: simulation.StateOverrides{
			Blocks: map[basics.Round]simulation.BlockOverride{latest: {TimeStamp: &timestamp}},
		},
	})
	require.ErrorAs(t, err, &simulation.InvalidRequestError{})
	require.ErrorContains(t, err, "after the start round")

	// The real ledger keeps the sender's actual balance at the start round
	acct, _, err := env.Ledger.LookupWithoutRewards(start, sender.Addr)
	require.NoError(t, err)
	require.Greater(t, acct.MicroAlgos.Raw, balance.Raw)
}
