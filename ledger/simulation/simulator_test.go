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

package simulation

import (
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	basics_testing "github.com/algorand/go-algorand/data/basics/testing"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/transactions/logic/mocktracer"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger/eval"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	simulationtesting "github.com/algorand/go-algorand/ledger/simulation/testing"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestCheckHybridPlan(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	var keys [3]basics_testing.SaltedKeySigTestAccount
	policy := transactions.HybridPolicy{Threshold: 2, Members: make([]transactions.HybridMember, len(keys))}
	for i, seed := range [...]byte{2, 3, 1} {
		keys[i] = basics_testing.MakeSaltedKeySigTestAccount(t, seed, protocol.SigSchemeEd25519)
		policy.Members[i].Address = keys[i].Address
	}
	pk, err := policy.Encode()
	require.NoError(t, err)
	hs := transactions.SaltedKeySig{Scheme: protocol.SigSchemeHybrid, Salt: 7, PublicKey: pk}
	root := hs.Address()
	price := transactions.SigCostFeeContribution(proto, transactions.SigCost{Bytes: 310, OpBudget: 3444})
	for _, delegated := range []bool{false, true} {
		// The sender is rekeyed to root, but FixSigners has not run yet.
		txn := txntest.Txn{Type: protocol.PaymentTx, Sender: basics.Address{1}, Receiver: basics.Address{2}}.SignedTxn()
		var message crypto.Hashable = txn.Txn
		proof := &txn.SKsig
		if delegated {
			txn.Lsig.Logic = logic.MustAssemble("#pragma version 2\nint 1")
			message = logic.SKsigDelegatedProgram{Addr: root, Program: txn.Lsig.Logic}
			proof = &txn.Lsig.SKsig
		}
		*proof = hs
		slots := make([]transactions.SaltedKeySig, len(keys))
		for _, i := range []int{0, 2} {
			k := keys[i]
			slots[i] = transactions.SaltedKeySig{Scheme: k.Scheme, Salt: k.Salt, PublicKey: k.PublicKey}
		}
		check := func(expected basics.Address) {
			t.Helper()
			proof.Signature, err = transactions.EncodeHybridProof(slots)
			require.NoError(t, err)
			got, planErr := checkHybridPlan(proto, &txn)
			require.NoError(t, planErr)
			require.Equal(t, expected, got)
		}
		check(root)
		slots[0].Signature, err = keys[0].Signer.Sign(message)
		require.NoError(t, err)
		check(root)
		usage, _ := transactions.SummarizeFees([]transactions.SignedTxnWithAD{txn.WithAD()}, proto)
		require.Equal(t, 1e6+price, usage)

		changed := txn
		prefix := "salted-key signature validation failed: hs slot 0"
		if delegated {
			changed.Lsig.SKsig.Salt++
			prefix = "salted-key signature delegation validation failed: hs slot 0"
		} else {
			changed.Txn.Amount.Raw++
		}
		got, err := checkHybridPlan(proto, &changed)
		require.ErrorIs(t, err, crypto.ErrSigInvalid)
		require.ErrorContains(t, err, prefix)
		require.Zero(t, got)

		conflict := txn
		conflict.Sig[0] = 1
		got, err = checkHybridPlan(proto, &conflict)
		require.NoError(t, err)
		require.Zero(t, got)
		slots[2].Signature, err = keys[2].Signer.Sign(message)
		require.NoError(t, err)
		check(basics.Address{})
	}
}

func TestCheckPlannedSlots(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	txn := transactions.Transaction{Type: protocol.PaymentTx}
	slot := func(k basics_testing.SaltedKeySigTestAccount, message crypto.Hashable) transactions.SaltedKeySig {
		s := transactions.SaltedKeySig{Scheme: k.Scheme, Salt: k.Salt, PublicKey: k.PublicKey}
		if message != nil {
			var err error
			s.Signature, err = k.Signer.Sign(message)
			require.NoError(t, err)
		}
		return s
	}
	// These seeds give a < b < c in raw address order.
	a := basics_testing.MakeSaltedKeySigTestAccount(t, 2, protocol.SigSchemeEd25519)
	b := basics_testing.MakeSaltedKeySigTestAccount(t, 2, protocol.SigSchemeFalcon1024)
	c := basics_testing.MakeSaltedKeySigTestAccount(t, 1, protocol.SigSchemeEd25519)
	pk, err := transactions.HybridPolicy{Threshold: 2, Members: []transactions.HybridMember{
		{Address: a.Address}, {Address: b.Address, ExtraWeight: 1}, {Address: c.Address},
	}}.Encode()
	require.NoError(t, err)
	hs := transactions.SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: pk}
	proof := func(slots ...transactions.SaltedKeySig) transactions.SaltedKeySig {
		p := hs
		var err error
		p.Signature, err = transactions.EncodeHybridProof(slots)
		require.NoError(t, err)
		return p
	}
	blank := transactions.SaltedKeySig{}
	other := transactions.Transaction{Type: protocol.PaymentTx, Header: transactions.Header{FirstValid: 1}}

	for _, plan := range []transactions.SaltedKeySig{
		proof(slot(a, nil), blank, slot(c, nil)),
		proof(slot(a, txn), blank, slot(c, nil)),
		proof(blank, slot(b, nil), blank),
		proof(slot(a, txn), slot(b, txn), slot(c, nil)),
	} {
		planned, err := checkPlannedSlots(proto, plan, txn)
		require.NoError(t, err)
		require.True(t, planned)
		require.ErrorContains(t, plan.Verify(proto, txn, plan.Address()), "signature is empty")
	}
	// The group verifier decides on complete proofs, valid or not.
	for _, complete := range []transactions.SaltedKeySig{
		proof(slot(a, txn), blank, slot(c, txn)),
		proof(slot(a, other), blank, blank),
	} {
		planned, err := checkPlannedSlots(proto, complete, txn)
		require.NoError(t, err)
		require.False(t, planned)
	}

	small := proto
	small.MaxHybridBytes = 300
	noncanonical := proof(slot(a, nil), blank, slot(c, nil))
	noncanonical.Signature = append([]byte{0xdc, 0, 3}, noncanonical.Signature[1:]...)
	wrongSalt := slot(c, nil)
	wrongSalt.Salt++
	for _, test := range []struct {
		proto config.ConsensusParams
		plan  transactions.SaltedKeySig
		want  string
	}{
		{config.Consensus[protocol.ConsensusV43], hs, "not enabled"},
		{small, proof(slot(a, nil), blank, slot(c, nil)), "logical bytes"},
		{proto, transactions.SaltedKeySig{Scheme: hs.Scheme}, "invalid hs policy"},
		{proto, hs, "empty hs proof"},
		{proto, proof(slot(a, nil), blank), "proof count"},
		{proto, noncanonical, "noncanonical hs proof"},
		{proto, proof(blank, blank, slot(c, nil)), "threshold"},
		{proto, proof(slot(a, other), blank, slot(c, nil)), "hs slot 0"},
		{proto, proof(blank, slot(b, other), slot(c, nil)), "hs slot 1"},
		// The unsigned Falcon alone meets the threshold. Surplus slots are still checked.
		{proto, proof(blank, slot(b, nil), slot(c, other)), "hs slot 2"},
		{proto, proof(blank, slot(b, nil), wrongSalt), "hs slot 2"},
		{proto, proof(blank, slot(b, nil), slot(a, nil)), "hs slot 2"},
		{proto, proof(blank, slot(b, nil), transactions.SaltedKeySig{Salt: 1}), "hs slot 2"},
		{proto, proof(blank, slot(b, nil), transactions.SaltedKeySig{Scheme: c.Scheme}), "hs slot 2"},
		{proto, proof(blank, slot(b, nil), transactions.SaltedKeySig{Scheme: protocol.SigSchemeHybrid}), "hs slot 2"},
		{proto, proof(blank, slot(b, nil), transactions.SaltedKeySig{Scheme: protocol.SigSchemeLogicSig}), "hs slot 2"},
	} {
		planned, err := checkPlannedSlots(test.proto, test.plan, txn)
		require.ErrorContains(t, err, test.want)
		require.False(t, planned)
	}
}

func TestTxnNeedsSyntheticSignatureLogicSigContent(t *testing.T) {
	partitiontest.PartitionTest(t)

	nonblankSig := crypto.Signature{}
	nonblankSig[0] = 1

	require.True(t, txnNeedsSyntheticSignature(transactions.SignedTxn{}))
	require.False(t, txnNeedsSyntheticSignature(transactions.SignedTxn{
		Lsig: transactions.LogicSig{Args: [][]byte{{1}}},
	}))
	require.False(t, txnNeedsSyntheticSignature(transactions.SignedTxn{
		Lsig: transactions.LogicSig{Sig: nonblankSig},
	}))
	for _, pk := range [][]byte{nil, {1}} {
		hs := transactions.SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: pk}
		require.False(t, txnNeedsSyntheticSignature(transactions.SignedTxn{SKsig: hs}))
		require.False(t, txnNeedsSyntheticSignature(transactions.SignedTxn{
			Lsig: transactions.LogicSig{Logic: []byte{1}, SKsig: hs},
		}))
	}
}

// We want to be careful that the Algod ledger does not move on to another round
// so we confirm here that all ledger methods which implicitly access the current round
// are overridden within the `simulatorLedger`.
func TestNonOverridenDataLedgerMethodsUseRoundParameter(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// methods overridden by `simulatorLedger``
	overriddenMethods := []string{
		"Latest",
		"LookupLatest",
		"LatestTotals",
	}

	// methods that don't use a round number
	excludedMethods := []string{
		"GenesisHash",
		"GenesisProto",
		"FlushCaches",
	}

	methodIsSkipped := func(methodName string) bool {
		if slices.Contains(overriddenMethods, methodName) {
			return true
		}
		return slices.Contains(excludedMethods, methodName)
	}

	methodExistsInEvalLedger := func(methodName string) bool {
		evalLedgerType := reflect.TypeFor[eval.LedgerForEvaluator]()
		for i := 0; i < evalLedgerType.NumMethod(); i++ {
			if evalLedgerType.Method(i).Name == methodName {
				return true
			}
		}
		return false
	}

	methodHasRoundParameter := func(methodType reflect.Type) bool {
		for i := 0; i < methodType.NumIn(); i++ {
			if methodType.In(i) == reflect.TypeFor[basics.Round]() {
				return true
			}
		}
		return false
	}

	ledgerType := reflect.TypeFor[*data.Ledger]()
	for i := 0; i < ledgerType.NumMethod(); i++ {
		method := ledgerType.Method(i)
		if methodExistsInEvalLedger(method.Name) && !methodIsSkipped(method.Name) {
			require.True(t, methodHasRoundParameter(method.Type), "method %s has no round parameter", method.Name)
		}
	}
}

// TestSimulateWithTrace is a simple test to ensure that the debugger hooks are called. More
// complicated tests are in data/transactions/logic/tracer_test.go
func TestSimulateWithTrace(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	env := simulationtesting.PrepareSimulatorTest(t)
	defer env.Close()
	s := MakeSimulator(env.Ledger, false)
	sender := env.Accounts[0]

	op, err := logic.AssembleString(`#pragma version 8
int 1`)
	require.NoError(t, err)
	program := logic.Program(op.Program)
	lsigAddr := basics.Address(crypto.HashObj(&program))

	payTxn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:     protocol.PaymentTx,
		Sender:   sender.Addr,
		Receiver: lsigAddr,
		Amount:   1_000_000,
	})
	appCallTxn := env.TxnInfo.NewTxn(txntest.Txn{
		Type:   protocol.ApplicationCallTx,
		Sender: lsigAddr,
		ApprovalProgram: `#pragma version 8
int 1`,
		ClearStateProgram: `#pragma version 8
int 1`,
	})

	txntest.Group(&payTxn, &appCallTxn)

	signedPayTxn := payTxn.Txn().Sign(sender.Sk)
	signedAppCallTxn := appCallTxn.SignedTxn()
	signedAppCallTxn.Lsig.Logic = program

	txgroup := []transactions.SignedTxn{signedPayTxn, signedAppCallTxn}

	mockTracer := &mocktracer.Tracer{}
	s.ledger.start = s.ledger.Ledger.Latest() // Set starting round for simulation
	prevBlockHdr, err := s.ledger.BlockHdr(s.ledger.start)
	require.NoError(t, err)
	nextBlock := bookkeeping.MakeBlock(prevBlockHdr)
	block, err := s.simulateWithTracer(nextBlock.BlockHeader, transactions.WrapSignedTxnsWithAD(txgroup), mockTracer, ResultEvalOverrides{})
	require.NoError(t, err)

	evalBlock := block.Block()
	require.Len(t, evalBlock.Payset, 2)

	expectedSenderData := ledgercore.ToAccountData(sender.AcctData)
	expectedSenderData.MicroAlgos.Raw -= signedPayTxn.Txn.Amount.Raw + signedPayTxn.Txn.Fee.Raw
	expectedLsigData := ledgercore.AccountData{}
	expectedLsigData.MicroAlgos.Raw += signedPayTxn.Txn.Amount.Raw - signedAppCallTxn.Txn.Fee.Raw
	expectedLsigData.TotalAppParams = 1
	expectedFeeSinkData := ledgercore.ToAccountData(env.FeeSinkAccount.AcctData)
	expectedFeeSinkData.MicroAlgos.Raw += signedPayTxn.Txn.Fee.Raw + signedAppCallTxn.Txn.Fee.Raw

	expectedAppID := evalBlock.Payset[1].ApplyData.ApplicationID
	expectedAppParams := ledgercore.AppParamsDelta{
		Params: &basics.AppParams{
			ApprovalProgram:   signedAppCallTxn.Txn.ApprovalProgram,
			ClearStateProgram: signedAppCallTxn.Txn.ClearStateProgram,
		},
	}

	// Cannot use evalBlock directly because the tracer is called before many block details are finalized
	expectedBlockHeader := bookkeeping.MakeBlock(env.TxnInfo.LatestHeader).BlockHeader
	expectedBlockHeader.TimeStamp = evalBlock.TimeStamp
	expectedBlockHeader.RewardsLevel = evalBlock.RewardsLevel
	expectedBlockHeader.RewardsResidue = evalBlock.RewardsResidue
	expectedBlockHeader.RewardsRate = evalBlock.RewardsRate
	expectedBlockHeader.RewardsRecalculationRound = evalBlock.RewardsRecalculationRound

	expectedDelta := ledgercore.StateDelta{
		Accts: ledgercore.AccountDeltas{
			Accts: []ledgercore.BalanceRecord{
				{
					Addr:        sender.Addr,
					AccountData: expectedSenderData,
				},
				{
					Addr:        env.FeeSinkAccount.Addr,
					AccountData: expectedFeeSinkData,
				},
				{
					Addr:        lsigAddr,
					AccountData: expectedLsigData,
				},
			},
			AppResources: []ledgercore.AppResourceRecord{
				{
					Aidx:   expectedAppID,
					Addr:   lsigAddr,
					Params: expectedAppParams,
				},
			},
		},
		Creatables: map[basics.CreatableIndex]ledgercore.ModifiedCreatable{
			basics.CreatableIndex(expectedAppID): {
				Ctype:   basics.AppCreatable,
				Created: true,
				Creator: lsigAddr,
			},
		},
		Txids: map[transactions.Txid]ledgercore.IncludedTransactions{
			signedPayTxn.Txn.ID(): {
				LastValid: signedPayTxn.Txn.LastValid,
				Intra:     0,
			},
			signedAppCallTxn.Txn.ID(): {
				LastValid: signedAppCallTxn.Txn.LastValid,
				Intra:     1,
			},
		},
		Hdr:           &expectedBlockHeader,
		PrevTimestamp: env.TxnInfo.LatestHeader.TimeStamp,
	}

	expectedEvents := []mocktracer.Event{
		// LogicSig evaluation
		mocktracer.BeforeProgram(logic.ModeSig),
		mocktracer.BeforeOpcode(),
		mocktracer.AfterOpcode(false),
		mocktracer.AfterProgram(logic.ModeSig, mocktracer.ProgramResultPass),
		// Txn evaluation
		mocktracer.BeforeBlock(block.Block().Round()),
		mocktracer.BeforeTxnGroup(2),
		mocktracer.BeforeTxn(protocol.PaymentTx),
		mocktracer.AfterTxn(protocol.PaymentTx, evalBlock.Payset[0].ApplyData, false),
		mocktracer.BeforeTxn(protocol.ApplicationCallTx),
		mocktracer.BeforeProgram(logic.ModeApp),
		mocktracer.BeforeOpcode(),
		mocktracer.AfterOpcode(false),
		mocktracer.AfterProgram(logic.ModeApp, mocktracer.ProgramResultPass),
		mocktracer.AfterTxn(protocol.ApplicationCallTx, evalBlock.Payset[1].ApplyData, false),
		mocktracer.AfterTxnGroup(2, &expectedDelta, false),
		//Block evaluation
		mocktracer.AfterBlock(block.Block().Round()),
	}
	mocktracer.AssertEventsEqual(t, expectedEvents, mockTracer.Events)
}
