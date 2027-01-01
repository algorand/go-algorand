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

package ledger

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/txntest"
	ledgertesting "github.com/algorand/go-algorand/ledger/testing"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

// The block evaluator does not verify signatures, it only classifies them, so
// these tests authorize transactions with placeholder signatures. That also
// lets them stand in for a forged Ed25519 signature on an address nobody holds
// a key for.

type authorization func(*transactions.SignedTxn)

var (
	markSalted = basics.SaltedMark(protocol.SigSchemeFalcon512)

	contractProgram = []byte{0x01, 0x20, 0x01, 0x01, 0x22} // #pragma version 1; int 1
)

func bySig(stxn *transactions.SignedTxn) {
	stxn.Sig = crypto.Signature{1}
}

func byMsig(stxn *transactions.SignedTxn) {
	stxn.Msig = transactions.MultisigSig{Version: 1, Threshold: 1,
		Subsigs: []transactions.MultisigSubsig{{Key: crypto.PublicKey{1}, Sig: crypto.Signature{1}}}}
}

func byLsig(stxn *transactions.SignedTxn) {
	stxn.Lsig = transactions.LogicSig{Logic: contractProgram}
}

func bySKsig(stxn *transactions.SignedTxn) {
	stxn.SKsig = transactions.SaltedKeySig{Scheme: protocol.SigSchemeFalcon512, Signature: []byte{1}}
}

// byDelegatedSig authorizes with a LogicSig delegated by an Ed25519 signature,
// which an attacker with an Ed25519 key can use as easily as a plain Sig.
func byDelegatedSig(stxn *transactions.SignedTxn) {
	stxn.Lsig = transactions.LogicSig{Logic: contractProgram, Sig: crypto.Signature{1}}
}

// as authorizes the transaction as auth, a rekeyed sender's AuthAddr.
func as(auth basics.Address, by authorization) authorization {
	return func(stxn *transactions.SignedTxn) {
		stxn.AuthAddr = auth
		by(stxn)
	}
}

// authGroup evaluates txns as a group in its own block, each authorized by the
// corresponding element of auths. If problem is not empty, the group must fail
// with an error containing it.
func (dl *DoubleLedger) authGroup(problem string, auths []authorization, txns ...*txntest.Txn) {
	dl.t.Helper()
	require.Len(dl.t, auths, len(txns))
	dl.beginBlock()
	stxns := makeGroup(dl.t, dl.generator, dl.eval, txns...)
	for i := range stxns {
		auths[i](&stxns[i])
	}
	err := dl.eval.TestTransactionGroup(stxns)
	if err == nil {
		err = dl.eval.TransactionGroup(transactions.WrapSignedTxnsWithAD(stxns)...)
	}
	if problem != "" {
		require.ErrorContains(dl.t, err, problem)
		dl.eval = nil
		return
	}
	require.NoError(dl.t, err)
	dl.endBlock()
}

// authTxn evaluates a single transaction authorized by auth.
func (dl *DoubleLedger) authTxn(tx *txntest.Txn, auth authorization, problem ...string) {
	dl.t.Helper()
	p := ""
	if len(problem) > 0 {
		p = problem[0]
	}
	dl.authGroup(p, []authorization{auth}, tx)
}

// marks returns the Mark and AuthMark of addr, read from both ledgers, which
// must agree.
func (dl *DoubleLedger) marks(addr basics.Address) (basics.Mark, basics.Mark) {
	dl.t.Helper()
	gen := lookup(dl.t, dl.generator, addr)
	val := lookup(dl.t, dl.validator, addr)
	require.Equal(dl.t, gen.Mark, val.Mark)
	require.Equal(dl.t, gen.AuthMark, val.AuthMark)
	return gen.Mark, gen.AuthMark
}

func pay(sender, receiver basics.Address, amount uint64) *txntest.Txn {
	return &txntest.Txn{Type: protocol.PaymentTx, Sender: sender, Receiver: receiver, Amount: amount}
}

const markErr = "may not be authorized by an Ed25519 signature"

// TestMarkEnforcement checks that an Ed25519 signature, plain or delegating a
// LogicSig, is refused for an account marked as authorized some other way, and
// that other authorizations still work.
func TestMarkEnforcement(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	genBalances, addrs, _ := ledgertesting.NewTestGenesis()
	// Real Ed25519 accounts with marks set directly, standing in for on-curve
	// addresses whose Ed25519 key a quantum adversary has computed.
	marked := map[basics.Address]basics.Mark{
		addrs[5]: basics.MarkLsig,
		addrs[6]: basics.MarkMsig,
		addrs[7]: basics.MarkApp,
		addrs[8]: markSalted,
	}
	for addr, mark := range marked {
		ad := genBalances.Balances[addr]
		ad.Mark = mark
		genBalances.Balances[addr] = ad
	}

	ledgertesting.TestConsensusRange(t, 42, 0, func(t *testing.T, ver int, cv protocol.ConsensusVersion, cfg config.Local) {
		dl := NewDoubleLedger(t, genBalances, cv, cfg)
		defer dl.Close()
		enforced := config.Consensus[cv].RecordAuthMarks

		for addr := range marked {
			for _, by := range []authorization{bySig, byDelegatedSig} {
				if enforced {
					dl.authTxn(pay(addr, addrs[0], 1), by, markErr)
				} else {
					dl.authTxn(pay(addr, addrs[0], 1), by)
				}
			}
		}

		// An unmarked account, and one marked e, may still use Ed25519.
		dl.authTxn(pay(addrs[1], addrs[0], 1), bySig)
		dl.authTxn(pay(addrs[1], addrs[0], 1), bySig)

		// Authorizations that need a hash preimage are never refused.
		dl.authTxn(pay(addrs[5], addrs[0], 1), byLsig)
		dl.authTxn(pay(addrs[6], addrs[0], 1), byMsig)
		if config.Consensus[cv].EnableSigSchemeFalcon512 {
			salted := pay(addrs[8], addrs[0], 1)
			salted.Fee = 1_000_000 // covers the salted-key surcharge
			dl.authTxn(salted, bySKsig)
		}
	})
}

// TestMarkRecording checks that each kind of authorization is recorded on the
// account's first use, and when a recorded Mark changes.
func TestMarkRecording(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	genBalances, addrs, _ := ledgertesting.NewTestGenesis()
	ledgertesting.TestConsensusRange(t, 42, 0, func(t *testing.T, ver int, cv protocol.ConsensusVersion, cfg config.Local) {
		dl := NewDoubleLedger(t, genBalances, cv, cfg)
		defer dl.Close()
		recording := config.Consensus[cv].RecordAuthMarks

		cases := []struct {
			by   authorization
			mark basics.Mark
		}{
			{bySig, basics.MarkEd25519},
			{byDelegatedSig, basics.MarkEd25519},
			{byMsig, basics.MarkMsig},
			{byLsig, basics.MarkLsig},
			{bySKsig, markSalted},
		}
		for i, c := range cases {
			if c.mark.IsSalted() && !config.Consensus[cv].EnableSigSchemeFalcon512 {
				continue
			}
			addr := addrs[1+i]
			tx := pay(addr, addrs[0], 1)
			tx.Fee = 1_000_000 // covers the salted-key surcharge
			dl.authTxn(tx, c.by)
			mark, authMark := dl.marks(addr)
			require.True(t, authMark.IsZero())
			if !recording {
				require.True(t, mark.IsZero())
				continue
			}
			require.Equal(t, c.mark, mark)
		}

		// An Ed25519 Mark followed by a contract-account LogicSig is how a
		// forged signature on a dormant LogicSig account looks once its program
		// is used again. The LogicSig use replaces the Mark, and the forged key
		// is refused from then on.
		dl.authTxn(pay(addrs[1], addrs[0], 1), byLsig)
		mark, _ := dl.marks(addrs[1])
		if recording {
			require.Equal(t, basics.MarkLsig, mark)
			dl.authTxn(pay(addrs[1], addrs[0], 1), bySig, markErr)
		}

		// A hashed-address Mark is never replaced, not even by another
		// hashed-address kind.
		dl.authTxn(pay(addrs[3], addrs[0], 1), byLsig)
		mark, _ = dl.marks(addrs[3])
		if recording {
			require.Equal(t, basics.MarkMsig, mark)
		}

		// Marks survive a reload from the database.
		dl.reloadLedgers()
		mark, _ = dl.marks(addrs[4])
		if recording {
			require.Equal(t, basics.MarkLsig, mark)
		}
	})
}

// TestMarkRekey checks how rekeying records and uses AuthMark.
func TestMarkRekey(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	genBalances, addrs, _ := ledgertesting.NewTestGenesis()
	ledgertesting.TestConsensusRange(t, 42, 0, func(t *testing.T, ver int, cv protocol.ConsensusVersion, cfg config.Local) {
		dl := NewDoubleLedger(t, genBalances, cv, cfg)
		defer dl.Close()
		if !config.Consensus[cv].RecordAuthMarks {
			// Without the parameter, a rekeyed account may still sign with
			// Ed25519 for an authorizer that only ever used a LogicSig.
			dl.authTxn(pay(addrs[2], addrs[0], 1), byLsig)
			dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[1], Receiver: addrs[1], RekeyTo: addrs[2]}, bySig)
			dl.authTxn(pay(addrs[1], addrs[0], 1), as(addrs[2], bySig))
			return
		}

		// A rekey from an account that wasn't rekeyed records Mark, and
		// copies the new authorizer's Mark into AuthMark.
		dl.authTxn(pay(addrs[2], addrs[0], 1), byLsig)
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[1], Receiver: addrs[1], RekeyTo: addrs[2]}, bySig)
		mark, authMark := dl.marks(addrs[1])
		require.Equal(t, basics.MarkEd25519, mark)
		require.Equal(t, basics.MarkLsig, authMark)
		dl.authTxn(pay(addrs[1], addrs[0], 1), as(addrs[2], bySig), markErr)
		dl.authTxn(pay(addrs[1], addrs[0], 1), as(addrs[2], byLsig))

		// The copied mark protects addrs[1] even once its authorizer closes.
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[2], Receiver: addrs[0], CloseRemainderTo: addrs[0]}, byLsig)
		require.Equal(t, basics.AccountData{}, withoutRewardsBase(lookup(t, dl.generator, addrs[2])))
		dl.authTxn(pay(addrs[1], addrs[0], 1), as(addrs[2], bySig), markErr)

		// Rekeying back to self zeroes AuthMark and keeps Mark, so the
		// account signs with Ed25519 again.
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[1], Receiver: addrs[1], RekeyTo: addrs[1]}, as(addrs[2], byLsig))
		mark, authMark = dl.marks(addrs[1])
		require.Equal(t, basics.MarkEd25519, mark)
		require.True(t, authMark.IsZero())
		dl.authTxn(pay(addrs[1], addrs[0], 1), bySig)

		// Rekeying to an unmarked authorizer leaves AuthMark unknown. If the
		// authorizer is marked later, by its own use, the check falls back to
		// that Mark.
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[3], Receiver: addrs[3], RekeyTo: addrs[4]}, bySig)
		_, authMark = dl.marks(addrs[3])
		require.True(t, authMark.IsZero())
		dl.authTxn(pay(addrs[4], addrs[0], 1), byMsig)
		dl.authTxn(pay(addrs[3], addrs[0], 1), as(addrs[4], bySig), markErr)

		// The first use of the authorizer for addrs[3] records AuthMark.
		dl.authTxn(pay(addrs[3], addrs[0], 1), as(addrs[4], byMsig))
		_, authMark = dl.marks(addrs[3])
		require.Equal(t, basics.MarkMsig, authMark)

		// A rekey from an account that was already rekeyed records nothing in
		// AuthMark for the old authorizer: it holds the new one's Mark.
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[3], Receiver: addrs[3], RekeyTo: addrs[6]}, as(addrs[4], byMsig))
		mark, authMark = dl.marks(addrs[3])
		require.Equal(t, basics.MarkEd25519, mark)
		require.True(t, authMark.IsZero())

		// Rekeying to the current authorizer keeps AuthMark. addrs[5] never
		// authorizes for itself, so its own Mark stays unknown and the check
		// has nothing to fall back to if AuthMark is lost.
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[7], Receiver: addrs[7], RekeyTo: addrs[5]}, bySig)
		dl.authTxn(pay(addrs[7], addrs[0], 1), as(addrs[5], byLsig))
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[7], Receiver: addrs[7], RekeyTo: addrs[5]}, as(addrs[5], byLsig))
		_, authMark = dl.marks(addrs[7])
		require.Equal(t, basics.MarkLsig, authMark)
		dl.authTxn(pay(addrs[7], addrs[0], 1), as(addrs[5], bySig), markErr)
		mark, _ = dl.marks(addrs[5])
		require.True(t, mark.IsZero())

		// The same holds when the redundant rekey is the authorizer's first
		// use for the account, so the AuthMark it keeps was recorded by that
		// same transaction.
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[8], Receiver: addrs[8], RekeyTo: addrs[5]}, bySig)
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[8], Receiver: addrs[8], RekeyTo: addrs[5]}, as(addrs[5], byLsig))
		_, authMark = dl.marks(addrs[8])
		require.Equal(t, basics.MarkLsig, authMark)
		dl.authTxn(pay(addrs[8], addrs[0], 1), as(addrs[5], bySig), markErr)
	})
}

func withoutRewardsBase(ad basics.AccountData) basics.AccountData {
	ad.RewardsBase = 0
	return ad
}

// TestMarkEmptySenders checks that an account that ends a transaction empty
// is left without a record, and so without marks.
func TestMarkEmptySenders(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	genBalances, addrs, _ := ledgertesting.NewTestGenesis()
	ledgertesting.TestConsensusRange(t, 42, 0, func(t *testing.T, ver int, cv protocol.ConsensusVersion, cfg config.Local) {
		dl := NewDoubleLedger(t, genBalances, cv, cfg)
		defer dl.Close()
		proto := config.Consensus[cv]

		// A zero-fee sender with no balance, its fee paid by its group.
		unfunded := basics.Address{0x0a, 0x0b}
		dl.authGroup("", []authorization{byLsig, bySig},
			&txntest.Txn{Type: protocol.PaymentTx, Sender: unfunded, Receiver: unfunded, Fee: 0},
			&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[1], Receiver: addrs[1], Fee: 2 * proto.MinTxnFee},
		)
		require.Equal(t, basics.AccountData{}, withoutRewardsBase(lookup(t, dl.generator, unfunded)))

		// A sender that closes itself.
		closer := basics.Address{0x0c, 0x0d}
		dl.txn(pay(addrs[1], closer, 1_000_000))
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: closer, Receiver: addrs[1], CloseRemainderTo: addrs[1]}, byLsig)
		require.Equal(t, basics.AccountData{}, withoutRewardsBase(lookup(t, dl.generator, closer)))

		// An unfunded app-call sender that its app pays, through an inner
		// transaction, ends with a record, so it keeps its mark.
		payer := dl.fundedApp(addrs[1], 1_000_000, `#pragma version 10
txn ApplicationID
bz ok
itxn_begin
int pay
itxn_field TypeEnum
txn Sender
itxn_field Receiver
int 200000
itxn_field Amount
int 0
itxn_field Fee
itxn_submit
ok:
int 1
`)
		paid := basics.Address{0x0e, 0x0f}
		dl.authGroup("", []authorization{bySig, byLsig},
			&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[1], Receiver: addrs[1], Fee: 3 * proto.MinTxnFee},
			&txntest.Txn{Type: protocol.ApplicationCallTx, Sender: paid, ApplicationID: payer, Fee: 0},
		)
		require.EqualValues(t, 200_000, micros(t, dl.generator, paid))
		mark, _ := dl.marks(paid)
		if proto.RecordAuthMarks {
			require.Equal(t, basics.MarkLsig, mark)
		}

		// Reopened, it starts unmarked, and records its next use afresh.
		dl.txn(pay(addrs[1], closer, 1_000_000))
		mark, _ = dl.marks(closer)
		require.True(t, mark.IsZero())
		dl.authTxn(pay(closer, addrs[1], 1), byMsig)
		mark, _ = dl.marks(closer)
		if proto.RecordAuthMarks {
			require.Equal(t, basics.MarkMsig, mark)
		}
	})
}

// TestMarkApps checks marks recorded by app calls and inner transactions, and
// that an app create fails if its address has already been used.
func TestMarkApps(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	genBalances, addrs, _ := ledgertesting.NewTestGenesis()
	ledgertesting.TestConsensusRange(t, 42, 0, func(t *testing.T, ver int, cv protocol.ConsensusVersion, cfg config.Local) {
		dl := NewDoubleLedger(t, genBalances, cv, cfg)
		defer dl.Close()
		recording := config.Consensus[cv].RecordAuthMarks
		expect := func(want basics.Mark) basics.Mark {
			if recording {
				return want
			}
			return basics.Mark{}
		}

		// An app that, on a NoOp call after creation, pays from the account
		// named in Accounts[1], or from its own account if none is named.
		const source = `#pragma version 10
txn ApplicationID
bz ok
txn OnCompletion
int NoOp
==
bz ok
itxn_begin
int pay
itxn_field TypeEnum
txn NumAccounts
bz self
txn Accounts 1
itxn_field Sender
self:
global CurrentApplicationAddress
itxn_field Receiver
itxn_submit
ok:
int 1
`
		app := dl.createApp(addrs[0], source)
		mark, _ := dl.marks(app.Address())
		require.True(t, mark.IsZero()) // no record yet

		// Calling the app marks its funded account, even without inners.
		dl.txn(pay(addrs[0], app.Address(), 1_000_000))
		dl.txn(&txntest.Txn{Type: protocol.ApplicationCallTx, Sender: addrs[0], ApplicationID: app, OnCompletion: transactions.OptInOC})
		mark, _ = dl.marks(app.Address())
		require.Equal(t, expect(basics.MarkApp), mark)

		// An account rekeyed to the app before the app's account had a Mark
		// records AuthMark when the app sends as it.
		dl.authTxn(&txntest.Txn{Type: protocol.PaymentTx, Sender: addrs[1], Receiver: addrs[1], RekeyTo: app.Address()}, bySig)
		dl.txn(&txntest.Txn{Type: protocol.ApplicationCallTx, Sender: addrs[0], ApplicationID: app, Accounts: []basics.Address{addrs[1]}})
		mark, authMark := dl.marks(addrs[1])
		require.Equal(t, expect(basics.MarkEd25519), mark)
		require.Equal(t, expect(basics.MarkApp), authMark)

		// A forged Ed25519 signature on a dormant app account marks it e, but
		// the app's next call replaces that with a, and the forged key is
		// refused from then on.
		dormant := dl.fundedApp(addrs[0], 1_000_000, source)
		dl.authTxn(pay(dormant.Address(), addrs[0], 1), bySig)
		mark, _ = dl.marks(dormant.Address())
		require.Equal(t, expect(basics.MarkEd25519), mark)
		dl.txn(&txntest.Txn{Type: protocol.ApplicationCallTx, Sender: addrs[0], ApplicationID: dormant, OnCompletion: transactions.OptInOC})
		mark, _ = dl.marks(dormant.Address())
		require.Equal(t, expect(basics.MarkApp), mark)
		if recording {
			dl.authTxn(pay(dormant.Address(), addrs[0], 1), bySig, markErr)
		}

		// Creating an app fails if someone has already authorized a
		// transaction as its address. Each transaction below advances the
		// counter by one, and an app's ID is the counter after its create, so
		// the attacker targets the ID three transactions ahead: it funds the
		// address, then sends from it with a forged signature.
		counter := func() uint64 {
			hdr, err := dl.generator.BlockHdr(dl.generator.Latest())
			require.NoError(t, err)
			return hdr.TxnCounter
		}
		target := basics.AppIndex(counter() + 3)
		dl.txn(pay(addrs[0], target.Address(), 1_000_000))
		dl.authTxn(pay(target.Address(), addrs[0], 1), bySig)
		create := &txntest.Txn{Type: protocol.ApplicationCallTx, Sender: addrs[0], ApprovalProgram: source}
		if !recording {
			vb := dl.fullBlock(create)
			require.Equal(t, target, vb.Block().Payset[0].ApplyData.ApplicationID)
			return
		}
		dl.txn(create, "has already been used")

		// Once the counter has moved on, a retry gets a fresh address. Only
		// pre-funding it does not fail the create, which marks it as an app
		// account.
		retry := basics.AppIndex(counter() + 2)
		dl.txn(pay(addrs[0], retry.Address(), 1_000_000))
		vb := dl.fullBlock(create)
		require.Equal(t, retry, vb.Block().Payset[0].ApplyData.ApplicationID)
		mark, _ = dl.marks(retry.Address())
		require.Equal(t, basics.MarkApp, mark)
	})
}

// TestMarkAppAccountClose checks that an app account marked as an app account
// can still be closed by its app, leaving no record behind.
func TestMarkAppAccountClose(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	genBalances, addrs, _ := ledgertesting.NewTestGenesis()
	ledgertesting.TestConsensusRange(t, 42, 0, func(t *testing.T, ver int, cv protocol.ConsensusVersion, cfg config.Local) {
		dl := NewDoubleLedger(t, genBalances, cv, cfg)
		defer dl.Close()
		recording := config.Consensus[cv].RecordAuthMarks

		// An app that, on a NoOp call after creation, closes its own account
		// to the caller.
		app := dl.fundedApp(addrs[0], 1_000_000, `#pragma version 10
txn ApplicationID
bz ok
txn OnCompletion
int NoOp
==
bz ok
itxn_begin
int pay
itxn_field TypeEnum
txn Sender
itxn_field CloseRemainderTo
itxn_submit
ok:
int 1
`)

		// The first call marks the funded account.
		dl.txn(&txntest.Txn{Type: protocol.ApplicationCallTx, Sender: addrs[0], ApplicationID: app, OnCompletion: transactions.OptInOC})
		mark, _ := dl.marks(app.Address())
		if recording {
			require.Equal(t, basics.MarkApp, mark)
		}

		// Closing it leaves no record, so no mark.
		dl.txn(&txntest.Txn{Type: protocol.ApplicationCallTx, Sender: addrs[0], ApplicationID: app})
		require.Equal(t, basics.AccountData{}, withoutRewardsBase(lookup(t, dl.generator, app.Address())))
		require.Equal(t, basics.AccountData{}, withoutRewardsBase(lookup(t, dl.validator, app.Address())))

		// Funded again, it starts unmarked until the app is next called.
		dl.txn(pay(addrs[0], app.Address(), 1_000_000))
		mark, _ = dl.marks(app.Address())
		require.True(t, mark.IsZero())
	})
}
