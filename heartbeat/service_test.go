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

package heartbeat

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/account"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

type table map[basics.Address]ledgercore.AccountData

type mockedLedger struct {
	mu      deadlock.Mutex
	waiters map[basics.Round]chan struct{}
	history []table
	hdr     bookkeeping.BlockHeader
	t       *testing.T
}

func newMockedLedger(t *testing.T) mockedLedger {
	return mockedLedger{
		waiters: make(map[basics.Round]chan struct{}),
		history: []table{nil}, // some genesis accounts could go here
		hdr: bookkeeping.BlockHeader{
			UpgradeState: bookkeeping.UpgradeState{
				CurrentProtocol: protocol.ConsensusFuture,
			},
		},
	}
}

func (l *mockedLedger) LastRound() basics.Round {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastRound()
}
func (l *mockedLedger) lastRound() basics.Round {
	return basics.Round(len(l.history) - 1)
}

func (l *mockedLedger) WaitMem(r basics.Round) chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.waiters[r] == nil {
		l.waiters[r] = make(chan struct{})
	}

	// Return an already-closed channel if we already have the block.
	if r <= l.lastRound() {
		close(l.waiters[r])
		retChan := l.waiters[r]
		delete(l.waiters, r)
		return retChan
	}

	return l.waiters[r]
}

// BlockHdr allows the service access to consensus values
func (l *mockedLedger) BlockHdr(r basics.Round) (bookkeeping.BlockHeader, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if r > l.lastRound() {
		return bookkeeping.BlockHeader{}, fmt.Errorf("%d is beyond current block (%d)", r, l.LastRound())
	}
	// return the template hdr, with round
	hdr := l.hdr
	hdr.Round = r
	return hdr, nil
}

// setSeed allows the mock to return a specific seed
func (l *mockedLedger) setSeed(seed committee.Seed) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.hdr.Seed = seed
}

func (l *mockedLedger) addBlock(delta table) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.history = append(l.history, delta)

	for r, ch := range l.waiters {
		switch {
		case r < l.lastRound():
			l.t.Logf("%d < %d", r, l.lastRound())
			panic("why is there a waiter for an old block?")
		case r == l.lastRound():
			close(ch)
			delete(l.waiters, r)
		case r > l.lastRound():
			/* waiter keeps waiting */
		}
	}
	return nil
}

func (l *mockedLedger) LookupAccount(round basics.Round, addr basics.Address) (ledgercore.AccountData, basics.Round, basics.MicroAlgos, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if round > l.lastRound() {
		panic("mockedLedger.LookupAccount: future round")
	}

	for r := round; r <= round; r-- {
		if acct, ok := l.history[r][addr]; ok {
			more := basics.MicroAlgos{Raw: acct.MicroAlgos.Raw + 1}
			return acct, round, more, nil
		}
	}
	return ledgercore.AccountData{}, round, basics.MicroAlgos{}, nil
}

func (l *mockedLedger) LookupAgreement(round basics.Round, addr basics.Address) (basics.OnlineAccountData, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if round > l.lastRound() {
		panic("mockedLedger.LookupAgreement: future round")
	}

	for r := round; r <= round; r-- {
		if acct, ok := l.history[r][addr]; ok {
			oad := basics.OnlineAccountData{
				MicroAlgosWithRewards: acct.MicroAlgos,
				VotingData:            acct.VotingData,
				IncentiveEligible:     acct.IncentiveEligible,
				LastProposed:          acct.LastProposed,
				LastHeartbeat:         acct.LastHeartbeat,
			}
			return oad, nil
		}
	}
	return basics.OnlineAccountData{}, nil
}

type mockedAcctManager []account.ParticipationRecordForRound

func (am *mockedAcctManager) Keys(rnd basics.Round) []account.ParticipationRecordForRound {
	return *am
}

func (am *mockedAcctManager) addParticipant(addr basics.Address, otss *crypto.OneTimeSignatureSecrets) {
	*am = append(*am, account.ParticipationRecordForRound{
		ParticipationRecord: account.ParticipationRecord{
			ParticipationID: [32]byte{},
			Account:         addr,
			Voting:          otss,
			FirstValid:      0,
			LastValid:       1_000_000,
			KeyDilution:     7,
		},
	})
}

type txnSink struct {
	t    *testing.T
	mu   deadlock.Mutex
	txns [][]transactions.SignedTxn
}

func (ts *txnSink) BroadcastInternalSignedTxGroup(group []transactions.SignedTxn) error {
	ts.t.Logf("sinking %+v", group[0].Txn.Header)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.txns = append(ts.txns, group)
	return nil
}

func (ts *txnSink) empty() bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return len(ts.txns) == 0
}

func (ts *txnSink) drain() [][]transactions.SignedTxn {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	txns := ts.txns
	ts.txns = nil
	return txns
}

func TestStartStop(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	a := require.New(t)
	sink := txnSink{t: t}
	ledger := newMockedLedger(t)
	s := NewService(&mockedAcctManager{}, &ledger, &sink, logging.TestingLog(t))
	a.NotNil(s)
	a.NoError(ledger.addBlock(nil))
	s.Start()
	a.NoError(ledger.addBlock(nil))
	s.Stop()
}

func makeBlock(r basics.Round) bookkeeping.Block {
	return bookkeeping.Block{
		BlockHeader: bookkeeping.BlockHeader{Round: r},
		Payset:      []transactions.SignedTxnInBlock{},
	}
}

func TestHeartbeatOnlyWhenChallenged(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// v43 is the last version in which only IncentiveEligible accounts are
	// challenged.
	t.Run("v43", func(t *testing.T) {
		t.Parallel()
		testHeartbeatOnlyWhenChallenged(t, protocol.ConsensusV43, false)
	})
	t.Run("vFuture", func(t *testing.T) {
		t.Parallel()
		testHeartbeatOnlyWhenChallenged(t, protocol.ConsensusFuture, true)
	})
}

func testHeartbeatOnlyWhenChallenged(t *testing.T, cv protocol.ConsensusVersion, suspendIneligible bool) {
	a := require.New(t)
	a.Equal(suspendIneligible, config.Consensus[cv].Payouts.SuspendIneligible)
	sink := txnSink{t: t}
	ledger := newMockedLedger(t)
	ledger.hdr.CurrentProtocol = cv
	participants := &mockedAcctManager{}
	s := NewService(participants, &ledger, &sink, logging.TestingLog(t))
	s.Start()

	joe := basics.Address{0xcc}  // 0xcc will matter when we set the challenge
	mary := basics.Address{0xaa} // 0xaa will matter when we set the challenge

	acct := ledgercore.AccountData{}

	a.NoError(ledger.addBlock(table{joe: acct}))
	time.Sleep(time.Second)
	a.True(sink.empty())

	// make "part keys" and install them
	kd := uint64(100)
	startBatch := basics.OneTimeIDForRound(ledger.LastRound(), kd).Batch
	const batches = 50 // gives 50 * kd rounds = 5000
	otss1 := crypto.GenerateOneTimeSignatureSecrets(startBatch, batches)
	otss2 := crypto.GenerateOneTimeSignatureSecrets(startBatch, batches)
	participants.addParticipant(joe, otss1)
	participants.addParticipant(joe, otss2) // Simulate overlapping part keys, so Keys() returns both
	participants.addParticipant(mary, otss1)

	// now they are online, but not challenged, so no heartbeat
	acct.Status = basics.Online
	acct.MicroAlgos = basics.MicroAlgos{Raw: 1_000_000}
	acct.VoteKeyDilution = kd
	acct.VoteID = otss1.OneTimeSignatureVerifier
	a.NoError(ledger.addBlock(table{joe: acct, mary: acct})) // in effect, "keyreg" with otss1
	time.Sleep(time.Second)
	a.True(sink.empty())

	// now we have to make it seem like joe has been challenged. We obtain the
	// payout rules to find the first challenge round, skip forward to it, then
	// go forward half a grace period. Only then should the service heartbeat
	ledger.setSeed(committee.Seed{0xc8}) // share 5 bits with 0xcc
	hdr, err := ledger.BlockHdr(ledger.LastRound())
	a.NoError(err)
	rules := config.Consensus[hdr.CurrentProtocol].Payouts
	for ledger.LastRound() < basics.Round(rules.ChallengeInterval+rules.ChallengeGracePeriod/2) {
		a.NoError(ledger.addBlock(table{}))
		time.Sleep(10 * time.Millisecond)
		a.True(sink.empty())
	}

	if suspendIneligible {
		// joe is challenged, but an account with no algos is never
		// suspended, so it gets no heartbeat
		broke := acct
		broke.MicroAlgos = basics.MicroAlgos{}
		a.NoError(ledger.addBlock(table{joe: broke}))
		time.Sleep(time.Second)
		a.True(sink.empty())
	} else {
		a.NoError(ledger.addBlock(table{joe: acct}))
		time.Sleep(time.Second)
		a.True(sink.empty()) // Just kidding, no heartbeat yet, joe isn't eligible

		acct.IncentiveEligible = true
	}
	a.NoError(ledger.addBlock(table{joe: acct}))
	time.Sleep(time.Second)
	// challenge is already in place, it counts immediately, so service will heartbeat
	txns := sink.drain()
	a.Len(txns, 1) // only one heartbeat (for joe) despite having two part records
	a.Len(txns[0], 1)
	a.Equal(txns[0][0].Txn.Type, protocol.HeartbeatTx)
	a.Equal(txns[0][0].Txn.HbAddress, joe)
	// Once the explicit discount is enabled, the service claims it.
	a.Equal(config.Consensus[cv].TxnSizePricingEnabled(), txns[0][0].Txn.HbChallengeDiscount)

	s.Stop()
}

func TestHeartbeatAcceptingSenderIsOffEd25519Curve(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	require.True(t, acceptingSender.IsOffEd25519Curve(), "heartbeat accepting LogicSig sender must be off the Ed25519 curve")
}
