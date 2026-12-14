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

package agreement

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/db"
	"github.com/algorand/go-algorand/util/timers"
)

// restoredLedger is the part of a Ledger that Service.mainLoop reads when it
// carries on from restored state.
type restoredLedger struct {
	Ledger
	next round
}

func (l restoredLedger) NextRound() round { return l.next }

// restoredNode runs Service.mainLoop on a state read back from a crash
// database, as a restarted node does, without the rest of the Service: the
// test reads the actions mainLoop issues and supplies its events.
//
// Votes reach mainLoop only inside messages, so a threshold cannot be handed
// to it directly. To handle one, restoredNode stops mainLoop and submits the
// event to the router mainLoop was using, which Service.persistRouter shares
// once a vote has been cast.
type restoredNode struct {
	t      *testing.T
	s      *Service
	input  chan externalEvent
	output chan []action
	ready  chan externalDemuxSignals

	// voted is set once an action batch had a vote in it, and stopped once
	// mainLoop has ended.
	voted   bool
	stopped bool
	router  rootRouter
	player  player
}

// restoreNode writes p, the proposalStores and the actions to a crash
// database, starts mainLoop on it, and returns the node and the actions
// mainLoop issues first.
func restoreNode(t *testing.T, p player, stores map[round]proposalStore, actions []action) (*restoredNode, []action) {
	log := makeServiceLogger(logging.Base())
	clock := timers.MakeMonotonicClock[TimeoutType](time.Date(2000, 0, 0, 0, 0, 0, 0, time.UTC))

	rr := makeRootRouter(p)
	rr.Children = make(map[round]*roundRouter)
	for r, store := range stores {
		rr.Children[r] = &roundRouter{ProposalStore: store}
	}
	raw := encode(clock, rr, p, actions, false)

	accessor, err := db.MakeAccessor(strings.ReplaceAll(t.Name(), "/", "_")+"_crash.db", false, true)
	require.NoError(t, err)
	t.Cleanup(accessor.Close)
	require.NoError(t, accessor.Atomic(func(ctx context.Context, tx *sql.Tx) error {
		return agreeInstallDatabase(tx)
	}))
	require.NoError(t, persist(log, accessor, p.Round, p.Period, p.Step, raw))

	n := &restoredNode{
		t: t,
		s: &Service{
			parameters: parameters{Ledger: restoredLedger{next: p.Round}, Clock: clock, Accessor: accessor},
			log:        log,
			tracer:     &tracer{log: log},
		},
		input:  make(chan externalEvent),
		output: make(chan []action),
		ready:  make(chan externalDemuxSignals),
	}
	n.s.wg.Add(1)
	go n.s.mainLoop(n.input, n.output, n.ready)
	t.Cleanup(n.stop)

	first := <-n.output
	signals := <-n.ready
	require.Equal(t, p.Round, signals.CurrentRound, "mainLoop did not carry on from the restored state")
	// An attest among the first actions persists the state they came with,
	// which must include the validation requests the restore added.
	require.Equal(t, first, n.s.persistActions)
	require.Equal(t, p.Round, n.s.persistStatus.Round)
	require.Equal(t, p.Period, n.s.persistStatus.Period)
	require.Equal(t, p.Step, n.s.persistStatus.Step)
	return n, first
}

// stop ends mainLoop.
func (n *restoredNode) stop() {
	if n.stopped {
		return
	}
	n.stopped = true
	close(n.input)
	for range n.output {
	}
	n.s.wg.Wait()
	n.router, n.player = n.s.persistRouter, n.s.persistStatus
}

// handle has the node handle e and returns the actions it issues.
func (n *restoredNode) handle(e event) []action {
	if ee, ok := e.(externalEvent); ok && !n.stopped {
		n.input <- ee
		actions := <-n.output
		<-n.ready
		n.voted = n.voted || persistent(actions)
		return actions
	}
	n.state()
	var actions []action
	n.player, actions = n.router.submitTop(n.s.tracer, n.player, e)
	return actions
}

// state stops mainLoop and returns the node's routers by round, as the node
// has them.
func (n *restoredNode) state() map[round]*roundRouter {
	require.True(n.t, n.voted, "the node's router can be read only after the node has voted")
	n.stop()
	return n.router.Children
}

// payloadRequest is one validation request: the round, the request key
// (the period, or the pinned request) and the proposal-value of the payload.
type payloadRequest struct {
	round  round
	period period
	pinned bool
	value  proposalValue
}

func payloadRequests(actions []action) []payloadRequest {
	requests := []payloadRequest{}
	for _, a := range actions {
		if ca, ok := a.(cryptoAction); ok && ca.T == verifyPayload {
			requests = append(requests, payloadRequest{round: ca.Round, period: ca.Period, pinned: ca.Pinned, value: ca.M.UnauthenticatedProposal.value()})
		}
	}
	return requests
}

// restoredBlock returns a payload for round r, which differs from the other
// payloads of the round by n, and its proposal-value.
func restoredBlock(r round, n int64) (unauthenticatedProposal, proposalValue) {
	up := unauthenticatedProposal{Block: bookkeeping.Block{BlockHeader: bookkeeping.BlockHeader{Round: r, TimeStamp: n}}}
	return up, up.value()
}

// TestRestoredPayloadsAreRequestedOrHeld restarts a node whose state on disk
// has proposal payloads in it, and checks which validations the node asks
// for when it starts and afterwards.
//
// A payload that is filled and not assembled on disk had a validation
// running, or was held for a period that had not started, when the node
// stopped. Neither is on disk. The restarted node must ask again for the
// validation of a payload that a started period wants or that is pinned, and
// must hold one that only a later period wants until that period starts. In
// every case it still refuses another copy of the payload.
func TestRestoredPayloadsAreRequestedOrHeld(t *testing.T) {
	partitiontest.PartitionTest(t)

	const r = round(100)
	version := protocol.ConsensusCurrentVersion
	view := ConsensusVersionView{Version: version}

	payloadA, valueA := restoredBlock(r, 1)
	payloadB, valueB := restoredBlock(r, 2)
	payloadC, valueC := restoredBlock(r, 3)
	otherRound, otherRoundValue := restoredBlock(r-1, 4)
	nextRound, nextRoundValue := restoredBlock(r+1, 5)

	unvalidated := func(up unauthenticatedProposal) blockAssembler {
		return blockAssembler{Pipeline: up, Filled: true}
	}
	validated := func(up unauthenticatedProposal) blockAssembler {
		return blockAssembler{Pipeline: up, Filled: true, Payload: proposal{unauthenticatedProposal: up}, Assembled: true}
	}

	// What a test does after the restart, in order.
	type step struct {
		// One of the following is set.
		//
		// copyOf delivers another copy of a payload. The node must refuse
		// it with the error refused, and request nothing.
		copyOf  *unauthenticatedProposal
		refused string
		// timeout fires the node's step timeout, on which it next-votes.
		timeout bool
		// nextThreshold has the node see a next-vote quorum for bottom in
		// its period, which starts the next period.
		nextThreshold bool
		// newRound has the node's ledger reach the next round.
		newRound bool

		// requests are the validation requests the node must then issue.
		requests []payloadRequest
		// held are the proposal-values of round r whose payloads the node
		// must then be holding. It is checked if checkHeld is set.
		checkHeld bool
		held      []proposalValue
	}

	for _, tc := range []struct {
		name string
		// period is the period the node was in when it stopped. It had
		// cert-voted or let the cert step pass.
		period period
		// store is the node's proposalStore for round r, and nextStore the
		// one for round r+1, if set.
		store     proposalStore
		nextStore *proposalStore
		// actions are the actions on disk with the state.
		actions []action
		// atRestore are the validation requests the node must issue when
		// it starts.
		atRestore []payloadRequest
		// ignoredAtRestore is the number of restored payloads the node
		// must refuse when it starts, with an ignore action each.
		ignoredAtRestore int
		steps            []step
	}{
		{
			name:   "validation was running, payload wanted by the current period",
			period: 1,
			store: proposalStore{
				Relevant:   map[period]proposalValue{1: valueA},
				Assemblers: map[proposalValue]blockAssembler{valueA: unvalidated(payloadA)},
			},
			atRestore: []payloadRequest{{round: r, period: 1, value: valueA}},
			steps: []step{
				{copyOf: &payloadA, refused: "already filled"},
				{timeout: true, checkHeld: true},
				// The payload is not requested a second time.
				{nextThreshold: true, checkHeld: true},
				{copyOf: &payloadA, refused: "already filled"},
			},
		},
		{
			name:   "validation was running, payload pinned",
			period: 1,
			store: proposalStore{
				Relevant:   map[period]proposalValue{0: valueA},
				Pinned:     valueA,
				Assemblers: map[proposalValue]blockAssembler{valueA: unvalidated(payloadA)},
			},
			atRestore: []payloadRequest{{round: r, period: 0, pinned: true, value: valueA}},
			steps: []step{
				{copyOf: &payloadA, refused: "already filled"},
				{timeout: true, checkHeld: true},
			},
		},
		{
			name:   "payload held for the next period, which then starts",
			period: 0,
			store: proposalStore{
				Relevant:   map[period]proposalValue{1: valueA},
				Assemblers: map[proposalValue]blockAssembler{valueA: unvalidated(payloadA)},
			},
			// Not validated before its period starts.
			atRestore: []payloadRequest{},
			steps: []step{
				{copyOf: &payloadA, refused: "already filled"},
				{timeout: true, checkHeld: true, held: []proposalValue{valueA}},
				{nextThreshold: true, requests: []payloadRequest{{round: r, period: 1, value: valueA}}, checkHeld: true},
				{copyOf: &payloadA, refused: "already filled"},
			},
		},
		{
			name:   "payload held for the next period, which never starts",
			period: 0,
			store: proposalStore{
				Relevant:   map[period]proposalValue{1: valueA},
				Assemblers: map[proposalValue]blockAssembler{valueA: unvalidated(payloadA)},
			},
			atRestore: []payloadRequest{},
			steps: []step{
				{timeout: true, checkHeld: true, held: []proposalValue{valueA}},
				{copyOf: &payloadA, refused: "already filled"},
				{newRound: true},
			},
		},
		{
			name:   "payload already validated",
			period: 1,
			store: proposalStore{
				Relevant:   map[period]proposalValue{1: valueA},
				Assemblers: map[proposalValue]blockAssembler{valueA: validated(payloadA)},
			},
			atRestore: []payloadRequest{},
			steps: []step{
				{copyOf: &payloadA, refused: "already assembled"},
				{timeout: true, checkHeld: true},
			},
		},
		{
			name:   "pinned, current-period and next-period payloads together",
			period: 1,
			store: proposalStore{
				Relevant: map[period]proposalValue{0: valueA, 1: valueB, 2: valueC},
				Pinned:   valueA,
				Assemblers: map[proposalValue]blockAssembler{
					valueA: unvalidated(payloadA),
					valueB: unvalidated(payloadB),
					valueC: unvalidated(payloadC),
				},
			},
			atRestore: []payloadRequest{
				{round: r, period: 0, pinned: true, value: valueA},
				{round: r, period: 1, value: valueB},
			},
			steps: []step{
				{timeout: true, checkHeld: true, held: []proposalValue{valueC}},
				{nextThreshold: true, requests: []payloadRequest{{round: r, period: 2, value: valueC}}, checkHeld: true},
			},
		},
		{
			// State written by a version that could take a payload of
			// another round into this round's proposalStore.
			name:   "payload of another round",
			period: 1,
			store: proposalStore{
				Relevant:   map[period]proposalValue{1: otherRoundValue},
				Assemblers: map[proposalValue]blockAssembler{otherRoundValue: unvalidated(otherRound)},
			},
			// The proposalManager refuses it as a payload of another round,
			// so its validation is not requested.
			atRestore:        []payloadRequest{},
			ignoredAtRestore: 1,
			steps: []step{
				{copyOf: &otherRound, refused: "no accepting blockAssembler found"},
				{timeout: true, checkHeld: true},
			},
		},
		{
			name:   "payload of the next round",
			period: 0,
			store:  proposalStore{},
			nextStore: &proposalStore{
				Relevant:   map[period]proposalValue{0: nextRoundValue},
				Assemblers: map[proposalValue]blockAssembler{nextRoundValue: unvalidated(nextRound)},
			},
			// Requested when its round starts, as without a restart.
			atRestore: []payloadRequest{},
			steps: []step{
				{newRound: true, requests: []payloadRequest{{round: r + 1, period: 0, value: nextRoundValue}}},
			},
		},
		{
			name:   "validation request on disk with the actions",
			period: 1,
			store: proposalStore{
				Relevant:   map[period]proposalValue{1: valueA},
				Assemblers: map[proposalValue]blockAssembler{valueA: unvalidated(payloadA)},
			},
			actions: []action{
				verifyPayloadAction(messageEvent{T: payloadPresent, Input: message{UnauthenticatedProposal: payloadA}}, r, 1, false),
			},
			// The request on disk is issued, and not a second one.
			atRestore: []payloadRequest{{round: r, period: 1, value: valueA}},
			steps: []step{
				{copyOf: &payloadA, refused: "already filled"},
				{timeout: true, checkHeld: true},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := player{Round: r, Period: tc.period, Step: cert}
			stores := map[round]proposalStore{r: tc.store}
			if tc.nextStore != nil {
				stores[r+1] = *tc.nextStore
			}
			n, first := restoreNode(t, p, stores, tc.actions)
			require.Equal(t, tc.atRestore, payloadRequests(first), "at restore")
			// Nothing but the requests, and an ignore action for each
			// refused payload, is added to the actions on disk.
			require.Len(t, first, max(len(tc.actions), len(tc.atRestore))+tc.ignoredAtRestore, "at restore")

			for i, s := range tc.steps {
				var actions []action
				switch {
				case s.copyOf != nil:
					actions = n.handle(messageEvent{T: payloadPresent, Input: message{UnauthenticatedProposal: *s.copyOf}})
					require.Len(t, actions, 1, "step %d", i)
					ignored, ok := actions[0].(networkAction)
					require.True(t, ok, "step %d", i)
					require.Equal(t, ignore, ignored.T, "step %d", i)
					require.ErrorContains(t, ignored.Err, s.refused, "step %d", i)
				case s.timeout:
					actions = n.handle(timeoutEvent{T: timeout, Round: r, Proto: view})
					require.True(t, persistent(actions), "step %d: the node did not vote", i)
				case s.nextThreshold:
					actions = n.handle(thresholdEvent{T: nextThreshold, Round: r, Period: tc.period, Step: next, Proposal: bottom, Proto: version})
				case s.newRound:
					actions = n.handle(roundInterruptionEvent{Round: r + 1, Proto: view})
				}
				want := s.requests
				if want == nil {
					want = []payloadRequest{}
				}
				require.Equal(t, want, payloadRequests(actions), "step %d", i)

				if s.checkHeld {
					held := []proposalValue{}
					for pv, ea := range n.state()[r].ProposalStore.Assemblers {
						if ea.held {
							held = append(held, pv)
						}
					}
					want := s.held
					if want == nil {
						want = []proposalValue{}
					}
					// Not fatal, so that a missing request at a later step
					// is reported as well.
					assert.Equal(t, want, held, "step %d", i)
				}
			}
		})
	}
}
