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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/timers"
)

const fastTimeoutChTime = 2

type demuxTester struct {
	*testing.T
	currentUsecase *demuxTestUsecase
	testIdx        int
}

type testChanState struct {
	eventCount uint
	closed     bool
}
type demuxTestUsecase struct {
	// input state
	queue               []testChanState
	rawVotes            testChanState
	rawProposals        testChanState
	rawBundles          testChanState
	compoundProposals   bool
	quit                bool
	voteChannelFull     bool
	proposalChannelFull bool
	bundleChannelFull   bool
	ledgerRoundReached  bool // <-s.Ledger.Wait(nextRound):
	deadlineReached     bool
	verifiedVote        testChanState
	verifiedProposal    testChanState
	verifiedBundle      testChanState
	// expected output
	e  event
	ok bool
}

var demuxTestUsecases = []demuxTestUsecase{
	{
		queue:               []testChanState{{eventCount: 1, closed: false}},
		rawVotes:            testChanState{eventCount: 1, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{Err: makeSerErrStr("QueueEvent-0-0")},
		ok:                  true,
	},
	{
		queue:               []testChanState{{eventCount: 0, closed: true}, {eventCount: 1, closed: true}},
		rawVotes:            testChanState{eventCount: 1, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{Err: makeSerErrStr("QueueEvent-1-0")},
		ok:                  true,
	},
	{
		queue:               []testChanState{{eventCount: 0, closed: false}},
		rawVotes:            testChanState{eventCount: 1, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                true,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   emptyEvent{},
		ok:                  false,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 1, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{T: payloadPresent},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 1, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{T: bundlePresent},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 1, closed: false},
		rawProposals:        testChanState{eventCount: 1, closed: false},
		rawBundles:          testChanState{eventCount: 1, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     true,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{T: bundlePresent},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 1, closed: false},
		rawProposals:        testChanState{eventCount: 1, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: true,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{T: votePresent},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 1, closed: false},
		rawBundles:          testChanState{eventCount: 1, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: true,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{T: bundlePresent},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 1, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   true,
		ledgerRoundReached:  true,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   roundInterruptionEvent{},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 1, closed: false},
		rawProposals:        testChanState{eventCount: 1, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                true,
		voteChannelFull:     true,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   emptyEvent{},
		ok:                  false,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 1, closed: false},
		rawProposals:        testChanState{eventCount: 1, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     true,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  true,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   roundInterruptionEvent{},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 1, closed: false},
		rawProposals:        testChanState{eventCount: 1, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     true,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     true,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   timeoutEvent{T: timeout},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 1, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{T: voteVerified, Err: makeSerErrStr("Verified-AV-{test_index}-0")},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 1, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{T: payloadVerified, Err: makeSerErrStr("Verified-PP-{test_index}-0")},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 1, closed: false},
		e:                   messageEvent{T: bundleVerified, Err: makeSerErrStr("Verified-VB-{test_index}-0")},
		ok:                  true,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: true},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   emptyEvent{},
		ok:                  false,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: true},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   emptyEvent{},
		ok:                  false,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 0, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: true},
		compoundProposals:   false,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   emptyEvent{},
		ok:                  false,
	},
	{
		queue:               []testChanState{},
		rawVotes:            testChanState{eventCount: 0, closed: false},
		rawProposals:        testChanState{eventCount: 1, closed: false},
		rawBundles:          testChanState{eventCount: 0, closed: false},
		compoundProposals:   true,
		quit:                false,
		voteChannelFull:     false,
		proposalChannelFull: false,
		bundleChannelFull:   false,
		ledgerRoundReached:  false,
		deadlineReached:     false,
		verifiedVote:        testChanState{eventCount: 0, closed: false},
		verifiedProposal:    testChanState{eventCount: 0, closed: false},
		verifiedBundle:      testChanState{eventCount: 0, closed: false},
		e:                   messageEvent{T: votePresent},
		ok:                  true,
	},
}

func TestDemuxNext(t *testing.T) {
	partitiontest.PartitionTest(t)

	dt := &demuxTester{T: t}
	dt.Test()
}

// implement timers.Clock
func (t *demuxTester) Zero() timers.Clock[TimeoutType] {
	// we don't care about this function in this test.
	return t
}

// implement timers.Clock
func (t *demuxTester) TimeoutAt(delta time.Duration, timeoutType TimeoutType) <-chan time.Time {
	if timeoutType == TimeoutFastRecovery {
		return nil
	}

	c := make(chan time.Time, 2)
	if t.currentUsecase.deadlineReached {
		// return a closed channel.
		c <- time.Now()
		close(c)
		return c
	}
	return c
}

// implement timers.Clock
func (t *demuxTester) Encode() []byte {
	// we don't care about this function in this test.
	return []byte{}
}

// implement timers.Clock
func (t *demuxTester) Decode([]byte) (timers.Clock[TimeoutType], error) {
	// we don't care about this function in this test.
	return t, nil
}

// implement timers.Clock
func (t *demuxTester) Since() time.Duration {
	return 0
}

// implement Ledger
func (t *demuxTester) NextRound() basics.Round {
	return 1234
}

// implement Ledger
func (t *demuxTester) Wait(basics.Round) chan struct{} {
	c := make(chan struct{})
	if t.currentUsecase.ledgerRoundReached {
		// return a closed channel.
		close(c)
		return c
	}
	return c
}

// implement Ledger
func (t *demuxTester) Seed(basics.Round) (committee.Seed, error) {
	// we don't care about this function in this test.
	return committee.Seed{}, nil
}

// implement Ledger
func (t *demuxTester) LookupDigest(basics.Round) (crypto.Digest, error) {
	// we don't care about this function in this test.
	return crypto.Digest{}, nil
}

// implement Ledger
func (t *demuxTester) LookupAgreement(basics.Round, basics.Address) (basics.OnlineAccountData, error) {
	// we don't care about this function in this test.
	return basics.OnlineAccountData{}, nil
}

// implement Ledger
func (t *demuxTester) Circulation(basics.Round, basics.Round) (basics.MicroAlgos, error) {
	// we don't care about this function in this test.
	return basics.MicroAlgos{}, nil
}

// implement Ledger
func (t *demuxTester) ConsensusParams(basics.Round) (config.ConsensusParams, error) {
	// we don't care about this function in this test.
	return config.Consensus[protocol.ConsensusCurrentVersion], nil
}

// implement Ledger
func (t *demuxTester) ConsensusVersion(basics.Round) (protocol.ConsensusVersion, error) {
	// we don't care about this function in this test.
	return protocol.ConsensusCurrentVersion, nil
}

// implement Ledger
func (t *demuxTester) EnsureBlock(bookkeeping.Block, Certificate) {
	// we don't care about this function in this test.
}

// implement Ledger
func (t *demuxTester) EnsureValidatedBlock(ValidatedBlock, Certificate) {
	// we don't care about this function in this test.
}

// implement Ledger
func (t *demuxTester) EnsureDigest(Certificate, *AsyncVoteVerifier) {
	// we don't care about this function in this test.
}

// implement cryptoVerifier
func (t *demuxTester) VerifyProposal(ctx context.Context, request cryptoProposalRequest) {
	// we don't care about this function in this test.
}

// implement cryptoVerifier
func (t *demuxTester) VerifyBundle(ctx context.Context, request cryptoBundleRequest) {
	// we don't care about this function in this test.
}

// implement cryptoVerifier
func (t *demuxTester) VerifyVote(ctx context.Context, request cryptoVoteRequest) {
	// we don't care about this function in this test.
}

// implement cryptoVerifier
func (t *demuxTester) Verified(tag protocol.Tag) <-chan cryptoResult {
	var cs testChanState
	switch tag {
	case protocol.ProposalPayloadTag:
		cs = t.currentUsecase.verifiedProposal
	case protocol.VoteBundleTag:
		cs = t.currentUsecase.verifiedBundle
	default:
		return nil
	}

	c := make(chan cryptoResult, cs.eventCount+1)
	for i := uint(0); i < cs.eventCount; i++ {
		c <- cryptoResult{Err: makeSerErrf("Verified-%s-%d-%d", tag, t.testIdx, i)}
	}

	if cs.closed {
		close(c)
	}

	return c
}

// implement cryptoVerifier
func (t *demuxTester) VerifiedVotes() <-chan asyncVerifyVoteResponse {
	var cs testChanState
	cs = t.currentUsecase.verifiedVote

	c := make(chan asyncVerifyVoteResponse, cs.eventCount+1)
	for i := uint(0); i < cs.eventCount; i++ {
		c <- asyncVerifyVoteResponse{err: makeSerErrf("Verified-%s-%d-%d", protocol.AgreementVoteTag, t.testIdx, i)}
	}

	if cs.closed {
		close(c)
	}

	return c
}

// implement cryptoVerifier
func (t *demuxTester) ChannelFull(tag protocol.Tag) bool {
	switch tag {
	case protocol.AgreementVoteTag:
		return t.currentUsecase.voteChannelFull
	case protocol.ProposalPayloadTag:
		return t.currentUsecase.proposalChannelFull
	case protocol.VoteBundleTag:
		return t.currentUsecase.bundleChannelFull
	default:
		return false
	}
}

// implement cryptoVerifier
func (t *demuxTester) Quit() {
	// not used in this test.
}
func (t *demuxTester) Test() {
	for testIdx, usecase := range demuxTestUsecases {
		t.testIdx = testIdx
		t.TestUsecase(usecase)
	}
}

func (t *demuxTester) makeRawChannel(tag protocol.Tag, cs testChanState, compound bool) <-chan message {
	c := make(chan message, cs.eventCount)
	for i := uint(0); i < cs.eventCount; i++ {
		if !compound {
			msg := message{Tag: tag}
			c <- msg
		} else {
			msg := message{Tag: tag}
			msg.CompoundMessage.Vote = unauthenticatedVote{R: rawVote{Step: step(3 + i)}}
			c <- msg
		}

	}

	if cs.closed {
		close(c)
	}
	return c
}

// Uint64 provides a stub for the randomness.
func (t *demuxTester) Uint64() uint64 {
	return uint64(5)
}

func (t *demuxTester) makeQueueEvent(evt testChanState) <-chan externalEvent {
	c := make(chan externalEvent, evt.eventCount)
	for i := uint(0); i < evt.eventCount; i++ {
		c <- messageEvent{Err: makeSerErrf("QueueEvent-%d-%d", t.testIdx, i)}
	}

	if evt.closed {
		close(c)
	}
	return c
}

func (t *demuxTester) TestUsecase(testcase demuxTestUsecase) bool {
	t.currentUsecase = &testcase
	defer func() {
		t.currentUsecase = nil
	}()

	dmx := &demux{}

	dmx.crypto = t
	dmx.ledger = t
	dmx.rawVotes = t.makeRawChannel(protocol.AgreementVoteTag, testcase.rawVotes, false)
	dmx.rawProposals = t.makeRawChannel(protocol.ProposalPayloadTag, testcase.rawProposals, testcase.compoundProposals)
	dmx.rawBundles = t.makeRawChannel(protocol.VoteBundleTag, testcase.rawBundles, false)

	// initiliaze the queue.
	dmx.queue = make([]<-chan externalEvent, len(testcase.queue))
	for i, qEvt := range testcase.queue {
		dmx.queue[i] = t.makeQueueEvent(qEvt)
	}

	s := &Service{}
	s.quit = make(chan struct{})
	s.Clock = t
	s.Ledger = t
	s.RandomSource = t
	s.log = serviceLogger{logging.Base()}
	if testcase.quit {
		close(s.quit)
	}

	e, ok := dmx.next(s, Deadline{Duration: time.Second, Type: TimeoutDeadline}, Deadline{Duration: fastTimeoutChTime, Type: TimeoutFastRecovery}, 300)

	if !assert.Equal(t, testcase.ok, ok) {
		return false
	}

	if !assert.Equalf(t, strings.Replace(testcase.e.String(), "{test_index}", fmt.Sprintf("%d", t.testIdx), 1), e.String(), "Test case %d failed.", t.testIdx+1) {
		return false
	}

	if !assert.Equal(t, testcase.e.t(), e.t()) {
		return false
	}

	return true
}

// tokenizerTestNetwork is the smallest Network that can drive tokenizeMessages.
// It serves one channel for every tag and records disconnect hints.
type tokenizerTestNetwork struct {
	messages chan Message

	mu           deadlock.Mutex
	disconnected []MessageHandle
}

func (n *tokenizerTestNetwork) Messages(protocol.Tag) <-chan Message            { return n.messages }
func (n *tokenizerTestNetwork) Broadcast(protocol.Tag, []byte) error            { return nil }
func (n *tokenizerTestNetwork) Relay(MessageHandle, protocol.Tag, []byte) error { return nil }
func (n *tokenizerTestNetwork) Start()                                          {}

func (n *tokenizerTestNetwork) NextProposal(ctx context.Context) (Message, bool) {
	select {
	case m, ok := <-n.messages:
		return m, ok
	case <-ctx.Done():
		return Message{}, false
	}
}

func (n *tokenizerTestNetwork) Disconnect(h MessageHandle) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.disconnected = append(n.disconnected, h)
}

func (n *tokenizerTestNetwork) disconnectedHandles() []MessageHandle {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]MessageHandle(nil), n.disconnected...)
}

// TestDemuxTokenizerRejectsStepAboveDown feeds the tokenizer encoded messages
// whose step exceeds the largest protocol step. Votes and bundles that fail to
// decode disconnect the peer that sent them; proposals are dropped without a
// disconnect. A well-formed message queued behind each bad one shows that the
// bad message was consumed without being emitted and that the tokenizer keeps
// running afterwards.
func TestDemuxTokenizerRejectsStepAboveDown(t *testing.T) {
	partitiontest.PartitionTest(t)

	badVote := unauthenticatedVote{R: rawVote{Round: 1, Period: 1, Step: down + 1}}
	goodVote := unauthenticatedVote{R: rawVote{Round: 1, Period: 1, Step: down}}
	badBundle := unauthenticatedBundle{Round: 1, Period: 1, Step: down + 1}
	goodBundle := unauthenticatedBundle{Round: 1, Period: 1, Step: down}
	badProposal := transmittedPayload{PriorVote: badVote}
	goodProposal := transmittedPayload{PriorVote: goodVote}

	tests := []struct {
		name       string
		tag        protocol.Tag
		tokenize   streamTokenizer
		bad        []byte
		good       []byte
		disconnect bool
		decoded    func(message) step // the step carried by the emitted message
	}{
		{name: "vote", tag: protocol.AgreementVoteTag, tokenize: decodeVote, bad: protocol.Encode(&badVote), good: protocol.Encode(&goodVote), disconnect: true,
			decoded: func(m message) step { return m.UnauthenticatedVote.R.Step }},
		{name: "bundle", tag: protocol.VoteBundleTag, tokenize: decodeBundle, bad: protocol.Encode(&badBundle), good: protocol.Encode(&goodBundle), disconnect: true,
			decoded: func(m message) step { return m.UnauthenticatedBundle.Step }},
		{name: "proposal", tag: protocol.ProposalPayloadTag, tokenize: decodeProposal, bad: protocol.Encode(&badProposal), good: protocol.Encode(&goodProposal), disconnect: false,
			decoded: func(m message) step { return m.CompoundMessage.Vote.R.Step }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const badPeer, goodPeer = "bad peer", "good peer"
			net := &tokenizerTestNetwork{messages: make(chan Message, 2)}
			net.messages <- Message{MessageHandle: badPeer, Data: tc.bad}
			net.messages <- Message{MessageHandle: goodPeer, Data: tc.good}
			// Closing the input makes the tokenizer close its output once both
			// messages are consumed, so draining it also checks termination.
			close(net.messages)

			d := &demux{ledger: &demuxTester{T: t}, log: logging.TestingLog(t)}
			decoded := d.tokenizeMessages(t.Context(), net, tc.tag, tc.tokenize)

			var emitted []message
			timeout := time.After(10 * time.Second)
		drain:
			for {
				select {
				case msg, ok := <-decoded:
					if !ok {
						break drain
					}
					emitted = append(emitted, msg)
				case <-timeout:
					t.Fatal("tokenizer did not terminate after its input closed")
				}
			}

			require.Len(t, emitted, 1, "exactly the well-formed message must be emitted")
			require.Equal(t, goodPeer, emitted[0].messageHandle)
			require.Equal(t, tc.tag, emitted[0].Tag)
			require.Equal(t, down, tc.decoded(emitted[0]), "emitted message must carry its decoded contents")

			if tc.disconnect {
				require.Equal(t, []MessageHandle{badPeer}, net.disconnectedHandles())
			} else {
				require.Empty(t, net.disconnectedHandles())
			}
		})
	}
}

// gatedProposalNetwork is a tokenizerTestNetwork whose NextProposal, once its
// ctx is done, closes cancelled and then does not return until gate is closed.
type gatedProposalNetwork struct {
	tokenizerTestNetwork
	cancelled chan struct{}
	gate      chan struct{}
}

func (n *gatedProposalNetwork) NextProposal(ctx context.Context) (Message, bool) {
	<-ctx.Done()
	close(n.cancelled)
	<-n.gate
	return Message{}, false
}

// TestDemuxQuitWaitsForTokenizers checks that demux.quit, which Service.Shutdown
// waits for, does not return while a tokenizeMessages goroutine is still
// running after its context is cancelled.
func TestDemuxQuitWaitsForTokenizers(t *testing.T) {
	partitiontest.PartitionTest(t)

	net := &gatedProposalNetwork{cancelled: make(chan struct{}), gate: make(chan struct{})}
	voteVerifier := MakeAsyncVoteVerifier(nil)
	defer voteVerifier.Quit()
	d := makeDemux(demuxParams{net: net, ledger: &demuxTester{T: t}, voteVerifier: voteVerifier, log: logging.TestingLog(t)})

	quitDone := make(chan struct{})
	go func() {
		d.quit()
		close(quitDone)
	}()

	// quit has cancelled the tokenizers, and the proposal tokenizer is now
	// held inside NextProposal until the gate opens.
	select {
	case <-net.cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("quit did not cancel the proposal tokenizer")
	}
	select {
	case <-quitDone:
		t.Fatal("quit returned while the proposal tokenizer was still running")
	case <-time.After(100 * time.Millisecond):
	}

	close(net.gate)
	select {
	case <-quitDone:
	case <-time.After(10 * time.Second):
		t.Fatal("quit did not return after the proposal tokenizer exited")
	}
	// The tokenizer closes rawProposals before it is counted as done, so the
	// channel must already be closed once quit has returned.
	select {
	case _, ok := <-d.rawProposals:
		require.False(t, ok, "rawProposals delivered a message")
	default:
		t.Fatal("rawProposals is still open after quit returned")
	}
}
