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
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/execpool"
)

// fixedParallelismPool reports a fixed parallelism, independent of the number
// of workers in the wrapped pool. The parallelism sizes votes.in, votes.out and
// the AsyncVoteVerifier's result channel.
type fixedParallelismPool struct {
	execpool.ExecutionPool
	parallelism int
}

func (p fixedParallelismPool) GetParallelism() int {
	return p.parallelism
}

// observedBacklog counts EnqueueBacklog calls, including calls still waiting
// for room, and passes each vote verification request to onEnqueue, if set.
type observedBacklog struct {
	execpool.BacklogPool
	attempts  atomic.Int64
	onEnqueue func(asyncVerifyVoteRequest)
}

func (b *observedBacklog) EnqueueBacklog(ctx context.Context, t execpool.ExecFunc, arg any, out chan any) error {
	b.attempts.Add(1)
	if req, ok := arg.(asyncVerifyVoteRequest); ok && b.onEnqueue != nil {
		b.onEnqueue(req)
	}
	return b.BacklogPool.EnqueueBacklog(ctx, t, arg, out)
}

// discardUntil receives and discards values from ch until done is closed. Test
// cleanups use it to release an AsyncVoteVerifier worker blocked delivering to
// ch after a failure, so that the verifiers can still shut down.
func discardUntil[T any](ch <-chan T, done <-chan struct{}) {
	go func() {
		for {
			select {
			case <-ch:
			case <-done:
				return
			}
		}
	}()
}

// closedWithin reports whether ch is closed within d.
func closedWithin(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

// Service.Shutdown must return when more individual-vote results are in flight
// than votes.out can hold, since demuxLoop stops reading votes.out before it
// shuts down the crypto verifier and the AsyncVoteVerifier.
func TestServiceShutdownWithUndeliveredVoteResults(t *testing.T) {
	partitiontest.PartitionTest(t)

	baseNetwork, _, cleanupFn, services, _, ledgers, _ := setupAgreement(t, 1, disabled, makeTestLedger)

	// A parallelism of 1 with a backlog of 2, sized as in node.go. votes.out
	// holds 3 results.
	const parallelism = 1
	pool := &steppedExecPool{ExecutionPool: execpool.MakePool(t), step: make(chan struct{}), open: make(chan struct{})}
	backlog := &observedBacklog{BacklogPool: execpool.MakeBacklog(fixedParallelismPool{pool, parallelism}, 2*parallelism, execpool.HighPriority, t)}
	openPool := sync.OnceFunc(func() { close(pool.open) })

	s := services[0]
	s.BacklogPool = backlog
	s.KeyManager = makeRecordingKeyManager(nil) // no pseudonode votes in the backlog
	s.monitor = nil
	s.Start()
	c := s.demux.crypto.(*poolCryptoVerifier)

	shutdownDone := make(chan struct{})
	shutdown := sync.OnceFunc(func() {
		go func() {
			s.Shutdown()
			close(shutdownDone)
		}()
	})
	t.Cleanup(func() {
		openPool()
		shutdown()
		discardUntil(c.VerifiedVotes(), shutdownDone)
		if closedWithin(shutdownDone, 10*time.Second) {
			backlog.Shutdown()
			pool.Shutdown()
		}
		cleanupFn()
	})

	// Send more votes than the verifier can hold while the pool runs nothing.
	// Once voteFillWorker has called EnqueueBacklog for a fourth vote (one in
	// the backlog worker, two in the backlog, one waiting for room), at least
	// four results must be delivered, one more than votes.out holds.
	rnd := ledgers[0].NextRound()
	for range 10 {
		uv := keylessVote(rnd).UnauthenticatedVote
		baseNetwork.voteMessages[0] <- Message{Data: protocol.Encode(&uv)}
	}
	// demux.next checks ChannelFull(AgreementVoteTag) once before it waits. If
	// voteFillWorker had not yet taken the previous vote from votes.in, the
	// demux waits without reading votes, and with the pool held and the testing
	// clock stopped nothing else wakes it. A bundle for another round wakes it
	// and is then filtered by bundleFresh.
	otherRound := protocol.Encode(&unauthenticatedBundle{Round: rnd + 10, Step: down})
	if !assert.Eventually(t, func() bool {
		select {
		case baseNetwork.bundleMessages[0] <- Message{Data: otherRound}:
		default:
		}
		return backlog.attempts.Load() >= 4 && len(c.votes.in) == cap(c.votes.in)
	}, 30*time.Second, time.Millisecond) {
		length, capacity := backlog.BufferSize()
		require.FailNowf(t, "votes did not fill the verifier",
			"EnqueueBacklog calls %d, votes.in %d/%d, backlog %d/%d, votes not yet read from the network %d",
			backlog.attempts.Load(), len(c.votes.in), cap(c.votes.in), length, capacity, len(baseNetwork.voteMessages[0]))
	}
	require.Zero(t, len(c.votes.out))

	shutdown()
	// Release the held votes only once demuxLoop has stopped reading votes.out
	// and entered poolCryptoVerifier.Quit.
	require.Eventually(t, func() bool {
		select {
		case <-c.quit:
			return true
		default:
			return false
		}
	}, 10*time.Second, time.Millisecond, "poolCryptoVerifier.Quit was not called")
	openPool()

	select {
	case <-shutdownDone:
	case <-time.After(20 * time.Second):
		require.FailNow(t, "Service.Shutdown did not return")
	}
}

// Once nothing reads votes.out, poolCryptoVerifier.Quit, the pseudonode's Quit
// and AsyncVoteVerifier.Quit, called in the order Service.demuxLoop calls them,
// must return. The AsyncVoteVerifier worker is blocked delivering to a full
// votes.out, with a bundle mid-enqueue and a pseudonode vote queued behind it.
func TestVerifiersQuitWithUndeliveredVoteResults(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	accounts, balances := createTestAccountsAndBalances(t, 1, (&[32]byte{})[:])
	ledger := makeTestLedger(balances)
	rnd := ledger.NextRound()
	participant := accounts[0].Address()

	// Requests from the pseudonode are the participant's votes, and requests
	// for bundle votes carry no message.
	var bundleVotes atomic.Int64
	pseudonodeEnqueued := make(chan struct{})
	notifyPseudonode := sync.OnceFunc(func() { close(pseudonodeEnqueued) })
	pool := execpool.MakePool(t)
	backlog := &observedBacklog{
		BacklogPool: execpool.MakeBacklog(fixedParallelismPool{pool, 1}, 2, execpool.HighPriority, t),
		onEnqueue: func(req asyncVerifyVoteRequest) {
			switch {
			case req.uv != nil && req.uv.R.Sender == participant:
				notifyPseudonode()
			case req.message.Tag == "":
				bundleVotes.Add(1)
			}
		},
	}
	avv := MakeAsyncVoteVerifier(backlog)
	c := makeCryptoVerifier(ledger, testBlockValidator{}, avv, logging.TestingLog(t)).(*poolCryptoVerifier)
	pn := makePseudonode(pseudonodeParams{
		factory:      testBlockFactory{},
		validator:    testBlockValidator{},
		keys:         makeRecordingKeyManager(accounts),
		ledger:       ledger,
		voteVerifier: avv,
		log:          serviceLogger{Logger: logging.TestingLog(t)},
	})

	submitCtx, stopSubmitting := context.WithCancel(context.Background())
	submitted := make(chan struct{})
	stopped := make(chan struct{})
	quitAll := sync.OnceFunc(func() {
		go func() {
			c.Quit()
			pn.Quit()
			avv.Quit()
			close(stopped)
		}()
	})
	t.Cleanup(func() {
		stopSubmitting()
		<-submitted
		quitAll()
		discardUntil(c.VerifiedVotes(), stopped)
		if closedWithin(stopped, 10*time.Second) {
			backlog.Shutdown()
			pool.Shutdown()
		}
	})

	// Keep votes.in full, without reading votes.out, until the worker is
	// blocked on votes.out: execpoolOut then stays full.
	go func() {
		defer close(submitted)
		for i := uint64(0); submitCtx.Err() == nil; i++ {
			c.VerifyVote(submitCtx, cryptoVoteRequest{message: keylessVote(rnd), Round: rnd, TaskIndex: i})
		}
	}()
	require.Eventually(t, func() bool {
		return len(c.votes.out) == cap(c.votes.out) && len(avv.execpoolOut) == cap(avv.execpoolOut)
	}, 10*time.Second, time.Millisecond, "the AsyncVoteVerifier worker did not block on votes.out")
	stopSubmitting()
	<-submitted

	// With the worker blocked, at most one vote per pool worker, two in the
	// backlog and one in the backlog worker can be taken from a bundle, so a
	// bundle of more than runtime.NumCPU()+3 votes stays mid-enqueue.
	bundleSize := 4*runtime.NumCPU() + 100
	c.VerifyBundle(context.Background(), cryptoBundleRequest{
		message: message{Tag: protocol.VoteBundleTag, UnauthenticatedBundle: keylessBundle(rnd, bundleSize)},
		Round:   rnd,
	})
	require.Eventually(t, func() bool {
		return bundleVotes.Load() > 0
	}, 10*time.Second, time.Millisecond, "the bundle did not reach EnqueueBacklog")

	// A pseudonode vote also waits behind the blocked worker.
	persisted := make(chan error)
	close(persisted)
	_, err := pn.MakeVotes(context.Background(), rnd, 0, next, bottom, persisted)
	require.NoError(t, err)
	select {
	case <-pseudonodeEnqueued:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the pseudonode did not enqueue a vote")
	}
	require.Less(t, bundleVotes.Load(), int64(bundleSize), "the bundle finished enqueuing")

	quitAll()
	select {
	case <-stopped:
	case <-time.After(20 * time.Second):
		require.FailNow(t, "the verifiers did not quit")
	}
}

// A response whose abandon channel is closed must not keep the
// AsyncVoteVerifier worker from delivering other responses, or keep Quit
// waiting.
func TestAsyncVoteVerifierAbandon(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	ledger, _, _, _ := readOnlyFixture100()
	rnd := ledger.NextRound()
	avv := MakeAsyncVoteVerifier(nil)
	unread := make(chan asyncVerifyVoteResponse) // the test does not read it
	quitDone := make(chan struct{})
	quit := sync.OnceFunc(func() {
		go func() {
			avv.Quit()
			close(quitDone)
		}()
	})
	t.Cleanup(func() {
		quit()
		discardUntil(unread, quitDone)
		closedWithin(quitDone, 10*time.Second)
	})

	abandon := make(chan struct{})
	require.NoError(t, avv.verifyVoteAbandonable(context.Background(), ledger, keylessVote(rnd).UnauthenticatedVote, 0, message{}, unread, abandon))
	read := make(chan asyncVerifyVoteResponse, 1)
	require.NoError(t, avv.verifyVote(context.Background(), ledger, keylessVote(rnd).UnauthenticatedVote, 1, message{}, read))
	close(abandon)

	select {
	case res := <-read:
		require.Equal(t, uint64(1), res.index)
		require.Error(t, res.err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "response not delivered")
	}
	quit()
	if !closedWithin(quitDone, 10*time.Second) {
		require.FailNow(t, "AsyncVoteVerifier.Quit did not return")
	}
}

// contextValidator blocks in Validate until its context is cancelled or
// release is closed.
type contextValidator struct {
	entered chan struct{}
	release chan struct{}
}

func (v contextValidator) Validate(ctx context.Context, b bookkeeping.Block) (ValidatedBlock, error) {
	close(v.entered)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-v.release:
		return testValidatedBlock{Inside: b}, nil
	}
}

// poolCryptoVerifier.Quit must cancel the validation of a pending payload
// instead of waiting for it to finish.
func TestCryptoVerifierQuitCancelsPayloadValidation(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	ledger, addresses, selections, _ := readOnlyFixture100()
	rnd := ledger.NextRound()
	block, err := testBlockFactory{}.AssembleBlock(rnd, nil)
	require.NoError(t, err)
	p, _, err := proposalForBlock(addresses[0], selections[0], block, 0, ledger)
	require.NoError(t, err)

	validator := contextValidator{entered: make(chan struct{}), release: make(chan struct{})}
	avv := MakeAsyncVoteVerifier(nil)
	c := makeCryptoVerifier(ledger, validator, avv, logging.TestingLog(t)).(*poolCryptoVerifier)
	quitDone := make(chan struct{})
	quit := sync.OnceFunc(func() {
		go func() {
			c.Quit()
			avv.Quit()
			close(quitDone)
		}()
	})
	t.Cleanup(func() {
		close(validator.release)
		quit()
		closedWithin(quitDone, 10*time.Second)
	})

	c.VerifyProposal(context.Background(), cryptoProposalRequest{
		message: message{Tag: protocol.ProposalPayloadTag, UnauthenticatedProposal: p.u()},
		Round:   rnd,
	})
	select {
	case <-validator.entered:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "validation did not start")
	}

	quit()
	if !closedWithin(quitDone, 10*time.Second) {
		require.FailNow(t, "Quit waited for the payload validation")
	}
}

// poolCryptoVerifier.Quit must stop bundleFillWorker from enqueuing the rest
// of a bundle.
func TestCryptoVerifierQuitStopsBundleEnqueue(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	ledger, _, _, _ := readOnlyFixture100()
	rnd := ledger.NextRound()
	var bundleVotes atomic.Int64
	pool := &steppedExecPool{ExecutionPool: execpool.MakePool(t), step: make(chan struct{}), open: make(chan struct{})}
	backlog := &observedBacklog{
		BacklogPool: execpool.MakeBacklog(pool, 4, execpool.HighPriority, t),
		onEnqueue:   func(asyncVerifyVoteRequest) { bundleVotes.Add(1) },
	}
	avv := MakeAsyncVoteVerifier(backlog)
	c := makeCryptoVerifier(ledger, testBlockValidator{}, avv, logging.TestingLog(t)).(*poolCryptoVerifier)
	openPool := sync.OnceFunc(func() { close(pool.open) })
	quitDone := make(chan struct{})
	quit := sync.OnceFunc(func() {
		go func() {
			c.Quit()
			close(quitDone)
		}()
	})
	t.Cleanup(func() {
		openPool()
		quit()
		if closedWithin(quitDone, 10*time.Second) {
			avv.Quit()
			backlog.Shutdown()
			pool.Shutdown()
		}
	})

	// Hold the bundle mid-enqueue: the backlog is full and the pool runs
	// nothing.
	const bundleSize = 100
	c.VerifyBundle(context.Background(), cryptoBundleRequest{
		message: message{Tag: protocol.VoteBundleTag, UnauthenticatedBundle: keylessBundle(rnd, bundleSize)},
		Round:   rnd,
	})
	require.Eventually(t, func() bool {
		length, capacity := backlog.BufferSize()
		return length == capacity
	}, 10*time.Second, time.Millisecond, "bundle votes should fill the backlog")

	quit()
	require.Eventually(t, func() bool {
		select {
		case <-c.quit:
			return true
		default:
			return false
		}
	}, 10*time.Second, time.Millisecond, "Quit did not start")
	openPool()
	if !closedWithin(quitDone, 10*time.Second) {
		require.FailNow(t, "Quit did not return")
	}
	// When Quit began, at most 1+4+1 votes had been passed to EnqueueBacklog:
	// one in the backlog worker, four in the backlog and one waiting for room.
	require.LessOrEqual(t, bundleVotes.Load(), int64(6), "the bundle kept enqueuing votes after Quit")
}
