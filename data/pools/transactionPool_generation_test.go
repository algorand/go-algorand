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

package pools

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/logging/telemetryspec"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

type poolVotingAccountsFunc func(basics.Round) []basics.Address

func (f poolVotingAccountsFunc) VotingAccountsForRound(r basics.Round) []basics.Address {
	return f(r)
}

type poolGenerationTracer struct {
	logic.NullEvalTracer
	generated int
}

func (tr *poolGenerationTracer) AfterBlock(*bookkeeping.BlockHeader) {
	tr.generated++
}

func makeGenerationTestPool(t testing.TB, version protocol.ConsensusVersion, count int, lastValid basics.Round) (*TransactionPool, []basics.Address) {
	t.Helper()
	secrets, addresses := generateAccounts(2)
	l := mockLedger(t, initAccFixed(addresses, 1<<50), version)
	t.Cleanup(l.Close)
	cfg := config.GetDefaultLocal()
	cfg.TxPoolSize = max(cfg.TxPoolSize, count+1)
	pool := MakeTransactionPool(l, cfg, logging.TestingLog(t), poolVotingAccountsFunc(func(basics.Round) []basics.Address { return nil }))
	for i := 0; i < count; i++ {
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender: addresses[0], Fee: basics.MicroAlgos{Raw: 20000},
				LastValid: lastValid, GenesisHash: l.GenesisHash(),
				Note: []byte(fmt.Sprintf("payment %d", i)),
			},
			PaymentTxnFields: transactions.PaymentTxnFields{Receiver: addresses[1], Amount: basics.MicroAlgos{Raw: 1}},
		}
		require.NoError(t, pool.rememberOne(tx.Sign(secrets[0])))
	}
	return pool, addresses
}

func TestPoolBlockGeneration(t *testing.T) {
	partitiontest.PartitionTest(t)
	// No t.Parallel: the small block limit exercises overflow without thousands of transactions.
	version := protocol.ConsensusVersion(t.Name())
	params := proto
	params.MaxTxnBytesPerBlock = 1500
	config.Consensus[version] = params
	t.Cleanup(func() { delete(config.Consensus, version) })

	for _, tc := range []struct {
		name    string
		count   int
		timeout bool
		reason  string
	}{
		{"empty", 0, false, telemetryspec.AssembleBlockEmpty},
		{"partial", 2, false, telemetryspec.AssembleBlockEmpty},
		{"full", 30, false, telemetryspec.AssembleBlockFull},
		{"timeout", 2, true, telemetryspec.AssembleBlockTimeout},
	} {
		for _, supplier := range []string{"noKeys", "voting", "unspecified"} {
			t.Run(tc.name+"/"+supplier, func(t *testing.T) {
				pool, addresses := makeGenerationTestPool(t, version, tc.count, 1000)
				require.True(t, pool.assemblyResults.skipped, "constructor should not generate a block without keys")
				require.Nil(t, pool.assemblyResults.blk)
				queries := 0
				pool.vac = poolVotingAccountsFunc(func(r basics.Round) []basics.Address {
					queries++
					require.Equal(t, basics.Round(1), r)
					if supplier == "voting" {
						return addresses[:1]
					}
					return nil
				})
				if supplier == "unspecified" {
					pool.vac = nil
				}
				tracer := &poolGenerationTracer{}
				pool.evalTracer = tracer
				if tc.timeout {
					pool.assemblyDeadline = time.Now().Add(-time.Second)
				}
				before := pool.PendingTxIDs()
				fee := pool.FeePerByte()
				pool.mu.Lock()
				pool.recomputeBlockEvaluator(nil, 0, false)
				pool.mu.Unlock()
				require.ElementsMatch(t, before, pool.PendingTxIDs())
				require.Equal(t, fee, pool.FeePerByte())
				require.Equal(t, tc.count, pool.pendingBlockEvaluator.PaySetSize())
				if supplier != "noKeys" {
					// A block that is neither full nor timed out stays open until
					// it is asked for. A deadline of now generates it at once.
					require.Equal(t, tc.reason == telemetryspec.AssembleBlockEmpty, pool.assemblyResults.open)
					_, err := pool.AssembleBlock(1, time.Now())
					require.NoError(t, err)
				}
				if tc.name == "full" {
					require.Positive(t, pool.numPendingWholeBlocks)
				}
				if supplier != "unspecified" {
					// The prologue looks up keys to decide whether to skip. Generation
					// looks them up again, so it also covers keys installed mid-recompute.
					expectedQueries := 1
					if supplier == "voting" {
						expectedQueries = 2
					}
					require.Equal(t, expectedQueries, queries)
				}
				if supplier == "noKeys" {
					require.Zero(t, tracer.generated)
					require.Nil(t, pool.assemblyResults.blk)
					return
				}
				require.Equal(t, 1, tracer.generated)
				require.NoError(t, pool.assemblyResults.err)
				require.NotNil(t, pool.assemblyResults.blk)
				require.Equal(t, tc.reason, pool.assemblyResults.stats.StopReason)
				if supplier == "voting" {
					require.True(t, pool.assemblyResults.blk.ContainsAddress(addresses[0]))
				}
			})
		}
	}
}

func TestPoolParticipationChanges(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	pool, addresses := makeGenerationTestPool(t, protocol.ConsensusCurrentVersion, 3, 2)
	tracer := &poolGenerationTracer{}
	pool.evalTracer = tracer

	// Install keys after this round was skipped. An explicit request returns
	// a usable empty block containing the newly installed proposer's account.
	pool.vac = poolVotingAccountsFunc(func(r basics.Round) []basics.Address {
		if r <= 2 {
			return addresses[:1]
		}
		return nil // keys expire before round 3
	})
	pool.logAssembleStats = true // also exercise telemetry's nonnil-block assumption
	blk, err := pool.AssembleBlock(1, time.Now().Add(time.Second))
	require.NoError(t, err)
	require.NotNil(t, blk)
	require.Empty(t, blk.UnfinishedBlock().Payset)
	require.True(t, blk.ContainsAddress(addresses[0]))
	require.True(t, pool.assemblyDeadline.IsZero())
	require.Zero(t, tracer.generated)

	// Another node commits one transaction in round 1. Local round 2 should
	// resume generation, retaining just the two uncommitted transactions.
	eval := newBlockEvaluator(t, pool.ledger)
	require.NoError(t, eval.TransactionGroup(pool.PendingTxGroups()[0][0].WithAD()))
	committed, err := eval.GenerateBlock(addresses[:1])
	require.NoError(t, err)
	block := committed.FinishBlock(committee.Seed{}, addresses[0], false)
	require.NoError(t, pool.ledger.AddBlock(block, agreement.Certificate{}))
	pool.OnNewBlock(block, committed.UnfinishedDeltas())
	require.Len(t, pool.PendingTxGroups(), 2)
	_, err = pool.AssembleBlock(2, time.Now())
	require.NoError(t, err)
	require.Equal(t, 1, tracer.generated)
	require.False(t, pool.assemblyResults.skipped)
	require.Len(t, pool.assemblyResults.blk.UnfinishedBlock().Payset, 2)

	// An empty round 2 leaves those transactions to expire. Pool maintenance
	// must still remove them even though round 3 has no possible proposers.
	eval = newBlockEvaluator(t, pool.ledger)
	committed, err = eval.GenerateBlock(addresses[:1])
	require.NoError(t, err)
	block = committed.FinishBlock(committee.Seed{}, addresses[0], false)
	require.NoError(t, pool.ledger.AddBlock(block, agreement.Certificate{}))
	pool.OnNewBlock(block, committed.UnfinishedDeltas())
	require.Empty(t, pool.PendingTxGroups())
	require.True(t, pool.assemblyResults.skipped)
	require.Equal(t, 1, tracer.generated)
	pool.Reset()
	require.True(t, pool.assemblyResults.skipped)
	require.Equal(t, 1, tracer.generated)
}

func TestPoolDevModeForcesGeneration(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	pool, _ := makeGenerationTestPool(t, protocol.ConsensusCurrentVersion, 3, 1000)
	tracer := &poolGenerationTracer{}
	pool.evalTracer = tracer
	blk, err := pool.AssembleDevModeBlock()
	require.NoError(t, err)
	require.NotNil(t, blk)
	require.Len(t, blk.UnfinishedBlock().Payset, 3)
	require.Equal(t, 1, tracer.generated)
	require.False(t, pool.assemblyResults.skipped)
	pool.mu.Lock()
	pool.recomputeBlockEvaluator(nil, 0, false)
	pool.mu.Unlock()
	require.True(t, pool.assemblyResults.skipped, "forcing dev-mode assembly must not persist")
	require.Equal(t, 1, tracer.generated)
}

func TestPoolSkippedAssemblyWakesWaiter(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	pool, addresses := makeGenerationTestPool(t, protocol.ConsensusCurrentVersion, 0, 1000)
	committed, err := pool.assembleEmptyBlock(1)
	require.NoError(t, err)
	block := committed.FinishBlock(committee.Seed{}, addresses[0], false)
	require.NoError(t, pool.ledger.AddBlock(block, agreement.Certificate{}))

	// Agreement can ask for round 2 before OnNewBlock has prepared it.
	done := make(chan struct{})
	var assembled bookkeeping.Block
	var assemblyErr error
	go func() {
		defer close(done)
		blk, err := pool.AssembleBlock(2, time.Now().Add(10*time.Second))
		assemblyErr = err
		if blk != nil {
			assembled = blk.UnfinishedBlock()
		}
	}()
	// If an assertion fails, wait for the bounded assembly request before closing the ledger.
	t.Cleanup(func() { <-done })
	require.Eventually(t, func() bool {
		pool.assemblyMu.Lock()
		defer pool.assemblyMu.Unlock()
		return pool.assemblyRound == 2
	}, 5*time.Second, time.Millisecond)

	pool.OnNewBlock(block, committed.UnfinishedDeltas())
	select {
	case <-done:
		require.NoError(t, assemblyErr)
		require.Equal(t, basics.Round(2), assembled.Round())
		require.Empty(t, assembled.Payset)
	case <-time.After(5 * time.Second):
		t.Fatal("skipping generation did not wake the assembly request")
	}
}

func TestPoolAssemblyTimeoutClearsDeadline(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	pool, _ := makeGenerationTestPool(t, protocol.ConsensusCurrentVersion, 3, 1000)
	pool.vac = nil
	pool.assemblyResults = poolAsmResults{roundStartedEvaluating: 1}
	blk, err := pool.AssembleBlock(1, time.Now().Add(-time.Second))
	require.NoError(t, err)
	require.NotNil(t, blk)
	require.Empty(t, blk.UnfinishedBlock().Payset)
	require.True(t, pool.assemblyDeadline.IsZero())
	pool.mu.Lock()
	pool.recomputeBlockEvaluator(nil, 0, false)
	pool.mu.Unlock()
	blk, err = pool.AssembleBlock(1, time.Now().Add(time.Second))
	require.NoError(t, err)
	require.Len(t, blk.UnfinishedBlock().Payset, 3)
}

// makeOpenTestPool returns a pool with count pending payments whose block for
// round 1 is open, and a function that makes more payments.
func makeOpenTestPool(t *testing.T, version protocol.ConsensusVersion, count int) (*TransactionPool, func(note string) []transactions.SignedTxn) {
	secrets, addresses := generateAccounts(2)
	l := mockLedger(t, initAccFixed(addresses, 1<<50), version)
	t.Cleanup(l.Close)
	pool := MakeTransactionPool(l, config.GetDefaultLocal(), logging.TestingLog(t), nil)
	pay := func(note string) []transactions.SignedTxn {
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender: addresses[0], Fee: basics.MicroAlgos{Raw: 20000},
				LastValid: 1000, GenesisHash: l.GenesisHash(), Note: []byte(note),
			},
			PaymentTxnFields: transactions.PaymentTxnFields{Receiver: addresses[1], Amount: basics.MicroAlgos{Raw: 1}},
		}
		return []transactions.SignedTxn{tx.Sign(secrets[0])}
	}
	for i := range count {
		require.NoError(t, pool.Remember(pay(fmt.Sprintf("pending %d", i))))
	}
	pool.mu.Lock()
	pool.recomputeBlockEvaluator(nil, 0, false)
	pool.mu.Unlock()
	require.True(t, pool.assemblyResults.open)
	return pool, pay
}

// waitForAssembleBlock waits until AssembleBlock has asked for the block of round.
func waitForAssembleBlock(t *testing.T, pool *TransactionPool, round basics.Round) {
	require.Eventually(t, func() bool {
		pool.assemblyMu.Lock()
		defer pool.assemblyMu.Unlock()
		return pool.assemblyRound == round && !pool.assemblyDeadline.IsZero()
	}, 5*time.Second, time.Millisecond)
}

type assembleResult struct {
	blk     *ledgercore.UnfinishedBlock
	err     error
	elapsed time.Duration
}

func assembleAsync(pool *TransactionPool, round basics.Round, timeout time.Duration) <-chan assembleResult {
	done := make(chan assembleResult, 1)
	go func() {
		start := time.Now()
		blk, err := pool.AssembleBlock(round, start.Add(timeout))
		done <- assembleResult{blk, err, time.Since(start)}
	}()
	return done
}

// TestPoolProposalAdmitsLateGroups checks that a group that arrives while
// AssembleBlock waits gets into the block, behind the pending groups, and that
// AssembleBlock returns about halfway to its deadline.
func TestPoolProposalAdmitsLateGroups(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	pool, pay := makeOpenTestPool(t, protocol.ConsensusCurrentVersion, 2)

	const timeout = 4 * time.Second
	done := assembleAsync(pool, 1, timeout)
	waitForAssembleBlock(t, pool, 1)
	late := pay("late")
	require.NoError(t, pool.Remember(late))

	res := <-done
	require.NoError(t, res.err)
	payset := res.blk.UnfinishedBlock().Payset
	require.Len(t, payset, 3)
	require.Equal(t, []byte("late"), payset[2].Txn.Note)
	require.Greater(t, res.elapsed, timeout/4)
	require.Less(t, res.elapsed, timeout*3/4)

	// The pool keeps accepting groups, for the next block.
	require.NoError(t, pool.Remember(pay("too late")))
	require.Len(t, pool.assemblyResults.blk.UnfinishedBlock().Payset, 3)
	require.Len(t, pool.PendingTxGroups(), 4)
}

// arrivalTracer calls arrive while the pool evaluates the first pending group,
// which is when recomputeBlockEvaluator holds pool.mu.
type arrivalTracer struct {
	logic.NullEvalTracer
	once   sync.Once
	arrive func()
}

func (a *arrivalTracer) BeforeTxnGroup(*logic.EvalParams) {
	a.once.Do(a.arrive)
}

// TestPoolProposalAdmitsArrivalsDuringRecompute checks that a group that arrives
// while recomputeBlockEvaluator runs gets into the block it is preparing, when
// AssembleBlock is already waiting for that block.
func TestPoolProposalAdmitsArrivalsDuringRecompute(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	pool, pay := makeOpenTestPool(t, protocol.ConsensusCurrentVersion, 2)

	eval := newBlockEvaluator(t, pool.ledger)
	committed, err := eval.GenerateBlock(nil)
	require.NoError(t, err)
	block := committed.FinishBlock(committee.Seed{}, basics.Address{}, false)
	require.NoError(t, pool.ledger.AddBlock(block, agreement.Certificate{}))

	remembered := make(chan error, 1)
	late := pay("during")
	pool.evalTracer = &arrivalTracer{arrive: func() {
		go func() { remembered <- pool.Remember(late) }()
		// Let Remember() get to pool.mu before the recompute ends.
		time.Sleep(50 * time.Millisecond)
	}}

	done := assembleAsync(pool, 2, 4*time.Second)
	waitForAssembleBlock(t, pool, 2)
	pool.OnNewBlock(block, committed.UnfinishedDeltas())
	require.NoError(t, <-remembered)
	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, basics.Round(2), res.blk.Round())
	payset := res.blk.UnfinishedBlock().Payset
	require.Len(t, payset, 3)
	require.Equal(t, []byte("during"), payset[2].Txn.Note)
}

// slowTracer makes the evaluation of the first slow groups take delay each.
type slowTracer struct {
	logic.NullEvalTracer
	slow  int
	delay time.Duration
}

func (s *slowTracer) BeforeTxnGroup(*logic.EvalParams) {
	if s.slow > 0 {
		s.slow--
		time.Sleep(s.delay)
	}
}

// TestPoolProposalOpenWithDeferredGroups checks that the block stays open when
// application calls were deferred for being over their share of
// ProposalAssemblyTime, and that it then admits a group even from the sender of
// a deferred one.
func TestPoolProposalOpenWithDeferredGroups(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	secrets, addresses := generateAccounts(2)
	l := mockLedger(t, initAccFixed(addresses, 1<<50), protocol.ConsensusCurrentVersion)
	t.Cleanup(l.Close)
	cfg := config.GetDefaultLocal()
	cfg.ProposalAssemblyTime = 3 * time.Second
	pool := MakeTransactionPool(l, cfg, logging.TestingLog(t), nil)

	ops, err := logic.AssembleString("#pragma version 8\nint 1")
	require.NoError(t, err)
	header := func(note string) transactions.Header {
		return transactions.Header{
			Sender: addresses[0], Fee: basics.MicroAlgos{Raw: 20000},
			LastValid: 1000, GenesisHash: l.GenesisHash(), Note: []byte(note),
		}
	}
	for i := range 3 {
		tx := transactions.Transaction{
			Type:   protocol.ApplicationCallTx,
			Header: header(fmt.Sprintf("app %d", i)),
			ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
				ApprovalProgram: ops.Program, ClearStateProgram: ops.Program,
			},
		}
		require.NoError(t, pool.rememberOne(tx.Sign(secrets[0])))
	}

	// Two calls use up the two seconds that application calls get, so the third
	// is deferred with time left.
	pool.evalTracer = &slowTracer{slow: 2, delay: 1100 * time.Millisecond}
	pool.mu.Lock()
	pool.recomputeBlockEvaluator(nil, 0, false)
	pool.mu.Unlock()
	require.Positive(t, pool.deferredBytes)
	require.True(t, pool.assemblyResults.open)

	pay := transactions.Transaction{
		Type:             protocol.PaymentTx,
		Header:           header("late"),
		PaymentTxnFields: transactions.PaymentTxnFields{Receiver: addresses[1], Amount: basics.MicroAlgos{Raw: 1}},
	}
	require.NoError(t, pool.rememberOne(pay.Sign(secrets[0])))
	blk, err := pool.AssembleBlock(1, time.Now())
	require.NoError(t, err)
	payset := blk.UnfinishedBlock().Payset
	require.Len(t, payset, 3)
	require.Equal(t, []byte("app 1"), payset[1].Txn.Note)
	require.Equal(t, []byte("late"), payset[2].Txn.Note)

	// The deferred call is still pending, in its place.
	pending := pool.PendingTxGroups()
	require.Len(t, pending, 4)
	require.Equal(t, []byte("app 2"), pending[2][0].Txn.Note)
}

// TestPoolProposalClosesWhenFull checks that AssembleBlock returns as soon as
// late groups fill the block, and that the group that did not fit stays pending.
func TestPoolProposalClosesWhenFull(t *testing.T) {
	partitiontest.PartitionTest(t)
	// No t.Parallel: config.Consensus is modified.
	version := protocol.ConsensusVersion(t.Name())
	params := proto
	params.MaxTxnBytesPerBlock = 1500
	config.Consensus[version] = params
	t.Cleanup(func() { delete(config.Consensus, version) })
	pool, pay := makeOpenTestPool(t, version, 1)

	const timeout = 20 * time.Second
	done := assembleAsync(pool, 1, timeout)
	waitForAssembleBlock(t, pool, 1)
	added := 1
	for pool.numPendingWholeBlocks == 0 {
		require.NoError(t, pool.Remember(pay(fmt.Sprintf("late %d", added))))
		added++
	}
	res := <-done
	require.NoError(t, res.err)
	require.Less(t, res.elapsed, timeout/4)
	require.Len(t, res.blk.UnfinishedBlock().Payset, added-1)
	require.NotZero(t, res.blk.UnfinishedBlock().Load)
	require.Len(t, pool.PendingTxGroups(), added)
	require.Equal(t, telemetryspec.AssembleBlockFull, pool.assemblyResults.stats.StopReason)
}

// TestPoolRememberClosesDueProposal checks that a Remember() call that gets
// pool.mu after closeTime generates the block, without its own group in it.
func TestPoolRememberClosesDueProposal(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()
	pool, pay := makeOpenTestPool(t, protocol.ConsensusCurrentVersion, 2)
	pool.assemblyMu.Lock()
	pool.assemblyResults.closeTime = time.Now()
	pool.assemblyMu.Unlock()
	require.NoError(t, pool.Remember(pay("late")))
	require.False(t, pool.assemblyResults.open)
	require.True(t, pool.assemblyResults.ok)
	require.Len(t, pool.assemblyResults.blk.UnfinishedBlock().Payset, 2)
	require.Len(t, pool.PendingTxGroups(), 3)
}

// BenchmarkPoolBlockGeneration compares pool recomputation with and without
// calling GenerateBlock. Transactions are evaluated in both cases.
func BenchmarkPoolBlockGeneration(b *testing.B) {
	for _, count := range []int{0, 1000, 10000} {
		for _, generate := range []bool{true, false} {
			b.Run(fmt.Sprintf("txns=%d/generate=%t", count, generate), func(b *testing.B) {
				pool, _ := makeGenerationTestPool(b, protocol.ConsensusCurrentVersion, count, 1000)
				if generate {
					pool.vac = nil
				}
				b.ReportAllocs()
				for b.Loop() {
					pool.mu.Lock()
					pool.recomputeBlockEvaluator(nil, 0, false)
					pool.assemblyMu.Lock()
					pool.closeProposal(telemetryspec.AssembleBlockEmpty)
					pool.assemblyMu.Unlock()
					pool.mu.Unlock()
				}
				require.Equal(b, count, pool.PendingCount())
			})
		}
	}
}
