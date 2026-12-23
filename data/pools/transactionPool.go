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
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/transactions/verify"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/logging/telemetryspec"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util/condvar"
)

// A TransactionPool prepares valid blocks for proposal and caches
// validated transaction groups.
//
// At all times, a TransactionPool maintains a queue of transaction
// groups slated for proposal.  TransactionPool.Remember adds a
// properly-signed and well-formed transaction group to this queue
// only if its fees are sufficiently high and its state changes are
// consistent with the prior transactions in the queue.
//
// TransactionPool.AssembleBlock constructs a valid block for
// proposal given a deadline.
type TransactionPool struct {

	// const
	logProcessBlockStats bool
	logAssembleStats     bool
	expFeeFactor         uint64
	txPoolMaxSize        int
	ledger               *ledger.Ledger

	mu                    deadlock.Mutex
	cond                  sync.Cond
	pendingBlockEvaluator BlockEvaluator
	evalTracer            logic.EvalTracer
	numPendingWholeBlocks basics.Round
	// deferredBytes is the size of the pending groups that the last
	// recomputeBlockEvaluator kept pending without evaluating them.
	// Protected by mu.
	deferredBytes int
	// groupBlockBytes is the size that each pending group took in a block
	// when pendingBlockEvaluator, or one before it, last evaluated the group,
	// by the ID of the group's first transaction. Protected by mu.
	groupBlockBytes        map[transactions.Txid]int
	feePerByte             atomic.Uint64
	feeThresholdMultiplier uint64
	statusCache            *statusCache

	// pendingBlockHeader is the header of the block that pendingBlockEvaluator
	// is assembling. Transaction groups are verified against it before they are
	// added to the evaluator.
	pendingBlockHeader bookkeeping.BlockHeader

	// replayNeedsVerify is set when the protocol or special addresses change,
	// since pending groups passed verifyForPendingBlock under the old header.
	replayNeedsVerify bool

	// deferredUnverified is set when a replay with replayNeedsVerify deferred
	// groups: they were not verified under pendingBlockHeader, so the next
	// replay verifies again even if the header does not change.
	deferredUnverified bool

	// verifyForPendingBlockCalls counts verifyForPendingBlock calls, so tests
	// can check that replays skip it.
	verifyForPendingBlockCalls int

	assemblyMu       deadlock.Mutex
	assemblyCond     sync.Cond
	assemblyDeadline time.Time
	// assemblyRound indicates which round number we're currently waiting for or waited for last.
	assemblyRound   basics.Round
	assemblyResults poolAsmResults

	// pendingMu protects pendingTxGroups and pendingTxids
	pendingMu       deadlock.RWMutex
	pendingTxGroups [][]transactions.SignedTxn
	pendingTxids    map[transactions.Txid]transactions.SignedTxn

	// Calls to remember() add transactions to rememberedTxGroups and
	// rememberedTxids.  Calling rememberCommit() adds them to the
	// pendingTxGroups and pendingTxids.  This allows us to batch the
	// changes in OnNewBlock() without preventing a concurrent call
	// to PendingTxGroups() or Verified().
	rememberedTxGroups [][]transactions.SignedTxn
	rememberedTxids    map[transactions.Txid]transactions.SignedTxn

	log logging.Logger
	vac VotingAccountSupplier

	// proposalAssemblyTime is the ProposalAssemblyTime configured for this node.
	proposalAssemblyTime time.Duration

	// reevalTimeBudget is the time recomputeBlockEvaluator may spend evaluating
	// pending groups.
	reevalTimeBudget time.Duration

	// stateproofOverflowed indicates that a stateproof transaction was allowed to
	// exceed the txPoolMaxSize. This flag is reset to false OnNewBlock
	stateproofOverflowed bool

	// shutdown is set to true when the pool is being shut down. It is checked in exported methods
	// to prevent pool operations like remember and recomputing the block evaluator
	// from using down stream resources like ledger that may be shutting down.
	shutdown bool
}

// BlockEvaluator defines the block evaluator interface exposed by the ledger package.
type BlockEvaluator interface {
	TestTransactionGroup(txgroup []transactions.SignedTxn) error
	Round() basics.Round
	PaySetSize() int
	TransactionGroup(txads ...transactions.SignedTxnWithAD) error
	GenerateBlock(addrs []basics.Address) (*ledgercore.UnfinishedBlock, error)
	ResetTxnBytes() int
	RestoreTxnBytes(txnBytes int)
}

// VotingAccountSupplier provides a list of possible participating account addresses valid for a given round.
// If the list is empty, the pool does not call GenerateBlock for that round.
type VotingAccountSupplier interface {
	VotingAccountsForRound(basics.Round) []basics.Address
}

var errPoolShutdown = errors.New("transaction pool is shutting down")

// MakeTransactionPool makes a transaction pool. With a nil VotingAccountSupplier (used by
// tools and tests that call AssembleBlock directly) the pool calls GenerateBlock every round.
func MakeTransactionPool(ledger *ledger.Ledger, cfg config.Local, log logging.Logger, vac VotingAccountSupplier) *TransactionPool {
	if cfg.TxPoolExponentialIncreaseFactor < 1 {
		cfg.TxPoolExponentialIncreaseFactor = 1
	}
	pool := TransactionPool{
		pendingTxids:         make(map[transactions.Txid]transactions.SignedTxn),
		rememberedTxids:      make(map[transactions.Txid]transactions.SignedTxn),
		ledger:               ledger,
		statusCache:          makeStatusCache(cfg.TxPoolSize),
		logProcessBlockStats: cfg.EnableProcessBlockStats,
		logAssembleStats:     cfg.EnableAssembleStats,
		expFeeFactor:         cfg.TxPoolExponentialIncreaseFactor,
		txPoolMaxSize:        cfg.TxPoolSize,
		proposalAssemblyTime: cfg.ProposalAssemblyTime,
		reevalTimeBudget:     max(defaultReevalTimeBudget, cfg.ProposalAssemblyTime),
		groupBlockBytes:      make(map[transactions.Txid]int),
		log:                  log,
		vac:                  vac,
	}
	if cfg.EnableDeveloperAPI {
		pool.evalTracer = logic.EvalErrorDetailsTracer{}
	}
	pool.cond.L = &pool.mu
	pool.assemblyCond.L = &pool.assemblyMu
	pool.recomputeBlockEvaluator(nil, 0, false)
	return &pool
}

// poolAsmResults is used to syncronize the state of the block assembly process. The structure reading/writing is syncronized
// via the pool.assemblyMu lock.
type poolAsmResults struct {
	// the ok variable indicates whether the assembly for the block roundStartedEvaluating was complete ( i.e. ok == true ) or
	// whether it's still in-progress.
	ok    bool
	blk   *ledgercore.UnfinishedBlock
	stats telemetryspec.AssembleBlockMetrics
	err   error
	// skipped means no local accounts could propose when recomputation started.
	// ok is also set but blk is nil, so AssembleBlock must build an empty block.
	skipped bool
	// roundStartedEvaluating is the round which we were attempted to evaluate last. It's a good measure for
	// which round we started evaluating, but not a measure to whether the evaluation is complete.
	roundStartedEvaluating basics.Round
	// assemblyCompletedOrAbandoned is *not* protected via the pool.assemblyMu lock and should be accessed only from the OnNewBlock goroutine.
	// it's equivalent to the "ok" variable, and used for avoiding taking the lock.
	assemblyCompletedOrAbandoned bool
	// open means that recomputeBlockEvaluator is done, but the block has not been
	// generated, so that groups added by Remember() still get into it. stats then
	// has the metrics so far. open is only written with both pool.mu and
	// pool.assemblyMu locked, so either is enough to read it.
	open bool
	// generateBlockDuration is the projected duration of GenerateBlock() when
	// open was set.
	generateBlockDuration time.Duration
	// closeTime is when an open block must be generated. It is zero until
	// AssembleBlock asks for the block.
	closeTime time.Time
}

const (
	// TODO I moved this number to be a constant in the module, we should consider putting it in the local config
	expiredHistory = 10

	// defaultReevalTimeBudget is the time recomputeBlockEvaluator may spend
	// evaluating pending groups after assembling the proposal. It is about half a
	// round: long enough to evaluate a pool that holds a few blocks of
	// transactions, and short enough for the pool to keep up with the ledger.
	defaultReevalTimeBudget = 1500 * time.Millisecond

	// appCallReservedPoolPart is the part of TxPoolSize, one in this many
	// transactions, that checkPendingQueueSize keeps for the groups without an
	// application call.
	appCallReservedPoolPart = 10

	// timeoutOnNewBlock determines how long Test() and Remember() wait for
	// OnNewBlock() to process a new block that appears to be in the ledger.
	timeoutOnNewBlock = time.Second

	// assemblyWaitEps is the extra time AssembleBlock() waits past the
	// deadline before giving up.
	assemblyWaitEps = 150 * time.Millisecond

	// The following two constants are used by the isAssemblyTimedOut function, and used to estimate the projected
	// duration it would take to execute the GenerateBlock() function
	generateBlockBaseDuration        = 2 * time.Millisecond
	generateBlockTransactionDuration = 2155 * time.Nanosecond
)

// Reset resets the content of the transaction pool
func (pool *TransactionPool) Reset() {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	defer pool.cond.Broadcast()
	pool.pendingTxids = make(map[transactions.Txid]transactions.SignedTxn)
	pool.pendingTxGroups = nil
	pool.rememberedTxids = make(map[transactions.Txid]transactions.SignedTxn)
	pool.rememberedTxGroups = nil
	pool.numPendingWholeBlocks = 0
	pool.pendingBlockEvaluator = nil
	pool.statusCache.reset()
	pool.recomputeBlockEvaluator(nil, 0, false)
}

func (pool *TransactionPool) getVotingAccountsForRound(rnd basics.Round) []basics.Address {
	if pool.vac == nil {
		return nil
	}
	return pool.vac.VotingAccountsForRound(rnd)
}

// PendingTxIDs return the IDs of all pending transactions.
func (pool *TransactionPool) PendingTxIDs() []transactions.Txid {
	pool.pendingMu.RLock()
	defer pool.pendingMu.RUnlock()

	ids := make([]transactions.Txid, len(pool.pendingTxids))
	i := 0
	for txid := range pool.pendingTxids {
		ids[i] = txid
		i++
	}
	return ids
}

// PendingTxGroups returns a list of transaction groups that should be proposed
// in the next block, in order.
func (pool *TransactionPool) PendingTxGroups() [][]transactions.SignedTxn {
	pool.pendingMu.RLock()
	defer pool.pendingMu.RUnlock()
	// note that this operation is safe for the sole reason that arrays in go are immutable.
	// if the underlaying array need to be expanded, the actual underlaying array would need
	// to be reallocated.
	return pool.pendingTxGroups
}

// rememberCommit() saves the changes added by remember to
// pendingTxGroups and pendingTxids.  The caller is assumed to
// be holding pool.mu.  flush indicates whether previous
// pendingTxGroups and pendingTxids should be flushed out and
// replaced altogether by rememberedTxGroups and rememberedTxids.
func (pool *TransactionPool) rememberCommit(flush bool) {
	pool.pendingMu.Lock()
	defer pool.pendingMu.Unlock()

	if flush {
		pool.pendingTxGroups = pool.rememberedTxGroups
		pool.stateproofOverflowed = false
		pool.pendingTxids = pool.rememberedTxids
		pool.ledger.VerifiedTransactionCache().UpdatePinned(pool.pendingTxids)
	} else {
		pool.pendingTxGroups = append(pool.pendingTxGroups, pool.rememberedTxGroups...)

		maps.Copy(pool.pendingTxids, pool.rememberedTxids)
	}

	pool.rememberedTxGroups = nil
	pool.rememberedTxids = make(map[transactions.Txid]transactions.SignedTxn)
}

// PendingCount returns the number of transactions currently pending in the pool.
func (pool *TransactionPool) PendingCount() int {
	pool.pendingMu.RLock()
	defer pool.pendingMu.RUnlock()
	return pool.pendingCountNoLock()
}

// pendingCountNoLock is a helper for PendingCount that returns the number of
// transactions pending in the pool
func (pool *TransactionPool) pendingCountNoLock() int {
	var count int
	for _, txgroup := range pool.pendingTxGroups {
		count += len(txgroup)
	}
	return count
}

// checkPendingQueueSize tests to see if we can grow the pending group transaction list
// by adding len(txnGroup) more transactions. The limits comes from the total number of transactions
// and not from the total number of transaction groups.
// As long as we haven't surpassed the size limit, we should be good to go.
//
// A group with an application call is held to a lower limit, which leaves
// one in appCallReservedPoolPart of the pool to the other groups. Such groups
// can stay pending for long without being evaluated or dropped, see
// recomputeBlockEvaluator, and would otherwise keep payments, key
// registrations and heartbeats out of a full pool.
//
// overflow reports that txnGroup is a state proof transaction that is allowed
// to go over the limit. checkPendingQueueSize does not set
// stateproofOverflowed: ingest does, once it has added the transaction.
func (pool *TransactionPool) checkPendingQueueSize(txnGroup []transactions.SignedTxn) (overflow bool, err error) {
	limit := pool.txPoolMaxSize
	if hasAppCall(txnGroup) {
		limit -= limit / appCallReservedPoolPart
	}
	pool.pendingMu.RLock()
	defer pool.pendingMu.RUnlock()
	if len(pool.pendingTxids)+len(txnGroup) <= limit {
		return false, nil
	}
	// Allow the state proof transaction to go over the txPoolMaxSize if it already didn't
	if len(txnGroup) == 1 && txnGroup[0].Txn.Type == protocol.StateProofTx && !pool.stateproofOverflowed {
		return true, nil
	}
	return false, ErrPendingQueueReachedMaxCap
}

// FeePerByte returns the current minimum microalgos per byte a transaction
// needs to pay in order to get into the pool.
func (pool *TransactionPool) FeePerByte() uint64 {
	return pool.feePerByte.Load()
}

// computeFeePerByte computes and returns the current minimum microalgos per byte a transaction
// needs to pay in order to get into the pool. It also updates the atomic counter that holds
// the current fee per byte
func (pool *TransactionPool) computeFeePerByte() uint64 {
	// The baseline threshold fee per byte is 1, the smallest fee we can
	// represent.  This amounts to a fee of 100 for a 100-byte txn, which
	// is well below MinTxnFee (1000).  This means that, when the pool
	// is not under load, the total MinFee dominates for small txns,
	// but once the pool comes under load, the fee-per-byte will quickly
	// come to dominate.
	feePerByte := uint64(1)

	// The threshold is multiplied by the feeThresholdMultiplier that
	// tracks the load on the transaction pool over time.  If the pool
	// is mostly idle, feeThresholdMultiplier will be 0, and all txns
	// are accepted (assuming the BlockEvaluator approves them, which
	// requires a flat MinTxnFee).
	//
	// This multiplication, those below, the one in checkSufficientFee and the
	// multiplier's growth in OnNewBlock all saturate rather than wrap.
	feePerByte = basics.MulSaturate(feePerByte, pool.feeThresholdMultiplier)

	// The feePerByte should be bumped to 1 to make the exponentially
	// threshold growing valid.
	if feePerByte == 0 && pool.numPendingWholeBlocks > 1 {
		feePerByte = uint64(1)
	}

	// The threshold grows exponentially if there are multiple blocks
	// pending in the pool.
	// golang has no convenient integer exponentiation, so we just
	// do this in a loop
	for i := 0; i < int(pool.numPendingWholeBlocks)-1 && feePerByte < math.MaxUint64; i++ {
		feePerByte = basics.MulSaturate(feePerByte, pool.expFeeFactor)
	}

	// Update the counter for fast reads
	pool.feePerByte.Store(feePerByte)

	return feePerByte
}

// checkSufficientFee take a set of signed transactions and verifies that each transaction has
// sufficient fee to get into the transaction pool
func (pool *TransactionPool) checkSufficientFee(txgroup []transactions.SignedTxn) error {
	// Special case: the state proof transaction, if issued from the
	// special state-proof-sender address, in a singleton group, pays
	// no fee.
	if len(txgroup) == 1 {
		t := txgroup[0].Txn
		if t.Type == protocol.StateProofTx && t.Sender == transactions.StateProofSender && t.Fee.IsZero() {
			return nil
		}
	}

	// get the current fee per byte
	feePerByte := pool.computeFeePerByte()

	for _, t := range txgroup {
		feeThreshold := basics.MulSaturate(feePerByte, uint64(t.GetEncodedLength()))
		if t.Txn.Fee.Raw < feeThreshold {
			return &ErrTxPoolFeeError{
				fee:           t.Txn.Fee,
				feeThreshold:  feeThreshold,
				feePerByte:    feePerByte,
				encodedLength: t.GetEncodedLength(),
			}
		}
	}

	return nil
}

// Test performs basic duplicate detection and well-formedness checks
// on a transaction group without storing the group.
func (pool *TransactionPool) Test(txgroup []transactions.SignedTxn) error {
	if _, err := pool.checkPendingQueueSize(txgroup); err != nil {
		return err
	}

	pool.mu.Lock()
	defer pool.mu.Unlock()

	if pool.pendingBlockEvaluator == nil {
		return fmt.Errorf("Test: pendingBlockEvaluator is nil")
	}

	if err := pool.checkPendingDuplicate(txgroup); err != nil {
		return err
	}

	return pool.pendingBlockEvaluator.TestTransactionGroup(txgroup)
}

// checkPendingDuplicate returns a TransactionInLedgerError if txgroup is
// already pending. pendingBlockEvaluator does not detect this for groups that
// recomputeBlockEvaluator kept pending without evaluating them.
//
// Only the first transaction is looked up. Its ID covers its group ID, so it
// is pending exactly if the group is. A malformed group that has a pending
// transaction elsewhere is not caught here: the evaluator and transaction
// verification reject it for its group ID.
func (pool *TransactionPool) checkPendingDuplicate(txgroup []transactions.SignedTxn) error {
	pool.pendingMu.RLock()
	defer pool.pendingMu.RUnlock()
	if len(txgroup) > 0 {
		txid := txgroup[0].ID()
		if _, ok := pool.pendingTxids[txid]; ok {
			return &ledgercore.TransactionInLedgerError{Txid: txid, InBlockEvaluator: true}
		}
	}
	return nil
}

type poolIngestParams struct {
	recomputing bool // if unset, perform fee checks and wait until ledger is caught up
	stats       *telemetryspec.AssembleBlockMetrics
}

// remember attempts to add a transaction group to the pool.
func (pool *TransactionPool) remember(txgroup []transactions.SignedTxn) error {
	params := poolIngestParams{
		recomputing: false,
	}
	return pool.ingest(txgroup, params)
}

// add tries to add the transaction group to the pool, bypassing the fee
// priority checks.
func (pool *TransactionPool) add(txgroup []transactions.SignedTxn, stats *telemetryspec.AssembleBlockMetrics) error {
	params := poolIngestParams{
		recomputing: true,
		stats:       stats,
	}
	return pool.ingest(txgroup, params)
}

// ingest checks whether a transaction group could be remembered in the pool,
// and stores this transaction if valid.
//
// ingest assumes that pool.mu is locked.  It might release the lock
// while it waits for OnNewBlock() to be called.
func (pool *TransactionPool) ingest(txgroup []transactions.SignedTxn, params poolIngestParams) error {
	if pool.pendingBlockEvaluator == nil {
		return ErrNoPendingBlockEvaluator
	}

	if pool.shutdown {
		return errPoolShutdown
	}

	stateproofOverflow := false
	if !params.recomputing {
		if err := pool.checkPendingDuplicate(txgroup); err != nil {
			return err
		}

		// Make sure that the latest block has been processed by OnNewBlock().
		// If not, we might be in a race, so wait a little bit for OnNewBlock()
		// to catch up to the ledger.
		latest := pool.ledger.Latest()
		waitExpires := time.Now().Add(timeoutOnNewBlock)
		waited := false
		for pool.pendingBlockEvaluator.Round() <= latest && time.Now().Before(waitExpires) {
			condvar.TimedWait(&pool.cond, timeoutOnNewBlock)
			if pool.pendingBlockEvaluator == nil {
				return ErrNoPendingBlockEvaluator
			}
			// recheck if the pool is shutting down since TimedWait above releases the lock
			if pool.shutdown {
				return errPoolShutdown
			}
			waited = true
		}
		if waited {
			// TimedWait released pool.mu, so the group may have become pending
			// in the meantime.
			if err := pool.checkPendingDuplicate(txgroup); err != nil {
				return err
			}
		}

		// Test() and Remember() call checkPendingQueueSize before they take
		// pool.mu, so any number of callers can pass it for the same free
		// space, or for the one state proof transaction allowed over the
		// limit, and then wait for pool.mu before they get here.
		var err error
		stateproofOverflow, err = pool.checkPendingQueueSize(txgroup)
		if err != nil {
			return err
		}

		err = pool.checkSufficientFee(txgroup)
		if err != nil {
			return err
		}
	}

	if !params.recomputing {
		// The timer set by scheduleProposalClose may be waiting for pool.mu
		// behind any number of Remember() calls. The first of them to run after
		// closeTime generates the block, so that AssembleBlock gets it in time.
		pool.closeProposalIfDue()
	}
	wholeBlocksBefore := pool.numPendingWholeBlocks
	bytesBefore := pool.evaluatorTxnBytes()
	err := pool.addToPendingBlockEvaluator(txgroup, params.recomputing, params.stats)
	if err != nil {
		return err
	}
	// A group that did not fit in the rest of a block is the first in the
	// next one.
	groupBytes := pool.evaluatorTxnBytes()
	if pool.numPendingWholeBlocks == wholeBlocksBefore {
		groupBytes -= bytesBefore
	}
	if stateproofOverflow {
		pool.pendingMu.Lock()
		pool.stateproofOverflowed = true
		pool.pendingMu.Unlock()
	}

	if pool.assemblyResults.open && !params.recomputing {
		txPoolProposalLateAdmitted.Inc(nil)
	}

	pool.rememberedTxGroups = append(pool.rememberedTxGroups, txgroup)
	for i, t := range txgroup {
		txid := t.ID()
		pool.rememberedTxids[txid] = t
		if i == 0 {
			pool.groupBlockBytes[txid] = groupBytes
		}
	}
	return nil
}

// deferredFillBlock returns whether the groups that recomputeBlockEvaluator
// kept pending without evaluating them fill the block that
// pendingBlockEvaluator is filling, together with the groups in it, which
// include those that Remember() added since. A group is not split across
// blocks, as in addToPendingBlockEvaluator.
//
// deferredFillBlock assumes that pool.mu is locked.
func (pool *TransactionPool) deferredFillBlock() bool {
	if pool.deferredBytes <= 0 || pool.pendingBlockEvaluator == nil {
		return false
	}
	maxTxnBytes := config.Consensus[pool.pendingBlockHeader.CurrentProtocol].MaxTxnBytesPerBlock
	return pool.evaluatorTxnBytes()+pool.deferredBytes > maxTxnBytes
}

// evaluatorTxnBytes returns the size of the transactions in the block that
// pendingBlockEvaluator is filling. The evaluator has no getter for it.
//
// evaluatorTxnBytes assumes that pool.mu is locked.
func (pool *TransactionPool) evaluatorTxnBytes() int {
	txnBytes := pool.pendingBlockEvaluator.ResetTxnBytes()
	pool.pendingBlockEvaluator.RestoreTxnBytes(txnBytes)
	return txnBytes
}

// Remember stores the provided transaction group.
// Precondition: Only Remember() properly-signed and well-formed transactions (i.e., ensure t.WellFormed()),
// verified against the latest committed block. A group whose verification does not
// carry over to the block being assembled (see verifyForPendingBlock) is rejected.
func (pool *TransactionPool) Remember(txgroup []transactions.SignedTxn) error {
	if _, err := pool.checkPendingQueueSize(txgroup); err != nil {
		return err
	}

	pool.mu.Lock()
	defer pool.mu.Unlock()

	err := pool.remember(txgroup)
	if err != nil {
		return fmt.Errorf("TransactionPool.Remember: %w", err)
	}

	pool.rememberCommit(false)
	return nil
}

// Lookup returns the error associated with a transaction that used
// to be in the pool.  If no status information is available (e.g., because
// it was too long ago, or the transaction committed successfully), then
// found is false.  If the transaction is still in the pool, txErr is empty.
func (pool *TransactionPool) Lookup(txid transactions.Txid) (tx transactions.SignedTxn, txErr string, found bool) {
	if pool == nil {
		return transactions.SignedTxn{}, "", false
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()

	pool.pendingMu.RLock()
	defer pool.pendingMu.RUnlock()

	tx, inPool := pool.pendingTxids[txid]
	if inPool {
		return tx, "", true
	}

	return pool.statusCache.check(txid)
}

// OnNewBlock excises transactions from the pool that are included in the specified Block or if they've expired
func (pool *TransactionPool) OnNewBlock(block bookkeeping.Block, delta ledgercore.StateDelta) {
	var stats telemetryspec.ProcessBlockMetrics
	var knownCommitted uint
	var unknownCommitted uint

	committedTxids := delta.Txids
	if pool.logProcessBlockStats {
		pool.pendingMu.RLock()
		for txid := range committedTxids {
			if _, ok := pool.pendingTxids[txid]; ok {
				knownCommitted++
			} else {
				unknownCommitted++
			}
		}
		pool.pendingMu.RUnlock()
	}

	pool.mu.Lock()
	defer pool.mu.Unlock()
	if pool.shutdown {
		return
	}

	defer pool.cond.Broadcast()
	if pool.pendingBlockEvaluator == nil || block.Round() >= pool.pendingBlockEvaluator.Round() {
		// Adjust the pool fee threshold.  The rules are:
		// - If there was less than one full block in the pool, reduce
		//   the multiplier by 2x.  It will eventually go to 0, so that
		//   only the flat MinTxnFee matters if the pool is idle.
		// - If there were less than two full blocks in the pool, keep
		//   the multiplier as-is.
		// - If there were two or more full blocks in the pool, grow
		//   the multiplier by 2x (or increment by 1, if 0).
		// Blocks of groups that were not evaluated keep the multiplier from
		// going down, but do not make it grow: such groups may be invalid, and
		// then nobody pays for them.
		switch {
		case pool.numPendingWholeBlocks >= 2:
			if pool.feeThresholdMultiplier == 0 {
				pool.feeThresholdMultiplier = 1
			} else {
				pool.feeThresholdMultiplier = basics.MulSaturate(pool.feeThresholdMultiplier, pool.expFeeFactor)
			}

		case pool.numPendingWholeBlocks >= 1 || pool.deferredFillBlock():
			// Keep the fee multiplier the same.

		default:
			pool.feeThresholdMultiplier = pool.feeThresholdMultiplier / pool.expFeeFactor
		}

		// Recompute the pool by starting from the new latest block.
		// This has the side-effect of discarding transactions that
		// have been committed (or that are otherwise no longer valid).
		stats = pool.recomputeBlockEvaluator(committedTxids, knownCommitted, false)
	} else {
		// pendingBlockEvaluator was started after the ledger got this block,
		// so it has rejected the groups that the block committed, except for
		// those that recomputeBlockEvaluator kept pending without evaluating
		// them.
		pool.forgetCommitted(committedTxids)
	}

	stats.KnownCommittedCount = knownCommitted
	stats.UnknownCommittedCount = unknownCommitted

	if pool.logProcessBlockStats {
		var details struct {
			Round uint64
		}
		details.Round = uint64(block.Round())
		pool.log.Metrics(telemetryspec.Transaction, stats, details)
	}
}

// forgetCommitted removes from the pending groups those that are in committed.
//
// forgetCommitted assumes that pool.mu is locked.
func (pool *TransactionPool) forgetCommitted(committed map[transactions.Txid]ledgercore.IncludedTransactions) {
	pool.pendingMu.Lock()
	defer pool.pendingMu.Unlock()
	found := false
	for txid := range committed {
		if _, found = pool.pendingTxids[txid]; found {
			break
		}
	}
	if !found {
		return
	}
	// PendingTxGroups() has handed out the current slice, so build another.
	kept := make([][]transactions.SignedTxn, 0, len(pool.pendingTxGroups))
	for _, txgroup := range pool.pendingTxGroups {
		if _, ok := committed[txgroup[0].ID()]; !ok {
			kept = append(kept, txgroup)
			continue
		}
		// Only a group that was not evaluated can be both pending and
		// committed here.
		firstID := txgroup[0].ID()
		pool.deferredBytes -= pool.groupBlockBytes[firstID]
		delete(pool.groupBlockBytes, firstID)
		for _, tx := range txgroup {
			delete(pool.pendingTxids, tx.ID())
		}
		txPoolReevalCommitted.Inc(nil)
	}
	pool.pendingTxGroups = kept
}

// isAssemblyTimedOut determines if we should keep attempting complete the block assembly by adding more transactions to the pending evaluator,
// or whether we've ran out of time. It takes into consideration the assemblyDeadline that was set by the AssembleBlock function as well as the
// projected time it's going to take to call the GenerateBlock function before the block assembly would be ready.
// The function expects that the pool.assemblyMu lock would be taken before being called.
func (pool *TransactionPool) isAssemblyTimedOut() bool {
	if pool.assemblyDeadline.IsZero() {
		// we have no deadline, so no reason to timeout.
		return false
	}
	return time.Now().After(pool.assemblyDeadline.Add(-pool.projectedGenerateBlockDuration()))
}

// projectedGenerateBlockDuration estimates how long GenerateBlock() would take.
// It assumes that pool.mu is locked.
func (pool *TransactionPool) projectedGenerateBlockDuration() time.Duration {
	return generateBlockBaseDuration + time.Duration(pool.pendingBlockEvaluator.PaySetSize())*generateBlockTransactionDuration
}

// scheduleProposalClose sets closeTime for the open block that AssembleBlock is
// waiting for, halfway to the time by which GenerateBlock() has to start to meet
// assemblyDeadline. The first half admits the groups that Remember() held back
// during recomputeBlockEvaluator, and those that arrive meanwhile. The other half
// is not used, so that the proposal does not go out later than it has to.
//
// It returns false, without setting a timer, if there is no time left to wait.
// The caller must then generate the block.
//
// scheduleProposalClose assumes that pool.assemblyMu is locked.
func (pool *TransactionPool) scheduleProposalClose() bool {
	now := time.Now()
	wait := pool.assemblyDeadline.Add(-pool.assemblyResults.generateBlockDuration).Sub(now) / 2
	if wait <= 0 {
		return false
	}
	pool.assemblyResults.closeTime = now.Add(wait)
	round := pool.assemblyResults.roundStartedEvaluating
	// AssembleBlock does not lock pool.mu itself: OnNewBlock can hold it well
	// past assemblyDeadline.
	time.AfterFunc(wait, func() { pool.closeProposalForRound(round) })
	return true
}

// closeProposalForRound generates the block for round if it is still open.
func (pool *TransactionPool) closeProposalForRound(round basics.Round) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if pool.shutdown {
		return
	}
	pool.assemblyMu.Lock()
	defer pool.assemblyMu.Unlock()
	if pool.assemblyResults.roundStartedEvaluating == round {
		pool.closeProposal(telemetryspec.AssembleBlockEmpty)
	}
}

// closeProposalIfDue generates the open block if its closeTime has passed.
//
// closeProposalIfDue assumes that pool.mu is locked.
func (pool *TransactionPool) closeProposalIfDue() {
	if !pool.assemblyResults.open {
		return
	}
	pool.assemblyMu.Lock()
	defer pool.assemblyMu.Unlock()
	if closeTime := pool.assemblyResults.closeTime; !closeTime.IsZero() && !time.Now().Before(closeTime) {
		pool.closeProposal(telemetryspec.AssembleBlockEmpty)
	}
}

// closeProposal generates the open block, if there is one.
//
// closeProposal assumes that pool.mu and pool.assemblyMu are locked.
func (pool *TransactionPool) closeProposal(stopReason string) {
	if !pool.assemblyResults.open {
		return
	}
	pool.assemblyResults.open = false
	stats := pool.assemblyResults.stats
	stats.StopReason = stopReason
	pool.generateProposal(&stats)
}

// generateProposal generates the block that AssembleBlock returns, from the
// groups evaluated so far, unless it has been generated or abandoned already.
//
// generateProposal assumes that pool.mu and pool.assemblyMu are locked.
func (pool *TransactionPool) generateProposal(stats *telemetryspec.AssembleBlockMetrics) {
	evalRnd := pool.pendingBlockEvaluator.Round()
	if pool.assemblyResults.ok || pool.assemblyRound > evalRnd {
		return
	}
	pool.assemblyResults.ok = true
	pool.assemblyResults.assemblyCompletedOrAbandoned = true
	blockGenerationStarts := time.Now()
	lvb, err := pool.pendingBlockEvaluator.GenerateBlock(pool.getVotingAccountsForRound(evalRnd))
	if err != nil {
		pool.assemblyResults.err = fmt.Errorf("could not generate block for %d (end): %v", pool.assemblyResults.roundStartedEvaluating, err)
	} else {
		pool.assemblyResults.blk = lvb
	}
	stats.BlockGenerationDuration = uint64(time.Since(blockGenerationStarts))
	pool.assemblyResults.stats = *stats
	pool.assemblyCond.Broadcast()
}

// checkLastValid returns a TxnDeadError if a transaction in txgroup is no
// longer valid in round r.
func checkLastValid(txgroup []transactions.SignedTxn, r basics.Round) error {
	for _, tx := range txgroup {
		if tx.Txn.LastValid < r {
			return &bookkeeping.TxnDeadError{
				Round:      r,
				FirstValid: tx.Txn.FirstValid,
				LastValid:  tx.Txn.LastValid,
				Early:      false,
			}
		}
	}
	return nil
}

func (pool *TransactionPool) addToPendingBlockEvaluatorOnce(txgroup []transactions.SignedTxn, recomputing bool, stats *telemetryspec.AssembleBlockMetrics) error {
	if err := checkLastValid(txgroup, pool.pendingBlockEvaluator.Round()+pool.numPendingWholeBlocks); err != nil {
		return err
	}

	if !recomputing || pool.replayNeedsVerify {
		if err := pool.verifyForPendingBlock(txgroup); err != nil {
			return err
		}
	}

	txgroupad := transactions.WrapSignedTxnsWithAD(txgroup)

	transactionGroupStartsTime := time.Time{}
	if recomputing {
		transactionGroupStartsTime = time.Now()
	}

	err := pool.pendingBlockEvaluator.TransactionGroup(txgroupad...)

	if recomputing {
		if !pool.assemblyResults.assemblyCompletedOrAbandoned {
			transactionGroupDuration := time.Since(transactionGroupStartsTime)
			pool.assemblyMu.Lock()
			defer pool.assemblyMu.Unlock()
			if evalRnd := pool.pendingBlockEvaluator.Round(); pool.assemblyRound > evalRnd {
				// the block we're assembling now isn't the one the AssembleBlock is waiting for. While it would be really cool
				// to finish generating the block, it would also be pointless to spend time on it.
				// we're going to set the ok and assemblyCompletedOrAbandoned to "true" so we can complete this loop asap
				pool.assemblyResults.ok = true
				pool.assemblyResults.assemblyCompletedOrAbandoned = true
				stats.StopReason = telemetryspec.AssembleBlockAbandon
				pool.assemblyResults.stats = *stats
				pool.assemblyCond.Broadcast()
			} else if err == ledgercore.ErrNoSpace || pool.isAssemblyTimedOut() {
				pool.assemblyResults.ok = true
				pool.assemblyResults.assemblyCompletedOrAbandoned = true
				if err == ledgercore.ErrNoSpace {
					stats.StopReason = telemetryspec.AssembleBlockFull
				} else {
					stats.StopReason = telemetryspec.AssembleBlockTimeout
					// if the block is not full, it means that the above transaction made it to the block, so we want to add it here.
					stats.ProcessingTime.AddTransaction(transactionGroupDuration)
				}

				blockGenerationStarts := time.Now()
				lvb, gerr := pool.pendingBlockEvaluator.GenerateBlock(pool.getVotingAccountsForRound(evalRnd))
				if gerr != nil {
					pool.assemblyResults.err = fmt.Errorf("could not generate block for %d: %v", pool.assemblyResults.roundStartedEvaluating, gerr)
				} else {
					pool.assemblyResults.blk = lvb
				}
				stats.BlockGenerationDuration = uint64(time.Since(blockGenerationStarts))
				pool.assemblyResults.stats = *stats
				pool.assemblyCond.Broadcast()
			} else {
				// add the transaction time only if we didn't ended up finishing the block.
				stats.ProcessingTime.AddTransaction(transactionGroupDuration)
			}
		}
	}
	return err
}

// verifyForPendingBlock makes sure that txgroup is verified under the header of
// the block being assembled. Transaction groups are verified on arrival against
// the latest committed block, whose protocol differs from the pending block's
// while a consensus upgrade takes effect.
// A group that is already verified under the pending block's protocol (the
// common case) is found in the verified transaction cache; any other group is
// verified again under the pending block header.
//
// verifyForPendingBlock assumes that pool.mu is locked.
func (pool *TransactionPool) verifyForPendingBlock(txgroup []transactions.SignedTxn) error {
	pool.verifyForPendingBlockCalls++
	cache := pool.ledger.VerifiedTransactionCache()
	specAddrs := transactions.SpecialAddresses{
		FeeSink:     pool.pendingBlockHeader.FeeSink,
		RewardsPool: pool.pendingBlockHeader.RewardsPool,
	}
	unverified := cache.GetUnverifiedTransactionGroups([][]transactions.SignedTxn{txgroup}, specAddrs, pool.pendingBlockHeader.CurrentProtocol)
	if len(unverified) == 0 {
		return nil
	}
	_, err := verify.TxnGroup(txgroup, &pool.pendingBlockHeader, cache, pool.ledger)
	if err != nil {
		return &ErrTxPoolVerifyError{round: pool.pendingBlockHeader.Round, err: err}
	}
	return nil
}

func (pool *TransactionPool) addToPendingBlockEvaluator(txgroup []transactions.SignedTxn, recomputing bool, stats *telemetryspec.AssembleBlockMetrics) error {
	err := pool.addToPendingBlockEvaluatorOnce(txgroup, recomputing, stats)
	if err == ledgercore.ErrNoSpace {
		if pool.assemblyResults.open {
			// Later groups belong to the next block, and GenerateBlock() needs
			// the byte count that is reset below.
			pool.assemblyMu.Lock()
			pool.closeProposal(telemetryspec.AssembleBlockFull)
			pool.assemblyMu.Unlock()
		}
		// Groups past a block's worth are checked for LastValid against the
		// round they would spill into, but still verified against
		// pendingBlockHeader, even if a protocol upgrade takes effect by that
		// round. That is safe: they reach a later block only through
		// recomputeBlockEvaluator, which verifies them again against that
		// block's header.
		pool.numPendingWholeBlocks++
		txnBytes := pool.pendingBlockEvaluator.ResetTxnBytes()
		err = pool.addToPendingBlockEvaluatorOnce(txgroup, recomputing, stats)
		if err != nil {
			// The group was not added, so it did not start another block. Left
			// in place, the count would raise the fee threshold for a group
			// that is never in the pool, and the cleared byte count would
			// understate how full the pending blocks are.
			pool.numPendingWholeBlocks--
			pool.pendingBlockEvaluator.RestoreTxnBytes(txnBytes)
		}
	}
	return err
}

// recomputeBlockEvaluator constructs a new BlockEvaluator and feeds all
// in-pool transactions to it (removing any transactions that are rejected
// by the BlockEvaluator). Expects that the pool.mu mutex would be already taken.
// forceAssembly generates a block even without possible proposers, for dev mode.
func (pool *TransactionPool) recomputeBlockEvaluator(committedTxIDs map[transactions.Txid]ledgercore.IncludedTransactions, knownCommitted uint, forceAssembly bool) (stats telemetryspec.ProcessBlockMetrics) {
	pool.pendingBlockEvaluator = nil
	pool.deferredBytes = 0

	latest := pool.ledger.Latest()
	prev, err := pool.ledger.BlockHdr(latest)
	if err != nil {
		pool.log.Warnf("TransactionPool.recomputeBlockEvaluator: cannot get prev header for %d: %v",
			latest, err)
		return
	}

	// Process upgrade to see if we support the next protocol version
	_, upgradeState, err := bookkeeping.ProcessUpgradeParams(prev)
	if err != nil {
		pool.log.Warnf("TransactionPool.recomputeBlockEvaluator: error processing upgrade params for next round: %v", err)
		return
	}

	// Ensure we know about the next protocol version (MakeBlock will panic
	// if we don't, and we would rather stall locally than panic)
	_, ok := config.Consensus[upgradeState.CurrentProtocol]
	if !ok {
		pool.log.Warnf("TransactionPool.recomputeBlockEvaluator: next protocol version %v is not supported", upgradeState.CurrentProtocol)
		return
	}

	// Grab the transactions to be played through the new block evaluator
	pool.pendingMu.RLock()
	txgroups := pool.pendingTxGroups
	pendingCount := pool.pendingCountNoLock()
	pool.pendingMu.RUnlock()

	proposers := pool.getVotingAccountsForRound(prev.Round + 1)
	pool.assemblyMu.Lock()
	pool.assemblyResults = poolAsmResults{
		roundStartedEvaluating: prev.Round + 1,
	}
	if !forceAssembly && pool.vac != nil && len(proposers) == 0 {
		pool.assemblyResults.skipped = true
		pool.assemblyResults.ok = true
		pool.assemblyResults.assemblyCompletedOrAbandoned = true
		// Wake any AssembleBlock already waiting for this round. Transactions are
		// still evaluated, but GenerateBlock will not be called.
		pool.assemblyCond.Broadcast()
	}
	pool.assemblyMu.Unlock()

	next := bookkeeping.MakeBlock(prev)
	pool.numPendingWholeBlocks = 0
	hint := pendingCount - int(knownCommitted)
	if hint < 0 || int(knownCommitted) < 0 {
		hint = 0
	}
	pool.pendingBlockEvaluator, err = pool.ledger.StartEvaluator(next.BlockHeader, hint, 0, pool.evalTracer)
	if err != nil {
		// The pendingBlockEvaluator is an interface, and in case of an evaluator error
		// we want to remove the interface itself rather then keeping an interface
		// to a nil.
		pool.pendingBlockEvaluator = nil
		var nonSeqBlockEval ledgercore.ErrNonSequentialBlockEval
		if errors.As(err, &nonSeqBlockEval) {
			if nonSeqBlockEval.EvaluatorRound <= nonSeqBlockEval.LatestRound {
				pool.log.Infof("TransactionPool.recomputeBlockEvaluator: skipped creating block evaluator for round %d since ledger already caught up with that round", nonSeqBlockEval.EvaluatorRound)
				return
			}
		}
		pool.log.Warnf("TransactionPool.recomputeBlockEvaluator: cannot start evaluator: %v", err)
		return
	}
	oldHdr := pool.pendingBlockHeader
	pool.replayNeedsVerify = pool.deferredUnverified || oldHdr.CurrentProtocol != next.CurrentProtocol ||
		oldHdr.FeeSink != next.FeeSink || oldHdr.RewardsPool != next.RewardsPool
	pool.pendingBlockHeader = next.BlockHeader

	var asmStats telemetryspec.AssembleBlockMetrics
	asmStats.StartCount = len(txgroups)
	asmStats.StopReason = telemetryspec.AssembleBlockEmpty

	firstTxnGrpTime := time.Now()

	// Feed the transactions in order
	evalRound := pool.pendingBlockEvaluator.Round()
	var deferReason string
	// evalTime is the time spent evaluating groups, and appEvalTime the part
	// of it spent on groups with application calls.
	var evalTime, appEvalTime time.Duration
	// Until the proposal is generated, groups with application calls get two
	// thirds of ProposalAssemblyTime. Only such groups take long to evaluate,
	// and with all of it they would keep the groups behind them, which take
	// next to none of it each, out of the proposal. The groups over that are
	// deferred.
	//
	// This has a cost while such groups are over their share. A proposal has
	// fewer of them than it has time for, since the deferred ones are not
	// evaluated later in the same call. And a group that fails behind a
	// deferred one is kept, see below, so groups that keep failing only leave
	// the pool as they get to its head, or expire.
	appCallShare := pool.proposalAssemblyTime - pool.proposalAssemblyTime/3
	var deferredCount int
	// deferredBytes is the size of the deferred groups.
	var deferredBytes int
	// ingest fills groupBlockBytes again for the groups that are evaluated.
	// The groups that are deferred keep the size they had.
	lastGroupBlockBytes := pool.groupBlockBytes
	pool.groupBlockBytes = make(map[transactions.Txid]int, len(lastGroupBlockBytes))
	// deferredSenders has the senders of the groups that were deferred while
	// later groups are still evaluated. A later group of such a sender is
	// deferred too: evaluated and proposed ahead of the deferred group, it
	// could leave the sender unable to pay for that group, as a payment that
	// closes the account does.
	//
	// The groups of other senders are not held back, although one of them
	// can also change what a deferred group depends on: a program can read
	// the balance of an account that a later payment closes. Such a deferred
	// group fails once the proposal is committed, and is then dropped. While
	// groups with application calls are over their share, the pool keeps the
	// order of the groups of one sender, and not the order between senders.
	//
	// Remember() does not check deferredSenders: a group that it adds while the
	// block is open can get into the block ahead of a deferred group of the same
	// sender.
	deferredSenders := make(map[basics.Address]struct{})
	// deferGroup keeps txgroup pending, in its place, without evaluating it,
	// unless it has expired, in which case it returns the error. Test() and
	// Remember() then check a new group against pendingBlockEvaluator without
	// it. A new group that conflicts with it is accepted, and a later call
	// drops it, as it drops a group that a block made invalid.
	deferGroup := func(txgroup []transactions.SignedTxn) error {
		// The blocks that the evaluated groups fill come first, as in
		// addToPendingBlockEvaluatorOnce.
		if err := checkLastValid(txgroup, evalRound+pool.numPendingWholeBlocks); err != nil {
			return err
		}
		pool.rememberedTxGroups = append(pool.rememberedTxGroups, txgroup)
		var groupID transactions.Txid
		for i, tx := range txgroup {
			txid := tx.ID()
			pool.rememberedTxids[txid] = tx
			if i == 0 {
				groupID = txid
			}
		}
		// The size is the one that the block evaluator counted when it last
		// evaluated the group, which includes what the evaluation added to
		// its transactions.
		groupBytes, sized := lastGroupBlockBytes[groupID]
		if sized {
			pool.groupBlockBytes[groupID] = groupBytes
		} else {
			// ingest records the size of every group before the group
			// becomes pending, so this is not expected.
			for _, tx := range txgroup {
				groupBytes += tx.GetEncodedLength()
			}
			pool.log.Errorf("TransactionPool.recomputeBlockEvaluator: pending group %v with %d transactions has no size in groupBlockBytes, which has %d entries for %d pending groups; it was not evaluated for round %d and is counted with its encoded length of %d bytes",
				groupID, len(txgroup), len(lastGroupBlockBytes), len(txgroups), evalRound, groupBytes)
		}
		deferredBytes += groupBytes
		deferredCount++
		if deferReason == "" {
			for i := range txgroup {
				deferredSenders[txgroup[i].Txn.Sender] = struct{}{}
			}
		}
		return nil
	}
	setLoopStartTime := func() {
		if !pool.assemblyDeadline.IsZero() {
			// The deadline was set by node, allocating ProposalAssemblyTime milliseconds for completing proposal
			// assembly. We want to figure out how long have we spent before trying to evaluate the first transaction.
			// ( ideally it's near zero. The goal here is to see if we get to a near time-out situation before processing the
			// first transaction group )
			asmStats.TransactionsLoopStartTime = int64(firstTxnGrpTime.Sub(pool.assemblyDeadline.Add(-pool.proposalAssemblyTime)))
		}
	}
	for _, txgroup := range txgroups {
		if len(txgroup) == 0 {
			asmStats.InvalidCount++
			continue
		}
		if _, alreadyCommitted := committedTxIDs[txgroup[0].ID()]; alreadyCommitted {
			asmStats.EarlyCommittedCount++
			txPoolReevalCommitted.Inc(nil)
			continue
		}
		if deferReason == "" {
			if evalTime > pool.reevalTimeBudget {
				// Evaluation here is not paid for: a group that fails is dropped
				// without a fee, and a group that stays pending can cost far
				// more to evaluate for this round than it did when it was
				// admitted. So the time spent on either under pool.mu is
				// bounded.
				deferReason = "reevalTimeBudget spent"
				// No other group gets into the proposal, so AssembleBlock does
				// not have to wait until the rest are deferred.
				pool.assemblyMu.Lock()
				setLoopStartTime()
				pool.generateProposal(&asmStats)
				pool.assemblyMu.Unlock()
			} else if pool.ledger.Latest() >= evalRound {
				// Nothing evaluated from here on can be proposed, and the
				// OnNewBlock for the newer block evaluates all pending groups
				// again.
				deferReason = "ledger reached the round"
			}
		}
		appCall := hasAppCall(txgroup)
		// Without a request from AssembleBlock the proposal is only generated
		// after the last group, so the share of the groups with application
		// calls also ends once ProposalAssemblyTime has passed.
		overAppCallShare := appCall && appEvalTime > appCallShare &&
			!pool.assemblyResults.assemblyCompletedOrAbandoned && time.Since(firstTxnGrpTime) < pool.proposalAssemblyTime
		behindOwnDeferred := len(deferredSenders) > 0 && slices.ContainsFunc(txgroup, func(tx transactions.SignedTxn) bool {
			_, ok := deferredSenders[tx.Txn.Sender]
			return ok
		})
		var err error
		if deferReason != "" || overAppCallShare || behindOwnDeferred {
			err = deferGroup(txgroup)
			if err == nil {
				continue
			}
		} else {
			addStart := time.Now()
			generationBefore := asmStats.BlockGenerationDuration
			err = pool.add(txgroup, &asmStats)
			// pool.add also generates the proposal when the block is full or
			// the assembly deadline has passed, which is not evaluation of
			// txgroup.
			d := time.Since(addStart) - time.Duration(asmStats.BlockGenerationDuration-generationBefore)
			evalTime += d
			if appCall {
				appEvalTime += d
			}
			var dead *bookkeeping.TxnDeadError
			var inLedger *ledgercore.TransactionInLedgerError
			if err != nil && deferredCount > 0 && !errors.As(err, &dead) && !errors.As(err, &inLedger) {
				// The group was valid behind every group that was ahead of it
				// when Remember() added it, and one of those has not been
				// evaluated now. It may be what the group needs, so the group
				// is not dropped for failing without it. A group that has
				// expired, which pool.add also reports for the round after
				// a block that the group did not fit in, or that is in the
				// ledger already, is dropped whatever is ahead of it.
				err = deferGroup(txgroup)
				if err == nil {
					continue
				}
			}
		}
		if err != nil {
			for _, tx := range txgroup {
				pool.statusCache.put(tx, err.Error())
			}

			txPoolReevalCounter.Add(ClassifyTxPoolError(err), 1)

			// metrics here are duplicated for historic reasons. stats is hardly used and should be removed in favor of asmstats
			switch terr := err.(type) {
			case *ledgercore.TransactionInLedgerError:
				asmStats.CommittedCount++
				stats.RemovedInvalidCount++
			case *bookkeeping.TxnDeadError:
				if terr.LastValid.SubSaturate(terr.FirstValid) > 20 {
					// cutoff value  here is picked as a somewhat arbitrary cutoff trying to separate longer lived transactions from very short lived ones
					asmStats.ExpiredLongLivedCount++
				}
				asmStats.ExpiredCount++
				stats.ExpiredCount++
			case *ledgercore.LeaseInLedgerError:
				asmStats.LeaseErrorCount++
				stats.RemovedInvalidCount++
				pool.log.Infof("Pending transaction in pool no longer valid: %v", err)
			case logic.EvalError:
				asmStats.LogicErrorCount++
				stats.RemovedInvalidCount++
				pool.log.Infof("Pending transaction in pool no longer valid: %v", err)
			default:
				asmStats.InvalidCount++
				stats.RemovedInvalidCount++
				pool.log.Infof("Pending transaction in pool no longer valid: %v", err)
			}
		} else {
			txPoolReevalSuccess.Inc(nil)
		}
	}
	if deferredCount > 0 {
		if deferReason == "" {
			deferReason = "application calls over their part of ProposalAssemblyTime"
		}
		txPoolReevalDeferred.AddUint64(uint64(deferredCount), nil)
		pool.log.Infof("TransactionPool.recomputeBlockEvaluator: %s during re-evaluation for round %d; %d of %d pending groups left for the next recompute",
			deferReason, evalRound, deferredCount, len(txgroups))
	}
	pool.deferredBytes = deferredBytes
	pool.deferredUnverified = pool.replayNeedsVerify && deferredCount > 0

	pool.assemblyMu.Lock()
	setLoopStartTime()
	// In dev mode the caller keeps pool.mu locked, so no group could be added to
	// an open block.
	if !pool.assemblyResults.ok && !forceAssembly {
		pool.assemblyResults.open = true
		pool.assemblyResults.stats = asmStats
		pool.assemblyResults.generateBlockDuration = pool.projectedGenerateBlockDuration()
		// Without a deadline, AssembleBlock has yet to ask for this block, and
		// calls scheduleProposalClose when it does.
		if !pool.assemblyDeadline.IsZero() && pool.assemblyRound == evalRound && !pool.scheduleProposalClose() {
			pool.closeProposal(asmStats.StopReason)
		}
	} else {
		pool.generateProposal(&asmStats)
	}
	pool.assemblyMu.Unlock()

	pool.rememberCommit(true)
	return
}

// hasAppCall returns whether txgroup has an application call. Only such a
// group can be expensive to evaluate.
func hasAppCall(txgroup []transactions.SignedTxn) bool {
	return slices.ContainsFunc(txgroup, func(tx transactions.SignedTxn) bool {
		return tx.Txn.Type == protocol.ApplicationCallTx
	})
}

func (pool *TransactionPool) getStateProofStats(txib *transactions.SignedTxnInBlock, encodedLen int) telemetryspec.StateProofStats {
	stateProofStats := telemetryspec.StateProofStats{
		ProvenWeight:   0,
		SignedWeight:   txib.Txn.StateProofTxnFields.StateProof.SignedWeight,
		NumReveals:     len(txib.Txn.StateProofTxnFields.StateProof.Reveals),
		NumPosToReveal: len(txib.Txn.StateProofTxnFields.StateProof.PositionsToReveal),
		TxnSize:        encodedLen,
	}

	lastSPRound := txib.Txn.StateProofTxnFields.Message.LastAttestedRound
	verificationCtx, err := pool.ledger.GetStateProofVerificationContext(lastSPRound)
	if err != nil {
		return stateProofStats
	}

	totalWeight := verificationCtx.OnlineTotalWeight.Raw
	stateProofStats.ProvenWeight, _ = basics.Muldiv(totalWeight, uint64(config.Consensus[verificationCtx.Version].StateProofWeightThreshold), 1<<32)
	return stateProofStats
}

// AssembleBlock assembles a block for a given round, trying not to
// take longer than deadline to finish.
func (pool *TransactionPool) AssembleBlock(round basics.Round, deadline time.Time) (assembled *ledgercore.UnfinishedBlock, err error) {
	var stats telemetryspec.AssembleBlockMetrics

	if pool.logAssembleStats {
		start := time.Now()
		defer func() {
			if err != nil {
				return
			}

			// Measure time here because we want to know how close to deadline we are
			dt := time.Since(start)
			stats.Nanoseconds = dt.Nanoseconds()

			payset := assembled.UnfinishedBlock().Payset
			if len(payset) != 0 {
				totalFees := uint64(0)

				for i, txib := range payset {
					fee := txib.Txn.Fee.Raw
					encodedLen, _ := txib.GetEncodedLength(false)

					stats.IncludedCount++
					totalFees += fee

					if i == 0 {
						stats.MinFee = fee
						stats.MaxFee = fee
						stats.MinLength = encodedLen
						stats.MaxLength = encodedLen
					} else {
						if fee < stats.MinFee {
							stats.MinFee = fee
						} else if fee > stats.MaxFee {
							stats.MaxFee = fee
						}
						if encodedLen < stats.MinLength {
							stats.MinLength = encodedLen
						} else if encodedLen > stats.MaxLength {
							stats.MaxLength = encodedLen
						}
					}
					stats.TotalLength += uint64(encodedLen)
					if txib.Txn.Type == protocol.StateProofTx {
						stats.StateProofStats = pool.getStateProofStats(&payset[i], encodedLen)
					}
				}
				stats.AverageFee = totalFees / uint64(stats.IncludedCount)
			}
			stats.StateProofNextRound = uint64(assembled.UnfinishedBlock().StateProofTracking[protocol.StateProofBasic].StateProofNextRound)
			var details struct {
				Round uint64
			}
			details.Round = uint64(round)
			pool.log.Metrics(telemetryspec.Transaction, stats, details)
		}()
	}

	pool.assemblyMu.Lock()

	// if the transaction pool is more than two rounds behind, we don't want to wait.
	if pool.assemblyResults.roundStartedEvaluating <= round.SubSaturate(2) {
		pool.log.Infof("AssembleBlock: requested round is more than a single round ahead of the transaction pool %d <= %d-2", pool.assemblyResults.roundStartedEvaluating, round)
		stats.StopReason = telemetryspec.AssembleBlockPoolBehind
		pool.assemblyMu.Unlock()
		return pool.assembleEmptyBlock(round)
	}

	defer pool.assemblyMu.Unlock()

	if pool.assemblyResults.roundStartedEvaluating > round {
		// we've already assembled a round in the future. Since we're clearly won't go backward, it means
		// that the agreement is far behind us, so we're going to return here with error code to let
		// the agreement know about it.
		// since the network is already ahead of us, there is no issue here in not generating a block ( since the block would get discarded anyway )
		pool.log.Infof("AssembleBlock: requested round is behind transaction pool round %d < %d", round, pool.assemblyResults.roundStartedEvaluating)
		return nil, ErrStaleBlockAssemblyRequest
	}

	pool.assemblyDeadline = deadline
	pool.assemblyRound = round
	// Reset the deadline on return so that a later round's recompute does not
	// see an expired deadline and cut its block short.
	defer func() { pool.assemblyDeadline = time.Time{} }()

	// If recomputeBlockEvaluator is still running, it calls scheduleProposalClose
	// when it is done.
	if pool.assemblyResults.open && pool.assemblyResults.roundStartedEvaluating == round && !pool.scheduleProposalClose() {
		// pool.mu must be locked before pool.assemblyMu.
		pool.assemblyMu.Unlock()
		pool.closeProposalForRound(round)
		pool.assemblyMu.Lock()
	}

	for time.Now().Before(deadline) && (!pool.assemblyResults.ok || pool.assemblyResults.roundStartedEvaluating != round) {
		condvar.TimedWait(&pool.assemblyCond, time.Until(deadline))
	}

	if !pool.assemblyResults.ok {
		// we've passed the deadline, so we're either going to have a partial block, or that we won't make it on time.
		// start preparing an empty block in case we'll miss the extra time (assemblyWaitEps).
		// the assembleEmptyBlock is using the database, so we want to unlock here and take the lock again later on.
		pool.assemblyMu.Unlock()
		emptyBlock, emptyBlockErr := pool.assembleEmptyBlock(round)
		pool.assemblyMu.Lock()

		if pool.assemblyResults.roundStartedEvaluating > round {
			// this case is expected to happen only if the transaction pool was able to construct *two* rounds during the time we were trying to assemble the empty block.
			// while this is extremely unlikely, we need to handle this. the handling it quite straight-forward :
			// since the network is already ahead of us, there is no issue here in not generating a block ( since the block would get discarded anyway )
			pool.log.Infof("AssembleBlock: requested round is behind transaction pool round after timing out %d < %d", round, pool.assemblyResults.roundStartedEvaluating)
			return nil, ErrStaleBlockAssemblyRequest
		}

		deadline = deadline.Add(assemblyWaitEps)
		for time.Now().Before(deadline) && (!pool.assemblyResults.ok || pool.assemblyResults.roundStartedEvaluating != round) {
			condvar.TimedWait(&pool.assemblyCond, time.Until(deadline))
		}

		// check to see if the extra time helped us to get a block.
		if !pool.assemblyResults.ok {
			// it didn't. Lucky us - we already prepared an empty block, so we can return this right now.
			pool.log.Warnf("AssembleBlock: ran out of time for round %d", round)
			stats.StopReason = telemetryspec.AssembleBlockTimeoutEmpty
			if emptyBlockErr != nil {
				emptyBlockErr = fmt.Errorf("AssembleBlock: failed to construct empty block : %w", emptyBlockErr)
			}
			return emptyBlock, emptyBlockErr
		}
	}

	if pool.assemblyResults.err != nil {
		pool.log.Warnf("AssembleBlock: encountered error for round %d, assembling empty block instead: %v", round, pool.assemblyResults.err)
		stats.StopReason = telemetryspec.AssembleBlockGenerationError
		return pool.assembleEmptyBlock(round)
	}
	if pool.assemblyResults.roundStartedEvaluating > round {
		// this scenario should not happen unless the txpool is receiving the new blocks via OnNewBlock
		// with "jumps" between consecutive blocks ( which is why it's a warning )
		// The "normal" use case is evaluated on the top of the function.
		pool.log.Warnf("AssembleBlock: requested round is behind transaction pool round %d < %d", round, pool.assemblyResults.roundStartedEvaluating)
		return nil, ErrStaleBlockAssemblyRequest
	} else if pool.assemblyResults.roundStartedEvaluating == round.SubSaturate(1) {
		pool.log.Warnf("AssembleBlock: assembled block round did not catch up to requested round: %d != %d", pool.assemblyResults.roundStartedEvaluating, round)
		stats.StopReason = telemetryspec.AssembleBlockEvalOld
		return pool.assembleEmptyBlock(round)
	} else if pool.assemblyResults.roundStartedEvaluating < round {
		return nil, fmt.Errorf("AssembleBlock: assembled block round much behind requested round: %d != %d",
			pool.assemblyResults.roundStartedEvaluating, round)
	}

	if pool.assemblyResults.skipped {
		// Agreement only calls AssembleBlock when it has voting keys for this round,
		// so this rare case only happens if a key was added between the pool's
		// recompute calling node.VotingAccountsForRound and agreement calling
		// node.VotingKeys.
		stats.StopReason = telemetryspec.AssembleBlockNoProposers
		return pool.assembleEmptyBlock(round)
	}

	stats = pool.assemblyResults.stats
	return pool.assemblyResults.blk, nil
}

// assembleEmptyBlock construct a new block for the given round. Internally it's using the ledger database calls, so callers
// need to be aware that it might take a while before it would return.
func (pool *TransactionPool) assembleEmptyBlock(round basics.Round) (assembled *ledgercore.UnfinishedBlock, err error) {
	prevRound := round - 1
	prev, err := pool.ledger.BlockHdr(prevRound)
	if err != nil {
		err = fmt.Errorf("TransactionPool.assembleEmptyBlock: cannot get prev header for %d: %v", prevRound, err)
		return nil, err
	}
	next := bookkeeping.MakeBlock(prev)
	blockEval, err := pool.ledger.StartEvaluator(next.BlockHeader, 0, 0, nil)
	if err != nil {
		var nonSeqBlockEval ledgercore.ErrNonSequentialBlockEval
		if errors.As(err, &nonSeqBlockEval) {
			if nonSeqBlockEval.EvaluatorRound <= nonSeqBlockEval.LatestRound {
				// in the case that the ledger have already moved beyond that round, just let the agreement know that
				// we don't generate a block and it's perfectly fine.
				return nil, ErrStaleBlockAssemblyRequest
			}
		}
		err = fmt.Errorf("TransactionPool.assembleEmptyBlock: cannot start evaluator for %d: %w", round, err)
		return nil, err
	}
	return blockEval.GenerateBlock(pool.getVotingAccountsForRound(round))
}

// AssembleDevModeBlock assemble a new block from the existing transaction pool. The pending evaluator is being
func (pool *TransactionPool) AssembleDevModeBlock() (assembled *ledgercore.UnfinishedBlock, err error) {
	pool.mu.Lock()
	defer pool.mu.Unlock()

	// drop the current block evaluator and start with a new one.
	pool.recomputeBlockEvaluator(nil, 0, true)

	// The above was already pregenerating the entire block,
	// so there won't be any waiting on this call.
	assembled, err = pool.AssembleBlock(pool.pendingBlockEvaluator.Round(), time.Now().Add(pool.proposalAssemblyTime))
	return
}

// Shutdown stops the transaction pool from accepting new transactions and blocks.
// It takes the pool.mu lock in order to ensure there is no pending remember or block operations in flight
// and sets the shutdown flag to true.
func (pool *TransactionPool) Shutdown() {
	pool.mu.Lock()
	defer pool.mu.Unlock()

	pool.shutdown = true
}
