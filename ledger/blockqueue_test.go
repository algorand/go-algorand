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
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-deadlock"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/ledger/store/blockdb"
	ledgertesting "github.com/algorand/go-algorand/ledger/testing"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/db"
)

func randomBlock(r basics.Round) blockEntry {
	b := bookkeeping.Block{}
	c := agreement.Certificate{}

	b.BlockHeader.Round = r
	b.BlockHeader.TimeStamp = int64(crypto.RandUint64())
	b.RewardsPool = testPoolAddr
	b.FeeSink = testSinkAddr
	c.Round = r

	return blockEntry{
		block: b,
		cert:  c,
	}
}

func randomInitChain(proto protocol.ConsensusVersion, nblock basics.Round) []blockEntry {
	res := make([]blockEntry, 0)
	for i := range nblock {
		blkent := randomBlock(i)
		blkent.cert = agreement.Certificate{}
		blkent.block.CurrentProtocol = proto
		res = append(res, blkent)
	}
	return res
}

func TestPutBlockTooOld(t *testing.T) {
	partitiontest.PartitionTest(t)

	genesisInitState, _, _ := ledgertesting.Genesis(10)

	dbName := fmt.Sprintf("%s.%d", t.Name(), crypto.RandUint64())
	const inMem = true
	cfg := config.GetDefaultLocal()
	cfg.Archival = true
	l, err := OpenLedger(logging.Base(), dbName, inMem, genesisInitState, cfg)
	require.NoError(t, err)
	defer l.Close()

	blk := bookkeeping.Block{}
	var cert agreement.Certificate
	err = l.blockQ.putBlock(blk, cert) // try putBlock for a block in a previous round

	expectedErr := &ledgercore.BlockInLedgerError{}
	require.True(t, errors.As(err, expectedErr))

	blkent := randomBlock(1)
	blk = blkent.block
	cert = blkent.cert
	err = l.blockQ.putBlock(blk, cert) // add block for round 1 to blockQueue
	require.NoError(t, err)

	err = l.blockQ.putBlock(blk, cert) // try adding same block again (should fail)
	require.True(t, errors.As(err, expectedErr))
}

// TestGetEncodedBlockCert tests getEncodedBlockCert with valid and invalid round numbers.
func TestGetEncodedBlockCert(t *testing.T) {
	partitiontest.PartitionTest(t)

	genesisInitState, _, _ := ledgertesting.Genesis(10)

	const inMem = true
	cfg := config.GetDefaultLocal()
	l, err := OpenLedger(logging.Base(), t.Name(), inMem, genesisInitState, cfg)
	require.NoError(t, err)
	defer l.Close()

	blkent := randomBlock(1)
	blk := blkent.block
	cert := blkent.cert
	err = l.blockQ.putBlock(blk, cert)
	require.NoError(t, err)

	var blkBytes []byte
	var certBytes []byte

	blkBytes, certBytes, err = l.blockQ.getEncodedBlockCert(0)
	require.Equal(t, protocol.Encode(&genesisInitState.Block), blkBytes)
	require.Equal(t, protocol.Encode(&agreement.Certificate{}), certBytes)
	require.NoError(t, err)

	blkBytes, certBytes, err = l.blockQ.getEncodedBlockCert(1)
	require.Equal(t, protocol.Encode(&blk), blkBytes)
	require.Equal(t, protocol.Encode(&cert), certBytes)
	require.NoError(t, err)

	_, _, err = l.blockQ.getEncodedBlockCert(100) // should not be entry for this round

	expectedErr := &ledgercore.ErrNoEntry{}
	require.True(t, errors.As(err, expectedErr))
}

// it is not great to use trackers here but at the moment there is no abstraction for the ledger
type uptoTracker struct {
	emptyTracker
}

// committedUpTo in the emptyTracker just stores the committed round.
func (t *uptoTracker) committedUpTo(committedRnd basics.Round) (minRound, lookback basics.Round) {
	return 5_000, basics.Round(0)
}

// TestBlockQueueSyncerDeletion ensures that the block queue syncer deletes no more than maxDeletionBatchSize blocks at time
func TestBlockQueueSyncerDeletion(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	roundDown := func(r uint64) basics.Round {
		return blockdb.RoundDownRetention(basics.Round(r))
	}
	tests := []struct {
		name             string
		expectedEarliest basics.Round
		tracker          ledgerTracker
		window           uint64
	}{
		{"max_batch", roundDown(maxDeletionBatchSize), nil, 0}, // no trackers, max deletion
		{"5k_tracker", roundDown(5_000), &uptoTracker{}, 0},    // tracker sets minToSave to 5k
		{"max_batch_compressed", roundDown(maxDeletionBatchSize), nil, 4},
		{"5k_tracker_compressed", roundDown(5_000), &uptoTracker{}, 4},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			const dbMem = true
			blockDBs, err := db.OpenPair(t.Name()+".block.sqlite", dbMem)
			require.NoError(t, err)

			log := logging.TestingLog(t)
			err = blockDBs.Wdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
				return initBlocksDB(tx, log, []bookkeeping.Block{}, false, test.window)
			})
			require.NoError(t, err)

			// add 15k blocks
			const maxBlocks = maxDeletionBatchSize + maxDeletionBatchSize/2 // 15_000
			err = blockDBs.Wdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
				store, serr := blockdb.NewStore(tx, test.window)
				if serr != nil {
					return serr
				}
				defer store.Close()
				for i := 0; i < maxBlocks; i++ {
					blk := bookkeeping.Block{BlockHeader: bookkeeping.BlockHeader{Round: basics.Round(i)}}
					cert := agreement.Certificate{}
					err0 := store.BlockPut(tx, &blk, &cert)
					if err0 != nil {
						return err0
					}
				}
				return nil
			})
			require.NoError(t, err)

			var earliest, latest basics.Round
			err = blockDBs.Rdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
				var err0 error
				earliest, err0 = blockdb.BlockEarliest(tx)
				if err0 != nil {
					return err0
				}
				latest, err0 = blockdb.BlockLatest(tx)
				return err0
			})
			require.NoError(t, err)
			require.Equal(t, basics.Round(0), earliest)
			require.Equal(t, basics.Round(maxBlocks-1), latest)

			// trigger deletion and ensure no more than 10k blocks gone
			//make a minimal ledger for blockqueue

			l := &Ledger{
				log:      log,
				blockDBs: blockDBs,
				trackers: trackerRegistry{log: log},
				cfg:      config.Local{BlockDBCompressionWindow: test.window},
			}
			if test.tracker != nil {
				l.trackers.trackers = append(l.trackers.trackers, test.tracker)
			}
			blockq, _ := newBlockQueue(l)
			err = blockq.start()
			require.NoError(t, err)

			// add a block. Eventually the syncer will called on an empty ledger
			// forcing deleting all 15_000 rounds. The deletion scoping should limit it to 10_000 rounds instead
			err = blockq.putBlock(bookkeeping.Block{BlockHeader: bookkeeping.BlockHeader{Round: maxBlocks}}, agreement.Certificate{})
			require.NoError(t, err)

			require.Eventually(t, func() bool {
				var latest basics.Round
				err = blockDBs.Rdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
					var err0 error
					latest, err0 = blockdb.BlockLatest(tx)
					return err0
				})
				require.NoError(t, err)
				return latest == maxBlocks
			}, 1*time.Second, 10*time.Millisecond)

			blockq.stop()

			err = blockDBs.Rdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
				var err0 error
				earliest, err0 = blockdb.BlockEarliest(tx)
				return err0
			})
			require.NoError(t, err)
			require.Equal(t, test.expectedEarliest, earliest)
		})
	}
}

// TestBlockQueueCertSpansPruneAndReuse checks that with compression the
// syncer's deletion prunes the certspans rows no retained cert may refer
// to, and that the blockQueue's Store reuses the remaining rows after a
// stop/start cycle, as in a ledger reload.
func TestBlockQueueCertSpansPruneAndReuse(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	blockDBs, err := db.OpenPair(t.Name()+".block.sqlite", true)
	require.NoError(t, err)
	defer blockDBs.Close()
	log := logging.TestingLog(t)
	const window = 4
	require.NoError(t, blockDBs.Wdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
		return initBlocksDB(tx, log, []bookkeeping.Block{}, false, window)
	}))

	// b votes in every round and a only in round 0, so round 0 inserts row
	// 1 for b and row 2 for a. A row is reused for 4096 rounds, so b gets
	// row 3 at round 4096.
	b, a := newTestVoter(), newTestVoter()
	const latest = basics.Round(4096 + 40)
	require.NoError(t, blockDBs.Wdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
		store, serr := blockdb.NewStore(tx, window)
		if serr != nil {
			return serr
		}
		defer store.Close()
		for i := basics.Round(0); i <= latest; i++ {
			voters := []*testVoter{b}
			if i == 0 {
				voters = append(voters, a)
			}
			blk := bookkeeping.Block{BlockHeader: bookkeeping.BlockHeader{Round: i}}
			cert := certWithVotes(i, voters)
			if err0 := store.BlockPut(tx, &blk, &cert); err0 != nil {
				return err0
			}
		}
		return nil
	}))

	l := &Ledger{
		log:      log,
		blockDBs: blockDBs,
		trackers: trackerRegistry{log: log},
		cfg:      config.Local{BlockDBCompressionWindow: window},
	}
	blockq, err := newBlockQueue(l)
	require.NoError(t, err)
	spanIDs := func() []int64 {
		ids := []int64{}
		require.NoError(t, blockDBs.Rdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
			rows, err0 := tx.Query("SELECT id FROM certspans ORDER BY id")
			if err0 != nil {
				return err0
			}
			defer rows.Close()
			for rows.Next() {
				var id int64
				if err0 = rows.Scan(&id); err0 != nil {
					return err0
				}
				ids = append(ids, id)
			}
			return rows.Err()
		}))
		return ids
	}
	// putAndSync adds block rnd and waits for the syncer to commit it. stop
	// waits for the syncer to exit, which happens after the deletion that
	// follows the commit.
	putAndSync := func(rnd basics.Round, voters ...*testVoter) {
		require.NoError(t, blockq.start())
		require.NoError(t, blockq.putBlock(bookkeeping.Block{BlockHeader: bookkeeping.BlockHeader{Round: rnd}}, certWithVotes(rnd, voters)))
		blockq.waitCommit(rnd)
		blockq.stop()
	}

	// With no trackers the syncer deletes blocks before round 4128, which
	// prunes rows inserted at round 32 or earlier.
	putAndSync(latest+1, b)
	require.Equal(t, []int64{3}, spanIDs())

	// After the restart b reuses row 3, and a, whose row was pruned, gets
	// row 4.
	putAndSync(latest+2, b, a)
	require.Equal(t, []int64{3, 4}, spanIDs())
}

// TestBlockQueueCompressionWalk drives a blockQueue with compression on, and
// so with the certspans table, through random sequences of queued blocks,
// voter key rollovers, stop/start cycles, and flushes that fail and are
// retried. After
// every step it waits for the syncer to commit the queued blocks and checks
// that every retained round reads back exactly the block and cert bytes
// that were queued.
func TestBlockQueueCompressionWalk(t *testing.T) {
	partitiontest.PartitionTest(t)

	rapid.Check(t, func(rt *rapid.T) {
		window := rapid.SampledFrom([]uint64{1, 4}).Draw(rt, "window")
		blockDBs, err := db.OpenPair(fmt.Sprintf("%s.%d.block.sqlite", t.Name(), crypto.RandUint64()), true)
		require.NoError(t, err)
		defer blockDBs.Close()

		logs := &syncBuffer{}
		log := logging.NewLogger()
		log.SetOutput(logs)
		log.SetLevel(logging.Warn)
		blockDBs.Rdb.SetLogger(log)
		blockDBs.Wdb.SetLogger(log)

		genesis := bookkeeping.Block{}
		require.NoError(t, blockDBs.Wdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
			err := initBlocksDB(tx, log, []bookkeeping.Block{genesis}, false, window)
			if err != nil {
				return err
			}
			_, err = tx.Exec(`CREATE TABLE walkfail (f integer);
				INSERT INTO walkfail VALUES (0);
				CREATE TRIGGER walkfail_blocks BEFORE INSERT ON blocks WHEN (SELECT f FROM walkfail)
				BEGIN SELECT RAISE(ABORT, 'injected flush failure'); END`)
			return err
		}))
		l := &Ledger{
			log:      log,
			blockDBs: blockDBs,
			trackers: trackerRegistry{log: log},
			cfg:      config.Local{BlockDBCompressionWindow: window},
		}
		blockq, err := newBlockQueue(l)
		require.NoError(t, err)
		require.NoError(t, blockq.start())
		defer blockq.stop()

		w := &blockQueueWalk{
			t:       t,
			blockDB: blockDBs,
			blockq:  blockq,
			logs:    logs,
			written: map[basics.Round][2][]byte{0: {protocol.Encode(&genesis), protocol.Encode(&agreement.Certificate{})}},
		}
		for range 4 {
			w.voters = append(w.voters, newTestVoter())
		}
		rt.Repeat(rapid.StateMachineActions(w))
	})
}

// testVoter is a cert vote sender with the sig.p2 and sig.p2s of its
// current key dilution batch.
type testVoter struct {
	addr basics.Address
	sig  crypto.OneTimeSignature // only PK2 and PK2Sig are used
}

func newTestVoter() *testVoter {
	v := &testVoter{}
	crypto.RandBytes(v.addr[:])
	crypto.RandBytes(v.sig.PK2[:])
	crypto.RandBytes(v.sig.PK2Sig[:])
	return v
}

// certWithVotes returns a cert for rnd with one vote from each voter. Every
// field other than the voters' addresses, sig.p2 and sig.p2s is random.
func certWithVotes(rnd basics.Round, voters []*testVoter) agreement.Certificate {
	c := agreement.Certificate{Round: rnd, Step: 2}
	crypto.RandBytes(c.Proposal.BlockDigest[:])
	// agreement does not export the vote type, so grow the slice in place.
	c.Votes = slices.Grow(c.Votes, len(voters))[:len(voters)]
	for i, v := range voters {
		vote := &c.Votes[i]
		vote.Sender = v.addr
		crypto.RandBytes(vote.Cred.Proof[:])
		crypto.RandBytes(vote.Sig.Sig[:])
		crypto.RandBytes(vote.Sig.PK[:])
		crypto.RandBytes(vote.Sig.PK1Sig[:])
		vote.Sig.PK2 = v.sig.PK2
		vote.Sig.PK2Sig = v.sig.PK2Sig
	}
	return c
}

// syncBuffer is an io.Writer for a logger that the syncer goroutine writes
// while the test reads it.
type syncBuffer struct {
	mu  deadlock.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) Contains(s string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Contains(b.buf.String(), s)
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

type blockQueueWalk struct {
	t       *testing.T
	blockDB db.Pair
	blockq  *blockQueue
	logs    *syncBuffer
	voters  []*testVoter
	latest  basics.Round
	written map[basics.Round][2][]byte // encoded block and cert by round
}

func (w *blockQueueWalk) put(t *rapid.T) {
	rnd := w.latest + 1
	idx := rapid.SliceOfNDistinct(rapid.IntRange(0, len(w.voters)-1), 0, len(w.voters), rapid.ID[int]).Draw(t, "voters")
	vs := make([]*testVoter, len(idx))
	for i, j := range idx {
		vs[i] = w.voters[j]
	}
	cert := certWithVotes(rnd, vs)
	blk := bookkeeping.Block{BlockHeader: bookkeeping.BlockHeader{Round: rnd}}
	require.NoError(t, w.blockq.putBlock(blk, cert))
	w.written[rnd] = [2][]byte{protocol.Encode(&blk), protocol.Encode(&cert)}
	w.latest = rnd
}

// Put queues up to four blocks for the syncer.
func (w *blockQueueWalk) Put(t *rapid.T) {
	for range rapid.IntRange(1, 4).Draw(t, "blocks") {
		w.put(t)
	}
}

func (w *blockQueueWalk) Rollover(t *rapid.T) {
	v := w.voters[rapid.IntRange(0, len(w.voters)-1).Draw(t, "voter")]
	crypto.RandBytes(v.sig.PK2[:])
	crypto.RandBytes(v.sig.PK2Sig[:])
}

// Restart stops and starts the blockQueue, as reloadLedger does.
func (w *blockQueueWalk) Restart(t *rapid.T) {
	w.blockq.stop()
	require.NoError(t, w.blockq.start())
}

// FailFlush makes the syncer's next flushes fail after BlockPut has
// inserted certspans rows, through a trigger that aborts INSERTs into
// blocks while walkfail.f is set. The syncer resets its Store and tries
// again until the trigger is turned off.
func (w *blockQueueWalk) FailFlush(t *rapid.T) {
	setFail := func(f int) {
		require.NoError(t, w.blockDB.Wdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.Exec("UPDATE walkfail SET f = ?", f)
			return err
		}))
	}
	if rapid.IntRange(0, 2).Draw(t, "fail") != 0 {
		t.Skip("failed flushes are rare")
	}
	w.waitCommitted(t)
	w.logs.Reset()
	setFail(1)
	for range rapid.IntRange(1, 3).Draw(t, "blocks") {
		w.put(t)
	}
	require.Eventually(t, func() bool { return w.logs.Contains("could not flush") }, 10*time.Second, time.Millisecond)
	setFail(0)
}

// waitCommitted waits for the syncer to commit every queued block, and
// fails with the syncer's last log line if it does not.
func (w *blockQueueWalk) waitCommitted(t *rapid.T) {
	committed := func() bool {
		c, _ := w.blockq.latestCommitted()
		return c >= w.latest
	}
	for start := time.Now(); !committed(); time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			w.logs.mu.Lock()
			lines := strings.Split(strings.TrimSpace(w.logs.buf.String()), "\n")
			w.logs.mu.Unlock()
			t.Fatalf("syncer did not commit round %d: %s", w.latest, lines[len(lines)-1])
		}
	}
}

func (w *blockQueueWalk) earliest(t *rapid.T) basics.Round {
	var earliest basics.Round
	require.NoError(t, w.blockDB.Rdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
		var err error
		earliest, err = blockdb.BlockEarliest(tx)
		return err
	}))
	return earliest
}

func (w *blockQueueWalk) Check(t *rapid.T) {
	w.waitCommitted(t)
	for rnd := w.earliest(t); rnd <= w.latest; rnd++ {
		blk, cert, err := w.blockq.getEncodedBlockCert(rnd)
		// The syncer deletes old blocks after waitCommit returns.
		if errors.As(err, &ledgercore.ErrNoEntry{}) && rnd < w.earliest(t) {
			continue
		}
		require.NoError(t, err, "round %d", rnd)
		require.Equal(t, w.written[rnd][0], blk, "round %d", rnd)
		require.Equal(t, w.written[rnd][1], cert, "round %d", rnd)
	}
}
