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
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	storetesting "github.com/algorand/go-algorand/ledger/store/testing"
	"github.com/algorand/go-algorand/ledger/store/trackerdb"
	"github.com/algorand/go-algorand/ledger/store/trackerdb/sqlitedriver"
	ledgertesting "github.com/algorand/go-algorand/ledger/testing"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestTxTailCheckdup(t *testing.T) {
	partitiontest.PartitionTest(t)

	accts := ledgertesting.RandomAccounts(10, false)
	ledger := makeMockLedgerForTracker(t, true, 1, protocol.ConsensusCurrentVersion, []map[basics.Address]basics.AccountData{accts})
	proto := config.Consensus[protocol.ConsensusCurrentVersion]
	tail := txTail{}
	require.NoError(t, tail.loadFromDisk(ledger, 0))

	lastRound := basics.Round(proto.MaxTxnLife)
	lookback := basics.Round(100)
	txvalidity := basics.Round(10)
	leasevalidity := basics.Round(32)

	// push 1000 rounds into the txtail
	for rnd := basics.Round(1); rnd < lastRound; rnd++ {
		blk := bookkeeping.Block{
			BlockHeader: bookkeeping.BlockHeader{
				Round: rnd,
				UpgradeState: bookkeeping.UpgradeState{
					CurrentProtocol: protocol.ConsensusCurrentVersion,
				},
			},
			Payset: make(transactions.Payset, 1),
		}

		txids := make(map[transactions.Txid]ledgercore.IncludedTransactions, 1)
		blk.Payset[0].Txn.Note = []byte{byte(rnd % 256), byte(rnd / 256), byte(1)}
		txids[blk.Payset[0].Txn.ID()] = ledgercore.IncludedTransactions{LastValid: rnd + txvalidity, Intra: 0}
		txleases := make(map[ledgercore.Txlease]basics.Round, 1)
		txleases[ledgercore.Txlease{Sender: basics.Address(crypto.Hash([]byte{byte(rnd % 256), byte(rnd / 256), byte(2)})), Lease: crypto.Hash([]byte{byte(rnd % 256), byte(rnd / 256), byte(3)})}] = rnd + leasevalidity

		delta := ledgercore.MakeStateDelta(&blk.BlockHeader, 0, 1, 0)
		delta.Txids = txids
		delta.Txleases = txleases
		tail.newBlock(blk, delta)
		tail.committedUpTo(rnd.SubSaturate(lookback))
	}

	// test txid duplication testing.
	for rnd := basics.Round(1); rnd < lastRound; rnd++ {
		Txn := transactions.Transaction{
			Header: transactions.Header{
				Note: []byte{byte(rnd % 256), byte(rnd / 256), byte(1)},
			},
		}
		err := tail.checkDup(proto, 0, 0, rnd+txvalidity, Txn.ID(), ledgercore.Txlease{})
		require.Errorf(t, err, "round %d", rnd)
		if rnd < lastRound-lookback-txvalidity-1 {
			var missingRoundErr *errTxTailMissingRound
			require.ErrorAsf(t, err, &missingRoundErr, "error a errTxTailMissingRound(%d) : %v ", rnd, err)
		} else {
			var txInLedgerErr *ledgercore.TransactionInLedgerError
			require.Truef(t, errors.As(err, &txInLedgerErr), "error a TransactionInLedgerError(%d) : %v ", rnd, err)
		}
	}

	// test lease detection
	for rnd := basics.Round(1); rnd < lastRound; rnd++ {
		lease := ledgercore.Txlease{Sender: basics.Address(crypto.Hash([]byte{byte(rnd % 256), byte(rnd / 256), byte(2)})), Lease: crypto.Hash([]byte{byte(rnd % 256), byte(rnd / 256), byte(3)})}
		err := tail.checkDup(proto, rnd, basics.Round(0), rnd, transactions.Txid{}, lease)
		require.Errorf(t, err, "round %d", rnd)
		if rnd < lastRound-lookback-1 {
			var missingRoundErr *errTxTailMissingRound
			require.ErrorAsf(t, err, &missingRoundErr, "error a errTxTailMissingRound(%d) : %v ", rnd, err)
		} else {
			var leaseInLedgerErr *ledgercore.LeaseInLedgerError
			require.Truef(t, errors.As(err, &leaseInLedgerErr), "error a LeaseInLedgerError(%d) : %v ", rnd, err)
		}
	}
}

type txTailTestLedger struct {
	Ledger
	protoVersion protocol.ConsensusVersion
	blocks       map[basics.Round]bookkeeping.Block
}

const testTxTailValidityRange = 200
const testTxTailTxnPerRound = 150
const testTxTailExtraRounds = 10

func (t *txTailTestLedger) Latest() basics.Round {
	return basics.Round(config.Consensus[t.protoVersion].MaxTxnLife + testTxTailExtraRounds)
}

func (t *txTailTestLedger) BlockHdr(r basics.Round) (bookkeeping.BlockHeader, error) {
	return bookkeeping.BlockHeader{
		UpgradeState: bookkeeping.UpgradeState{
			CurrentProtocol: t.protoVersion,
		},
	}, nil
}

func (t *txTailTestLedger) Block(r basics.Round) (bookkeeping.Block, error) {
	if bkl, found := t.blocks[r]; found {
		return bkl, nil
	}

	blk := bookkeeping.Block{
		BlockHeader: bookkeeping.BlockHeader{
			UpgradeState: bookkeeping.UpgradeState{
				CurrentProtocol: t.protoVersion,
			},
			Round: r,
		},
		Payset: make(transactions.Payset, testTxTailTxnPerRound),
	}
	for i := range blk.Payset {
		blk.Payset[i] = makeTxTailTestTransaction(r, i)
	}
	if t.blocks == nil {
		t.blocks = make(map[basics.Round]bookkeeping.Block)
	}
	t.blocks[r] = blk

	return blk, nil
}

func (t *txTailTestLedger) initialize(ts *testing.T, protoVersion protocol.ConsensusVersion) error {
	// create a corresponding blockdb.
	inMemory := true
	t.blockDBs, _ = storetesting.DbOpenTest(ts, inMemory)
	t.trackerDBs, _ = sqlitedriver.OpenForTesting(ts, inMemory)
	t.protoVersion = protoVersion

	err := t.trackerDBs.Batch(func(transactionCtx context.Context, tx trackerdb.BatchScope) (err error) {
		arw, err := tx.MakeAccountsWriter()
		if err != nil {
			return err
		}

		accts := ledgertesting.RandomAccounts(20, true)
		proto := config.Consensus[protoVersion]
		newDB := tx.Testing().AccountsInitTest(ts, accts, protoVersion)
		require.True(ts, newDB)

		roundData := make([][]byte, 0, proto.MaxTxnLife)
		startRound := t.Latest() - basics.Round(proto.MaxTxnLife) + 1
		for i := startRound; i <= t.Latest(); i++ {
			blk, err := t.Block(i)
			require.NoError(ts, err)
			tail, err := trackerdb.TxTailRoundFromBlock(blk)
			require.NoError(ts, err)
			encoded, _ := tail.Encode()
			roundData = append(roundData, encoded)
		}
		err = arw.TxtailNewRound(context.Background(), startRound, roundData, 0)
		require.NoError(ts, err)

		return nil
	})
	require.NoError(ts, err)

	return nil
}

func makeTxTailTestTransaction(r basics.Round, txnIdx int) (txn transactions.SignedTxnInBlock) {
	txn.Txn.FirstValid = r
	txn.Txn.LastValid = r + testTxTailValidityRange
	if txnIdx%5 == 0 {
		digest := crypto.Hash([]byte{byte(r), byte(r >> 8), byte(r >> 16), byte(r >> 24), byte(r >> 32), byte(r >> 40), byte(r >> 48), byte(r >> 56)})
		copy(txn.Txn.Lease[:], digest[:])
	}
	// use 7 different senders.
	sender := uint64((int(r) + txnIdx) % 7)
	senderDigest := crypto.Hash([]byte{byte(sender), byte(sender >> 8), byte(sender >> 16), byte(sender >> 24), byte(sender >> 32), byte(sender >> 40), byte(sender >> 48), byte(sender >> 56)})
	copy(txn.Txn.Sender[:], senderDigest[:])
	return txn
}

func TestTxTailLoadFromDisk(t *testing.T) {
	partitiontest.PartitionTest(t)
	var ledger txTailTestLedger
	txtail := txTail{}
	require.NoError(t, ledger.initialize(t, protocol.ConsensusCurrentVersion))

	err := txtail.loadFromDisk(&ledger, ledger.Latest())
	require.NoError(t, err)
	require.Equal(t, int(config.Consensus[protocol.ConsensusCurrentVersion].MaxTxnLife), len(txtail.recent))
	require.Equal(t, testTxTailValidityRange, len(txtail.lastValid))
	require.Equal(t, ledger.Latest(), txtail.lowWaterMark)

	// do some fuzz testing for leases -
	for i := 0; i < 5000; i++ {
		r := basics.Round(crypto.RandUint64() % uint64(ledger.Latest()))
		txIdx := int(crypto.RandUint64() % uint64(len(txtail.recent)))
		txn := makeTxTailTestTransaction(r, txIdx)
		if txn.Txn.Lease != [32]byte{} {
			// transaction has a lease
			txl := ledgercore.Txlease{Sender: txn.Txn.Sender, Lease: txn.Txn.Lease}
			dupResult := txtail.checkDup(
				config.Consensus[protocol.ConsensusCurrentVersion], ledger.Latest(),
				txn.Txn.FirstValid, txn.Txn.LastValid, txn.Txn.ID(),
				txl)
			if r >= ledger.Latest()-testTxTailValidityRange {
				require.Equal(t, ledgercore.MakeLeaseInLedgerError(txn.Txn.ID(), txl, false), dupResult)
			} else {
				require.Equal(t, &errTxTailMissingRound{round: txn.Txn.LastValid}, dupResult)
			}
		} else {
			// transaction has no lease
			dupResult := txtail.checkDup(
				config.Consensus[protocol.ConsensusCurrentVersion], ledger.Latest(),
				txn.Txn.FirstValid, txn.Txn.LastValid, txn.Txn.ID(),
				ledgercore.Txlease{})
			if r >= ledger.Latest()-testTxTailValidityRange {
				if txn.Txn.LastValid > ledger.Latest() {
					require.Equal(t, &ledgercore.TransactionInLedgerError{Txid: txn.Txn.ID()}, dupResult)
				} else {
					require.Nil(t, dupResult)
				}
			} else {
				require.Equal(t, &errTxTailMissingRound{round: txn.Txn.LastValid}, dupResult)
			}
		}
	}
}

func TestTxTailDeltaTracking(t *testing.T) {
	partitiontest.PartitionTest(t)

	for _, protoVersion := range []protocol.ConsensusVersion{protocol.ConsensusV32, protocol.ConsensusFuture} {
		t.Run(string(protoVersion), func(t *testing.T) {

			var ledger txTailTestLedger
			txtail := txTail{}
			require.NoError(t, ledger.initialize(t, protoVersion))

			err := txtail.loadFromDisk(&ledger, ledger.Latest())
			require.NoError(t, err)
			require.Equal(t, int(config.Consensus[protoVersion].MaxTxnLife), len(txtail.recent))
			require.Equal(t, testTxTailValidityRange, len(txtail.lastValid))
			require.Equal(t, ledger.Latest(), txtail.lowWaterMark)

			var lease [32]byte
			for i := int(ledger.Latest()) + 1; i < int(config.Consensus[protoVersion].MaxTxnLife)*3; i++ {
				blk := bookkeeping.Block{
					BlockHeader: bookkeeping.BlockHeader{
						Round:     basics.Round(i),
						TimeStamp: int64(i << 10),
						UpgradeState: bookkeeping.UpgradeState{
							CurrentProtocol: protoVersion,
						},
					},
					Payset: make(transactions.Payset, 1),
				}
				sender := &basics.Address{}
				sender[0] = byte(i)
				sender[1] = byte(i >> 8)
				sender[2] = byte(i >> 16)
				blk.Payset[0].Txn.Sender = *sender
				blk.Payset[0].Txn.Lease = lease
				deltas := ledgercore.MakeStateDelta(&blk.BlockHeader, 0, 0, 0)
				deltas.Txids[blk.Payset[0].Txn.ID()] = ledgercore.IncludedTransactions{
					LastValid: basics.Round(i + 50),
					Intra:     0,
				}
				deltas.AddTxLease(ledgercore.Txlease{Sender: blk.Payset[0].Txn.Sender, Lease: blk.Payset[0].Txn.Lease}, basics.Round(i+50))

				txtail.newBlock(blk, deltas)
				txtail.committedUpTo(basics.Round(i))
				dcc := &deferredCommitContext{
					deferredCommitRange: deferredCommitRange{
						oldBase:              basics.Round(i - 1),
						offset:               1,
						catchpointFirstStage: true,
					},
				}
				err = txtail.prepareCommit(dcc)
				require.NoError(t, err)

				err := ledger.trackerDBs.Transaction(func(ctx context.Context, tx trackerdb.TransactionScope) (err error) {
					err = txtail.commitRound(context.Background(), tx, dcc)
					require.NoError(t, err)
					return nil
				})
				require.NoError(t, err)

				proto := config.Consensus[protoVersion]
				retainSize := txTailRetainSize(proto)
				if uint64(i) > proto.MaxTxnLife*2 {
					// validate internal storage length.
					require.Equal(t, 1, len(txtail.roundTailSerializedDeltas))
					require.Equal(t, int(retainSize+1), len(txtail.blockHeaderData)) // retainSize + 1 in-memory delta
					if enableTxTailHashes {
						require.Equal(t, int(retainSize+1), len(txtail.roundTailHashes))
					}
				}
				txtail.postCommit(context.Background(), dcc)
				if uint64(i) > proto.MaxTxnLife*2 {
					// validate internal storage length.
					require.Zero(t, len(txtail.roundTailSerializedDeltas))
					require.Equal(t, int(retainSize), len(txtail.blockHeaderData))
					if enableTxTailHashes {
						require.Equal(t, int(retainSize), len(txtail.roundTailHashes))
					}
				}
			}
		})
	}
}

func TestTxTailCheckConfirmed(t *testing.T) {
	partitiontest.PartitionTest(t)

	var ledger txTailTestLedger
	txtail := txTail{}
	protoVersion := protocol.ConsensusCurrentVersion
	proto := config.Consensus[protoVersion]
	require.NoError(t, ledger.initialize(t, protoVersion))
	require.NoError(t, txtail.loadFromDisk(&ledger, ledger.Latest()))

	// ensure block retrieval from txTailTestLedger works
	startRound := ledger.Latest() - basics.Round(proto.MaxTxnLife) + 1
	b1, err := ledger.Block(startRound)
	require.NoError(t, err)
	b2, err := ledger.Block(startRound)
	require.NoError(t, err)
	require.Equal(t, b1, b2)

	// addRound adds a round with one transaction that is valid up to lastValid, and returns its txid.
	addRound := func(rnd basics.Round, lastValid basics.Round) transactions.Txid {
		blk := bookkeeping.Block{
			BlockHeader: bookkeeping.BlockHeader{
				Round:     rnd,
				TimeStamp: int64(rnd << 10),
				UpgradeState: bookkeeping.UpgradeState{
					CurrentProtocol: protoVersion,
				},
			},
			Payset: make(transactions.Payset, 1),
		}
		sender := &basics.Address{}
		sender[0] = byte(rnd)
		sender[1] = byte(rnd >> 8)
		sender[2] = byte(rnd >> 16)
		blk.Payset[0].Txn.Sender = *sender
		blk.Payset[0].Txn.FirstValid = rnd
		blk.Payset[0].Txn.LastValid = lastValid
		txid := blk.Payset[0].Txn.ID()
		deltas := ledgercore.MakeStateDelta(&blk.BlockHeader, 0, 0, 0)
		deltas.Txids[txid] = ledgercore.IncludedTransactions{
			LastValid: lastValid,
			Intra:     0,
		}
		deltas.AddTxLease(ledgercore.Txlease{Sender: blk.Payset[0].Txn.Sender, Lease: blk.Payset[0].Txn.Lease}, lastValid)

		txtail.newBlock(blk, deltas)
		txtail.committedUpTo(rnd)
		return txid
	}

	// blockTxids are the txids of the blocks startRound to ledger.Latest(), which loadFromDisk loaded.
	blockTxids := make(map[basics.Round]map[transactions.Txid]struct{})
	for i := startRound; i <= ledger.Latest(); i++ {
		blk, err := ledger.Block(i)
		require.NoError(t, err)
		blockTxids[i] = make(map[transactions.Txid]struct{})
		for _, txn := range blk.Payset {
			blockTxids[i][txn.Txn.ID()] = struct{}{}
		}
	}

	// checkRounds checks that the transactions of the blocks first to ledger.Latest() are found at their rounds.
	checkRounds := func(first basics.Round) {
		for i := first; i <= ledger.Latest(); i++ {
			for txid := range blockTxids[i] {
				confirmedAt, found := txtail.checkConfirmed(txid)
				require.True(t, found, "failed to find txn at round %d (startRound=%d, latest=%d)", i, startRound, ledger.Latest())
				require.Equal(t, i, confirmedAt)
			}
		}
	}

	// All txids in blocks are in txTail as well. Most of them have lastValid < ledger.Latest(),
	// and loadFromDisk put them in pastLastValid and not in lastValid.
	require.Equal(t, testTxTailValidityRange, len(txtail.lastValid))
	require.Equal(t, int(proto.MaxTxnLife)-testTxTailValidityRange, len(txtail.pastLastValid))
	checkRounds(startRound)

	// Add MaxTxnLife rounds. Each one makes committedUpTo move a round of lastValid to
	// pastLastValid, and forget the oldest round once MaxTxnLife rounds have passed since.
	added := make(map[basics.Round]transactions.Txid)
	lastRound := ledger.Latest() + basics.Round(proto.MaxTxnLife)
	for rnd := ledger.Latest() + 1; rnd <= lastRound; rnd++ {
		// lastValid is the round itself for some of the transactions, and 50 rounds later for the others.
		added[rnd] = addRound(rnd, rnd+50*(rnd%2))

		oldest := rnd - basics.Round(proto.MaxTxnLife)
		if oldest > startRound {
			for txid := range blockTxids[oldest-1] {
				_, found := txtail.checkConfirmed(txid)
				require.False(t, found, "found txn of round %d at round %d", oldest-1, rnd)
			}
		}
		if rnd%100 == 0 || rnd == lastRound {
			checkRounds(max(oldest, startRound))
			for r, txid := range added {
				confirmedAt, found := txtail.checkConfirmed(txid)
				require.True(t, found, "failed to find txn of round %d at round %d", r, rnd)
				require.Equal(t, r, confirmedAt)
			}
		}
	}

	// Each transaction is in one of the two maps, and none is held past MaxTxnLife rounds.
	// The rounds that are left are ledger.Latest(), and the ones added.
	require.Equal(t, int(proto.MaxTxnLife)+1, len(txtail.recent))
	held := 0
	for r, txids := range txtail.lastValid {
		require.GreaterOrEqual(t, r, lastRound)
		held += len(txids)
	}
	for r, txids := range txtail.pastLastValid {
		_, ok := txtail.recent[r]
		require.True(t, ok, "pastLastValid holds round %d that recent does not", r)
		held += len(txids)
	}
	require.Equal(t, len(blockTxids[ledger.Latest()])+int(proto.MaxTxnLife), held)

	confirmedAt, found := txtail.checkConfirmed(transactions.Txid{})
	require.False(t, found)
	require.Equal(t, basics.Round(0), confirmedAt)
}

// txTailReplayTestLedger is a txTailTestLedger with blocks past the tracker database round.
type txTailReplayTestLedger struct {
	txTailTestLedger
	latest basics.Round
}

func (t *txTailReplayTestLedger) Latest() basics.Round {
	return t.latest
}

// TestTxTailCheckConfirmedReplay checks the transactions that loadFromDisk loads and the ones of the
// blocks that are replayed after it. Their lastValid can be before lowWaterMark, which loadFromDisk
// sets to the latest round, and their round can be more than MaxTxnLife rounds before it.
func TestTxTailCheckConfirmedReplay(t *testing.T) {
	partitiontest.PartitionTest(t)

	protoVersion := protocol.ConsensusCurrentVersion
	maxLife := basics.Round(config.Consensus[protoVersion].MaxTxnLife)

	// replayed is the number of blocks after the tracker database round.
	for _, replayed := range []basics.Round{0, 5, maxLife + 5} {
		t.Run(fmt.Sprintf("replayed=%d", replayed), func(t *testing.T) {
			var ledger txTailReplayTestLedger
			txtail := txTail{}
			require.NoError(t, ledger.initialize(t, protoVersion))
			dbRound := ledger.txTailTestLedger.Latest()
			startRound := dbRound - maxLife + 1
			ledger.latest = dbRound + replayed
			require.NoError(t, txtail.loadFromDisk(&ledger, dbRound))
			require.Equal(t, ledger.latest, txtail.lowWaterMark)

			// txids has a transaction of each round from startRound on.
			txids := make(map[basics.Round]transactions.Txid)
			for rnd := startRound; rnd <= dbRound; rnd++ {
				blk, err := ledger.Block(rnd)
				require.NoError(t, err)
				txids[rnd] = blk.Payset[0].Txn.ID()
			}
			// Replay the blocks after dbRound. The transaction of a block is valid for that round and the next one.
			for rnd := dbRound + 1; rnd <= ledger.latest; rnd++ {
				blk := bookkeeping.Block{
					BlockHeader: bookkeeping.BlockHeader{
						Round: rnd,
						UpgradeState: bookkeeping.UpgradeState{
							CurrentProtocol: protoVersion,
						},
					},
					Payset: make(transactions.Payset, 1),
				}
				blk.Payset[0].Txn.Sender[0] = byte(rnd)
				blk.Payset[0].Txn.Sender[1] = byte(rnd >> 8)
				blk.Payset[0].Txn.FirstValid = rnd
				blk.Payset[0].Txn.LastValid = rnd + 1
				txids[rnd] = blk.Payset[0].Txn.ID()
				deltas := ledgercore.MakeStateDelta(&blk.BlockHeader, 0, 0, 0)
				deltas.Txids[txids[rnd]] = ledgercore.IncludedTransactions{LastValid: rnd + 1}
				txtail.newBlock(blk, deltas)
			}

			// check checks that a transaction is found when its round is at most MaxTxnLife rounds before
			// latest, whichever round committedUpTo was last called for.
			check := func(latest basics.Round, committed basics.Round) {
				for rnd, txid := range txids {
					confirmedAt, found := txtail.checkConfirmed(txid)
					require.Equal(t, rnd+maxLife >= latest, found, "txn of round %d at round %d", rnd, latest)
					if found {
						require.Equal(t, rnd, confirmedAt)
					}
				}
				// committedUpTo removes the rounds of lastValid from lowWaterMark on, so an
				// earlier one would stay forever.
				for r := range txtail.lastValid {
					require.GreaterOrEqual(t, r, txtail.lowWaterMark)
				}
				for r := range txtail.pastLastValid {
					require.GreaterOrEqual(t, r+maxLife, committed)
				}
			}
			// The answers before the first committedUpTo are the ones after it.
			check(ledger.latest, ledger.latest)
			txtail.committedUpTo(ledger.latest)
			check(ledger.latest, ledger.latest)

			// The transactions are forgotten with their rounds.
			last := ledger.latest + maxLife + 1
			for rnd := ledger.latest + 1; rnd <= last; rnd++ {
				blk := bookkeeping.Block{
					BlockHeader: bookkeeping.BlockHeader{
						Round: rnd,
						UpgradeState: bookkeeping.UpgradeState{
							CurrentProtocol: protoVersion,
						},
					},
				}
				txtail.newBlock(blk, ledgercore.MakeStateDelta(&blk.BlockHeader, 0, 0, 0))
				if rnd%50 == 0 || rnd == last {
					check(rnd, rnd-1)
				}
				txtail.committedUpTo(rnd)
				if rnd%50 == 0 || rnd == last {
					check(rnd, rnd)
				}
			}
			require.Empty(t, txtail.lastValid)
			require.Empty(t, txtail.pastLastValid)
		})
	}
}

// BenchmarkTxTailBlockHeaderCache adds 2M random blocks by calling
// newBlock and postCommit on txTail tracker, and reports memory allocations
func BenchmarkTxTailBlockHeaderCache(b *testing.B) {
	const numBlocks = 2_000_000
	b.ReportAllocs()

	accts := ledgertesting.RandomAccounts(10, false)
	ledger := makeMockLedgerForTracker(b, true, 1, protocol.ConsensusCurrentVersion, []map[basics.Address]basics.AccountData{accts})
	tail := txTail{}
	require.NoError(b, tail.loadFromDisk(ledger, 0))

	dbRound := basics.Round(0)
	const lookback = 8
	for i := 1; i < numBlocks+1; i++ {
		blk := bookkeeping.Block{
			BlockHeader: bookkeeping.BlockHeader{
				Round:     basics.Round(i),
				TimeStamp: int64(i << 10),
				UpgradeState: bookkeeping.UpgradeState{
					CurrentProtocol: protocol.ConsensusCurrentVersion,
				},
			},
		}
		tail.newBlock(blk, ledgercore.StateDelta{})

		if i%10 == 0 || i == numBlocks {
			offset := uint64(i - int(dbRound) - lookback)
			dcc := &deferredCommitContext{
				deferredCommitRange: deferredCommitRange{
					offset:   offset,
					oldBase:  dbRound,
					lookback: lookback,
				},
			}
			err := tail.prepareCommit(dcc)
			require.NoError(b, err)
			tail.postCommit(context.Background(), dcc)
			dbRound = dcc.newBase()
			require.Less(b, len(tail.blockHeaderData), 1001+10)
		}
	}
}

// TestCheckConfirmedTailReload checks that CheckConfirmedTail tells about the latest round and the
// MaxTxnLife rounds before it, and gives the same answers after the ledger reloads its trackers as
// before: for a tracker database that holds a single round, for the oldest round that it tells about,
// and for a round that it has forgotten.
func TestCheckConfirmedTailReload(t *testing.T) {
	partitiontest.PartitionTest(t)

	for _, tc := range []struct {
		name            string
		cv              protocol.ConsensusVersion
		maxAcctLookback uint64
	}{
		{"current", protocol.ConsensusCurrentVersion, config.GetDefaultLocal().MaxAcctLookback},
		// With no MaxAcctLookback the tracker database round is the latest round, and the database
		// holds no round before the oldest one to tell about.
		{"current-no-lookback", protocol.ConsensusCurrentVersion, 0},
		// DeeperBlockHeaderHistory is zero before v33.
		{"v32", protocol.ConsensusV32, config.GetDefaultLocal().MaxAcctLookback},
		{"v32-no-lookback", protocol.ConsensusV32, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			genBalances, addrs, _ := ledgertesting.NewTestGenesis()
			cfg := config.GetDefaultLocal()
			cfg.MaxAcctLookback = tc.maxAcctLookback
			l := newSimpleLedgerWithConsensusVersion(t, genBalances, tc.cv, cfg)
			defer l.Close()
			proto := config.Consensus[tc.cv]

			// Round 1 has a payment that is valid for that round only, and one that is valid for MaxTxnLife rounds.
			eval := nextBlock(t, l)
			short := txntest.Txn{Type: "pay", Sender: addrs[0], Receiver: addrs[1], Amount: 1, LastValid: 1}
			long := txntest.Txn{Type: "pay", Sender: addrs[0], Receiver: addrs[1], Amount: 2}
			txns(t, l, eval, &short, &long)
			endBlock(t, l, eval)
			txids := []transactions.Txid{short.Txn().ID(), long.Txn().ID()}

			// advanceTo adds empty blocks up to round rnd, and flushes the trackers.
			advanceTo := func(rnd basics.Round) {
				for l.Latest() < rnd {
					endBlock(t, l, nextBlock(t, l))
				}
				// The blockQueue syncer schedules a commit of the trackers for rnd, which must not run
				// together with the one of triggerTrackerFlush. notifyCommit holds trackerMu from before
				// it closes the channel of Wait until after it has scheduled the commit.
				<-l.Wait(rnd)
				l.trackerMu.RLock()
				l.trackerMu.RUnlock()
				l.trackers.waitAccountsWriting()
				triggerTrackerFlush(t, l)
			}
			checkConfirmed := func(expected bool) {
				for _, txid := range txids {
					rnd, found := l.CheckConfirmedTail(txid)
					require.Equal(t, expected, found, "txid %s at round %d", txid, l.Latest())
					if expected {
						require.Equal(t, basics.Round(1), rnd)
					}
				}
			}

			// The tracker database holds round 1 only.
			advanceTo(1 + basics.Round(cfg.MaxAcctLookback))
			require.Equal(t, basics.Round(1), l.trackers.getDbRound())
			checkConfirmed(true)
			require.NoError(t, l.reloadLedger())
			checkConfirmed(true)
			// The transaction with LastValid after the latest round is a duplicate as before the reload.
			var inLedger *ledgercore.TransactionInLedgerError
			require.ErrorAs(t, l.CheckDup(proto, l.Latest()+1, long.FirstValid, long.LastValid, txids[1], ledgercore.Txlease{}), &inLedger)

			// Round 1 is the oldest one that CheckConfirmedTail tells about.
			last := 1 + basics.Round(proto.MaxTxnLife)
			advanceTo(last)
			require.Equal(t, last-basics.Round(cfg.MaxAcctLookback), l.trackers.getDbRound())
			checkConfirmed(true)
			require.NoError(t, l.reloadLedger())
			checkConfirmed(true)

			// Round 1 is forgotten with the next block, before the blockQueue syncer calls committedUpTo for it.
			endBlock(t, l, nextBlock(t, l))
			checkConfirmed(false)
			// It stays forgotten, while the tracker database can still hold it.
			advanceTo(last + 1)
			checkConfirmed(false)
			require.NoError(t, l.reloadLedger())
			checkConfirmed(false)
		})
	}
}
