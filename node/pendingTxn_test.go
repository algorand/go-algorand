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

package node

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/pools"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/metrics"
)

// TestGetPendingTransactionBlockReads checks that GetPendingTransaction reads one block for a
// confirmed transaction, also when its LastValid has passed, and none for an unknown transaction.
func TestGetPendingTransactionBlockReads(t *testing.T) {
	partitiontest.PartitionTest(t)

	log := logging.TestingLog(t)
	secret := keypair()
	addr := basics.Address(secret.SignatureVerifier)
	genesis := map[basics.Address]basics.AccountData{
		addr: {
			Status:     basics.Offline,
			MicroAlgos: basics.MicroAlgos{Raw: 10000000000000},
		},
		poolAddr: {
			Status:     basics.NotParticipating,
			MicroAlgos: basics.MicroAlgos{Raw: config.Consensus[protocol.ConsensusCurrentVersion].MinBalance},
		},
	}
	genBal := bookkeeping.MakeGenesisBalances(genesis, sinkAddr, poolAddr)
	const inMem = true
	cfg := config.GetDefaultLocal()
	cfg.Archival = true
	l, err := data.LoadLedger(log, t.Name(), inMem, protocol.ConsensusCurrentVersion, genBal, genesisID, genesisHash, cfg)
	require.NoError(t, err)
	defer l.Close()

	node := &AlgorandFullNode{
		ledger:          l,
		transactionPool: pools.MakeTransactionPool(l.Ledger, cfg, log, nil),
		log:             log,
	}

	addBlock := func(txns ...transactions.SignedTxn) {
		prev, err := l.BlockHdr(l.Latest())
		require.NoError(t, err)
		eval, err := l.StartEvaluator(bookkeeping.MakeBlock(prev).BlockHeader, 0, 0, nil)
		require.NoError(t, err)
		for _, txn := range txns {
			require.NoError(t, eval.TransactionGroup(txn.WithAD()))
		}
		ufblk, err := eval.GenerateBlock(nil)
		require.NoError(t, err)
		vb := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
		require.NoError(t, l.AddValidatedBlock(vb, agreement.Certificate{}))
	}
	payment := func(firstValid, lastValid basics.Round) transactions.SignedTxn {
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      addr,
				Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
				FirstValid:  firstValid,
				LastValid:   lastValid,
				GenesisHash: genesisHash,
			},
			PaymentTxnFields: transactions.PaymentTxnFields{Receiver: addr},
		}
		return tx.Sign(secret)
	}
	// blockReads counts the blocks that the ledger read from its block database.
	blockReads := func() float64 {
		values := make(map[string]float64)
		metrics.DefaultRegistry().AddMetrics(values)
		return values["ledger_blockq_getblock_count"]
	}

	// The first transaction is committed in the last round it is valid for, and the
	// second one in the latest round, long before its LastValid.
	const rounds = 20
	pastLastValidRound := l.NextRound()
	pastLastValid := payment(pastLastValidRound, pastLastValidRound)
	addBlock(pastLastValid)
	for i := 0; i < rounds; i++ {
		addBlock()
	}
	latestRound := l.NextRound()
	latest := payment(latestRound, latestRound+basics.Round(proto.MaxTxnLife))
	addBlock(latest)
	// The ledger answers from memory for a block it has not written to the database yet.
	l.WaitForCommit(l.Latest())

	for _, tc := range []struct {
		stxn  transactions.SignedTxn
		round basics.Round
	}{{pastLastValid, pastLastValidRound}, {latest, latestRound}} {
		before := blockReads()
		res, found := node.GetPendingTransaction(tc.stxn.ID())
		require.True(t, found)
		require.Equal(t, tc.round, res.ConfirmedRound)
		require.Equal(t, tc.stxn, res.Txn)
		require.Equal(t, float64(1), blockReads()-before, "round %d", tc.round)
	}

	before := blockReads()
	_, found := node.GetPendingTransaction(transactions.Txid{0xaa, 0xbb})
	require.False(t, found)
	require.Zero(t, blockReads()-before)
}
