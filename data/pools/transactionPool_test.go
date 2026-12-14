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
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	cryptostateproof "github.com/algorand/go-algorand/crypto/stateproof"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/stateproofmsg"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/stateproof"
	"github.com/algorand/go-algorand/stateproof/verify"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/metrics"
)

var proto = config.Consensus[protocol.ConsensusCurrentVersion]

func keypair() *crypto.SignatureSecrets {
	var seed crypto.Seed
	crypto.RandBytes(seed[:])
	s := crypto.GenerateSignatureSecrets(seed)
	return s
}

type TestingT interface {
	Errorf(format string, args ...any)
	FailNow()
	Name() string
}

var minBalance = config.Consensus[protocol.ConsensusCurrentVersion].MinBalance

func mockLedger(t TestingT, initAccounts map[basics.Address]basics.AccountData, proto protocol.ConsensusVersion) *ledger.Ledger {
	var hash crypto.Digest
	crypto.RandBytes(hash[:])

	var pool basics.Address
	crypto.RandBytes(pool[:])
	var poolData basics.AccountData
	poolData.MicroAlgos.Raw = 1 << 32
	initAccounts[pool] = poolData

	initBlock := bookkeeping.Block{
		BlockHeader: bookkeeping.BlockHeader{
			GenesisID:   "pooltest",
			GenesisHash: hash,
			UpgradeState: bookkeeping.UpgradeState{
				CurrentProtocol: proto,
			},
			RewardsState: bookkeeping.RewardsState{
				FeeSink:     pool,
				RewardsPool: pool,
			},
		},
	}

	var err error
	initBlock.TxnCommitments, err = initBlock.PaysetCommit()
	require.NoError(t, err)

	fn := fmt.Sprintf("/tmp/%s.%d.sqlite3", t.Name(), crypto.RandUint64())
	const inMem = true
	genesisInitState := ledgercore.InitState{Block: initBlock, Accounts: initAccounts, GenesisHash: hash}
	cfg := config.GetDefaultLocal()
	cfg.Archival = true
	l, err := ledger.OpenLedger(logging.Base(), fn, inMem, genesisInitState, cfg)
	require.NoError(t, err)
	return l
}

func makeMockLedger(t TestingT, initAccounts map[basics.Address]basics.AccountData) *ledger.Ledger {
	return mockLedger(t, initAccounts, protocol.ConsensusCurrentVersion)
}

func makeMockLedgerFuture(t TestingT, initAccounts map[basics.Address]basics.AccountData) *ledger.Ledger {
	return mockLedger(t, initAccounts, protocol.ConsensusFuture)
}

func newBlockEvaluator(t TestingT, l *ledger.Ledger) BlockEvaluator {
	latest := l.Latest()
	prev, err := l.BlockHdr(latest)
	require.NoError(t, err)

	next := bookkeeping.MakeBlock(prev)
	eval, err := l.StartEvaluator(next.BlockHeader, 0, 0, nil)
	require.NoError(t, err)

	return eval
}

func initAcc(initBalances map[basics.Address]uint64) map[basics.Address]basics.AccountData {
	res := make(map[basics.Address]basics.AccountData)
	for addr, bal := range initBalances {
		var data basics.AccountData
		data.MicroAlgos.Raw = bal
		res[addr] = data
	}
	return res
}

func initAccFixed(initAddrs []basics.Address, bal uint64) map[basics.Address]basics.AccountData {
	res := make(map[basics.Address]basics.AccountData)
	for _, addr := range initAddrs {
		var data basics.AccountData
		data.MicroAlgos.Raw = bal
		res[addr] = data
	}
	return res
}

// rememberOne is handy for these tests of single transactions
func (pool *TransactionPool) rememberOne(t transactions.SignedTxn) error {
	return pool.Remember([]transactions.SignedTxn{t})
}

// generateAccounts reduces boilerplate in these tests.
func generateAccounts(numAccs int) ([]*crypto.SignatureSecrets, []basics.Address) {
	secrets := make([]*crypto.SignatureSecrets, numAccs)
	addresses := make([]basics.Address, numAccs)

	for i := 0; i < numAccs; i++ {
		secret := keypair()
		addr := basics.Address(secret.SignatureVerifier)
		secrets[i] = secret
		addresses[i] = addr
	}
	return secrets, addresses
}

const testPoolSize = 1000

func TestMinBalanceOK(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(5)

	limitedAccounts := make(map[basics.Address]uint64)
	limitedAccounts[addresses[0]] = 2*minBalance + proto.MinTxnFee
	ledger := makeMockLedger(t, initAcc(limitedAccounts))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: minBalance},
		},
	}
	signedTx := tx.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedTx))
}

func TestSenderGoesBelowMinBalance(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(5)

	limitedAccounts := make(map[basics.Address]uint64)
	limitedAccounts[addresses[0]] = 2*minBalance + proto.MinTxnFee
	ledger := makeMockLedger(t, initAcc(limitedAccounts))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	// sender goes below min
	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee + 1},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: minBalance},
		},
	}
	signedTx := tx.Sign(secrets[0])
	err := transactionPool.rememberOne(signedTx)
	require.Error(t, err)
	require.Equal(t, TxPoolErrTagMinBalance, ClassifyTxPoolError(err))
}

func TestSenderGoesBelowMinBalanceDueToAssets(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(5)
	proto := config.Consensus[protocol.ConsensusFuture]

	limitedAccounts := make(map[basics.Address]uint64)
	limitedAccounts[addresses[0]] = 3*minBalance + 2*proto.MinTxnFee
	ledger := makeMockLedgerFuture(t, initAcc(limitedAccounts))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	assetTx := transactions.Transaction{
		Type: protocol.AssetConfigTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		AssetConfigTxnFields: transactions.AssetConfigTxnFields{
			AssetParams: basics.AssetParams{
				Total:         100,
				DefaultFrozen: false,
				Manager:       addresses[0],
			},
		},
	}
	signedAssetTx := assetTx.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedAssetTx))

	// sender goes below min
	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee + 1},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: minBalance},
		},
	}
	signedTx := tx.Sign(secrets[0])
	err := transactionPool.rememberOne(signedTx)
	require.ErrorContains(t, err, "balance 199999 below min 200000 (1 assets)")
}

func TestCloseAccount(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(5)

	limitedAccounts := make(map[basics.Address]uint64)
	limitedAccounts[addresses[0]] = 3*minBalance + 2*proto.MinTxnFee
	ledger := makeMockLedger(t, initAcc(limitedAccounts))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	closeTx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver:         addresses[1],
			Amount:           basics.MicroAlgos{Raw: minBalance},
			CloseRemainderTo: addresses[2],
		},
	}
	signedTx := closeTx.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedTx))

	// sender is closed - it can't spend fee or make payment)
	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: minBalance},
		},
	}
	signedTx2 := tx.Sign(secrets[0])
	require.ErrorContains(t, transactionPool.rememberOne(signedTx2), "overspend")
}

func TestCloseAccountWhileTxIsPending(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(5)

	limitedAccounts := make(map[basics.Address]uint64)
	limitedAccounts[addresses[0]] = 2*minBalance + 2*proto.MinTxnFee - 1
	limitedAccounts[addresses[1]] = minBalance // to allow the small payment
	limitedAccounts[addresses[2]] = minBalance // to allow the small close-to
	ledger := makeMockLedger(t, initAcc(limitedAccounts))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: minBalance},
		},
	}
	signedTx := tx.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedTx))

	// first transaction paid minBalance + minFee, leaving minBalance + minFee -
	// 1, this tx tries to pay minBlance and using minFee again, so it goes negative
	closeTx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver:         addresses[1],
			Amount:           basics.MicroAlgos{Raw: minBalance},
			CloseRemainderTo: addresses[2],
		},
	}
	signedCloseTx := closeTx.Sign(secrets[0])
	require.ErrorContains(t, transactionPool.rememberOne(signedCloseTx), "overspend")

	// it's ok to pay a bit less, because although it _would_ end up under min
	// balance, it's closing, so it's ok.
	closeTx = transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver:         addresses[1],
			Amount:           basics.MicroAlgos{Raw: minBalance - 10}, // a bit less
			CloseRemainderTo: addresses[2],
		},
	}
	signedCloseTx = closeTx.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedCloseTx))
}

func TestCloseToAccountBelowMinBalance(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(5)

	limitedAccounts := make(map[basics.Address]uint64)
	limitedAccounts[addresses[0]] = 2*minBalance - 1 + proto.MinTxnFee
	limitedAccounts[addresses[2]] = 0
	ledger := makeMockLedger(t, initAcc(limitedAccounts))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	closeTx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver:         addresses[1],
			Amount:           basics.MicroAlgos{Raw: minBalance},
			CloseRemainderTo: addresses[2],
		},
	}
	signedTx := closeTx.Sign(secrets[0])
	// Note it's CloseRemainderTo address that has the problem - it receives < minBalance
	require.ErrorContains(t, transactionPool.rememberOne(signedTx), addresses[2].String())
}

func TestReceiverGoesBelowMinBalance(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(5)

	limitedAccounts := make(map[basics.Address]uint64)
	limitedAccounts[addresses[0]] = 2*minBalance + proto.MinTxnFee
	limitedAccounts[addresses[1]] = 0
	ledger := makeMockLedger(t, initAcc(limitedAccounts))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: minBalance - 1},
		},
	}
	signedTx := tx.Sign(secrets[0])
	require.ErrorContains(t, transactionPool.rememberOne(signedTx), addresses[1].String())
}

func TestRememberForget(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	numOfAccounts := 5
	secrets, addresses := generateAccounts(numOfAccounts)

	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(mockLedger, cfg, logging.Base(), nil)

	eval := newBlockEvaluator(t, mockLedger)

	for i, sender := range addresses {
		for j, receiver := range addresses {
			if sender != receiver {
				tx := transactions.Transaction{
					Type: protocol.PaymentTx,
					Header: transactions.Header{
						Sender:      sender,
						Fee:         basics.MicroAlgos{Raw: uint64(rand.Int()%10000) + proto.MinTxnFee},
						FirstValid:  0,
						LastValid:   basics.Round(proto.MaxTxnLife),
						Note:        make([]byte, 2),
						GenesisHash: mockLedger.GenesisHash(),
					},
					PaymentTxnFields: transactions.PaymentTxnFields{
						Receiver: receiver,
						Amount:   basics.MicroAlgos{Raw: 1},
					},
				}
				tx.Note[0] = byte(i)
				tx.Note[1] = byte(j)
				signedTx := tx.Sign(secrets[i])
				transactionPool.rememberOne(signedTx)
				err := eval.TransactionGroup(signedTx.WithAD())
				require.NoError(t, err)
			}
		}
	}

	pending := transactionPool.PendingTxGroups()
	numberOfTxns := numOfAccounts*numOfAccounts - numOfAccounts
	require.Len(t, pending, numberOfTxns)

	ufblk, err := eval.GenerateBlock(nil)
	require.NoError(t, err)

	blk := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
	err = mockLedger.AddValidatedBlock(blk, agreement.Certificate{})
	require.NoError(t, err)
	transactionPool.OnNewBlock(blk.Block(), ledgercore.StateDelta{})

	pending = transactionPool.PendingTxGroups()
	require.Len(t, pending, 0)
}

// Test that clean up works
func TestCleanUp(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(10)

	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(mockLedger, cfg, logging.Base(), nil)

	issuedTransactions := 0
	for i, sender := range addresses {
		for j, receiver := range addresses {
			if sender != receiver {
				tx := transactions.Transaction{
					Type: protocol.PaymentTx,
					Header: transactions.Header{
						Sender:      sender,
						Fee:         basics.MicroAlgos{Raw: uint64(rand.Int()%10000) + proto.MinTxnFee},
						FirstValid:  0,
						LastValid:   5,
						Note:        make([]byte, 2),
						GenesisHash: mockLedger.GenesisHash(),
					},
					PaymentTxnFields: transactions.PaymentTxnFields{
						Receiver: receiver,
						Amount:   basics.MicroAlgos{Raw: 1},
					},
				}
				tx.Note[0] = byte(i)
				tx.Note[1] = byte(j)
				signedTx := tx.Sign(secrets[i])
				require.NoError(t, transactionPool.rememberOne(signedTx))
				issuedTransactions++
			}
		}
	}

	require.Len(t, transactionPool.PendingTxGroups(), issuedTransactions)

	for mockLedger.Latest() < 6 {
		eval := newBlockEvaluator(t, mockLedger)
		ufblk, err := eval.GenerateBlock(nil)
		require.NoError(t, err)

		blk := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
		err = mockLedger.AddValidatedBlock(blk, agreement.Certificate{})
		require.NoError(t, err)

		transactionPool.OnNewBlock(blk.Block(), ledgercore.StateDelta{})
	}

	require.Empty(t, transactionPool.PendingTxGroups())
}

func TestFixOverflowOnNewBlock(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(10)

	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(mockLedger, cfg, logging.Base(), nil)

	overSpender := addresses[0]
	var overSpenderAmount uint64
	savedTransactions := 0
	for i, sender := range addresses {
		amount := uint64(0)
		for _, receiver := range addresses {
			if sender != receiver {
				tx := transactions.Transaction{
					Type: protocol.PaymentTx,
					Header: transactions.Header{
						Sender:      sender,
						Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee + amount},
						FirstValid:  0,
						LastValid:   10,
						Note:        make([]byte, 0),
						GenesisHash: mockLedger.GenesisHash(),
					},
					PaymentTxnFields: transactions.PaymentTxnFields{
						Receiver: receiver,
						Amount:   basics.MicroAlgos{Raw: 0},
					},
				}
				amount++

				if sender == overSpender {
					overSpenderAmount += tx.Fee.Raw
				}

				signedTx := tx.Sign(secrets[i])
				require.NoError(t, transactionPool.rememberOne(signedTx))
				savedTransactions++
			}
		}
	}
	pending := transactionPool.PendingTxGroups()
	require.Len(t, pending, savedTransactions)

	secret := keypair()
	recv := basics.Address(secret.SignatureVerifier)

	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      overSpender,
			Fee:         basics.MicroAlgos{Raw: 1<<32 - proto.MinBalance - overSpenderAmount + proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   10,
			Note:        []byte{1},
			GenesisHash: mockLedger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: recv,
			Amount:   basics.MicroAlgos{Raw: 0},
		},
	}
	signedTx := tx.Sign(secrets[0])

	blockEval := newBlockEvaluator(t, mockLedger)
	err := blockEval.TransactionGroup(signedTx.WithAD())
	require.NoError(t, err)

	// simulate this transaction was applied
	ufblk, err := blockEval.GenerateBlock(nil)
	require.NoError(t, err)

	block := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
	err = mockLedger.AddValidatedBlock(block, agreement.Certificate{})
	require.NoError(t, err)

	transactionPool.OnNewBlock(block.Block(), ledgercore.StateDelta{})

	pending = transactionPool.PendingTxGroups()
	// only one transaction is missing
	require.Len(t, pending, savedTransactions-1)
}

func TestTxPoolReevalMetricsRecordLedgerDuplicate(t *testing.T) {
	partitiontest.PartitionTest(t)
	// t.Parallel() Reeval hits a global counter

	// Sanity: ensure tags cover the scenarios we expect to record.
	require.Contains(t, TxPoolErrTags, TxPoolErrTagTxID)
	require.Contains(t, TxPoolErrTags, TxPoolErrTagLease)
	require.Contains(t, TxPoolErrTags, TxPoolErrTagNoSpace)

	// Isolate the counter for this test.
	origCounter := txPoolReevalCounter
	txPoolReevalCounter = metrics.NewTagCounter(
		"algod_tx_pool_reeval_{TAG}",
		"Number of transaction groups removed from pool during re-evaluation due to {TAG}",
		TxPoolErrTags...,
	)
	t.Cleanup(func() { txPoolReevalCounter = origCounter })

	secrets, addresses := generateAccounts(2)

	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(mockLedger, cfg, logging.Base(), nil)

	base := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  1,
			LastValid:   20,
			GenesisHash: mockLedger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: 1},
		},
	}
	txA := base
	txA.Note = []byte{0xAA}
	txB := base
	txB.Note = []byte{0xBB}

	signedA := txA.Sign(secrets[0])
	signedB := txB.Sign(secrets[0])

	require.NoError(t, transactionPool.rememberOne(signedA))
	require.NoError(t, transactionPool.rememberOne(signedB))

	eval := newBlockEvaluator(t, mockLedger)
	require.NoError(t, eval.TransactionGroup(signedB.WithAD()))
	ufblk, err := eval.GenerateBlock(nil)
	require.NoError(t, err)
	vb := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
	require.NoError(t, mockLedger.AddValidatedBlock(vb, agreement.Certificate{}))

	// Intentionally provide a delta without Txids so the recompute path hits the ledger duplicate
	// detection instead of skipping via committedTxIDs filtering.
	delta := vb.Delta()
	delta.Txids = nil
	transactionPool.OnNewBlock(vb.Block(), delta)

	// Expect a re-eval tag for txid duplicate and that only the uncommitted txn remains pending.
	metricsMap := map[string]float64{}
	txPoolReevalCounter.AddMetric(metricsMap)
	require.Equal(t, float64(1), metricsMap["algod_tx_pool_reeval_"+TxPoolErrTagTxID])
	pending := transactionPool.PendingTxGroups()
	require.Len(t, pending, 1)
	require.Equal(t, signedA.ID(), pending[0][0].ID())
}

func TestOverspender(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(2)

	overSpender := addresses[0]
	receiver := addresses[1]
	ledger := makeMockLedger(t, initAcc(map[basics.Address]uint64{
		overSpender: proto.MinTxnFee + 10,
		receiver:    proto.MinBalance, // Allows receive of small pay
	}))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      overSpender,
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   10,
			Note:        make([]byte, 0),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: receiver,
			Amount:   basics.MicroAlgos{Raw: 11},
		},
	}

	signedTx := tx.Sign(secrets[0])
	require.ErrorContains(t, transactionPool.rememberOne(signedTx),
		"overspend (account "+overSpender.String())

	tx.Amount = basics.MicroAlgos{Raw: 10}
	signedTx = tx.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedTx))
}

func TestRemove(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(2)

	ledger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	sender := addresses[0]
	receiver := addresses[1]
	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      sender,
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee + 1},
			FirstValid:  0,
			LastValid:   10,
			Note:        []byte{0},
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: receiver,
			Amount:   basics.MicroAlgos{Raw: 0},
		},
	}
	signedTx := tx.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedTx))
	require.Equal(t, transactionPool.PendingTxGroups(), [][]transactions.SignedTxn{{signedTx}})
}

func TestLogicSigOK(t *testing.T) {
	partitiontest.PartitionTest(t)
	// t.Parallel() manipulates config.Consensus

	oparams := config.Consensus[protocol.ConsensusCurrentVersion]
	params := oparams
	params.LogicSigMaxCost = 20000
	params.LogicSigMaxSize = 1000
	params.LogicSigVersion = 1
	config.Consensus[protocol.ConsensusCurrentVersion] = params
	defer func() {
		config.Consensus[protocol.ConsensusCurrentVersion] = oparams
	}()
	_, addresses := generateAccounts(5)

	src := `int 1`
	ops, err := logic.AssembleString(src)
	require.NoError(t, err)
	programAddress := logic.HashProgram(ops.Program)
	addresses[0] = basics.Address(programAddress)

	limitedAccounts := make(map[basics.Address]uint64)
	limitedAccounts[addresses[0]] = 2*minBalance + proto.MinTxnFee
	ledger := makeMockLedger(t, initAcc(limitedAccounts))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  1,
			LastValid:   basics.Round(proto.MaxTxnLife),
			Note:        make([]byte, 2),
			GenesisHash: ledger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: minBalance},
		},
	}
	signedTx := transactions.SignedTxn{
		Txn: tx,
		Lsig: transactions.LogicSig{
			Logic: ops.Program,
		},
	}
	require.NoError(t, transactionPool.rememberOne(signedTx))
}

func TestTransactionPool_CurrentFeePerByte(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(5)

	l := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	cfg.TxPoolSize = testPoolSize * 15
	cfg.EnableProcessBlockStats = false
	transactionPool := MakeTransactionPool(l, cfg, logging.Base(), nil)

	for i, sender := range addresses {
		for j := 0; j < testPoolSize*15/len(addresses); j++ {
			var receiver basics.Address
			crypto.RandBytes(receiver[:])
			tx := transactions.Transaction{
				Type: protocol.PaymentTx,
				Header: transactions.Header{
					Sender:      sender,
					Fee:         basics.MicroAlgos{Raw: uint64(rand.Int()%10000) + proto.MinTxnFee},
					FirstValid:  0,
					LastValid:   basics.Round(proto.MaxTxnLife),
					Note:        make([]byte, 2),
					GenesisHash: l.GenesisHash(),
				},
				PaymentTxnFields: transactions.PaymentTxnFields{
					Receiver: receiver,
					Amount:   basics.MicroAlgos{Raw: proto.MinBalance},
				},
			}
			tx.Note = make([]byte, 8)
			crypto.RandBytes(tx.Note)
			signedTx := tx.Sign(secrets[i])
			err := transactionPool.rememberOne(signedTx)
			require.NoError(t, err)
		}
	}

	// The fee should be 1^(number of whole blocks - 1)
	require.Equal(t, uint64(1<<(transactionPool.numPendingWholeBlocks-1)), transactionPool.FeePerByte())
}

func BenchmarkTransactionPoolRememberOne(b *testing.B) {
	secrets, addresses := generateAccounts(5)

	ledger := makeMockLedger(b, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	cfg.TxPoolSize = b.N
	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)
	signedTransactions := make([]transactions.SignedTxn, 0, b.N)
	for i, sender := range addresses {
		for j := 0; j < b.N/len(addresses); j++ {
			var receiver basics.Address
			crypto.RandBytes(receiver[:])
			tx := transactions.Transaction{
				Type: protocol.PaymentTx,
				Header: transactions.Header{
					Sender:      sender,
					Fee:         basics.MicroAlgos{Raw: uint64(rand.Int()%10000) + proto.MinTxnFee},
					FirstValid:  0,
					LastValid:   basics.Round(proto.MaxTxnLife),
					Note:        make([]byte, 2),
					GenesisHash: ledger.GenesisHash(),
				},
				PaymentTxnFields: transactions.PaymentTxnFields{
					Receiver: receiver,
					Amount:   basics.MicroAlgos{Raw: proto.MinBalance},
				},
			}
			tx.Note = make([]byte, 8)
			crypto.RandBytes(tx.Note)
			signedTx := tx.Sign(secrets[i])
			signedTransactions = append(signedTransactions, signedTx)
			err := transactionPool.rememberOne(signedTx)
			require.NoError(b, err)
		}
	}
	b.StopTimer()
	b.ResetTimer()
	ledger = makeMockLedger(b, initAccFixed(addresses, 1<<32))
	transactionPool = MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	b.StartTimer()
	for _, signedTx := range signedTransactions {
		transactionPool.rememberOne(signedTx)
	}
}

func BenchmarkTransactionPoolPending(b *testing.B) {
	secrets, addresses := generateAccounts(5)

	sub := func(b *testing.B, benchPoolSize int) {
		b.StopTimer()
		b.ResetTimer()

		ledger := makeMockLedger(b, initAccFixed(addresses, 1<<32))
		cfg := config.GetDefaultLocal()
		cfg.TxPoolSize = benchPoolSize
		transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)
		var block bookkeeping.Block
		block.Payset = make(transactions.Payset, 0)

		for i, sender := range addresses {
			for j := 0; j < benchPoolSize/len(addresses); j++ {
				var receiver basics.Address
				crypto.RandBytes(receiver[:])
				tx := transactions.Transaction{
					Type: protocol.PaymentTx,
					Header: transactions.Header{
						Sender:      sender,
						Fee:         basics.MicroAlgos{Raw: uint64(rand.Int()%10000) + proto.MinTxnFee},
						FirstValid:  0,
						LastValid:   basics.Round(proto.MaxTxnLife),
						Note:        make([]byte, 2),
						GenesisHash: ledger.GenesisHash(),
					},
					PaymentTxnFields: transactions.PaymentTxnFields{
						Receiver: receiver,
						Amount:   basics.MicroAlgos{Raw: proto.MinBalance},
					},
				}
				tx.Note = make([]byte, 8)
				crypto.RandBytes(tx.Note)
				signedTx := tx.Sign(secrets[i])
				err := transactionPool.rememberOne(signedTx)
				require.NoError(b, err)
			}
		}

		b.StartTimer()
		for i := 0; i < b.N; i++ {
			transactionPool.PendingTxGroups()
		}
	}
	subs := []int{1000, 5000, 10000, 25000, 50000}
	for _, bps := range subs {
		b.Run(fmt.Sprintf("PendingTxGroups-%d", bps), func(b *testing.B) {
			sub(b, bps)
		})
	}
}

// BenchmarkTransactionPoolRecompute attempts to build a transaction pool of 3x block size
// and then calls recomputeBlockEvaluator, to update the pool given the just-committed txns.
// For b.N is does this process repeatedly given the size of N.
func BenchmarkTransactionPoolRecompute(b *testing.B) {
	b.Log("Running with b.N", b.N)
	poolSize := 100000
	numOfAccounts := 100
	numTransactions := 75000
	blockTxnCount := 25000

	myVersion := protocol.ConsensusVersion("test-large-blocks")
	myProto := config.Consensus[protocol.ConsensusCurrentVersion]
	if myProto.MaxTxnBytesPerBlock != 5*1024*1024 {
		b.FailNow() // intended to use with 5MB blocks
	}
	config.Consensus[myVersion] = myProto

	secrets, addresses := generateAccounts(numOfAccounts)

	l := mockLedger(b, initAccFixed(addresses, 1<<50), myVersion)
	cfg := config.GetDefaultLocal()
	cfg.TxPoolSize = poolSize

	setupPool := func() (*TransactionPool, map[transactions.Txid]ledgercore.IncludedTransactions, uint) {
		transactionPool := MakeTransactionPool(l, cfg, logging.Base(), nil)

		// make some transactions
		var signedTransactions []transactions.SignedTxn
		for i := 0; i < numTransactions; i++ {
			tx := transactions.Transaction{
				Type: protocol.PaymentTx,
				Header: transactions.Header{
					Sender:      addresses[i%numOfAccounts],
					Fee:         basics.MicroAlgos{Raw: 20000 + proto.MinTxnFee},
					FirstValid:  0,
					LastValid:   basics.Round(proto.MaxTxnLife),
					GenesisHash: l.GenesisHash(),
				},
				PaymentTxnFields: transactions.PaymentTxnFields{
					Receiver: addresses[rand.Intn(numOfAccounts)],
					Amount:   basics.MicroAlgos{Raw: proto.MinBalance + uint64(rand.Int63n(1<<32))},
				},
			}

			signedTx := tx.Sign(secrets[i%numOfAccounts])
			signedTransactions = append(signedTransactions, signedTx)
			require.NoError(b, transactionPool.rememberOne(signedTx))
		}

		// make args for recomputeBlockEvaluator() like OnNewBlock() would
		var knownCommitted uint
		committedTxIDs := make(map[transactions.Txid]ledgercore.IncludedTransactions)
		for i := 0; i < blockTxnCount; i++ {
			knownCommitted++
			// OK to use empty IncludedTransactions: recomputeBlockEvaluator is only checking map membership
			committedTxIDs[signedTransactions[i].ID()] = ledgercore.IncludedTransactions{}
		}
		b.Logf("Made transactionPool with %d signedTransactions, %d committedTxIDs, %d knownCommitted",
			len(signedTransactions), len(committedTxIDs), knownCommitted)
		b.Logf("transactionPool pendingTxGroups %d rememberedTxGroups %d",
			len(transactionPool.pendingTxGroups), len(transactionPool.rememberedTxGroups))
		return transactionPool, committedTxIDs, knownCommitted
	}

	transactionPool := make([]*TransactionPool, b.N)
	committedTxIDs := make([]map[transactions.Txid]ledgercore.IncludedTransactions, b.N)
	knownCommitted := make([]uint, b.N)
	for i := 0; i < b.N; i++ {
		transactionPool[i], committedTxIDs[i], knownCommitted[i] = setupPool()
	}
	time.Sleep(time.Second)
	runtime.GC()
	// CPU profiler if CPUPROFILE set
	var profF *os.File
	if os.Getenv("CPUPROFILE") != "" {
		var err error
		profF, err = os.Create(fmt.Sprintf("recomputePool-%d-%d.prof", b.N, crypto.RandUint64()))
		require.NoError(b, err)
	}

	// call recomputeBlockEvaluator
	if profF != nil {
		pprof.StartCPUProfile(profF)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		transactionPool[i].recomputeBlockEvaluator(committedTxIDs[i], knownCommitted[i], false)
	}
	b.StopTimer()
	if profF != nil {
		pprof.StopCPUProfile()
	}
}

func BenchmarkTransactionPoolSteadyState(b *testing.B) {
	poolSize := 100000

	fmt.Printf("BenchmarkTransactionPoolSteadyState: N=%d\n", b.N)

	numOfAccounts := 100
	_, addresses := generateAccounts(numOfAccounts)

	l := makeMockLedger(b, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	cfg.TxPoolSize = poolSize
	transactionPool := MakeTransactionPool(l, cfg, logging.Base(), nil)

	var signedTransactions []transactions.SignedTxn
	for i := 0; i < b.N; i++ {
		var receiver basics.Address
		crypto.RandBytes(receiver[:])
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      addresses[i%numOfAccounts],
				Fee:         basics.MicroAlgos{Raw: uint64(rand.Int()%10000) + proto.MinTxnFee},
				FirstValid:  0,
				LastValid:   basics.Round(proto.MaxTxnLife),
				GenesisHash: l.GenesisHash(),
			},
			PaymentTxnFields: transactions.PaymentTxnFields{
				Receiver: receiver,
				Amount:   basics.MicroAlgos{Raw: proto.MinBalance},
			},
		}
		tx.Note = make([]byte, 8)
		crypto.RandBytes(tx.Note)

		signedTx, err := transactions.AssembleSignedTxn(tx, crypto.Signature{}, transactions.MultisigSig{})
		require.NoError(b, err)
		signedTransactions = append(signedTransactions, signedTx)
	}

	b.StopTimer()
	b.ResetTimer()
	b.StartTimer()

	poolTxnQueue := signedTransactions
	var ledgerTxnQueue []transactions.SignedTxn

	for len(poolTxnQueue) > 0 || len(ledgerTxnQueue) > 0 {
		// Fill up txpool
		for len(poolTxnQueue) > 0 {
			stx := poolTxnQueue[0]
			err := transactionPool.rememberOne(stx)
			if err == nil {
				poolTxnQueue = poolTxnQueue[1:]
				ledgerTxnQueue = append(ledgerTxnQueue, stx)
				continue
			}
			if strings.Contains(err.Error(), "transaction pool is full") {
				break
			}
			require.NoError(b, err)
		}

		// Commit a block
		eval := newBlockEvaluator(b, l)
		for len(ledgerTxnQueue) > 0 {
			stx := ledgerTxnQueue[0]
			err := eval.TransactionGroup(stx.WithAD())
			if err == ledgercore.ErrNoSpace {
				break
			}
			require.NoError(b, err)
			ledgerTxnQueue = ledgerTxnQueue[1:]
		}

		ufblk, err := eval.GenerateBlock(nil)
		require.NoError(b, err)

		blk := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
		err = l.AddValidatedBlock(blk, agreement.Certificate{})
		require.NoError(b, err)

		transactionPool.OnNewBlock(blk.Block(), ledgercore.StateDelta{})

		fmt.Printf("BenchmarkTransactionPoolSteadyState: committed block %d\n", blk.Block().Round())
	}
}

func TestTxPoolSizeLimits(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(2)

	firstAddress := addresses[0]
	cfg := config.GetDefaultLocal()
	cfg.TxPoolSize = 1000 // ensure we don't go over one block

	ledger := makeMockLedger(t, initAcc(map[basics.Address]uint64{firstAddress: proto.MinBalance + 2*proto.MinTxnFee*uint64(cfg.TxPoolSize)}))

	transactionPool := MakeTransactionPool(ledger, cfg, logging.Base(), nil)

	receiver := addresses[1]

	uniqueTxID := 0
	// almost fill the transaction pool, leaving room for one additional
	// transaction group of size 2.
	const leftover = 2
	for range cfg.TxPoolSize - leftover {
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      firstAddress,
				Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee + 1},
				FirstValid:  0,
				LastValid:   10,
				Note:        []byte{byte(uniqueTxID), byte(uniqueTxID >> 8), byte(uniqueTxID >> 16)},
				GenesisHash: ledger.GenesisHash(),
			},
			PaymentTxnFields: transactions.PaymentTxnFields{
				Receiver: receiver,
				Amount:   basics.MicroAlgos{Raw: 0},
			},
		}
		signedTx := tx.Sign(secrets[0])
		require.NoError(t, transactionPool.rememberOne(signedTx))
		uniqueTxID++
	}

	for groupSize := config.Consensus[protocol.ConsensusCurrentVersion].MaxTxGroupSize; groupSize > leftover; groupSize-- {
		var txgroup []transactions.SignedTxn
		// fill the transaction group with groupSize transactions.
		for i := 0; i < groupSize; i++ {
			tx := transactions.Transaction{
				Type: protocol.PaymentTx,
				Header: transactions.Header{
					Sender:      firstAddress,
					Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee + 1},
					FirstValid:  0,
					LastValid:   10,
					Note:        []byte{byte(uniqueTxID), byte(uniqueTxID >> 8), byte(uniqueTxID >> 16)},
					GenesisHash: ledger.GenesisHash(),
				},
				PaymentTxnFields: transactions.PaymentTxnFields{
					Receiver: receiver,
					Amount:   basics.MicroAlgos{Raw: 0},
				},
			}
			signedTx := tx.Sign(secrets[0])
			txgroup = append(txgroup, signedTx)
			uniqueTxID++
		}

		// We're playing fast and loose by not setting Group properly.  But the
		// assertion indicates we're covering the right error.
		require.ErrorContains(t, transactionPool.Remember(txgroup),
			"transaction pool has reached capacity")
	}

	// Now show those last ones go in.
	for range leftover {
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      firstAddress,
				Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee + 1},
				FirstValid:  0,
				LastValid:   10,
				Note:        []byte{byte(uniqueTxID), byte(uniqueTxID >> 8), byte(uniqueTxID >> 16)},
				GenesisHash: ledger.GenesisHash(),
			},
			PaymentTxnFields: transactions.PaymentTxnFields{
				Receiver: receiver,
				Amount:   basics.MicroAlgos{Raw: 0},
			},
		}
		signedTx := tx.Sign(secrets[0])
		require.NoError(t, transactionPool.rememberOne(signedTx))
		uniqueTxID++
	}
}

func TestStateProofLogging(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusCurrentVersion]

	cfg := config.GetDefaultLocal()

	const numOfAccounts = 20
	_, addresses := generateAccounts(numOfAccounts)
	initAccounts := initAccFixed(addresses, 1_000_000_000)

	// Prepare the SP signing keys
	allKeys := make([]*merklesignature.Secrets, 0, 3)
	stateproofIntervals := uint64(256)
	for a := 2; a < numOfAccounts; a++ {
		keys, err := merklesignature.New(0, 512, stateproofIntervals)
		require.NoError(t, err)

		acct := initAccounts[addresses[a]]
		acct.StateProofID = keys.GetVerifier().Commitment
		acct.Status = basics.Online
		acct.VoteLastValid = 100000
		initAccounts[addresses[a]] = acct

		allKeys = append(allKeys, keys)
	}

	// Set the logging to capture the telemetry Metrics into logging
	logger := logging.TestingLog(t)
	logger.SetLevel(logging.Info)
	logger.EnableTelemetryContext(context.Background(), logging.TelemetryConfig{Enable: true, SendToLog: true})
	var buf bytes.Buffer
	logger.SetOutput(&buf)

	// Set the ledger and the transaction pool
	mockLedger := makeMockLedger(t, initAccounts)
	transactionPool := MakeTransactionPool(mockLedger, cfg, logger, nil)
	transactionPool.logAssembleStats = true

	// Set the first round block
	var b bookkeeping.Block
	b.BlockHeader.GenesisID = "pooltest"
	b.BlockHeader.GenesisHash = mockLedger.GenesisHash()
	b.CurrentProtocol = protocol.ConsensusCurrentVersion
	b.BlockHeader.Round = 1
	b.BlockHeader.Bonus = basics.MicroAlgos{Raw: 10000000}

	phdr, err := mockLedger.BlockHdr(0)
	require.NoError(t, err)
	b.BlockHeader.Branch = phdr.Hash()
	if proto.EnableSha512BlockHash {
		b.BlockHeader.Branch512 = phdr.Hash512()
	}

	_, err = mockLedger.StartEvaluator(b.BlockHeader, 0, 10000, nil)
	require.NoError(t, err)

	// Simulate the blocks up to round 512 without any transactions
	for i := 1; true; i++ {
		ufblk, err := transactionPool.AssembleBlock(basics.Round(i), time.Time{})
		require.NoError(t, err)

		blk := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
		err = mockLedger.AddValidatedBlock(blk, agreement.Certificate{})
		require.NoError(t, err)

		// Move to the next round
		b.BlockHeader.Round++
		transactionPool.OnNewBlock(blk.Block(), ledgercore.StateDelta{})

		phdr, err := mockLedger.BlockHdr(basics.Round(i))
		require.NoError(t, err)
		b.BlockHeader.Branch = phdr.Hash()
		if proto.EnableSha512BlockHash {
			b.BlockHeader.Branch512 = phdr.Hash512()
		}
		b.BlockHeader.TimeStamp = phdr.TimeStamp + 10

		if i == 513 {
			break
		}

		_, err = mockLedger.StartEvaluator(b.BlockHeader, 0, 10000, nil)
		require.NoError(t, err)
	}

	// Prepare the transaction with the SP
	round := basics.Round(512)
	spRoundHdr, err := mockLedger.BlockHdr(round)
	require.NoError(t, err)

	votersRound := round.SubSaturate(basics.Round(proto.StateProofInterval))
	votersRoundHdr, err := mockLedger.BlockHdr(votersRound)
	require.NoError(t, err)

	provenWeight, err := verify.GetProvenWeight(&votersRoundHdr, &spRoundHdr)
	require.NoError(t, err)

	lookback := votersRound.SubSaturate(basics.Round(proto.StateProofVotersLookback))
	voters, err := mockLedger.VotersForStateProof(lookback)
	require.NoError(t, err)
	require.NotNil(t, voters)

	// Get the message
	msg, err := stateproof.GenerateStateProofMessage(mockLedger, round)

	// Get the SP
	proof := generateProofForTesting(uint64(round), msg, provenWeight, voters.Participants, voters.Tree, allKeys, t)

	// Set the transaction with the SP
	var stxn transactions.SignedTxn
	stxn.Txn.Type = protocol.StateProofTx
	stxn.Txn.Sender = transactions.StateProofSender
	stxn.Txn.FirstValid = 512
	stxn.Txn.LastValid = 1024
	stxn.Txn.GenesisHash = mockLedger.GenesisHash()
	stxn.Txn.StateProofType = protocol.StateProofBasic
	stxn.Txn.StateProof = *proof
	require.NoError(t, err)
	stxn.Txn.Message = msg

	err = stxn.Txn.WellFormed(transactions.SpecialAddresses{}, proto)
	require.NoError(t, err)

	// Add it to the transaction pool and assemble the block
	eval, err := mockLedger.StartEvaluator(b.BlockHeader, 0, 1000000, nil)
	require.NoError(t, err)

	err = eval.TransactionGroup(stxn.WithAD())
	require.NoError(t, err)

	err = transactionPool.rememberOne(stxn)
	require.NoError(t, err)
	transactionPool.recomputeBlockEvaluator(nil, 0, false)
	_, err = transactionPool.AssembleBlock(514, time.Time{})
	require.NoError(t, err)

	// parse the log messages and retrieve the Metrics for SP in assemble block
	scanner := bufio.NewScanner(strings.NewReader(buf.String()))
	lines := make([]string, 0)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	fmt.Println(lines[len(lines)-1])
	// Verify that the StateProofNextRound is added when there are no transactions
	var int1, nextRound uint64
	var str1 string
	partsNext := strings.Split(lines[len(lines)-10], "TransactionsLoopStartTime:")
	fmt.Sscanf(partsNext[1], "%d, StateProofNextRound:%d, %s", &int1, &nextRound, &str1)
	require.Equal(t, int(512), int(nextRound))

	parts := strings.Split(lines[len(lines)-1], "StateProofNextRound:")

	// Verify the Metrics is correct
	var pWeight, signedWeight, numReveals, posToReveal, txnSize uint64
	fmt.Sscanf(parts[1], "%d, ProvenWeight:%d, SignedWeight:%d, NumReveals:%d, NumPosToReveal:%d, TxnSize:%d\"%s",
		&nextRound, &pWeight, &signedWeight, &numReveals, &posToReveal, &txnSize, &str1)
	require.Equal(t, uint64(768), nextRound)
	require.Equal(t, provenWeight, pWeight)
	require.Equal(t, proof.SignedWeight, signedWeight)
	require.Less(t, numOfAccounts/2, int(numReveals))
	require.Greater(t, numOfAccounts, int(numReveals))
	require.Equal(t, len(proof.PositionsToReveal), int(posToReveal))
	stxn.Txn.GenesisHash = crypto.Digest{}
	require.Equal(t, stxn.GetEncodedLength(), int(txnSize))
}

// Given the round number, partArray and partTree from the previous period block, the keys and the totalWeight
// return a stateProof which can be submitted in a transaction to the transaction pool and assembled into a new block.
func generateProofForTesting(
	round uint64,
	msg stateproofmsg.Message,
	provenWeight uint64,
	partArray basics.ParticipantsArray,
	partTree *merklearray.Tree,
	allKeys []*merklesignature.Secrets,
	t *testing.T) *cryptostateproof.StateProof {

	data := msg.Hash()

	// Sign with the participation keys
	sigs := make(map[merklesignature.Verifier]merklesignature.Signature)
	for _, keys := range allKeys {
		signerInRound := keys.GetSigner(round)
		sig, err := signerInRound.SignBytes(data[:])
		require.NoError(t, err)
		sigs[*keys.GetVerifier()] = sig
	}

	// Prepare the builder
	stateProofStrengthTargetForTests := config.Consensus[protocol.ConsensusCurrentVersion].StateProofStrengthTarget
	b, err := cryptostateproof.MakeProver(data, round, provenWeight,
		partArray, partTree, stateProofStrengthTargetForTests)
	require.NoError(t, err)

	// Add the signatures
	for i := range partArray {
		p, err := b.Present(uint64(i))
		require.False(t, p)
		require.NoError(t, err)
		s := sigs[partArray[i].PK]
		err = b.IsValid(uint64(i), &s, true)
		require.NoError(t, err)
		b.Add(uint64(i), s)

		// sanity check that the builder add the signature
		isPresent, err := b.Present(uint64(i))
		require.NoError(t, err)
		require.True(t, isPresent)
	}

	// Build the SP
	proof, err := b.CreateProof()
	require.NoError(t, err)

	return proof
}

// commitTxns evaluates transactions into a new block, commits it to the ledger,
// and notifies the pool. This is used by classification integration tests that
// need block progression.
func commitTxns(t TestingT, l *ledger.Ledger, pool *TransactionPool, txns ...transactions.SignedTxn) {
	eval := newBlockEvaluator(t, l)
	for _, txn := range txns {
		require.NoError(t, eval.TransactionGroup(transactions.WrapSignedTxnsWithAD([]transactions.SignedTxn{txn})...))
	}
	ufblk, err := eval.GenerateBlock(nil)
	require.NoError(t, err)
	vb := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
	require.NoError(t, l.AddValidatedBlock(vb, agreement.Certificate{}))
	pool.OnNewBlock(vb.Block(), vb.Delta())
}

func TestPoolFeeClassification(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// Fill pool past one block to trigger fee escalation, then submit a txn
	// with MinTxnFee which will be below the escalated threshold.
	secrets, addresses := generateAccounts(5)
	l := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	cfg.TxPoolSize = testPoolSize * 30
	cfg.EnableProcessBlockStats = false
	transactionPool := MakeTransactionPool(l, cfg, logging.Base(), nil)

	// Fill pool with enough large txns to fill multiple blocks (triggering fee escalation)
	// but stay under the pool's capacity limit.
	for i, sender := range addresses {
		for j := 0; j < testPoolSize*15/len(addresses); j++ {
			var receiver basics.Address
			crypto.RandBytes(receiver[:])
			tx := transactions.Transaction{
				Type: protocol.PaymentTx,
				Header: transactions.Header{
					Sender:      sender,
					Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee * 100},
					FirstValid:  0,
					LastValid:   basics.Round(proto.MaxTxnLife),
					GenesisHash: l.GenesisHash(),
				},
				PaymentTxnFields: transactions.PaymentTxnFields{
					Receiver: receiver,
					Amount:   basics.MicroAlgos{Raw: proto.MinBalance},
				},
			}
			tx.Note = make([]byte, 1024)
			crypto.RandBytes(tx.Note)
			signedTx := tx.Sign(secrets[i])
			require.NoError(t, transactionPool.rememberOne(signedTx))
		}
	}

	require.True(t, transactionPool.numPendingWholeBlocks > 0, "pool should have >0 whole blocks pending")

	// Submit a txn with MinTxnFee but a large note so the fee-per-byte
	// threshold exceeds MinTxnFee under fee escalation.
	var receiver basics.Address
	crypto.RandBytes(receiver[:])
	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			GenesisHash: l.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: receiver,
			Amount:   basics.MicroAlgos{Raw: 0},
		},
	}
	tx.Note = make([]byte, 1024)
	err := transactionPool.rememberOne(tx.Sign(secrets[0]))
	require.Error(t, err)
	require.Equal(t, TxPoolErrTagFee, ClassifyTxPoolError(err))
}

func TestPoolLeaseReevalClassification(t *testing.T) {
	partitiontest.PartitionTest(t)
	// t.Parallel() Reeval hits a global counter

	origCounter := txPoolReevalCounter
	txPoolReevalCounter = metrics.NewTagCounter(
		"algod_tx_pool_reeval_{TAG}",
		"Number of transaction groups removed from pool during re-evaluation due to {TAG}",
		TxPoolErrTags...,
	)
	t.Cleanup(func() { txPoolReevalCounter = origCounter })

	secrets, addresses := generateAccounts(2)

	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(mockLedger, cfg, logging.Base(), nil)

	var lease [32]byte
	lease[0] = 0x01

	// Remember a txn with a lease
	txA := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  1,
			LastValid:   20,
			Lease:       lease,
			GenesisHash: mockLedger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: 1},
		},
	}
	signedA := txA.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedA))

	// Commit the txn in a block
	eval := newBlockEvaluator(t, mockLedger)
	require.NoError(t, eval.TransactionGroup(signedA.WithAD()))
	ufblk, err := eval.GenerateBlock(nil)
	require.NoError(t, err)
	vb := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
	require.NoError(t, mockLedger.AddValidatedBlock(vb, agreement.Certificate{}))

	// Nil out Txids so the pool re-evaluates instead of filtering by committed txids
	delta := vb.Delta()
	delta.Txids = nil
	transactionPool.OnNewBlock(vb.Block(), delta)

	metricsMap := map[string]float64{}
	txPoolReevalCounter.AddMetric(metricsMap)
	require.Equal(t, float64(1), metricsMap["algod_tx_pool_reeval_"+TxPoolErrTagLease])
}

func TestPoolAssetBalanceClassification(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	creatorSecret := keypair()
	creatorAddr := basics.Address(creatorSecret.SignatureVerifier)
	senderSecret := keypair()
	senderAddr := basics.Address(senderSecret.SignatureVerifier)

	l := makeMockLedgerFuture(t, initAcc(map[basics.Address]uint64{
		creatorAddr: 1 << 32,
		senderAddr:  1 << 32,
	}))
	futureProto := config.Consensus[protocol.ConsensusFuture]
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(l, cfg, logging.Base(), nil)

	// Block 1: creator creates asset, sender opts in
	createTx := transactions.Transaction{
		Type: protocol.AssetConfigTx,
		Header: transactions.Header{
			Sender:      creatorAddr,
			Fee:         basics.MicroAlgos{Raw: futureProto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(futureProto.MaxTxnLife),
			GenesisHash: l.GenesisHash(),
		},
		AssetConfigTxnFields: transactions.AssetConfigTxnFields{
			AssetParams: basics.AssetParams{
				Total:    100,
				Manager:  creatorAddr,
				Clawback: creatorAddr,
			},
		},
	}

	optInTx := transactions.Transaction{
		Type: protocol.AssetTransferTx,
		Header: transactions.Header{
			Sender:      senderAddr,
			Fee:         basics.MicroAlgos{Raw: futureProto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(futureProto.MaxTxnLife),
			GenesisHash: l.GenesisHash(),
		},
		AssetTransferTxnFields: transactions.AssetTransferTxnFields{
			XferAsset:     1, // first asset created gets index 1
			AssetAmount:   0,
			AssetReceiver: senderAddr,
		},
	}

	commitTxns(t, l, transactionPool, createTx.Sign(creatorSecret), optInTx.Sign(senderSecret))

	// Sender transfers more than they hold (0)
	xferTx := transactions.Transaction{
		Type: protocol.AssetTransferTx,
		Header: transactions.Header{
			Sender:      senderAddr,
			Fee:         basics.MicroAlgos{Raw: futureProto.MinTxnFee},
			FirstValid:  1,
			LastValid:   basics.Round(futureProto.MaxTxnLife),
			GenesisHash: l.GenesisHash(),
		},
		AssetTransferTxnFields: transactions.AssetTransferTxnFields{
			XferAsset:     1,
			AssetAmount:   10,
			AssetReceiver: creatorAddr,
		},
	}
	err := transactionPool.rememberOne(xferTx.Sign(senderSecret))
	require.Error(t, err)
	require.Equal(t, TxPoolErrTagAssetBalance, ClassifyTxPoolError(err))
}

func TestPoolTealRejectClassification(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	creatorSecret := keypair()
	creatorAddr := basics.Address(creatorSecret.SignatureVerifier)
	callerSecret := keypair()
	callerAddr := basics.Address(callerSecret.SignatureVerifier)

	l := makeMockLedgerFuture(t, initAcc(map[basics.Address]uint64{
		creatorAddr: 1 << 32,
		callerAddr:  1 << 32,
	}))
	futureProto := config.Consensus[protocol.ConsensusFuture]
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(l, cfg, logging.Base(), nil)

	// Block 1: create app whose approval accepts creation but rejects calls
	approvalSrc := `#pragma version 2
txn ApplicationID
bz accept
int 0
return
accept:
int 1`
	clearSrc := `#pragma version 2
int 1`
	approvalOps, err := logic.AssembleString(approvalSrc)
	require.NoError(t, err)
	clearOps, err := logic.AssembleString(clearSrc)
	require.NoError(t, err)

	createAppTx := transactions.Transaction{
		Type: protocol.ApplicationCallTx,
		Header: transactions.Header{
			Sender:      creatorAddr,
			Fee:         basics.MicroAlgos{Raw: futureProto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(futureProto.MaxTxnLife),
			GenesisHash: l.GenesisHash(),
		},
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
			ApprovalProgram:   approvalOps.Program,
			ClearStateProgram: clearOps.Program,
		},
	}
	commitTxns(t, l, transactionPool, createAppTx.Sign(creatorSecret))

	// Call the app -- approval returns 0 => rejected
	callTx := transactions.Transaction{
		Type: protocol.ApplicationCallTx,
		Header: transactions.Header{
			Sender:      callerAddr,
			Fee:         basics.MicroAlgos{Raw: futureProto.MinTxnFee},
			FirstValid:  1,
			LastValid:   basics.Round(futureProto.MaxTxnLife),
			GenesisHash: l.GenesisHash(),
		},
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
			ApplicationID: 1,
		},
	}
	err = transactionPool.rememberOne(callTx.Sign(callerSecret))
	require.Error(t, err)
	require.Equal(t, TxPoolErrTagTealReject, ClassifyTxPoolError(err))
}

func TestPoolTealErrClassification(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	creatorSecret := keypair()
	creatorAddr := basics.Address(creatorSecret.SignatureVerifier)
	callerSecret := keypair()
	callerAddr := basics.Address(callerSecret.SignatureVerifier)

	l := makeMockLedgerFuture(t, initAcc(map[basics.Address]uint64{
		creatorAddr: 1 << 32,
		callerAddr:  1 << 32,
	}))
	futureProto := config.Consensus[protocol.ConsensusFuture]
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(l, cfg, logging.Base(), nil)

	// Block 1: create app whose approval accepts creation but errs on calls
	approvalSrc := `#pragma version 2
txn ApplicationID
bz accept
err
accept:
int 1`
	clearSrc := `#pragma version 2
int 1`
	approvalOps, err := logic.AssembleString(approvalSrc)
	require.NoError(t, err)
	clearOps, err := logic.AssembleString(clearSrc)
	require.NoError(t, err)

	createAppTx := transactions.Transaction{
		Type: protocol.ApplicationCallTx,
		Header: transactions.Header{
			Sender:      creatorAddr,
			Fee:         basics.MicroAlgos{Raw: futureProto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(futureProto.MaxTxnLife),
			GenesisHash: l.GenesisHash(),
		},
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
			ApprovalProgram:   approvalOps.Program,
			ClearStateProgram: clearOps.Program,
		},
	}
	commitTxns(t, l, transactionPool, createAppTx.Sign(creatorSecret))

	// Call the app -- approval hits `err` opcode
	callTx := transactions.Transaction{
		Type: protocol.ApplicationCallTx,
		Header: transactions.Header{
			Sender:      callerAddr,
			Fee:         basics.MicroAlgos{Raw: futureProto.MinTxnFee},
			FirstValid:  1,
			LastValid:   basics.Round(futureProto.MaxTxnLife),
			GenesisHash: l.GenesisHash(),
		},
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
			ApplicationID: 1,
		},
	}
	err = transactionPool.rememberOne(callTx.Sign(callerSecret))
	require.Error(t, err)
	require.Equal(t, TxPoolErrTagTealErr, ClassifyTxPoolError(err))
}

// TestRememberTxnDeadError tests that when a transaction has invalid FirstValid/LastValid
// the Remember call returns a TxnDeadError that can be detected
// using errors.As. This is used in txHandler to avoid penalizing nodes
// that might be out of sync.
func TestRememberTxnDeadError(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(2)

	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(mockLedger, cfg, logging.Base(), nil)

	// Advance the ledger by a few blocks so we can create an expired transaction
	for i := 0; i < 10; i++ {
		eval := newBlockEvaluator(t, mockLedger)
		ufblk, err := eval.GenerateBlock(nil)
		require.NoError(t, err)

		blk := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
		err = mockLedger.AddValidatedBlock(blk, agreement.Certificate{})
		require.NoError(t, err)

		transactionPool.OnNewBlock(blk.Block(), ledgercore.StateDelta{})
	}

	currentRound := mockLedger.Latest()
	require.Equal(t, basics.Round(10), currentRound)

	sender := addresses[0]
	receiver := addresses[1]

	// Create a transaction with LastValid in the past (expired)
	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      sender,
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   5,
			Note:        []byte{1},
			GenesisHash: mockLedger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: receiver,
			Amount:   basics.MicroAlgos{Raw: 1},
		},
	}
	signedTx := tx.Sign(secrets[0])

	err := transactionPool.Remember([]transactions.SignedTxn{signedTx})
	require.Error(t, err)

	//nolint:testifylint
	{
		// The error should be detectable as TxnDeadError using errors.As
		// in a way transaction pool clients use it.
		var tde *bookkeeping.TxnDeadError
		require.True(t, errors.As(err, &tde), "error should be TxnDeadError, got: %v", err)
		require.False(t, tde.Early)
		require.Equal(t, basics.Round(5), tde.LastValid)
	}
}

// TestRecomputeReplayNeedsVerify checks that recomputeBlockEvaluator asks the
// replay to verify pending groups again only when the pending block header's
// protocol or special addresses change, and that pending groups survive the
// replay either way.
func TestRecomputeReplayNeedsVerify(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(2)
	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	t.Cleanup(mockLedger.Close)
	transactionPool := MakeTransactionPool(mockLedger, config.GetDefaultLocal(), logging.Base(), nil)

	tx := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			GenesisHash: mockLedger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: 1},
		},
	}
	signedTx := tx.Sign(secrets[0])
	require.NoError(t, transactionPool.rememberOne(signedTx))

	// Each case edits the previous pending header before the replay, as if the
	// last block had been assembled under a different one.
	tests := []struct {
		name        string
		edit        func(*bookkeeping.BlockHeader)
		needsVerify bool
	}{
		{"unchanged", func(*bookkeeping.BlockHeader) {}, false},
		{"protocol", func(h *bookkeeping.BlockHeader) { h.CurrentProtocol = "test-other-protocol" }, true},
		{"fee sink", func(h *bookkeeping.BlockHeader) { h.FeeSink = basics.Address{1} }, true},
		{"rewards pool", func(h *bookkeeping.BlockHeader) { h.RewardsPool = basics.Address{2} }, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.edit(&transactionPool.pendingBlockHeader)
			callsBefore := transactionPool.verifyForPendingBlockCalls
			transactionPool.recomputeBlockEvaluator(nil, 0, false)
			require.Equal(t, test.needsVerify, transactionPool.replayNeedsVerify)
			// The replay re-adds the one pending group: it is checked again only
			// when the header changed.
			wantCalls := 0
			if test.needsVerify {
				wantCalls = 1
			}
			require.Equal(t, wantCalls, transactionPool.verifyForPendingBlockCalls-callsBefore)
			require.Equal(t, [][]transactions.SignedTxn{{signedTx}}, transactionPool.PendingTxGroups())
		})
	}
}

// blockAddingTracer adds an empty block to the ledger, without notifying the
// pool, right before the block evaluator runs its addAt-th transaction group.
type blockAddingTracer struct {
	logic.NullEvalTracer
	t      *testing.T
	ledger *ledger.Ledger
	addAt  int
	groups int
}

func (b *blockAddingTracer) BeforeTxnGroup(ep *logic.EvalParams) {
	b.groups++
	if b.groups != b.addAt {
		return
	}
	ufblk, err := newBlockEvaluator(b.t, b.ledger).GenerateBlock(nil)
	require.NoError(b.t, err)
	vb := ledgercore.MakeValidatedBlock(ufblk.UnfinishedBlock(), ufblk.UnfinishedDeltas())
	require.NoError(b.t, b.ledger.AddValidatedBlock(vb, agreement.Certificate{}))
}

// TestRecomputeBlockEvaluatorOvertaken checks that recomputeBlockEvaluator stops
// evaluating once the ledger has a block for the round being evaluated, keeps
// the groups it did not reach pending and in order, and evaluates them in the
// recompute for that block.
func TestRecomputeBlockEvaluatorOvertaken(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	const numOfAccounts = 10
	const addAt = 3
	secrets, addresses := generateAccounts(numOfAccounts)

	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	transactionPool := MakeTransactionPool(mockLedger, cfg, logging.Base(), nil)

	// Only evaluators created by later recomputes use the tracer, so the
	// admission below does not count towards tracer.groups.
	tracer := &blockAddingTracer{t: t, ledger: mockLedger, addAt: addAt}
	transactionPool.evalTracer = tracer

	var txids []transactions.Txid
	var stxns []transactions.SignedTxn
	for i, sender := range addresses {
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      sender,
				Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
				FirstValid:  0,
				LastValid:   basics.Round(proto.MaxTxnLife),
				GenesisHash: mockLedger.GenesisHash(),
			},
			PaymentTxnFields: transactions.PaymentTxnFields{
				Receiver: addresses[(i+1)%numOfAccounts],
				Amount:   basics.MicroAlgos{Raw: 1},
			},
		}
		signedTx := tx.Sign(secrets[i])
		require.NoError(t, transactionPool.rememberOne(signedTx))
		txids = append(txids, signedTx.ID())
		stxns = append(stxns, signedTx)
	}
	require.Len(t, transactionPool.PendingTxGroups(), numOfAccounts)

	// Block 1 starts a recompute for round 2. Before the third group is
	// evaluated the tracer adds block 2 to the ledger, so that group is the
	// last one evaluated.
	commitTxns(t, mockLedger, transactionPool)
	require.Equal(t, basics.Round(2), mockLedger.Latest())
	require.Equal(t, addAt, tracer.groups)

	// Nothing was dropped, and the order is unchanged.
	pending := transactionPool.PendingTxGroups()
	require.Len(t, pending, numOfAccounts)
	for i, txgroup := range pending {
		require.Equal(t, txids[i], txgroup[0].ID())
	}

	// A group that was not evaluated is not in pendingBlockEvaluator, but
	// submitting it again is still rejected as a duplicate.
	for _, i := range []int{0, numOfAccounts - 1} {
		dup := []transactions.SignedTxn{stxns[i]}
		var tile *ledgercore.TransactionInLedgerError
		require.ErrorAs(t, transactionPool.Test(dup), &tile)
		require.ErrorAs(t, transactionPool.Remember(dup), &tile)
	}
	require.Len(t, transactionPool.PendingTxGroups(), numOfAccounts)

	// A group that becomes pending, unevaluated, while Remember waits for
	// OnNewBlock is rejected as well. Remember releases pool.mu while it waits
	// (pendingBlockEvaluator is for round 2, which the ledger already has), and
	// the group is made pending directly meanwhile. If Remember has not started
	// waiting by then, its first duplicate check rejects the group instead.
	late := transactions.Transaction{
		Type: protocol.PaymentTx,
		Header: transactions.Header{
			Sender:      addresses[0],
			Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
			FirstValid:  0,
			LastValid:   basics.Round(proto.MaxTxnLife),
			GenesisHash: mockLedger.GenesisHash(),
		},
		PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: addresses[1],
			Amount:   basics.MicroAlgos{Raw: 2},
		},
	}
	lateTx := late.Sign(secrets[0])
	rememberErr := make(chan error)
	go func() {
		rememberErr <- transactionPool.Remember([]transactions.SignedTxn{lateTx})
	}()
	time.Sleep(timeoutOnNewBlock / 10)
	transactionPool.mu.Lock()
	transactionPool.pendingMu.Lock()
	transactionPool.pendingTxGroups = append(transactionPool.pendingTxGroups, []transactions.SignedTxn{lateTx})
	transactionPool.pendingTxids[lateTx.ID()] = lateTx
	transactionPool.pendingMu.Unlock()
	transactionPool.mu.Unlock()
	var tile *ledgercore.TransactionInLedgerError
	require.ErrorAs(t, <-rememberErr, &tile)
	require.Len(t, transactionPool.PendingTxGroups(), numOfAccounts+1)

	// The recompute for block 2 evaluates every group for round 3.
	blk, err := mockLedger.Block(2)
	require.NoError(t, err)
	transactionPool.OnNewBlock(blk, ledgercore.StateDelta{})
	require.Equal(t, addAt+numOfAccounts+1, tracer.groups)

	ub, err := transactionPool.AssembleBlock(3, time.Now().Add(cfg.ProposalAssemblyTime))
	require.NoError(t, err)
	require.Len(t, ub.UnfinishedBlock().Payset, numOfAccounts+1)
}

// TestAppCallPoolReserve checks that checkPendingQueueSize keeps one in
// appCallReservedPoolPart of the pool for the groups without an application
// call: with the rest in use, it refuses an application call and still admits
// a payment.
func TestAppCallPoolReserve(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	const poolSize = 10
	const appCallLimit = poolSize - poolSize/appCallReservedPoolPart
	secrets, addresses := generateAccounts(poolSize + 1)
	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	cfg := config.GetDefaultLocal()
	cfg.TxPoolSize = poolSize
	transactionPool := MakeTransactionPool(mockLedger, cfg, logging.Base(), nil)

	payment := func(i int) []transactions.SignedTxn {
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      addresses[i],
				Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
				LastValid:   basics.Round(proto.MaxTxnLife),
				GenesisHash: mockLedger.GenesisHash(),
			},
			PaymentTxnFields: transactions.PaymentTxnFields{
				Receiver: addresses[0],
				Amount:   basics.MicroAlgos{Raw: 1},
			},
		}
		return []transactions.SignedTxn{tx.Sign(secrets[i])}
	}
	for i := 0; i < appCallLimit; i++ {
		require.NoError(t, transactionPool.Remember(payment(i)))
	}

	// The check comes before anything else, so the call needs no fields.
	appCall := []transactions.SignedTxn{{Txn: transactions.Transaction{Type: protocol.ApplicationCallTx}}}
	require.ErrorIs(t, transactionPool.Test(appCall), ErrPendingQueueReachedMaxCap)
	require.ErrorIs(t, transactionPool.Remember(appCall), ErrPendingQueueReachedMaxCap)

	// The last slot goes to a payment, and then the pool is full for it too.
	require.NoError(t, transactionPool.Test(payment(appCallLimit)))
	require.NoError(t, transactionPool.Remember(payment(appCallLimit)))
	require.ErrorIs(t, transactionPool.Remember(payment(appCallLimit+1)), ErrPendingQueueReachedMaxCap)
}

// TestRecomputeDeferredVerifiedAfterHeaderChange checks that a group deferred
// by a replay that had to verify pending groups again, because the header
// changed, is verified when a later replay evaluates it, even if the header
// does not change again before that replay.
func TestRecomputeDeferredVerifiedAfterHeaderChange(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	secrets, addresses := generateAccounts(3)
	mockLedger := makeMockLedger(t, initAccFixed(addresses, 1<<32))
	t.Cleanup(mockLedger.Close)
	transactionPool := MakeTransactionPool(mockLedger, config.GetDefaultLocal(), logging.Base(), nil)

	var pending [][]transactions.SignedTxn
	for i := range 2 {
		tx := transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      addresses[i],
				Fee:         basics.MicroAlgos{Raw: proto.MinTxnFee},
				LastValid:   basics.Round(proto.MaxTxnLife),
				GenesisHash: mockLedger.GenesisHash(),
			},
			PaymentTxnFields: transactions.PaymentTxnFields{
				Receiver: addresses[2],
				Amount:   basics.MicroAlgos{Raw: 1},
			},
		}
		signedTx := tx.Sign(secrets[i])
		require.NoError(t, transactionPool.rememberOne(signedTx))
		pending = append(pending, []transactions.SignedTxn{signedTx})
	}

	// The header changes, so this replay must verify the pending groups again,
	// but a spent time budget defers all of them without evaluating them.
	budget := transactionPool.reevalTimeBudget
	transactionPool.reevalTimeBudget = -1
	transactionPool.pendingBlockHeader.CurrentProtocol = "test-other-protocol"
	callsBefore := transactionPool.verifyForPendingBlockCalls
	transactionPool.recomputeBlockEvaluator(nil, 0, false)
	require.True(t, transactionPool.replayNeedsVerify)
	require.Zero(t, transactionPool.verifyForPendingBlockCalls-callsBefore)
	require.Equal(t, pending, transactionPool.PendingTxGroups())

	// The next replay has the same header, and evaluates both groups: neither
	// has been verified under it yet.
	transactionPool.reevalTimeBudget = budget
	callsBefore = transactionPool.verifyForPendingBlockCalls
	transactionPool.recomputeBlockEvaluator(nil, 0, false)
	require.Equal(t, 2, transactionPool.verifyForPendingBlockCalls-callsBefore)
	require.Equal(t, pending, transactionPool.PendingTxGroups())

	// Once they have been verified under it, a replay with the same header skips it.
	callsBefore = transactionPool.verifyForPendingBlockCalls
	transactionPool.recomputeBlockEvaluator(nil, 0, false)
	require.Zero(t, transactionPool.verifyForPendingBlockCalls-callsBefore)
}
