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

package data

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/components/mocks"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/network"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

// testHybridRelayer is a network that implements HybridRelayer. Senders in unlisted are unlisted P2P peers.
type testHybridRelayer struct {
	mocks.MockNetwork
	unlisted map[network.Peer]bool
	bridged  atomic.Int64
}

func (r *testHybridRelayer) BridgeP2PToWS(ctx context.Context, tag protocol.Tag, data []byte, wait bool, except network.Peer) error {
	r.bridged.Add(1)
	return nil
}

func (r *testHybridRelayer) IsUnlistedP2PPeer(p network.Peer) bool {
	return r.unlisted[p]
}

func testAppCall(sender basics.Address, app basics.AppIndex) transactions.SignedTxn {
	return transactions.SignedTxn{Txn: transactions.Transaction{
		Type:                     protocol.ApplicationCallTx,
		Header:                   transactions.Header{Sender: sender},
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{ApplicationID: app},
	}}
}

func testPayment(sender basics.Address) transactions.SignedTxn {
	return transactions.SignedTxn{Txn: transactions.Transaction{
		Type:   protocol.PaymentTx,
		Header: transactions.Header{Sender: sender},
	}}
}

func TestTxgroupToSenderKeys(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	a := basics.Address{1}
	b := basics.Address{2}
	var salt [16]byte
	salt[0] = 9

	// a group without an application call has no keys
	require.Nil(t, txgroupToSenderKeys([]transactions.SignedTxn{testPayment(a), testPayment(b)}, 1, salt, numBuckets))

	// one key per distinct sender, in order of first appearance
	kb := txgroupToSenderKeys([]transactions.SignedTxn{testAppCall(a, 1), testPayment(b), testAppCall(a, 2)}, 1, salt, numBuckets)
	require.NotNil(t, kb)
	require.Len(t, kb.keys, 2)
	require.Len(t, kb.buckets, 2)
	require.NotEqual(t, kb.keys[0], kb.keys[1])
	keyA, bucketA := kb.keys[0], kb.buckets[0]
	for _, bucket := range kb.buckets {
		require.GreaterOrEqual(t, bucket, 0)
		require.Less(t, bucket, numBuckets)
	}
	putAppKeyBuf(kb)

	// the key of a sender does not depend on the rest of the group
	kb = txgroupToSenderKeys([]transactions.SignedTxn{testAppCall(a, 3)}, 1, salt, numBuckets)
	require.Equal(t, []keyType{keyA}, kb.keys)
	require.Equal(t, []int{bucketA}, kb.buckets)
	putAppKeyBuf(kb)

	// a different salt gives a different key
	salt[0] = 10
	kb = txgroupToSenderKeys([]transactions.SignedTxn{testAppCall(a, 3)}, 1, salt, numBuckets)
	require.NotEqual(t, keyA, kb.keys[0])
	putAppKeyBuf(kb)
}

// TestTxHandlerP2PRelayAllowedCounts checks which senders p2pRelayAllowed counts against the limits.
func TestTxHandlerP2PRelayAllowedCounts(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// listed stands for a relay in the relay list or a websocket peer: IsUnlistedP2PPeer is false for both
	listed := mockSender{addr: [8]byte{1}}
	unlisted := mockSender{addr: [8]byte{2}}
	net := &testHybridRelayer{unlisted: map[network.Peer]bool{unlisted: true}}
	handler := &TxHandler{net: net, p2pBridgeLimiter: makeP2PBridgeLimiter()}
	limiter := handler.p2pBridgeLimiter

	appGroup := []transactions.SignedTxn{testAppCall(basics.Address{7}, 11)}
	payGroup := []transactions.SignedTxn{testPayment(basics.Address{7})}

	// groups from listed and from a missing sender are not counted
	require.True(t, handler.p2pRelayAllowed(net, appGroup, listed))
	require.True(t, handler.p2pRelayAllowed(net, appGroup, nil))
	require.Zero(t, limiter.apps.len())
	require.Zero(t, limiter.senders.len())

	// a group without an application call from an unlisted P2P peer is not counted
	require.True(t, handler.p2pRelayAllowed(net, payGroup, unlisted))
	require.Zero(t, limiter.apps.len())
	require.Zero(t, limiter.senders.len())

	// a group with an application call from an unlisted P2P peer is counted per app and address, and per sender
	withinBefore := transactionMessagesP2PWithinRelayLimits.GetUint64Value()
	require.True(t, handler.p2pRelayAllowed(net, appGroup, unlisted))
	require.Equal(t, 1, limiter.apps.len())
	require.Equal(t, 1, limiter.senders.len())
	require.Positive(t, transactionMessagesP2PWithinRelayLimits.GetUint64Value()-withinBefore)

	// without a limiter nothing is counted
	handler.p2pBridgeLimiter = nil
	require.True(t, handler.p2pRelayAllowed(net, appGroup, unlisted))
}

// TestP2PBridgeLimiterSenderFirst checks that a group over the sender limit is not counted against the
// applications it names: a sender far over its limit leaves room for other senders calling the same
// application from the same address.
func TestP2PBridgeLimiterSenderFirst(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	appLimit := int(p2pBridgeAppAddressRate * p2pBridgeWindow / time.Second)
	senderLimit := int(p2pBridgeSenderRate * p2pBridgeWindow / time.Second)
	require.Less(t, senderLimit, appLimit)

	limiter := makeP2PBridgeLimiter()
	origin := []byte{1, 2, 3, 4}
	const app = basics.AppIndex(5)
	now := time.Now().UnixNano()

	require.Equal(t, p2pBridgeNotCounted, limiter.check([]transactions.SignedTxn{testPayment(basics.Address{7})}, origin, now))

	// one sender sends twice the application limit: it is cut at the sender limit every time after that
	flood := []transactions.SignedTxn{testAppCall(basics.Address{7}, app)}
	allowed := 0
	for range 2 * appLimit {
		switch limiter.check(flood, origin, now) {
		case p2pBridgeAllowed:
			allowed++
		case p2pBridgeSenderLimited:
		default:
			require.Fail(t, "unexpected result")
		}
	}
	require.Equal(t, senderLimit, allowed)

	// another sender's call to the same application from the same address is within the application limit
	require.Equal(t, p2pBridgeAllowed, limiter.check([]transactions.SignedTxn{testAppCall(basics.Address{8}, app)}, origin, now))
}
