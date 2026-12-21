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
	"encoding/binary"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/protocol"
)

// Limits of p2pBridgeLimiter. A sender or an application over its limit is cut even when its groups are valid.
// On MainNet in November 2026 all but a few senders committed at most 11 groups with an application call per
// second, and all but a few applications were called by at most 14.
const (
	// p2pBridgeWindow is the sliding window over which the rates are counted.
	p2pBridgeWindow = 10 * time.Second
	// p2pBridgeAppAddressRate is the number of groups per second calling one application that a relay
	// relays from the P2P peers at one routing address.
	p2pBridgeAppAddressRate = 50
	// p2pBridgeSenderRate is the number of groups per second from one sender that a relay relays from P2P peers.
	p2pBridgeSenderRate = 40
	// p2pBridgeMaxKeys bounds the number of keys each limit keeps.
	p2pBridgeMaxKeys = 1 << 16
)

// p2pBridgeResult is the outcome of p2pBridgeLimiter.check.
type p2pBridgeResult int

const (
	// p2pBridgeNotCounted is the result for a group without an application call.
	p2pBridgeNotCounted p2pBridgeResult = iota
	p2pBridgeAllowed
	p2pBridgeAppAddressLimited
	p2pBridgeSenderLimited
)

// p2pBridgeLimiter counts the transaction groups with an application call that a hybrid relay relays from
// P2P peers outside its relay list, per application and routing address, and per sender.
type p2pBridgeLimiter struct {
	apps    *appRateLimiter
	senders *appRateLimiter
}

func makeP2PBridgeLimiter() *p2pBridgeLimiter {
	return &p2pBridgeLimiter{
		apps:    makeAppRateLimiter(p2pBridgeMaxKeys, p2pBridgeAppAddressRate, p2pBridgeWindow),
		senders: makeAppRateLimiter(p2pBridgeMaxKeys, p2pBridgeSenderRate, p2pBridgeWindow),
	}
}

// check counts txgroup, received from a P2P peer at routing address origin, against the sender limit and
// then the application limit, and reports the first limit it is over. The sender limit comes first so that
// a group over it is not counted for the applications it names, which other senders' groups name too.
func (l *p2pBridgeLimiter) check(txgroup []transactions.SignedTxn, origin []byte, nowNano int64) p2pBridgeResult {
	keysBuckets := txgroupToSenderKeys(txgroup, l.senders.seed, l.senders.salt, numBuckets)
	if keysBuckets == nil {
		return p2pBridgeNotCounted
	}
	defer putAppKeyBuf(keysBuckets)
	if l.senders.shouldDropKeys(keysBuckets.buckets, keysBuckets.keys, nowNano) {
		return p2pBridgeSenderLimited
	}
	if l.apps.shouldDropAt(txgroup, origin, nowNano) {
		return p2pBridgeAppAddressLimited
	}
	return p2pBridgeAllowed
}

// txgroupToSenderKeys returns a key and a bucket for each distinct sender in txgroup, or nil if txgroup has
// no application call. The key is a salted hash of the sender, as txgroupToKeys does for applications.
func txgroupToSenderKeys(txgroup []transactions.SignedTxn, seed uint64, salt [16]byte, numBuckets int) *appKeyBuf {
	hasApps := false
	for i := range txgroup {
		if txgroup[i].Txn.Type == protocol.ApplicationCallTx {
			hasApps = true
			break
		}
	}
	if !hasApps {
		return nil
	}

	keysBuckets := getAppKeyBuf()
	var buf [16 + crypto.DigestSize]byte
	copy(buf[:16], salt[:])
next:
	for i := range txgroup {
		sender := txgroup[i].Txn.Sender
		for j := range i {
			if txgroup[j].Txn.Sender == sender {
				continue next
			}
		}
		copy(buf[16:], sender[:])
		h := blake2b.Sum256(buf[:])
		var key keyType
		copy(key[:], h[:len(key)])
		keysBuckets.keys = append(keysBuckets.keys, key)
		keysBuckets.buckets = append(keysBuckets.buckets, int(memhash64(binary.LittleEndian.Uint64(sender[:8]), seed)%uint64(numBuckets)))
	}
	return keysBuckets
}
