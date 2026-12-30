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

package network

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/network/phonebook"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util"
)

// fixedHashable is the message signed and verified by sigCostPrioScheme.
type fixedHashable []byte

func (f fixedHashable) ToBeHashed() (protocol.HashID, []byte) {
	return protocol.NetPrioResponse, f
}

// sigCostPrioScheme is a netPrioStub whose VerifyPrioResponse also verifies a
// one-time signature, as node.VerifyPrioResponse does once the nonce matches.
// It counts the responses it verifies for each challenge and records the last
// response it makes.
type sigCostPrioScheme struct {
	netPrioStub

	id       crypto.OneTimeSignatureIdentifier
	verifier crypto.OneTimeSignatureVerifier
	sig      crypto.OneTimeSignature

	mu           deadlock.Mutex
	verified     map[string]int
	lastResponse []byte
}

func makeSigCostPrioScheme() *sigCostPrioScheme {
	secrets := crypto.GenerateOneTimeSignatureSecrets(0, 1)
	s := &sigCostPrioScheme{
		verifier: secrets.OneTimeSignatureVerifier,
		verified: make(map[string]int),
	}
	s.sig = secrets.Sign(s.id, fixedHashable("priority"))
	crypto.RandBytes(s.addr[:])
	s.prio = 100
	return s
}

func (s *sigCostPrioScheme) MakePrioResponse(challenge string) []byte {
	resp := s.netPrioStub.MakePrioResponse(challenge)
	s.mu.Lock()
	s.lastResponse = resp
	s.mu.Unlock()
	return resp
}

func (s *sigCostPrioScheme) VerifyPrioResponse(challenge string, response []byte) (basics.Address, error) {
	s.mu.Lock()
	s.verified[challenge]++
	s.mu.Unlock()
	addr, err := s.netPrioStub.VerifyPrioResponse(challenge, response)
	if err != nil {
		return addr, err
	}
	if !s.verifier.Verify(s.id, fixedHashable("priority"), s.sig) {
		return basics.Address{}, errVerifyFailed
	}
	return addr, nil
}

var errVerifyFailed = errors.New("signature verification failure")

func (s *sigCostPrioScheme) verifiedCount(challenge string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verified[challenge]
}

func (s *sigCostPrioScheme) response() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastResponse
}

// setupPrioReplay connects B to relay A, both with a sigCostPrioScheme, and
// waits for A to verify and apply the response B sends from tryConnect. It
// returns both schemes, A's peer for B and B's peer for A.
func setupPrioReplay(t *testing.T) (prioA, prioB *sigCostPrioScheme, peerOnA, peerOnB *wsPeer) {
	prioA = makeSigCostPrioScheme()
	netA := makeTestWebsocketNode(t)
	netA.SetPrioScheme(prioA)
	netA.config.GossipFanout = 1
	netA.Start()
	t.Cleanup(func() { netStop(t, netA, "A") })
	addrA, postListen := netA.Address()
	require.True(t, postListen)

	prioB = makeSigCostPrioScheme()
	netB := makeTestWebsocketNode(t)
	netB.SetPrioScheme(prioB)
	netB.config.GossipFanout = 1
	netB.config.NetAddress = ""
	netB.phonebook.ReplacePeerList([]string{addrA}, "default", phonebook.RelayRole)
	netB.Start()
	t.Cleanup(func() { netStop(t, netB, "B") })

	require.Eventually(t, func() bool {
		netA.peersLock.RLock()
		defer netA.peersLock.RUnlock()
		if len(netA.peers) != 1 || netA.peers[0].prioAddress != prioB.addr || netA.peers[0].prioWeight != prioB.prio {
			return false
		}
		peerOnA = netA.peers[0]
		return true
	}, 5*time.Second, time.Millisecond)
	require.Eventually(t, func() bool {
		netB.peersLock.RLock()
		defer netB.peersLock.RUnlock()
		if len(netB.peers) != 1 {
			return false
		}
		peerOnB = netB.peers[0]
		return true
	}, 5*time.Second, time.Millisecond)
	require.Equal(t, 1, prioA.verifiedCount(peerOnA.prioChallenge))

	// Keep B from dialing A again once A closes the connection.
	netB.phonebook.ReplacePeerList(nil, "default", phonebook.RelayRole)
	return prioA, prioB, peerOnA, peerOnB
}

// replayPrioResponse sends copies of an NP message on peer, waiting for room in
// its send queue, and returns how many were queued before the peer closed.
func replayPrioResponse(peer *wsPeer, resp []byte, copies int) int {
	msg := append([]byte(protocol.NetPrioResponseTag), resp...)
	for i := 0; i < copies; i++ {
		for !peer.writeNonBlock(context.Background(), msg, true, crypto.Digest{}, time.Now()) {
			select {
			case <-peer.closing:
				return i
			case <-time.After(50 * time.Microsecond):
			}
		}
	}
	return copies
}

func isClosing(peer *wsPeer) bool {
	select {
	case <-peer.closing:
		return true
	default:
		return false
	}
}

// npHandleStats returns the microseconds spent in, and the number of calls to,
// the NP handler, summed over all networks in this process.
func npHandleStats() (micros, count float64) {
	values := make(map[string]float64)
	networkHandleMicrosByTag.AddMetric(values)
	networkHandleCountByTag.AddMetric(values)
	return values["algod_network_rx_handle_microsbytag_NP"], values["algod_network_rx_handle_countbytag_NP"]
}

// TestPrioResponseReplay sends many copies of a peer's priority response on
// one connection and checks that the relay verifies only the first, ignores
// the rest and keeps the connection. It logs the relay's cost per copy.
//
// It does not call t.Parallel: it reads process CPU time and the global
// networkHandleMicrosByTag counter, which other tests would add to.
func TestPrioResponseReplay(t *testing.T) {
	partitiontest.PartitionTest(t)

	const copies = 20000
	prioA, prioB, peerOnA, peerOnB := setupPrioReplay(t)
	resp := prioB.response()
	require.NotEmpty(t, resp)
	challenge := peerOnA.prioChallenge

	micros0, count0 := npHandleStats()
	utime0, stime0, err := util.GetCurrentProcessTimes()
	require.NoError(t, err)
	start := time.Now()

	queued := replayPrioResponse(peerOnB, resp, copies)

	// Wait until A has handled every copy.
	require.Eventually(t, func() bool {
		_, count := npHandleStats()
		return isClosing(peerOnA) || int(count-count0) >= queued
	}, 60*time.Second, time.Millisecond)
	elapsed := time.Since(start)
	utime1, stime1, err := util.GetCurrentProcessTimes()
	require.NoError(t, err)
	cpu := time.Duration(utime1 - utime0 + stime1 - stime0)
	micros1, count1 := npHandleStats()
	handled := int(count1 - count0)
	handleTime := time.Duration(micros1-micros0) * time.Microsecond
	replaysVerified := prioA.verifiedCount(challenge) - 1

	t.Logf("copies queued by B: %d of %d", queued, copies)
	t.Logf("copies handled by A: %d, verified by A: %d", handled, replaysVerified)
	t.Logf("wall time %v, process CPU %v (%.1f cores), NP handler time on A %v", elapsed, cpu, cpu.Seconds()/elapsed.Seconds(), handleTime)
	if handled > 0 {
		t.Logf("per handled copy: process CPU %v, NP handler time on A %v", cpu/time.Duration(handled), handleTime/time.Duration(handled))
	}

	require.Equal(t, copies, queued)
	require.Zero(t, replaysVerified)
	require.False(t, isClosing(peerOnA))
}

// BenchmarkPrioResponseHandlerReplay calls prioResponseHandler repeatedly with
// one peer's valid response.
func BenchmarkPrioResponseHandlerReplay(b *testing.B) {
	prio := makeSigCostPrioScheme()
	wn := makeTestWebsocketNode(b)
	wn.SetPrioScheme(prio)
	peer := &wsPeer{prioChallenge: prio.NewPrioChallenge()}
	msg := IncomingMessage{Net: wn, Sender: peer, Data: prio.MakePrioResponse(peer.prioChallenge)}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		prioResponseHandler(msg)
	}
	b.StopTimer()
	b.ReportMetric(float64(prio.verifiedCount(peer.prioChallenge))/float64(b.N), "verifies/op")
}
