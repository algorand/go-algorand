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
	"encoding/base64"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

type netPrioStub struct {
	addr  basics.Address
	prio  uint64
	peers map[basics.Address]uint64
	mu    deadlock.Mutex
}

type netPrioStubResponse struct {
	Nonce string
	Addr  basics.Address
	Prio  uint64
}

func (nps *netPrioStub) NewPrioChallenge() string {
	var rand [32]byte
	crypto.RandBytes(rand[:])
	return base64.StdEncoding.EncodeToString(rand[:])
}

func (nps *netPrioStub) MakePrioResponse(challenge string) []byte {
	r := netPrioStubResponse{
		Nonce: challenge,
		Addr:  nps.addr,
		Prio:  nps.prio,
	}
	return protocol.EncodeReflect(r)
}

func (nps *netPrioStub) VerifyPrioResponse(challenge string, response []byte) (addr basics.Address, err error) {
	var r netPrioStubResponse
	err = protocol.DecodeReflect(response, &r)
	if err != nil {
		return
	}

	if r.Nonce != challenge {
		err = fmt.Errorf("nonce mismatch")
		return
	}

	nps.mu.Lock()
	defer nps.mu.Unlock()

	if nps.peers == nil {
		nps.peers = make(map[basics.Address]uint64)
	}

	nps.peers[r.Addr] = r.Prio

	addr = r.Addr
	return
}

func (nps *netPrioStub) GetPrioWeight(addr basics.Address) uint64 {
	nps.mu.Lock()
	defer nps.mu.Unlock()

	if nps.peers == nil {
		return 0
	}

	return nps.peers[addr]
}

// countingPrioScheme is a netPrioStub that counts calls to VerifyPrioResponse.
type countingPrioScheme struct {
	netPrioStub
	verified atomic.Int32
}

func (c *countingPrioScheme) VerifyPrioResponse(challenge string, response []byte) (basics.Address, error) {
	c.verified.Add(1)
	return c.netPrioStub.VerifyPrioResponse(challenge, response)
}

func TestPrioResponseHandlerFirstResponseOnly(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	prio := &countingPrioScheme{}
	crypto.RandBytes(prio.addr[:])
	prio.prio = 100
	wn := makeTestWebsocketNode(t)
	wn.SetPrioScheme(prio)

	// A peer on an outgoing connection has no challenge, so its responses are ignored.
	outgoing := &wsPeer{}
	msg := IncomingMessage{Net: wn, Sender: outgoing, Data: prio.MakePrioResponse("")}
	require.Equal(t, OutgoingMessage{}, prioResponseHandler(msg))
	require.Equal(t, OutgoingMessage{}, prioResponseHandler(msg))
	require.Zero(t, prio.verified.Load())

	// The first response is verified and applied. Another one is ignored.
	peer := &wsPeer{prioChallenge: prio.NewPrioChallenge()}
	msg = IncomingMessage{Net: wn, Sender: peer, Data: prio.MakePrioResponse(peer.prioChallenge)}
	require.Equal(t, OutgoingMessage{}, prioResponseHandler(msg))
	require.EqualValues(t, 1, prio.verified.Load())
	require.Equal(t, prio.addr, peer.prioAddress)
	require.Equal(t, prio.prio, peer.prioWeight)
	require.Equal(t, OutgoingMessage{}, prioResponseHandler(msg))
	require.EqualValues(t, 1, prio.verified.Load())

	// A first response that fails verification is still the only one verified.
	peer = &wsPeer{prioChallenge: prio.NewPrioChallenge()}
	msg = IncomingMessage{Net: wn, Sender: peer, Data: prio.MakePrioResponse("not the challenge")}
	require.Equal(t, OutgoingMessage{}, prioResponseHandler(msg))
	require.EqualValues(t, 2, prio.verified.Load())
	require.Zero(t, peer.prioWeight)
	require.Equal(t, OutgoingMessage{}, prioResponseHandler(msg))
	require.EqualValues(t, 2, prio.verified.Load())

	// Handler threads can run messages from one peer concurrently; still only one is verified.
	peer = &wsPeer{prioChallenge: prio.NewPrioChallenge()}
	msg = IncomingMessage{Net: wn, Sender: peer, Data: prio.MakePrioResponse(peer.prioChallenge)}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.Equal(t, OutgoingMessage{}, prioResponseHandler(msg))
		}()
	}
	wg.Wait()
	require.EqualValues(t, 3, prio.verified.Load())
}
