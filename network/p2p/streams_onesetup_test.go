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

package p2p

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/test/partitiontest"
)

// TestStream_OneSetupPerPeer checks that handleConnected sets up one gossip stream at a time
// for a peer the node has two connections to, as two nodes that dial each other at the same
// moment have. A call that finds a setup under way for the peer opens no stream, and the peer
// is free for a new setup once that one has ended.
func TestStream_OneSetupPerPeer(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	lowPeer := peer.ID("AAAA-low-peer")
	highPeer := peer.ID("ZZZZ-high-peer")

	for _, firstFails := range []bool{false, true} {
		name := "first setup completes"
		if firstFails {
			name = "first setup fails"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var handlerCalls atomic.Int32
			handler := func(context.Context, peer.ID, network.Stream, bool) error {
				if handlerCalls.Add(1) == 1 && firstFails {
					return errors.New("test: gossip setup failed")
				}
				return nil
			}
			sm, h := newTestStreamManagerWithHandler(lowPeer, true, handler)
			dialed := newMockConn(lowPeer, highPeer, network.DirOutbound)
			theirs := newMockConn(lowPeer, highPeer, network.DirInbound)
			h.cm.Protect(highPeer, cnmgrTag)

			started := make(chan struct{})
			release := make(chan struct{})
			var newStreamCalls atomic.Int32
			h.newStreamFn = func(context.Context, peer.ID, ...protocol.ID) (network.Stream, error) {
				if newStreamCalls.Add(1) == 1 {
					close(started)
					<-release
					return newMockStream(dialed, testProto, network.DirOutbound), nil
				}
				return newMockStream(theirs, testProto, network.DirOutbound), nil
			}

			done := make(chan struct{})
			go func() {
				defer close(done)
				sm.handleConnected(dialed)
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				require.FailNow(t, "the first setup did not open a stream")
			}

			// the first setup is under way: a call for the other connection opens nothing
			sm.handleConnected(theirs)
			require.Equal(t, int32(1), newStreamCalls.Load())
			close(release)
			<-done

			hasStream := func() bool {
				sm.streamsLock.Lock()
				defer sm.streamsLock.Unlock()
				require.Empty(t, sm.opening)
				_, ok := sm.streams[highPeer]
				return ok
			}
			require.Equal(t, !firstFails, hasStream())
			require.Empty(t, sm.inflightPeers())

			// a later call opens a stream only if the peer has none
			sm.handleConnected(theirs)
			wantCalls := int32(1)
			if firstFails {
				wantCalls = 2
			}
			require.Equal(t, wantCalls, newStreamCalls.Load())
			require.Equal(t, wantCalls, handlerCalls.Load())
			require.True(t, hasStream())
			require.Empty(t, sm.inflightPeers())
		})
	}
}

// TestStream_KeepsOwnStreamOnDialedConn checks what streamHandler does with a stream the peer
// opens while the node sets up, or has, a gossip stream of its own to that peer. The mesh sets
// gossip up on a connection it takes up whatever the peer IDs are, so the peer can open a
// stream at the same moment. On a connection the node dialed its own stream stays: the peer's
// stream is reset before the gossip handler sees it. A stream on a connection the peer made is
// handled as before.
func TestStream_KeepsOwnStreamOnDialedConn(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// the node has the greater ID, so the peer ID ordering has the peer open the stream
	localPeer := peer.ID("ZZZZ-high-peer")
	remotePeer := peer.ID("AAAA-low-peer")

	// setup starts handleConnected for a connection the node dialed and holds it in NewStream
	setup := func(t *testing.T) (sm *streamManager, dialed *mockConn, own *mockStream, handlerCalls *atomic.Int32, finish func()) {
		handlerCalls = &atomic.Int32{}
		handler := func(context.Context, peer.ID, network.Stream, bool) error {
			handlerCalls.Add(1)
			return nil
		}
		sm, h := newTestStreamManagerWithHandler(localPeer, true, handler)
		dialed = newMockConn(localPeer, remotePeer, network.DirOutbound)
		h.cm.Protect(remotePeer, cnmgrTag)
		own = newMockStream(dialed, testProto, network.DirOutbound)

		started := make(chan struct{})
		release := make(chan struct{})
		h.newStreamFn = func(context.Context, peer.ID, ...protocol.ID) (network.Stream, error) {
			close(started)
			<-release
			return own, nil
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			sm.handleConnected(dialed)
		}()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the setup did not open a stream")
		}
		finish = func() {
			close(release)
			<-done
		}
		return sm, dialed, own, handlerCalls, finish
	}
	registered := func(sm *streamManager) network.Stream {
		sm.streamsLock.Lock()
		defer sm.streamsLock.Unlock()
		return sm.streams[remotePeer]
	}

	t.Run("own setup under way", func(t *testing.T) {
		t.Parallel()
		sm, dialed, own, handlerCalls, finish := setup(t)

		theirs := newMockStream(dialed, testProto, network.DirInbound)
		sm.streamHandler(theirs)
		require.True(t, theirs.wasReset(), "the peer's stream was not turned down")
		require.Zero(t, handlerCalls.Load(), "the gossip handler saw the peer's stream")

		finish()
		require.Same(t, own, registered(sm))
		require.False(t, own.wasReset())
		require.EqualValues(t, 1, handlerCalls.Load())
	})

	t.Run("own stream registered", func(t *testing.T) {
		t.Parallel()
		sm, dialed, own, handlerCalls, finish := setup(t)
		finish()
		require.Same(t, own, registered(sm))

		theirs := newMockStream(dialed, testProto, network.DirInbound)
		sm.streamHandler(theirs)
		require.True(t, theirs.wasReset(), "the peer's stream was not turned down")
		require.EqualValues(t, 1, handlerCalls.Load(), "the gossip handler saw the peer's stream")
		require.Same(t, own, registered(sm))
		require.False(t, own.wasReset())
	})

	t.Run("adopted, setup goroutine not started", func(t *testing.T) {
		t.Parallel()
		handlerCalls := &atomic.Int32{}
		handler := func(context.Context, peer.ID, network.Stream, bool) error {
			handlerCalls.Add(1)
			return nil
		}
		sm, h := newTestStreamManagerWithHandler(localPeer, true, handler)
		dialed := newMockConn(localPeer, remotePeer, network.DirOutbound)
		own := newMockStream(dialed, testProto, network.DirOutbound)
		h.newStreamFn = func(context.Context, peer.ID, ...protocol.ID) (network.Stream, error) {
			return own, nil
		}
		// Hold the setup goroutine at its host.ID call: goHandleConnected does not ask for
		// the ID and the goroutine it starts does. The wait is bounded so that an ID call on
		// the test's own goroutine fails the test instead of hanging it.
		held := make(chan struct{}, 1)
		releaseCh := make(chan struct{})
		release := sync.OnceFunc(func() { close(releaseCh) })
		defer release()
		h.idFn = func() peer.ID {
			select {
			case held <- struct{}{}:
			default:
			}
			select {
			case <-releaseCh:
			case <-time.After(5 * time.Second):
			}
			return localPeer
		}

		// the mesh adopts the connection: the peer is protected when goHandleConnected
		// returns, and the goroutine it started stops before it sets anything up
		require.True(t, sm.goHandleConnected(dialed, true))
		require.True(t, h.cm.IsProtected(remotePeer, cnmgrTag))
		select {
		case <-held:
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the setup goroutine did not start")
		}

		theirs := newMockStream(dialed, testProto, network.DirInbound)
		sm.streamHandler(theirs)
		require.True(t, theirs.wasReset(), "the peer's stream was not turned down")
		require.Zero(t, handlerCalls.Load(), "the gossip handler saw the peer's stream")

		release()
		sm.close()
		require.Same(t, own, registered(sm))
		require.False(t, own.wasReset())
		require.EqualValues(t, 1, handlerCalls.Load())
		require.Empty(t, sm.inflightPeers())
	})

	t.Run("stream on a connection the peer made", func(t *testing.T) {
		t.Parallel()
		sm, _, own, handlerCalls, finish := setup(t)

		// the rule covers connections the node dialed only: this stream reaches the gossip
		// handler and is registered, and handleConnected then resets its own
		peers := newMockConn(localPeer, remotePeer, network.DirInbound)
		theirs := newMockStream(peers, testProto, network.DirInbound)
		sm.streamHandler(theirs)
		require.False(t, theirs.wasReset())
		require.EqualValues(t, 1, handlerCalls.Load())
		require.Same(t, theirs, registered(sm))

		finish()
		require.Same(t, theirs, registered(sm))
		require.True(t, own.wasReset())
	})
}
