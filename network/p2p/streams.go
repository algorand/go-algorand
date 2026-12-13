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
	"fmt"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/multiformats/go-multiaddr"
	"github.com/multiformats/go-multistream"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/logging"
)

// StreamHandlerLoggedError is an error with an associated log level.
// Stream handlers return this to indicate the severity of the error
// so that callers can log at the appropriate level instead of always
// logging at Error level.
type StreamHandlerLoggedError struct {
	Err   error
	Level logging.Level
}

func (e *StreamHandlerLoggedError) Error() string { return e.Err.Error() }
func (e *StreamHandlerLoggedError) Unwrap() error { return e.Err }

// handlersCloseTimeout bounds how long streamManager.close waits for in-flight
// stream handlers on shutdown. It matches peerDisconnectionAckDuration in the
// network package (which cannot be imported from here): by the time close runs
// the host is already closed, so handler I/O has been interrupted and anything
// still running this long is stuck, not slow. Rather than hang algod shutdown,
// close gives up and logs a warning naming the peers involved.
const handlersCloseTimeout = 5 * time.Second

// streamSetupTimeout is how long a connection dialed for gossip may go without a gossip stream,
// counted from the first mesh pass that sees it without one, before the mesh closes it and dials
// another peer in its place. Either side may open the stream (see Connected). Stream negotiation
// and the handshake on it are each bounded at about 10 seconds.
const streamSetupTimeout = 30 * time.Second

// streamManager implements network.Notifiee to create and manage streams for use with non-gossipsub protocols.
type streamManager struct {
	ctx                 context.Context
	log                 logging.Logger
	host                host.Host
	handlers            StreamHandlers
	allowIncomingGossip bool

	streams     map[peer.ID]network.Stream
	inflight    map[peer.ID]int
	streamsLock deadlock.Mutex
	// setupEnded holds the peers with a counted attempt for which a setup attempt on an open
	// outgoing connection has ended (see endConnAttempt). Guarded by streamsLock.
	setupEnded map[peer.ID]struct{}
	// opening holds the peers for which a setUpStream call is setting up a gossip stream, or is
	// about to (see markOpeningLocked). Guarded by streamsLock.
	opening map[peer.ID]struct{}

	// handlersWg tracks handler goroutines (handleConnected, streamHandler) that run
	// outside of libp2p's notifiee lock so that close() can wait for them.
	// closed is guarded by closeLock and prevents new handlers from starting
	// once close() has begun. The lock makes the closed check and the Add atomic
	// with respect to close(), so Add never races with Wait.
	// closeTimeout bounds the wait in close(); it is a field so tests can shorten it.
	handlersWg   sync.WaitGroup
	closeLock    deadlock.Mutex
	closed       bool
	closeTimeout time.Duration

	// setupTimeout defaults to streamSetupTimeout; it is a field so tests can shorten it.
	setupTimeout time.Duration
	// openStream opens the gossip stream on a connection, within negotiationTimeout. They
	// default to newStreamOnConn and streamNegotiationTimeout; they are fields so tests can
	// replace the one and shorten the other.
	openStream         func(ctx context.Context, conn network.Conn, protos []protocol.ID) (network.Stream, error)
	negotiationTimeout time.Duration
	// noStreamSince holds when closeWithoutStream first saw each connection dialed for gossip
	// without a gossip stream. Guarded by streamsLock.
	noStreamSince map[network.Conn]time.Time
}

// StreamHandler is called when a new bidirectional stream for a given protocol and peer is opened.
type StreamHandler func(ctx context.Context, pid peer.ID, s network.Stream, incoming bool) error

func makeStreamManager(ctx context.Context, log logging.Logger, h host.Host, handlers StreamHandlers, allowIncomingGossip bool) *streamManager {
	return &streamManager{
		ctx:                 ctx,
		log:                 log,
		host:                h,
		handlers:            handlers,
		allowIncomingGossip: allowIncomingGossip,
		streams:             make(map[peer.ID]network.Stream),
		inflight:            make(map[peer.ID]int),
		setupEnded:          make(map[peer.ID]struct{}),
		opening:             make(map[peer.ID]struct{}),
		closeTimeout:        handlersCloseTimeout,
		setupTimeout:        streamSetupTimeout,
		openStream:          newStreamOnConn,
		negotiationTimeout:  streamNegotiationTimeout,
	}
}

// beginHandler registers a new handler goroutine with handlersWg.
// It returns false if the stream manager is closing and no new work should start.
func (n *streamManager) beginHandler() bool {
	n.closeLock.Lock()
	defer n.closeLock.Unlock()
	if n.closed {
		return false
	}
	n.handlersWg.Add(1)
	return true
}

// endHandler marks a handler registered with beginHandler as finished.
func (n *streamManager) endHandler() {
	n.handlersWg.Done()
}

// goHandleConnected runs setUpStream for conn in a new goroutine tracked by handlersWg,
// so that close() waits for it. It returns false without spawning anything if the
// stream manager is closing. This is the only way a gossip setup should be started
// asynchronously: an untracked goroutine can outlive the service and log after shutdown.
// It counts an attempt for the peer before it returns and holds it until setUpStream is
// done, so the protection the caller saw lasts until the setup ends.
// With protect, for a connection the mesh adopts, it also protects the peer once the attempt
// is counted. It protects nothing if it returns false.
// It adds the peer to opening under the streamsLock hold that protects it: streamHandler
// accepts a stream from a protected peer unless opensStream reports a setup, so a stream that
// arrives before the goroutine runs must find the peer there.
func (n *streamManager) goHandleConnected(conn network.Conn, protect bool) bool {
	if !n.beginHandler() {
		return false
	}
	remotePeer := conn.RemotePeer()
	n.streamsLock.Lock()
	n.inflight[remotePeer]++
	if protect {
		n.host.ConnManager().Protect(remotePeer, cnmgrTag)
	}
	opening := n.markOpeningLocked(remotePeer)
	n.streamsLock.Unlock()
	go func() {
		defer n.endHandler()
		defer n.endPeerAttempt(remotePeer)
		n.setUpStream(conn, opening)
	}()
	return true
}

// markOpeningLocked adds the peer to opening and returns true, unless the peer has a gossip
// stream or is in opening already. The caller passes the result to setUpStream, which removes
// the peer from opening.
func (n *streamManager) markOpeningLocked(remotePeer peer.ID) bool {
	if _, ok := n.streams[remotePeer]; ok {
		return false
	}
	if _, ok := n.opening[remotePeer]; ok {
		return false
	}
	n.opening[remotePeer] = struct{}{}
	return true
}

// close prevents new handlers from starting and waits for in-flight ones to finish.
// It must be called after the host has been closed (or the context cancelled) so that
// any blocking stream I/O inside handlers is interrupted, and after StopNotify so that
// no new Connected callbacks arrive.
// The wait is bounded by closeTimeout: a handler still running past that point is
// considered stuck and is abandoned with a warning so that shutdown can proceed.
func (n *streamManager) close() {
	n.closeLock.Lock()
	n.closed = true
	n.closeLock.Unlock()

	done := make(chan struct{})
	go func() {
		n.handlersWg.Wait()
		close(done)
	}()

	timer := time.NewTimer(n.closeTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		n.log.Warnf("%s: timed out after %v waiting for stream handlers to finish, in-flight peers: %v",
			n.host.ID().String(), n.closeTimeout, n.inflightPeers())
	}
}

// inflightPeers returns the peers that currently have a stream handler attempt in progress.
// It is used for diagnostics only.
func (n *streamManager) inflightPeers() []peer.ID {
	n.streamsLock.Lock()
	defer n.streamsLock.Unlock()
	peers := make([]peer.ID, 0, len(n.inflight))
	for p := range n.inflight {
		peers = append(peers, p)
	}
	return peers
}

// Gossip setup depends on the protection the mesh gives a peer. A peer keeps the protection
// while it has a counted attempt, or a gossip stream and an outgoing connection, and a
// protected peer has a counted attempt or an outgoing connection. Apart from closeWithoutStream,
// which takes a peer's place away whatever is counted, the protection is removed only under
// streamsLock from a peer that is idle (see unprotectIdleLocked), and whatever needs the
// protection counts an attempt before it protects the peer or checks the protection. The
// connection manager and the swarm's connection list do not call back into the stream
// manager, so their calls are safe under streamsLock.

// beginPeerAttempt counts a gossip setup attempt for the peer.
func (n *streamManager) beginPeerAttempt(remotePeer peer.ID) {
	n.streamsLock.Lock()
	n.inflight[remotePeer]++
	n.streamsLock.Unlock()
}

// beginProtectedAttempt counts an attempt for the peer and protects the peer, as the mesh does
// for a peer it dials. goHandleConnected does the same for a peer the mesh adopts.
func (n *streamManager) beginProtectedAttempt(remotePeer peer.ID) {
	n.streamsLock.Lock()
	n.inflight[remotePeer]++
	n.host.ConnManager().Protect(remotePeer, cnmgrTag)
	n.streamsLock.Unlock()
}

// endPeerAttempt ends an attempt, and unprotects the peer if that leaves it idle.
func (n *streamManager) endPeerAttempt(remotePeer peer.ID) {
	n.streamsLock.Lock()
	n.endAttemptLocked(remotePeer, true)
	n.streamsLock.Unlock()
}

// endConnAttempt is endPeerAttempt for a setup attempt on conn. An attempt that ends on an
// outgoing connection that is still open is noted in setupEnded while other attempts for the
// peer are counted: a mesh dial among them must not wait for a setup on that connection.
func (n *streamManager) endConnAttempt(conn network.Conn) {
	remotePeer := conn.RemotePeer()
	n.streamsLock.Lock()
	defer n.streamsLock.Unlock()
	n.endAttemptLocked(remotePeer, true)
	_, hasInflight := n.inflight[remotePeer]
	if hasInflight && conn.Stat().Direction == network.DirOutbound && !conn.IsClosed() {
		n.setupEnded[remotePeer] = struct{}{}
	}
}

// endDialAttempt ends the attempt counted for a mesh dial. A dial that connected leaves the
// peer protected for the gossip setup that follows on the new connection, unless a setup with
// the peer has already ended without a stream on an open outgoing connection, or the node has
// no outgoing connection to the peer left.
func (n *streamManager) endDialAttempt(remotePeer peer.ID, connected bool) {
	n.streamsLock.Lock()
	_, setupEnded := n.setupEnded[remotePeer]
	n.endAttemptLocked(remotePeer, !connected || setupEnded || !n.hasOutgoingConn(remotePeer))
	n.streamsLock.Unlock()
}

func (n *streamManager) endAttemptLocked(remotePeer peer.ID, unprotect bool) {
	if count := n.inflight[remotePeer]; count <= 1 {
		delete(n.inflight, remotePeer)
		delete(n.setupEnded, remotePeer)
	} else {
		n.inflight[remotePeer] = count - 1
	}
	if unprotect {
		n.unprotectIdleLocked(remotePeer)
	}
}

// unprotectIdle unprotects the peer if it is idle.
func (n *streamManager) unprotectIdle(remotePeer peer.ID) {
	n.streamsLock.Lock()
	n.unprotectIdleLocked(remotePeer)
	n.streamsLock.Unlock()
}

// unprotectIdleLocked unprotects the peer if it is idle: it has no counted attempt, and no
// gossip stream or no outgoing connection.
func (n *streamManager) unprotectIdleLocked(remotePeer peer.ID) {
	_, hasStream := n.streams[remotePeer]
	_, hasInflight := n.inflight[remotePeer]
	if !hasInflight && (!hasStream || !n.hasOutgoingConn(remotePeer)) {
		n.host.ConnManager().Unprotect(remotePeer, cnmgrTag)
	}
}

// hasOutgoingConn reports whether the host has an outgoing connection to the peer. The host
// drops a connection from its list before it calls Disconnected for it, so under streamsLock
// a connection found here has its Disconnected call still to come.
func (n *streamManager) hasOutgoingConn(remotePeer peer.ID) bool {
	for _, conn := range n.host.Network().ConnsToPeer(remotePeer) {
		if conn.Stat().Direction == network.DirOutbound {
			return true
		}
	}
	return false
}

// closeWithoutStream closes the connections in conns, the outgoing connections dialed for gossip,
// whose peer has had no gossip stream since a call at least setupTimeout earlier, and unprotects
// their peers. It returns the peers whose connections it closed. The mesh calls it on each pass:
// it remembers when it first saw each connection without a gossip stream and forgets connections
// that are not in conns or have a stream. An attempt still in flight does not keep a connection:
// stream negotiation and the handshake are each bounded at about 10 seconds, so an attempt that
// has not set up a stream by now is not going to. The check and the unprotect happen under
// streamsLock, so a stream cannot be added in between, and a stream the remote opens afterwards
// finds the peer unprotected and is rejected by streamHandler.
func (n *streamManager) closeWithoutStream(conns []network.Conn, now time.Time) map[peer.ID]struct{} {
	closed := make(map[peer.ID]struct{})
	var toClose []network.Conn
	seen := make(map[network.Conn]time.Time, len(conns))
	n.streamsLock.Lock()
	for _, conn := range conns {
		remotePeer := conn.RemotePeer()
		if _, hasStream := n.streams[remotePeer]; hasStream {
			continue
		}
		since, ok := n.noStreamSince[conn]
		if !ok {
			since = now
		}
		if now.Sub(since) < n.setupTimeout {
			seen[conn] = since
			continue
		}
		if _, done := closed[remotePeer]; !done {
			n.host.ConnManager().Unprotect(remotePeer, cnmgrTag)
			closed[remotePeer] = struct{}{}
		}
		toClose = append(toClose, conn)
	}
	n.noStreamSince = seen
	n.streamsLock.Unlock()

	for _, conn := range toClose {
		n.log.Infof("%s: no gossip stream with %s after %v, closing the connection", n.host.ID().String(), conn.RemotePeer().String(), n.setupTimeout)
		_ = conn.Close()
	}
	return closed
}

// opensStream reports whether the peer is in opening, or the peer's gossip stream is one this
// node opened.
func (n *streamManager) opensStream(remotePeer peer.ID) bool {
	n.streamsLock.Lock()
	defer n.streamsLock.Unlock()
	if _, opening := n.opening[remotePeer]; opening {
		return true
	}
	stream, ok := n.streams[remotePeer]
	return ok && stream.Stat().Direction == network.DirOutbound
}

// streamHandler is called by libp2p when a new stream is accepted
func (n *streamManager) streamHandler(stream network.Stream) {
	if !n.beginHandler() {
		// shutting down, do not start handling new streams
		_ = stream.Reset()
		return
	}
	defer n.endHandler()

	remotePeer := stream.Conn().RemotePeer()
	n.beginPeerAttempt(remotePeer)
	defer n.endConnAttempt(stream.Conn())

	if stream.Conn().Stat().Direction == network.DirInbound && !n.allowIncomingGossip {
		n.log.Debugf("rejecting stream from incoming connection from %s", remotePeer.String())
		stream.Close()
		return
	}
	// reject streams on connections not explicitly dialed by us
	if stream.Conn().Stat().Direction == network.DirOutbound && stream.Stat().Direction == network.DirInbound {
		if !n.host.ConnManager().IsProtected(remotePeer, cnmgrTag) {
			n.log.Debugf("%s: ignoring incoming stream from non-dialed outgoing peer ID %s", stream.Conn().LocalPeer().String(), remotePeer.String())
			stream.Close()
			return
		}
		// Both nodes can open a gossip stream on this connection at the same time: the mesh
		// sets gossip up on a connection it takes up whatever the peer IDs are, while the peer
		// follows the peer ID ordering. The stream this node opened is the one to keep, so
		// turn the peer's stream down before the handshake registers a gossip peer for it.
		if n.opensStream(remotePeer) {
			n.log.Debugf("%s: turning down a stream from %s, keeping the one opened here", stream.Conn().LocalPeer().String(), remotePeer.String())
			_ = stream.Reset()
			return
		}
	}

	// Never do blocking I/O (like stream.Read) while holding streamsLock —
	// that causes a deadlock with Disconnected which also needs the lock to
	// close the old stream.
	//
	// Dispatch the new stream first (outside the lock), then swap the map
	// entry only on success. This avoids dropping a healthy old stream when
	// the replacement fails dispatch.
	incoming := stream.Conn().Stat().Direction == network.DirInbound
	if err := n.dispatch(n.ctx, remotePeer, stream, incoming); err != nil {
		n.logDispatchError(err)
		_ = stream.Reset()
		return
	}

	n.streamsLock.Lock()
	// If the connection closed while we were dispatching, Disconnected has
	// already fired (or will fire) and won't find this entry to clean up.
	// Avoid adding a stale stream to the map.
	if stream.Conn().IsClosed() {
		n.streamsLock.Unlock()
		_ = stream.Reset()
		return
	}
	oldStream := n.streams[remotePeer]
	n.streams[remotePeer] = stream
	n.streamsLock.Unlock()

	if oldStream != nil {
		n.log.Infof("Replacing old stream with %s", remotePeer)
		oldStream.Close()
	}
}

// logDispatchError logs an error returned by dispatch at the appropriate level.
// StreamHandlerLoggedError errors are logged at their specified level;
// unwrapped errors are logged at Error level.
func (n *streamManager) logDispatchError(err error) {
	var le *StreamHandlerLoggedError
	if errors.As(err, &le) {
		switch le.Level {
		case logging.Debug:
			n.log.Debugln(le.Error())
		case logging.Info:
			n.log.Infoln(le.Error())
		case logging.Warn:
			n.log.Warnln(le.Error())
		default:
			n.log.Errorln(le.Error())
		}
		return
	}
	n.log.Errorln(err.Error())
}

// dispatch the stream to the appropriate handler
func (n *streamManager) dispatch(ctx context.Context, remotePeer peer.ID, stream network.Stream, incoming bool) error {
	for _, pair := range n.handlers {
		if pair.ProtoID == stream.Protocol() {
			return pair.Handler(ctx, remotePeer, stream, incoming)
		}
	}
	return fmt.Errorf("%s: no handler for protocol %s, peer %s", n.host.ID().String(), stream.Protocol(), remotePeer)
}

// Connected is called when a connection is opened
// for both incoming (listener -> addConn) and outgoing (dialer -> addConn) connections.
// This is invoked from libp2p's Swarm.notifyAll which holds a read lock on the notifiees list.
// We do some read/write operations in this handler for metadata exchange that creates a race condition
// with StopNotify on network shutdown. To avoid, run the handler as a goroutine.
// The goroutine is tracked by handlersWg so that close() can wait for it: otherwise it may
// outlive the service and log (or touch state) after shutdown has completed.
func (n *streamManager) Connected(net network.Network, conn network.Conn) {
	remotePeer := conn.RemotePeer()
	localPeer := n.host.ID()

	if conn.Stat().Direction == network.DirInbound && !n.allowIncomingGossip {
		n.log.Debugf("%s: ignoring incoming connection from %s", localPeer.String(), remotePeer.String())
		n.unprotectIdle(remotePeer)
		return
	}

	// ensure that only one of the peers initiates the stream.
	// the remote peer will open the stream and our streamHandler will handle it,
	// so mark dispatched to preserve the cnmgr protection set by dialNode.
	if localPeer > remotePeer {
		n.log.Debugf("%s: ignoring a lesser peer ID %s", localPeer.String(), remotePeer.String())
		return
	}

	// count an attempt before checking the protection, as streamHandler does, so that the
	// protection seen here lasts until goHandleConnected has counted its own
	n.beginPeerAttempt(remotePeer)

	// check if this is outgoing connection but made not by us (serviceImpl.dialNode)
	// then it was made by some sub component like pubsub, ignore
	if conn.Stat().Direction == network.DirOutbound {
		if !n.host.ConnManager().IsProtected(remotePeer, cnmgrTag) {
			n.log.Debugf("%s: ignoring non-dialed outgoing peer ID %s", localPeer.String(), remotePeer.String())
			n.endPeerAttempt(remotePeer)
			return
		}
	}

	if !n.goHandleConnected(conn, false) {
		n.log.Debugf("%s: ignoring connection from %s, shutting down", localPeer.String(), remotePeer.String())
	}
	n.endPeerAttempt(remotePeer)
}

// streamNegotiationTimeout bounds opening a gossip stream on a connection and selecting its
// protocol. It matches the negotiation timeout of the libp2p host.
const streamNegotiationTimeout = 10 * time.Second

// newStreamOnConn opens a stream on conn and selects one of protos on it, in order of
// preference. It never dials. It returns once ctx ends, with an error if the selection had
// not completed by then, and it resets a stream it does not return.
func newStreamOnConn(ctx context.Context, conn network.Conn, protos []protocol.ID) (network.Stream, error) {
	stream, err := conn.NewStream(ctx)
	if err != nil {
		return nil, err
	}
	// the selection reads and writes on the stream without a context: resetting the stream
	// when ctx ends is what ends it
	stop := context.AfterFunc(ctx, func() {
		_ = stream.ResetWithError(network.StreamProtocolNegotiationFailed)
	})
	selected, err := multistream.SelectOneOf(protos, stream)
	if !stop() {
		// ctx ended and the stream is being reset. Report that in place of the reset error
		// the selection returns, or of a selection that completed just before.
		err = ctx.Err()
	}
	if err != nil {
		_ = stream.ResetWithError(network.StreamProtocolNegotiationFailed)
		return nil, fmt.Errorf("failed to negotiate protocol: %w", err)
	}
	if err = stream.SetProtocol(selected); err != nil {
		_ = stream.ResetWithError(network.StreamResourceLimitExceeded)
		return nil, err
	}
	return stream, nil
}

// handleConnected sets up a gossip stream to the peer on conn, unless the peer has one or
// another call is setting one up.
func (n *streamManager) handleConnected(conn network.Conn) {
	n.streamsLock.Lock()
	opening := n.markOpeningLocked(conn.RemotePeer())
	n.streamsLock.Unlock()
	n.setUpStream(conn, opening)
}

// setUpStream opens a gossip stream to the peer on conn and hands it to the gossip handler.
// opening is the result of markOpeningLocked for the peer.
func (n *streamManager) setUpStream(conn network.Conn, opening bool) {
	remotePeer := conn.RemotePeer()
	localPeer := n.host.ID()
	n.beginPeerAttempt(remotePeer)
	defer n.endConnAttempt(conn)

	// The node sets up one gossip stream to a peer at a time. Two connections to the peer can
	// reach this point together, and one gossip stream is enough.
	if !opening {
		n.log.Debugf("%s: already have or am opening a stream to/from %s", localPeer.String(), remotePeer.String())
		return // the peer has a gossip stream, or another call is setting one up
	}
	defer func() {
		n.streamsLock.Lock()
		delete(n.opening, remotePeer)
		n.streamsLock.Unlock()
	}()

	protos := []protocol.ID{}
	for _, pair := range n.handlers {
		protos = append(protos, pair.ProtoID)
	}
	// Open the stream on conn itself, the connection Connected chose. host.NewStream opens it
	// on the peer's connection with the most streams, which can be another one, and dials the
	// peer when it has none left.
	ctx, cancel := context.WithTimeout(n.ctx, n.negotiationTimeout)
	stream, err := n.openStream(ctx, conn, protos)
	cancel()
	if err != nil {
		n.log.Infof("%s: failed to open stream to %s (%s): %v", localPeer.String(), remotePeer, conn.RemoteMultiaddr().String(), err)
		return
	}
	n.log.Infof("%s: using protocol %s with peer %s", localPeer.String(), stream.Protocol(), remotePeer.String())

	incoming := stream.Conn().Stat().Direction == network.DirInbound
	if err = n.dispatch(n.ctx, remotePeer, stream, incoming); err != nil {
		n.logDispatchError(err)
		_ = stream.Reset()
		return
	}

	// Resetting a stream on a live connection sends a frame to the peer, so decide under
	// streamsLock and reset after releasing it, as streamHandler does.
	n.streamsLock.Lock()
	// keep a stream added in the meantime, and don't add a stream whose connection has closed,
	// so that Disconnected does not need to clean it up
	_, exists := n.streams[remotePeer]
	keep := !exists && !stream.Conn().IsClosed()
	if keep {
		n.streams[remotePeer] = stream
	}
	n.streamsLock.Unlock()
	if !keep {
		_ = stream.Reset()
	}
}

// Disconnected is called when a connection is closed
func (n *streamManager) Disconnected(net network.Network, conn network.Conn) {
	remotePeer := conn.RemotePeer()

	n.streamsLock.Lock()
	// A peer may have several connections. Drop its gossip stream only if the stream ran over the
	// connection that closed: a stream on another connection is still in use.
	stream, ok := n.streams[remotePeer]
	ok = ok && stream.Conn() == conn
	if ok {
		delete(n.streams, remotePeer)
	}
	// A protected peer has a counted attempt or an outgoing connection. While it has another
	// outgoing connection, closeWithoutStream decides.
	if _, hasInflight := n.inflight[remotePeer]; !hasInflight && !n.hasOutgoingConn(remotePeer) {
		n.host.ConnManager().Unprotect(remotePeer, cnmgrTag)
	}
	n.streamsLock.Unlock()

	if ok {
		// the connection has closed, so this sends nothing to the peer
		stream.Close()
	}
}

// Listen is called when network starts listening on an addr
func (n *streamManager) Listen(net network.Network, addr multiaddr.Multiaddr) {}

// ListenClose is called when network stops listening on an addr
func (n *streamManager) ListenClose(net network.Network, addr multiaddr.Multiaddr) {}
