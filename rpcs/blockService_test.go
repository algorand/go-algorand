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

package rpcs

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/network"
	"github.com/algorand/go-algorand/network/addr"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

type mockUnicastPeer struct {
	responseTopics network.Topics
	outMsg         network.OutgoingMessage
	routingAddr    []byte
}

func (mup *mockUnicastPeer) GetAddress() string {
	return ""
}

// GetConnectionLatency returns the connection latency between the local node and this peer.
func (mup *mockUnicastPeer) GetConnectionLatency() time.Duration {
	return time.Duration(0)
}
func (mup *mockUnicastPeer) Request(ctx context.Context, tag network.Tag, topics network.Topics) (resp *network.Response, e error) {
	return nil, nil
}
func (mup *mockUnicastPeer) Respond(ctx context.Context, reqMsg network.IncomingMessage, outMsg network.OutgoingMessage) (e error) {
	mup.responseTopics = outMsg.Topics
	mup.outMsg = outMsg
	return nil
}

func (mup *mockUnicastPeer) GetNetwork() network.GossipNode {
	panic("not implemented")
}

func (mup *mockUnicastPeer) RoutingAddr() []byte {
	return mup.routingAddr
}

// TestHandleCatchupReqNegative covers the error reporting in handleCatchupReq
func TestHandleCatchupReqNegative(t *testing.T) {
	partitiontest.PartitionTest(t)

	reqMsg := network.IncomingMessage{
		Sender: &mockUnicastPeer{},
		Data:   nil, // topics
	}
	ls := BlockService{
		ledger: nil,
		log:    logging.TestingLog(t),
	}

	// case where topics is nil
	ls.handleCatchupReq(context.Background(), reqMsg)
	respTopics := reqMsg.Sender.(*mockUnicastPeer).responseTopics
	val, found := respTopics.GetValue(network.ErrorKey)
	require.Equal(t, true, found)
	require.Equal(t, "UnmarshallTopics: could not read the number of topics", string(val))

	// case where round number is missing
	reqTopics := network.Topics{}
	reqMsg.Data = reqTopics.MarshallTopics()
	ls.handleCatchupReq(context.Background(), reqMsg)
	respTopics = reqMsg.Sender.(*mockUnicastPeer).responseTopics

	val, found = respTopics.GetValue(network.ErrorKey)
	require.Equal(t, true, found)
	require.Equal(t, noRoundNumberErrMsg, string(val))

	// case where data type is missing
	roundNumberData := make([]byte, 0)
	reqTopics = network.Topics{network.MakeTopic(RoundKey, roundNumberData)}
	reqMsg.Data = reqTopics.MarshallTopics()
	ls.handleCatchupReq(context.Background(), reqMsg)
	respTopics = reqMsg.Sender.(*mockUnicastPeer).responseTopics

	val, found = respTopics.GetValue(network.ErrorKey)
	require.Equal(t, true, found)
	require.Equal(t, noDataTypeErrMsg, string(val))

	// case where round number is corrupted
	roundNumberData = make([]byte, 0)
	reqTopics = network.Topics{network.MakeTopic(RoundKey, roundNumberData),
		network.MakeTopic(RequestDataTypeKey, []byte(BlockAndCertValue)),
	}
	reqMsg.Data = reqTopics.MarshallTopics()
	ls.handleCatchupReq(context.Background(), reqMsg)
	respTopics = reqMsg.Sender.(*mockUnicastPeer).responseTopics

	val, found = respTopics.GetValue(network.ErrorKey)
	require.Equal(t, true, found)
	require.Equal(t, roundNumberParseErrMsg, string(val))
}

// TestRedirectFallbackEndpoints tests the case when the block service falls back to another from
// BlockServiceCustomFallbackEndpoints in the absence of a given block.
func TestRedirectFallbackEndpoints(t *testing.T) {
	partitiontest.PartitionTest(t)

	log := logging.TestingLog(t)

	ledger1 := makeLedger(t, "l1")
	defer ledger1.Close()
	ledger2 := makeLedger(t, "l2")
	defer ledger2.Close()
	addBlock(t, ledger1)
	addBlock(t, ledger2)
	addBlock(t, ledger2)

	net1 := &httpTestPeerSource{}
	net2 := &httpTestPeerSource{}
	net1.GenesisID = "test-genesis-ID"
	net2.GenesisID = "test-genesis-ID"

	nodeA := &basicRPCNode{}
	nodeB := &basicRPCNode{}
	nodeA.start()
	defer nodeA.stop()
	nodeB.start()
	defer nodeB.stop()

	config := config.GetDefaultLocal()
	// Set the first to a bad address, the second to self, and the third to the one that has the block.
	// If RR is right, should succeed.
	config.BlockServiceCustomFallbackEndpoints = fmt.Sprintf("://badaddress,%s,%s", nodeA.rootURL(), nodeB.rootURL())

	bs1 := MakeBlockService(log, config, ledger1, net1, "test-genesis-ID")
	bs2 := MakeBlockService(log, config, ledger2, net2, "test-genesis-ID")

	bs1.RegisterHandlers(nodeA)
	bs2.RegisterHandlers(nodeB)

	parsedURL, err := addr.ParseHostOrURL(nodeA.rootURL())
	require.NoError(t, err)

	client := http.Client{}

	ctx := context.Background()
	parsedURL.Path = FormatBlockQuery(uint64(2), parsedURL.Path, net1)
	parsedURL.Path = strings.Replace(parsedURL.Path, "{genesisID}", "test-genesis-ID", 1)
	blockURL := parsedURL.String()
	request, err := http.NewRequest("GET", blockURL, nil)
	require.NoError(t, err)
	requestCtx, requestCancel := context.WithTimeout(ctx, time.Duration(config.CatchupHTTPBlockFetchTimeoutSec)*time.Second)
	defer requestCancel()
	request = request.WithContext(requestCtx)
	network.SetUserAgentHeader(request.Header)
	response, err := client.Do(request)
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, response.StatusCode)
	bodyData, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NotEqual(t, 0, len(bodyData))
}

// TestBlockServiceShutdown tests that the block service is shutting down correctly.
func TestBlockServiceShutdown(t *testing.T) {
	partitiontest.PartitionTest(t)

	log := logging.TestingLog(t)

	ledger1 := makeLedger(t, "l1")
	addBlock(t, ledger1)

	net1 := &httpTestPeerSource{}

	config := config.GetDefaultLocal()
	bs1 := MakeBlockService(log, config, ledger1, net1, "test-genesis-ID")
	bs1.Start()

	nodeA := &basicRPCNode{}

	bs1.RegisterHandlers(nodeA)
	nodeA.start()
	defer nodeA.stop()

	parsedURL, err := addr.ParseHostOrURL(nodeA.rootURL())
	require.NoError(t, err)

	client := http.Client{}

	ctx := context.Background()
	parsedURL.Path = FormatBlockQuery(uint64(1), parsedURL.Path, net1)
	parsedURL.Path = strings.Replace(parsedURL.Path, "{genesisID}", "test-genesis-ID", 1)
	blockURL := parsedURL.String()
	request, err := http.NewRequest("GET", blockURL, nil)
	require.NoError(t, err)
	requestCtx, requestCancel := context.WithTimeout(ctx, time.Duration(config.CatchupHTTPBlockFetchTimeoutSec)*time.Second)
	defer requestCancel()
	request = request.WithContext(requestCtx)
	network.SetUserAgentHeader(request.Header)

	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		client.Do(request)
	}()

	bs1.Stop()
	ledger1.Close()

	<-requestDone
}

// setMemoryUsed overrides the block service memory accounting, so that tests can
// drive the service in and out of its over-capacity state deterministically.
func (bs *BlockService) setMemoryUsed(used uint64) {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	bs.memoryUsed = used
}

// TestRedirectOnFullCapacity tests the case when the block service
// fallback to another because its memory use is at capacity
func TestRedirectOnFullCapacity(t *testing.T) {
	partitiontest.PartitionTest(t)

	log1 := logging.TestingLog(t)
	logBuffer1 := bytes.NewBuffer(nil)
	log1.SetOutput(logBuffer1)

	log2 := logging.TestingLog(t)
	logBuffer2 := bytes.NewBuffer(nil)
	log2.SetOutput(logBuffer2)

	ledger1 := makeLedger(t, "l1")
	defer ledger1.Close()
	ledger2 := makeLedger(t, "l2")
	defer ledger2.Close()
	addBlock(t, ledger1)
	l1Block2Ts := addBlock(t, ledger1)
	addBlock(t, ledger2)
	l2Block2Ts := addBlock(t, ledger2)
	require.NotEqual(t, l1Block2Ts, l2Block2Ts)

	net1 := &httpTestPeerSource{}
	net2 := &httpTestPeerSource{}
	net1.GenesisID = "test-genesis-ID"
	net2.GenesisID = "test-genesis-ID"

	nodeA := &basicRPCNode{}
	nodeB := &basicRPCNode{}
	nodeA.start()
	defer nodeA.stop()
	nodeB.start()
	defer nodeB.stop()

	configWithRedirects := config.GetDefaultLocal()

	configWithRedirects.BlockServiceCustomFallbackEndpoints = nodeB.rootURL()

	bs1 := MakeBlockService(log1, configWithRedirects, ledger1, net1, "test-genesis-ID")

	// config with no redirects
	configNoRedirects := config.GetDefaultLocal()
	configNoRedirects.BlockServiceCustomFallbackEndpoints = ""

	bs2 := MakeBlockService(log2, configNoRedirects, ledger2, net2, "test-genesis-ID")
	// set the memory cap so that it can serve only 1 block at a time
	bs1.memoryCap = 250
	bs2.memoryCap = 250

	bs1.RegisterHandlers(nodeA)
	bs2.RegisterHandlers(nodeB)

	parsedURL, err := addr.ParseHostOrURL(nodeA.rootURL())
	require.NoError(t, err)

	parsedURL.Path = FormatBlockQuery(uint64(2), parsedURL.Path, net1)
	parsedURL.Path = strings.Replace(parsedURL.Path, "{genesisID}", "test-genesis-ID", 1)
	blockURL := parsedURL.String()

	client := http.Client{}
	getBlock := func() *http.Response {
		t.Helper()
		request, err := http.NewRequest("GET", blockURL, nil)
		require.NoError(t, err)
		network.SetUserAgentHeader(request.Header)
		response, err := client.Do(request)
		require.NoError(t, err)
		t.Cleanup(func() { response.Body.Close() })
		return response
	}

	// Both the redirect and the retry-after paths trigger off memoryUsed exceeding
	// memoryCap, which rawBlockBytes checks before serving a block. Set that state
	// directly instead of racing concurrent requests for it.

	// Both nodes are over capacity: nodeA redirects to nodeB, and nodeB, having no
	// fallback endpoint of its own, has to answer with retry-after. Neither node
	// serves a block here, so neither one touches its own memory accounting.
	bs1.setMemoryUsed(bs1.memoryCap + 1)
	bs2.setMemoryUsed(bs2.memoryCap + 1)

	response := getBlock()
	require.Equal(t, http.StatusServiceUnavailable, response.StatusCode)
	require.Equal(t, blockResponseRetryAfter, response.Header.Get("Retry-After"))

	// nodeA is still over capacity but nodeB now has room, so the redirected
	// request gets served out of ledger2.
	bs2.setMemoryUsed(0)

	response = getBlock()
	require.Equal(t, http.StatusOK, response.StatusCode)
	bodyData, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NotEqual(t, 0, len(bodyData))
	// parse the block to get the header timestamp, which tells us which node served it
	var blkCert PreEncodedBlockCert
	require.NoError(t, protocol.Decode(bodyData, &blkCert))
	var blk bookkeeping.Block
	require.NoError(t, protocol.Decode(blkCert.Block, &blk))
	// check if redirection happened
	require.Equal(t, l2Block2Ts, blk.TimeStamp)

	// First node redirects, does not return retry
	require.True(t, strings.Contains(logBuffer1.String(), "redirectRequest: redirected block request to"))
	require.False(t, strings.Contains(logBuffer1.String(), "ServeBlockPath: returned retry-after: block service memory over capacity"))

	// Second node cannot redirect, it returns retry-after when over capacity
	require.False(t, strings.Contains(logBuffer2.String(), "redirectRequest: redirected block request to"))
	require.True(t, strings.Contains(logBuffer2.String(), "ServeBlockPath: returned retry-after: block service memory over capacity"))
}

// TestWsBlockLimiting ensures that limits are applied correctly on the websocket side of the service
func TestWsBlockLimiting(t *testing.T) {
	partitiontest.PartitionTest(t)

	log := logging.TestingLog(t)
	logBuffer := bytes.NewBuffer(nil)
	log.SetOutput(logBuffer)

	ledger := makeLedger(t, "l1")
	defer ledger.Close()
	addBlock(t, ledger)
	addBlock(t, ledger)

	net1 := &httpTestPeerSource{}

	config := config.GetDefaultLocal()
	bs1 := MakeBlockService(log, config, ledger, net1, "test-genesis-ID")
	// set the memory cap so that it can serve only 1 block at a time
	bs1.memoryCap = 250

	peer := mockUnicastPeer{}
	reqMsg := network.IncomingMessage{
		Sender: &peer,
		Tag:    protocol.Tag("UE"),
	}
	roundBin := make([]byte, binary.MaxVarintLen64)
	binary.PutUvarint(roundBin, uint64(2))
	topics := network.Topics{
		network.MakeTopic(RequestDataTypeKey,
			[]byte(BlockAndCertValue)),
		network.MakeTopic(
			RoundKey,
			roundBin),
	}
	reqMsg.Data = topics.MarshallTopics()
	require.Zero(t, bs1.wsMemoryUsed.Load())
	bs1.handleCatchupReq(context.Background(), reqMsg)
	// We should have received the message into the mock peer and the block service should have memoryUsed > 0
	data, found := peer.responseTopics.GetValue(BlockDataKey)
	require.True(t, found)
	blk, _, err := ledger.EncodedBlockCert(basics.Round(2))
	require.NoError(t, err)
	require.Equal(t, data, blk)
	require.Positive(t, bs1.wsMemoryUsed.Load())

	// Before making a new request save the callback since the new failed message will overwrite it in the mock peer
	callback := peer.outMsg.OnRelease

	// Now we should be over the max and the block service should not return a block
	// and should return an error instead
	bs1.handleCatchupReq(context.Background(), reqMsg)
	_, found = peer.responseTopics.GetValue(network.ErrorKey)
	require.True(t, found)

	// Now call the callback to free up memUsed
	require.Nil(t, peer.outMsg.OnRelease)
	callback()
	require.Zero(t, bs1.wsMemoryUsed.Load())
}

// TestCatchupReqsServesHostsInTurn checks that while one host keeps catchupReqs full, a request
// from another host is queued and taken within one turn, and that the requests dropped to make
// room are counted.
func TestCatchupReqsServesHostsInTurn(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	cfg := config.GetDefaultLocal()
	// the block service is not started, so nothing takes requests from catchupReqs
	bs := MakeBlockService(logging.TestingLog(t), cfg, nil, &httpTestPeerSource{}, "test-genesis-ID")
	queueLen := int(cfg.CatchupParallelBlocks * blockServerCatchupRequestBufferSize)

	busy := &mockUnicastPeer{routingAddr: []byte{192, 0, 2, 1}}
	other := &mockUnicastPeer{routingAddr: []byte{192, 0, 2, 2}}
	droppedBefore := wsBlockRequestsQueueDroppedCounter.GetUint64Value()
	for range 2 * queueLen {
		bs.processIncomingMessage(network.IncomingMessage{Sender: busy, Tag: protocol.UniEnsBlockReqTag})
	}
	bs.processIncomingMessage(network.IncomingMessage{Sender: other, Tag: protocol.UniEnsBlockReqTag})
	// other tests in the package may add to the counter at the same time
	require.GreaterOrEqual(t, wsBlockRequestsQueueDroppedCounter.GetUint64Value()-droppedBefore, uint64(queueLen+1))

	var senders []network.DisconnectableAddressablePeer
	for range 2 {
		reqMsg, ok := bs.catchupReqs.Take()
		require.True(t, ok)
		senders = append(senders, reqMsg.Sender)
	}
	require.Contains(t, senders, network.DisconnectableAddressablePeer(other))
}

// TestHTTPBlockMemoryPerHost checks that rawBlockBytes refuses a host whose charge is over
// hostMemoryCap while it serves other hosts, that ServeBlockPath answers that host with 503 and
// releases the charge of a response it has written, and how httpRequestHost groups addresses.
func TestHTTPBlockMemoryPerHost(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	ledger := makeLedger(t, "l1")
	defer ledger.Close()
	addBlock(t, ledger)
	blk, err := RawBlockBytes(ledger, 1)
	require.NoError(t, err)
	blockSize := uint64(len(blk))

	bs := MakeBlockService(logging.TestingLog(t), config.GetDefaultLocal(), ledger, &httpTestPeerSource{}, "test-genesis-ID")
	bs.memoryCap = 100 * blockSize
	bs.hostMemoryCap = 2 * blockSize

	// like memoryUsed, a host's charge may go over its cap by the response that crosses it
	for range 3 {
		_, err = bs.rawBlockBytes(1, "192.0.2.1")
		require.NoError(t, err)
	}
	var capErr errMemoryAtCapacity
	_, err = bs.rawBlockBytes(1, "192.0.2.1")
	require.ErrorAs(t, err, &capErr)
	_, err = bs.rawBlockBytes(1, "192.0.2.2")
	require.NoError(t, err)

	serve := func(remoteAddr string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remoteAddr
		r.SetPathValue("genesisID", "test-genesis-ID")
		r.SetPathValue("round", "1")
		w := httptest.NewRecorder()
		bs.ServeBlockPath(w, r)
		return w.Code
	}
	require.Equal(t, http.StatusServiceUnavailable, serve("192.0.2.1:4160"))
	require.Equal(t, http.StatusOK, serve("192.0.2.3:4160"))
	require.NotContains(t, bs.memoryUsedByHost, "192.0.2.3")

	hostOf := func(remoteAddr string) string { return httpRequestHost(&http.Request{RemoteAddr: remoteAddr}) }
	require.Equal(t, "2001:db8::", hostOf("[2001:db8::1]:4160"))
	require.Equal(t, "2001:db8::", hostOf("[2001:db8::2:1]:4160"))
	require.Equal(t, "2001:db8:0:1::", hostOf("[2001:db8:0:1::1]:4160"))
	require.Equal(t, "192.0.2.1", hostOf("[::ffff:192.0.2.1]:4160"))
	require.Equal(t, "QmPeerID", hostOf("QmPeerID"))
}

// TestRedirectExceptions tests exception cases:
// - the case when the peer is not a valid http peer
// - the case when the block service keeps redirecting and cannot get a block
func TestRedirectExceptions(t *testing.T) {
	partitiontest.PartitionTest(t)

	log1 := logging.TestingLog(t)
	log2 := logging.TestingLog(t)

	ledger1 := makeLedger(t, "l1")
	ledger2 := makeLedger(t, "l2")
	defer ledger1.Close()
	defer ledger2.Close()
	addBlock(t, ledger1)

	net1 := &httpTestPeerSource{}
	net2 := &httpTestPeerSource{}
	net1.GenesisID = "{genesisID}"
	net2.GenesisID = "{genesisID}"

	nodeA := &basicRPCNode{}
	nodeB := &basicRPCNode{}
	nodeA.start()
	defer nodeA.stop()
	nodeB.start()
	defer nodeB.stop()

	configInvalidRedirects := config.GetDefaultLocal()
	configInvalidRedirects.BlockServiceCustomFallbackEndpoints = "badAddress"

	configWithRedirectToSelf := config.GetDefaultLocal()
	configWithRedirectToSelf.BlockServiceCustomFallbackEndpoints = nodeB.rootURL()

	bs1 := MakeBlockService(log1, configInvalidRedirects, ledger1, net1, "{genesisID}")
	bs2 := MakeBlockService(log2, configWithRedirectToSelf, ledger2, net2, "{genesisID}")

	bs1.RegisterHandlers(nodeA)
	bs2.RegisterHandlers(nodeB)

	parsedURL, err := addr.ParseHostOrURL(nodeA.rootURL())
	require.NoError(t, err)

	client := http.Client{}

	ctx := context.Background()
	parsedURL.Path = FormatBlockQuery(uint64(2), parsedURL.Path, net1)
	blockURL := parsedURL.String()
	request, err := http.NewRequest("GET", blockURL, nil)
	require.NoError(t, err)
	requestCtx, requestCancel := context.WithTimeout(ctx, time.Duration(configInvalidRedirects.CatchupHTTPBlockFetchTimeoutSec)*time.Second)
	defer requestCancel()
	request = request.WithContext(requestCtx)
	network.SetUserAgentHeader(request.Header)

	response, err := client.Do(request)
	require.NoError(t, err)
	require.Equal(t, response.StatusCode, http.StatusNotFound)

	parsedURLNodeB, err := addr.ParseHostOrURL(nodeB.rootURL())
	require.NoError(t, err)

	parsedURLNodeB.Path = FormatBlockQuery(uint64(4), parsedURLNodeB.Path, net2)
	blockURLNodeB := parsedURLNodeB.String()
	requestNodeB, err := http.NewRequest("GET", blockURLNodeB, nil)
	require.NoError(t, err)
	_, err = client.Do(requestNodeB)

	require.Error(t, err)
	require.Contains(t, err.Error(), "stopped after 10 redirects")
}

var poolAddr = basics.Address{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
var sinkAddr = basics.Address{0x7, 0xda, 0xcb, 0x4b, 0x6d, 0x9e, 0xd1, 0x41, 0xb1, 0x75, 0x76, 0xbd, 0x45, 0x9a, 0xe6, 0x42, 0x1d, 0x48, 0x6d, 0xa3, 0xd4, 0xef, 0x22, 0x47, 0xc4, 0x9, 0xa3, 0x96, 0xb8, 0x2e, 0xa2, 0x21}

func makeLedger(t *testing.T, namePostfix string) *data.Ledger {
	proto := config.Consensus[protocol.ConsensusCurrentVersion]
	genesis := make(map[basics.Address]basics.AccountData)
	genesis[sinkAddr] = basics.AccountData{
		Status:     basics.Online,
		MicroAlgos: basics.MicroAlgos{Raw: proto.MinBalance * 2000000},
	}
	genesis[poolAddr] = basics.AccountData{
		Status:     basics.Online,
		MicroAlgos: basics.MicroAlgos{Raw: proto.MinBalance * 2000000},
	}

	log := logging.TestingLog(t)
	genBal := bookkeeping.MakeGenesisBalances(genesis, sinkAddr, poolAddr)
	genHash := crypto.Digest{0x42}
	cfg := config.GetDefaultLocal()
	const inMem = true

	prefix := t.Name() + namePostfix
	ledger, err := data.LoadLedger(
		log, prefix, inMem, protocol.ConsensusCurrentVersion, genBal, "", genHash,
		cfg,
	)
	require.NoError(t, err)
	return ledger
}

func addBlock(t *testing.T, ledger *data.Ledger) (timestamp int64) {
	blk, err := ledger.Block(ledger.LastRound())
	require.NoError(t, err)
	blk.BlockHeader.Round++
	blk.BlockHeader.TimeStamp += int64(crypto.RandUint64() % 100000 * 1000)
	blk.TxnCommitments, err = blk.PaysetCommit()
	require.NoError(t, err)

	var cert agreement.Certificate
	cert.Proposal.BlockDigest = blk.Digest()

	err = ledger.AddBlock(blk, cert)
	require.NoError(t, err)

	hdr, err := ledger.BlockHdr(blk.BlockHeader.Round)
	require.NoError(t, err)
	require.Equal(t, blk.BlockHeader, hdr)
	return blk.BlockHeader.TimeStamp
}

func TestErrMemoryAtCapacity(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	macError := errMemoryAtCapacity{capacity: uint64(100), used: uint64(110)}
	errStr := macError.Error()
	require.Equal(t, "block service memory over capacity: 110 / 100", errStr)
}

func TestBlockServiceRedirect(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	log := logging.TestingLog(t)

	ep1 := "http://localhost:1234"
	ep2 := "/ip4/127.0.0.1/tcp/2345/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
	endpoints := strings.Join([]string{ep1, ep2}, ",")
	fb := makeFallbackEndpoints(log, endpoints)
	require.Len(t, fb.endpoints, 2)
	require.Equal(t, ep1, fb.endpoints[0])
	require.Equal(t, ep2, fb.endpoints[1])

	bs := BlockService{
		net:               &httpTestPeerSource{},
		fallbackEndpoints: fb,
		log:               log,
	}

	r := httptest.NewRequest("GET", "/", strings.NewReader(""))
	w := httptest.NewRecorder()
	ok := bs.redirectRequest(10, w, r)
	require.True(t, ok)
	expectedPath := ep1 + FormatBlockQuery(10, "/", bs.net)
	require.Equal(t, expectedPath, w.Result().Header.Get("Location"))

	r = httptest.NewRequest("GET", "/", strings.NewReader(""))
	w = httptest.NewRecorder()
	ok = bs.redirectRequest(11, w, r)
	require.True(t, ok)
	// for p2p nodes the url is actually a peer address in p2p network and not part of HTTP path
	expectedPath = FormatBlockQuery(11, "", bs.net)
	require.Equal(t, expectedPath, w.Result().Header.Get("Location"))
}
