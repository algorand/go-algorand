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

package agreement

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"math/rand"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/account"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/logging/logspec"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/db"
	"github.com/algorand/go-algorand/util/timers"
)

type testingTimeout struct {
	delta time.Duration
	ch    chan time.Time
}

type testingClock struct {
	mu deadlock.Mutex

	zeroes uint

	TA map[TimeoutType]testingTimeout // TimeoutAt

	monitor *coserviceMonitor
}

func makeTestingClock(m *coserviceMonitor) *testingClock {
	c := new(testingClock)
	c.TA = make(map[TimeoutType]testingTimeout)
	c.monitor = m
	return c
}

func (c *testingClock) Zero() timers.Clock[TimeoutType] {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.zeroes++
	c.TA = make(map[TimeoutType]testingTimeout)
	c.monitor.clearClock()
	return c
}

func (c *testingClock) Since() time.Duration {
	return 1
}

func (c *testingClock) TimeoutAt(d time.Duration, timeoutType TimeoutType) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	ta, ok := c.TA[timeoutType]
	if !ok || ta.delta != d {
		c.TA[timeoutType] = testingTimeout{delta: d, ch: make(chan time.Time)}
		ta = c.TA[timeoutType]
	}

	return ta.ch
}

func (c *testingClock) when(timeoutType TimeoutType) (time.Duration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	ta, ok := c.TA[timeoutType]
	if !ok {
		return time.Duration(0), fmt.Errorf("no timeout of type, %v", timeoutType)
	}
	return ta.delta, nil
}

func (c *testingClock) Encode() []byte {
	return nil
}

func (c *testingClock) Decode([]byte) (timers.Clock[TimeoutType], error) {
	return makeTestingClock(nil), nil // TODO
}

func (c *testingClock) prepareToFire() {
	c.monitor.inc(clockCoserviceType)
}

func (c *testingClock) fire(timeoutType TimeoutType) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.TA[timeoutType]; !ok {
		panic(fmt.Errorf("no timeout of type %v", timeoutType))
	}
	close(c.TA[timeoutType].ch)
}

type testingNetwork struct {
	validator BlockValidator

	voteMessages    []chan Message
	payloadMessages []chan Message
	bundleMessages  []chan Message

	mu deadlock.Mutex // guards connected, nextHandle, source, and monitors

	connected  [][]bool // symmetric
	nextHandle int
	source     map[MessageHandle]nodeID
	monitors   map[nodeID]*coserviceMonitor

	// used for extra tests
	dropSoftVotes     bool
	dropSlowNextVotes bool
	dropVotes         bool
	certVotePocket    chan<- multicastParams
	softVotePocket    chan<- multicastParams
	compoundPocket    chan<- multicastParams
	partitionedNodes  map[nodeID]bool
	crownedNodes      map[nodeID]bool
	relayNodes        map[nodeID]bool
	interceptFn       multicastInterceptFn

	// disconnectsIgnored turns peer disconnect hints into counted no-ops, so a
	// test can inject deliberately invalid messages without partitioning the
	// network it is observing.
	disconnectsIgnored bool
	ignoredDisconnects int
}

type testingNetworkEndpoint struct {
	parent *testingNetwork
	id     nodeID

	voteMessages    chan Message
	payloadMessages chan Message
	bundleMessages  chan Message

	monitor *coserviceMonitor
}

type nodeID int

// bufferCapacity is per channel
func makeTestingNetwork(nodes int, bufferCapacity int, validator BlockValidator) *testingNetwork {
	n := new(testingNetwork)

	n.validator = validator

	n.voteMessages = make([]chan Message, nodes)
	n.payloadMessages = make([]chan Message, nodes)
	n.bundleMessages = make([]chan Message, nodes)
	n.source = make(map[MessageHandle]nodeID)
	n.monitors = make(map[nodeID]*coserviceMonitor)

	for i := 0; i < nodes; i++ {
		n.voteMessages[i] = make(chan Message, bufferCapacity)
		n.payloadMessages[i] = make(chan Message, bufferCapacity)
		n.bundleMessages[i] = make(chan Message, bufferCapacity)

		m := new(coserviceMonitor)
		m.id = i
		n.monitors[nodeID(i)] = m
	}

	n.connected = make([][]bool, nodes)
	for i := 0; i < nodes; i++ {
		n.connected[i] = make([]bool, nodes)
		for j := 0; j < nodes; j++ {
			n.connected[i][j] = true
		}
	}

	return n
}

type multicastInterceptFn func(params multicastParams) multicastParams
type multicastParams struct {
	tag     protocol.Tag
	data    []byte
	source  nodeID
	exclude nodeID
}

// UnknownMsgTag ensures the testingNetwork implementation below will drop a message.
const UnknownMsgTag protocol.Tag = "??"

func (n *testingNetwork) multicast(tag protocol.Tag, data []byte, source nodeID, exclude nodeID) {
	// fmt.Println("mc", source, "x", exclude)
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.interceptFn != nil {
		out := n.interceptFn(multicastParams{tag, data, source, exclude})
		tag, data, source, exclude = out.tag, out.data, out.source, out.exclude
	}

	if n.dropSoftVotes || n.dropSlowNextVotes || n.dropVotes || n.certVotePocket != nil || n.softVotePocket != nil || n.compoundPocket != nil {
		if tag == protocol.ProposalPayloadTag {
			r := bytes.NewBuffer(data)

			var tp transmittedPayload
			err := protocol.DecodeStream(r, &tp)
			if err != nil {
				panic(err)
			}

			if n.compoundPocket != nil {
				n.compoundPocket <- multicastParams{tag, data, source, exclude}
				return
			}
		}

		if tag == protocol.AgreementVoteTag {
			r := bytes.NewBuffer(data)

			var uv unauthenticatedVote
			err := protocol.DecodeStream(r, &uv)
			if err != nil {
				panic(err)
			}

			if n.certVotePocket != nil && uv.R.Step == cert {
				n.certVotePocket <- multicastParams{tag, data, source, exclude}
				return
			}

			if n.softVotePocket != nil && uv.R.Step == soft {
				n.softVotePocket <- multicastParams{tag, data, source, exclude}
				return
			}

			if n.dropVotes {
				return
			}

			if n.dropSoftVotes && uv.R.Step == soft {
				return
			}

			if n.dropSlowNextVotes && uv.R.Step >= next && uv.R.Step != late && uv.R.Step != redo && uv.R.Step != down {
				return
			}
		}
	}

	n.nextHandle++
	handle := new(int)
	*handle = n.nextHandle
	n.source[handle] = source

	var msgChans []chan Message
	switch tag {
	case protocol.AgreementVoteTag:
		msgChans = n.voteMessages
	case protocol.VoteBundleTag:
		msgChans = n.bundleMessages
	case protocol.ProposalPayloadTag:
		msgChans = n.payloadMessages
	case UnknownMsgTag:
		// We use this intentionally - just drop it
		return
	default:
		panic("bad broadcast call")
	}

	for i, connected := range n.connected[source] {
		peerid := nodeID(i)
		if peerid == source {
			continue
		}
		if peerid == exclude {
			continue
		}
		if !connected {
			continue
		}
		if n.partitionedNodes != nil {
			if n.partitionedNodes[source] != n.partitionedNodes[peerid] {
				continue
			}
		}
		if n.crownedNodes != nil {
			if !n.crownedNodes[peerid] {
				continue
			}
		}
		if n.relayNodes != nil {
			if !n.relayNodes[source] && !n.relayNodes[peerid] {
				continue
			}
		}

		// we should have incremented tokenizerCoserviceType
		n.monitors[peerid].inc(tokenizerCoserviceType)
		select {
		case msgChans[peerid] <- Message{MessageHandle: handle, Data: data}:
			// fmt.Println("transmit-success", source, "->", peerid)
		default:
			logging.Base().Warn("message dropped during test")
			n.monitors[peerid].dec(tokenizerCoserviceType)
			// fmt.Println("transmit-failure", source, "->", peerid)
		}
	}
}

func (n *testingNetwork) dropAllSoftVotes() {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.dropSoftVotes = true
}

func (n *testingNetwork) dropAllSlowNextVotes() {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.dropSlowNextVotes = true
}

func (n *testingNetwork) dropAllVotes() {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.dropVotes = true
}

func (n *testingNetwork) pocketAllCertVotes(ch chan<- multicastParams) (closeFn func()) {
	n.certVotePocket = ch
	return func() {
		close(ch)
	}
}

func (n *testingNetwork) pocketAllSoftVotes(ch chan<- multicastParams) (closeFn func()) {
	n.softVotePocket = ch
	return func() {
		close(ch)
	}
}

func (n *testingNetwork) pocketAllCompound(ch chan<- multicastParams) (closeFn func()) {
	n.compoundPocket = ch
	return func() {
		close(ch)
	}
}

func (n *testingNetwork) repairAll() {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.dropSoftVotes = false
	n.dropSlowNextVotes = false
	n.dropVotes = false
	n.certVotePocket = nil
	n.softVotePocket = nil
	n.compoundPocket = nil
	n.partitionedNodes = nil
	n.crownedNodes = nil
	n.relayNodes = nil
	n.interceptFn = nil
}

func (n *testingNetwork) disconnect(a nodeID, b nodeID) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.disconnectsIgnored {
		n.ignoredDisconnects++
		return
	}
	n.connected[a][b] = false
	n.connected[b][a] = false
}

func (n *testingNetwork) ignoreDisconnects() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.disconnectsIgnored = true
}

func (n *testingNetwork) ignoredDisconnectCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ignoredDisconnects
}

func (n *testingNetwork) restoreDisconnects() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.disconnectsIgnored = false
}

// Set the given list of nodes as a partition; heal whatever previous
// partition existed.
func (n *testingNetwork) partition(part ...nodeID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	// different mechanism than n.connected map
	n.partitionedNodes = make(map[nodeID]bool)
	for i := 0; i < len(part); i++ {
		n.partitionedNodes[part[i]] = true
	}
}

// Only deliver messages to the given set of nodes
func (n *testingNetwork) crown(prophets ...nodeID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.crownedNodes = make(map[nodeID]bool)
	for i := 0; i < len(prophets); i++ {
		n.crownedNodes[prophets[i]] = true
	}
}

// Star topology with the given nodes at the center; to revert, call repairAll
func (n *testingNetwork) makeRelays(relays ...nodeID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.relayNodes = make(map[nodeID]bool)
	for i := 0; i < len(relays); i++ {
		n.relayNodes[relays[i]] = true
	}
}

// intercept messages from the given sources, replacing them with our own.
// if, in the returned params, the message is tagged UnknownMsgTag, the testing
// network drops the message.
func (n *testingNetwork) intercept(f multicastInterceptFn) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.interceptFn = f
}

func (n *testingNetwork) sourceOf(h MessageHandle) nodeID {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, noint := h.(*int); !noint {
		panic(fmt.Errorf("h isn't a *int; %v", reflect.TypeOf(h)))
	}
	return n.source[h]
}

func (n *testingNetwork) testingNetworkEndpoint(id nodeID) *testingNetworkEndpoint {
	e := new(testingNetworkEndpoint)
	e.id = id
	e.parent = n
	e.voteMessages = n.voteMessages[id]
	e.payloadMessages = n.payloadMessages[id]
	e.bundleMessages = n.bundleMessages[id]
	e.monitor = n.monitors[id]
	return e
}

// this allows us to put the activity into a busy state until the message on the queue is actually processed
func (n *testingNetwork) prepareAllMulticast() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, monitor := range n.monitors {
		monitor.inc(networkCoserviceType)
	}
}

func (n *testingNetwork) finishAllMulticast() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, monitor := range n.monitors {
		monitor.dec(networkCoserviceType)
	}
}

func (e *testingNetworkEndpoint) Messages(tag protocol.Tag) <-chan Message {
	switch tag {
	case protocol.AgreementVoteTag:
		return e.voteMessages
	case protocol.VoteBundleTag:
		return e.bundleMessages
	default:
		panic("bad messages call")
	}
}

func (e *testingNetworkEndpoint) NextProposal(ctx context.Context) (Message, bool) {
	select {
	case m, ok := <-e.payloadMessages:
		return m, ok
	case <-ctx.Done():
		return Message{}, false
	}
}

func (e *testingNetworkEndpoint) Broadcast(tag protocol.Tag, data []byte) error {
	e.parent.multicast(tag, data, e.id, e.id)
	return nil
}

func (e *testingNetworkEndpoint) Relay(h MessageHandle, t protocol.Tag, data []byte) error {
	sourceID := e.id
	if _, isMsg := h.(*int); isMsg {
		sourceID = e.parent.sourceOf(h)
	}

	e.parent.multicast(t, data, e.id, sourceID)
	return nil
}

func (e *testingNetworkEndpoint) Disconnect(h MessageHandle) {
	if _, isMsg := h.(*int); !isMsg {
		return
	}

	sourceID := e.parent.sourceOf(h)
	e.parent.disconnect(e.id, sourceID)
}

func (e *testingNetworkEndpoint) Start() {}

type activityMonitor struct {
	deadlock.Mutex

	busy bool

	sums      map[nodeID]uint
	listeners map[nodeID]coserviceListener

	activity chan struct{}
	quiet    chan struct{}

	cb func(nodeID, map[coserviceType]uint)
}

func makeActivityMonitor() (m *activityMonitor) {
	m = new(activityMonitor)
	m.sums = make(map[nodeID]uint)
	m.listeners = make(map[nodeID]coserviceListener)
	m.activity = make(chan struct{}, 1000)
	m.quiet = make(chan struct{}, 1000)
	return
}

func (m *activityMonitor) coserviceListener(id nodeID) coserviceListener {
	m.Lock()
	defer m.Unlock()

	if m.listeners[id] == nil {
		m.listeners[id] = amCoserviceListener{id: id, activityMonitor: m}
	}
	return m.listeners[id]
}

func (m *activityMonitor) sum() (s uint) {
	for _, a := range m.sums {
		s += a
	}
	return
}

func (m *activityMonitor) dump() {
	m.Lock()
	defer m.Unlock()

	for n, s := range m.sums {
		fmt.Printf("%v: %v\n", n, s)
	}
}

func (m *activityMonitor) waitForActivity() {
	<-m.activity
}

// waitForQuiet blocks until no coservice has pending work. A finishing
// pseudonode can leave a stale quiet signal, so we check busy before returning
// and drain leftover signals.
func (m *activityMonitor) waitForQuiet() {
	timeout := time.After(10 * time.Second)
	for {
		select {
		case <-m.quiet:
		case <-timeout:
			m.dump()

			var buf [1000000]byte
			n := runtime.Stack(buf[:], true)
			fmt.Println("Printing goroutine dump of size", n)
			fmt.Println(string(buf[:n]))

			panic("timed out waiting for quiet...")
		}

		m.Lock()
		if !m.busy {
			for len(m.activity) > 0 {
				<-m.activity
			}
			for len(m.quiet) > 0 {
				<-m.quiet
			}
			m.Unlock()
			return
		}
		m.Unlock()
	}
}

func (m *activityMonitor) setCallback(cb func(nodeID, map[coserviceType]uint)) {
	m.Lock()
	defer m.Unlock()
	m.cb = cb
}

type amCoserviceListener struct {
	id nodeID

	*activityMonitor
}

func (l amCoserviceListener) inc(sum uint, v map[coserviceType]uint) {
	l.Lock()
	defer l.Unlock()

	l.activityMonitor.sums[l.id] = sum

	if !l.busy {
		l.activity <- struct{}{}
		l.busy = true
	}

	if l.cb != nil {
		l.cb(l.id, v)
	}
}

func (l amCoserviceListener) dec(sum uint, v map[coserviceType]uint) {
	l.Lock()
	defer l.Unlock()

	l.activityMonitor.sums[l.id] = sum

	if l.busy && l.sum() == 0 {
		l.quiet <- struct{}{}
		l.busy = false
	}

	if l.cb != nil {
		l.cb(l.id, v)
	}
}

// copied from fuzzer/ledger_test.go. We can merge once a refactor seems necessary.
func generatePseudoRandomVRF(keynum int) *crypto.VRFSecrets {
	seed := [32]byte{}
	seed[0] = byte(keynum % 255)
	seed[1] = byte(keynum / 255)
	pk, sk := crypto.VrfKeygenFromSeed(seed)
	return &crypto.VRFSecrets{
		PK: pk,
		SK: sk,
	}
}

func createTestAccountsAndBalances(t *testing.T, numNodes int, rootSeed []byte) (accounts []account.Participation, balances map[basics.Address]basics.AccountData) {
	off := int(rand.Uint32() >> 2) // prevent name collision from running tests more than once

	// system state setup: keygen, stake initialization
	accounts = make([]account.Participation, numNodes)
	balances = make(map[basics.Address]basics.AccountData, numNodes)
	var seed crypto.Seed
	copy(seed[:], rootSeed)

	for i := 0; i < numNodes; i++ {
		var rootAddress basics.Address
		// add new account rootAddress to db
		{
			rootAccess, err := db.MakeAccessor(t.Name()+"root"+strconv.Itoa(i+off), false, true)
			require.NoError(t, err)
			seed = sha256.Sum256(seed[:]) // rehash every node to get different root addresses
			root, err := account.ImportRoot(rootAccess, seed)
			require.NoError(t, err)
			rootAddress = root.Address()
		}

		var v *crypto.OneTimeSignatureSecrets
		firstValid := basics.Round(0)
		lastValid := basics.Round(1000)
		// generate new participation keys
		{
			// Compute how many distinct participation keys we should generate
			keyDilution := config.Consensus[protocol.ConsensusCurrentVersion].DefaultKeyDilution
			firstID := basics.OneTimeIDForRound(firstValid, keyDilution)
			lastID := basics.OneTimeIDForRound(lastValid, keyDilution)
			numBatches := lastID.Batch - firstID.Batch + 1

			// Generate them
			v = crypto.GenerateOneTimeSignatureSecrets(firstID.Batch, numBatches)
		}

		// save partkeys to db
		{
			accounts[i] = account.Participation{
				Parent:     rootAddress,
				VRF:        generatePseudoRandomVRF(i),
				Voting:     v,
				FirstValid: firstValid,
				LastValid:  lastValid,
			}
		}

		// expose balances for future ledger creation
		acctData := basics.AccountData{
			Status:      basics.Online,
			MicroAlgos:  basics.MicroAlgos{Raw: 1000000},
			VoteID:      accounts[i].VotingSecrets().OneTimeSignatureVerifier,
			SelectionID: accounts[i].VRFSecrets().PK,
		}
		balances[rootAddress] = acctData
	}
	return
}

const (
	firstFPR  = 436854775807
	secondFPR = 736854775807
)

// testingRand always returns max uint64 / 2.
type testingRand struct{}

func (testingRand) Uint64() uint64 {
	var zero uint64
	maxuint64 := zero - 1
	return maxuint64 / 2
}

func setupAgreement(t *testing.T, numNodes int, traceLevel traceLevel, ledgerFactory func(map[basics.Address]basics.AccountData) Ledger) (*testingNetwork, Ledger, func(), []*Service, []timers.Clock[TimeoutType], []Ledger, *activityMonitor) {
	var validator testBlockValidator
	return setupAgreementWithValidator(t, numNodes, traceLevel, validator, ledgerFactory)
}

func setupAgreementWithValidator(t *testing.T, numNodes int, traceLevel traceLevel, validator BlockValidator, ledgerFactory func(map[basics.Address]basics.AccountData) Ledger) (*testingNetwork, Ledger, func(), []*Service, []timers.Clock[TimeoutType], []Ledger, *activityMonitor) {
	bufCap := 1000 // max number of buffered messages

	// system state setup: keygen, stake initialization
	accounts, balances := createTestAccountsAndBalances(t, numNodes, (&[32]byte{})[:])
	baseLedger := ledgerFactory(balances)

	// logging
	log := logging.Base()
	f, _ := os.Create(t.Name() + ".log")
	log.SetJSONFormatter()
	log.SetOutput(f)
	log.SetLevel(logging.Debug)

	// node setup
	clocks := make([]timers.Clock[TimeoutType], numNodes)
	ledgers := make([]Ledger, numNodes)
	dbAccessors := make([]db.Accessor, numNodes)
	services := make([]*Service, numNodes)
	baseNetwork := makeTestingNetwork(numNodes, bufCap, validator)
	am := makeActivityMonitor()

	for i := 0; i < numNodes; i++ {
		accessor, err := db.MakeAccessor(t.Name()+"_"+strconv.Itoa(i)+"_crash.db", false, true)
		require.NoError(t, err)
		dbAccessors[i] = accessor

		m := baseNetwork.monitors[nodeID(i)]
		m.coserviceListener = am.coserviceListener(nodeID(i))
		clocks[i] = makeTestingClock(m)
		ledgers[i] = ledgerFactory(balances)
		keys := makeRecordingKeyManager(accounts[i : i+1])
		endpoint := baseNetwork.testingNetworkEndpoint(nodeID(i))
		ilog := log.WithFields(logging.Fields{"Source": "service-" + strconv.Itoa(i)})

		params := Parameters{
			Logger:         ilog,
			Ledger:         ledgers[i],
			Network:        endpoint,
			KeyManager:     keys,
			BlockValidator: validator,
			BlockFactory:   testBlockFactory{Owner: i},
			Clock:          clocks[i],
			Accessor:       accessor,
			Local:          config.Local{CadaverSizeTarget: 10000000},
			RandomSource:   &testingRand{},
		}

		cadaverFilename := fmt.Sprintf("%v-%v", t.Name(), i)
		os.Remove(cadaverFilename + ".cdv")
		os.Remove(cadaverFilename + ".cdv.archive")

		services[i], err = MakeService(params)
		require.NoError(t, err)
		services[i].tracer.cadaver.baseFilename = cadaverFilename
		services[i].tracer.level = traceLevel
		services[i].tracer.tag = strconv.Itoa(i)

		services[i].monitor = m
		m.inc(demuxCoserviceType)
	}

	cleanupFn := func() {
		for idx := 0; idx < len(dbAccessors); idx++ {
			dbAccessors[idx].Close()
		}

		if r := recover(); r != nil {
			for n, c := range clocks {
				fmt.Printf("node-%v:\n", n)
				c.(*testingClock).monitor.dump()
			}
			panic(r)
		}
	}
	return baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, am
}

func (m *coserviceMonitor) dump() {
	m.Mutex.Lock()
	defer m.Mutex.Unlock()

	for t, n := range m.c {
		fmt.Printf(" %v: %v\n", t, n)
	}
	return
}

func (m *coserviceMonitor) clearClock() {
	if m == nil {
		return
	}

	m.Mutex.Lock()
	defer m.Mutex.Unlock()

	if m.c == nil {
		m.c = make(map[coserviceType]uint)
	}
	m.c[clockCoserviceType] = 0

	if m.coserviceListener != nil {
		m.coserviceListener.dec(m.sum(), m.c)
	}
}

func expectNewPeriod(t *testing.T, clocks []timers.Clock[TimeoutType], zeroes uint) (newzeroes uint) {
	zeroes++
	for i := range clocks {
		require.Equal(t, zeroes, clocks[i].(*testingClock).zeroes, "unexpected number of zeroes")
	}
	return zeroes
}

func expectNoNewPeriod(t *testing.T, clocks []timers.Clock[TimeoutType], zeroes uint) (newzeroes uint) {
	for i := range clocks {
		require.Equal(t, zeroes, clocks[i].(*testingClock).zeroes, "unexpected number of zeroes")
	}
	return zeroes
}

func triggerGlobalTimeout(d time.Duration, timeoutType TimeoutType, clocks []timers.Clock[TimeoutType], activityMonitor *activityMonitor) {
	for i := range clocks {
		clocks[i].(*testingClock).prepareToFire()
	}
	for i := range clocks {
		clocks[i].(*testingClock).fire(timeoutType)
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
}

func triggerGlobalTimeoutType(timeoutType TimeoutType, clocks []timers.Clock[TimeoutType], activityMonitor *activityMonitor) {
	for i := range clocks {
		clocks[i].(*testingClock).prepareToFire()
	}
	for i := range clocks {
		clocks[i].(*testingClock).fire(timeoutType)
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
}

func runRound(t *testing.T, clocks []timers.Clock[TimeoutType], activityMonitor *activityMonitor, zeroes uint, filterTimeout time.Duration) (newzeroes uint) {
	triggerGlobalTimeout(filterTimeout, TimeoutFilter, clocks, activityMonitor)
	return expectNewPeriod(t, clocks, zeroes)
}
func runRoundTriggerFilter(t *testing.T, clocks []timers.Clock[TimeoutType], activityMonitor *activityMonitor, zeroes uint) (newzeroes uint) {
	triggerGlobalTimeoutType(TimeoutFilter, clocks, activityMonitor)
	return expectNewPeriod(t, clocks, zeroes)
}

func sanityCheck(startRound round, numRounds round, ledgers []Ledger) {
	for i := range ledgers {
		if ledgers[i].NextRound() != startRound+numRounds {
			panic("did not progress numRounds rounds")
		}
	}

	for j := round(0); j < numRounds; j++ {
		reference := ledgers[0].(*testLedger).entries[startRound+j].Digest()
		for i := range ledgers {
			if ledgers[i].(*testLedger).entries[startRound+j].Digest() != reference {
				panic("wrong block confirmed")
			}
		}
	}
}

func simulateAgreement(t *testing.T, numNodes int, numRounds int, traceLevel traceLevel) (filterTimeouts []time.Duration) {
	return simulateAgreementWithLedgerFactory(t, numNodes, numRounds, traceLevel, makeTestLedger)
}

func simulateAgreementWithConsensusVersion(t *testing.T, numNodes int, numRounds int, traceLevel traceLevel, consensusVersion func(basics.Round) (protocol.ConsensusVersion, error)) (filterTimeouts []time.Duration) {
	ledgerFactory := func(data map[basics.Address]basics.AccountData) Ledger {
		return makeTestLedgerWithConsensusVersion(data, consensusVersion)
	}
	return simulateAgreementWithLedgerFactory(t, numNodes, numRounds, traceLevel, ledgerFactory)
}

func simulateAgreementWithLedgerFactory(t *testing.T, numNodes int, numRounds int, traceLevel traceLevel, ledgerFactory func(map[basics.Address]basics.AccountData) Ledger) []time.Duration {
	_, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, traceLevel, ledgerFactory)
	startRound := baseLedger.NextRound()
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	filterTimeouts := make([][]time.Duration, numNodes, numNodes)

	// run round with round-specific consensus version first (since fix in #1896)
	zeroes = runRoundTriggerFilter(t, clocks, activityMonitor, zeroes)
	for j := 1; j < numRounds; j++ {
		for srvIdx, clock := range clocks {
			delta, err := clock.(*testingClock).when(TimeoutFilter)
			require.NoError(t, err)
			filterTimeouts[srvIdx] = append(filterTimeouts[srvIdx], delta)
		}
		zeroes = runRoundTriggerFilter(t, clocks, activityMonitor, zeroes)
	}

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	firstHistoricalClocksRound := startRound
	if basics.Round(numRounds) > credentialRoundLag {
		firstHistoricalClocksRound = startRound + basics.Round(numRounds) - credentialRoundLag
	}

	// check that historical clocks map didn't get too large
	for i := 0; i < numNodes; i++ {
		require.LessOrEqual(t, len(services[i].historicalClocks), int(credentialRoundLag)+1, "too many historical clocks kept")
		for round := firstHistoricalClocksRound + 1; round <= startRound+basics.Round(numRounds); round++ {
			_, has := services[i].historicalClocks[round]
			require.True(t, has)
		}
	}
	if numRounds >= int(credentialRoundLag) {
		for i := 0; i < numNodes; i++ {
			require.Equal(t, len(services[i].historicalClocks), int(credentialRoundLag)+1, "not enough historical clocks kept")
		}
	}

	sanityCheck(startRound, round(numRounds), ledgers)

	if len(clocks) == 0 {
		return nil
	}

	for rnd := 0; rnd < numRounds-1; rnd++ {
		delta := filterTimeouts[0][rnd]
		for srvIdx := range clocks {
			require.Equal(t, delta, filterTimeouts[srvIdx][rnd])
		}
	}

	return filterTimeouts[0]
}

func TestAgreementSynchronous1(t *testing.T) {
	partitiontest.PartitionTest(t)

	// if testing.Short() {
	// 	t.Skip("Skipping agreement integration test")
	// }

	simulateAgreement(t, 1, 5, disabled)
}

func TestAgreementSynchronous2(t *testing.T) {
	partitiontest.PartitionTest(t)

	// if testing.Short() {
	// 	t.Skip("Skipping agreement integration test")
	// }

	simulateAgreement(t, 2, 5, disabled)
}

func TestAgreementSynchronous3(t *testing.T) {
	partitiontest.PartitionTest(t)

	// if testing.Short() {
	// 	t.Skip("Skipping agreement integration test")
	// }

	simulateAgreement(t, 3, 5, disabled)
}

func TestAgreementSynchronous4(t *testing.T) {
	partitiontest.PartitionTest(t)

	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	simulateAgreement(t, 4, 5, disabled)
}

func TestAgreementSynchronous5(t *testing.T) {
	partitiontest.PartitionTest(t)

	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	simulateAgreement(t, 5, 5, disabled)
}

func TestAgreementSynchronous10(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Skip("Skipping flaky agreement integration test")
	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	simulateAgreement(t, 10, 5, disabled)
}

func TestAgreementSynchronous5_50(t *testing.T) {
	partitiontest.PartitionTest(t)

	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	simulateAgreement(t, 5, 50, disabled)
}

func TestAgreementHistoricalClocksCleanup(t *testing.T) {
	partitiontest.PartitionTest(t)

	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	simulateAgreement(t, 5, int(credentialRoundLag)+10, disabled)
}

func overrideConfigWithDynamicFilterParam(dynamicFilterTimeoutEnabled bool) (version protocol.ConsensusVersion, consensusVersion func(r basics.Round) (protocol.ConsensusVersion, error), configCleanup func()) {
	version = protocol.ConsensusVersion("test-protocol-filtertimeout")
	protoParams := config.Consensus[protocol.ConsensusCurrentVersion]
	protoParams.DynamicFilterTimeout = dynamicFilterTimeoutEnabled
	config.Consensus[version] = protoParams

	consensusVersion = func(r basics.Round) (protocol.ConsensusVersion, error) {
		return version, nil
	}

	configCleanup = func() {
		delete(config.Consensus, version)
	}

	return
}

func TestAgreementSynchronousFuture5_DynamicFilterRounds(t *testing.T) {
	partitiontest.PartitionTest(t)

	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	_, consensusVersion, configCleanup := overrideConfigWithDynamicFilterParam(true)
	defer configCleanup()

	if dynamicFilterCredentialArrivalHistory <= 0 {
		return
	}

	baseHistoryRounds := dynamicFilterCredentialArrivalHistory + int(credentialRoundLag)
	rounds := baseHistoryRounds + 20

	filterTimeouts := simulateAgreementWithConsensusVersion(t, 5, rounds, disabled, consensusVersion)
	require.Len(t, filterTimeouts, rounds-1)
	for i := 1; i < baseHistoryRounds-1; i++ {
		require.Equal(t, filterTimeouts[i-1], filterTimeouts[i])
	}

	// dynamic filter timeout kicks in when history window is full
	require.Less(t, filterTimeouts[baseHistoryRounds-1], filterTimeouts[baseHistoryRounds-2])

	for i := baseHistoryRounds; i < len(filterTimeouts); i++ {
		require.Equal(t, filterTimeouts[i-1], filterTimeouts[i])
	}
}

func TestDynamicFilterTimeoutResets(t *testing.T) {
	partitiontest.PartitionTest(t)

	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	version, consensusVersion, configCleanup := overrideConfigWithDynamicFilterParam(true)
	defer configCleanup()

	if dynamicFilterCredentialArrivalHistory <= 0 {
		return
	}

	numNodes := 5

	ledgerFactory := func(data map[basics.Address]basics.AccountData) Ledger {
		return makeTestLedgerWithConsensusVersion(data, consensusVersion)
	}

	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, ledgerFactory)
	startRound := baseLedger.NextRound()
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	filterTimeouts := make([][]time.Duration, numNodes, numNodes)

	baseHistoryRounds := dynamicFilterCredentialArrivalHistory + int(credentialRoundLag)

	// run round with round-specific consensus version first (since fix in #1896)
	zeroes = runRoundTriggerFilter(t, clocks, activityMonitor, zeroes)
	for j := 1; j < baseHistoryRounds+2; j++ {
		for srvIdx, clock := range clocks {
			delta, err := clock.(*testingClock).when(TimeoutFilter)
			require.NoError(t, err)
			filterTimeouts[srvIdx] = append(filterTimeouts[srvIdx], delta)
		}
		zeroes = runRoundTriggerFilter(t, clocks, activityMonitor, zeroes)
	}

	for i := range clocks {
		require.Len(t, filterTimeouts[i], baseHistoryRounds+1)
		for j := 1; j < baseHistoryRounds-2; j++ {
			require.Equal(t, filterTimeouts[i][j-1], filterTimeouts[i][j])
		}
		require.Less(t, filterTimeouts[i][baseHistoryRounds-1], filterTimeouts[i][baseHistoryRounds-2])
	}

	// force fast partition recovery into bottom
	{
		baseNetwork.dropAllSoftVotes()
		baseNetwork.dropAllSlowNextVotes()

		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeoutType(TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(0, TimeoutFastRecovery, clocks, activityMonitor) // activates fast partition recovery timer
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(firstFPR, TimeoutFastRecovery, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// terminate on period 1
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	filterTimeoutsPostRecovery := make([][]time.Duration, numNodes, numNodes)

	// run round with round-specific consensus version first (since fix in #1896)
	zeroes = runRoundTriggerFilter(t, clocks, activityMonitor, zeroes)
	for j := 1; j < baseHistoryRounds+1; j++ {
		for srvIdx, clock := range clocks {
			delta, err := clock.(*testingClock).when(TimeoutFilter)
			require.NoError(t, err)
			filterTimeoutsPostRecovery[srvIdx] = append(filterTimeoutsPostRecovery[srvIdx], delta)
		}
		zeroes = runRoundTriggerFilter(t, clocks, activityMonitor, zeroes)
	}

	for i := range clocks {
		require.Len(t, filterTimeoutsPostRecovery[i], baseHistoryRounds)
		// check that history was discarded, so filter time increased back to its original default
		require.Less(t, filterTimeouts[i][baseHistoryRounds], filterTimeoutsPostRecovery[i][0])
		require.Equal(t, filterTimeouts[i][baseHistoryRounds-2], filterTimeoutsPostRecovery[i][0])

		// check that filter timeout was updated to at the end of the history window
		for j := 1; j < dynamicFilterCredentialArrivalHistory-2; j++ {
			require.Equal(t, filterTimeoutsPostRecovery[i][j-1], filterTimeoutsPostRecovery[i][j])
		}
		require.Less(t, filterTimeoutsPostRecovery[i][dynamicFilterCredentialArrivalHistory-1], filterTimeoutsPostRecovery[i][dynamicFilterCredentialArrivalHistory-2])
	}

	sanityCheck(startRound, 2*round(baseHistoryRounds+2), ledgers)
}

func TestAgreementSynchronousFuture1(t *testing.T) {
	partitiontest.PartitionTest(t)

	//if testing.Short() {
	//	t.Skip("Skipping agreement integration test")
	//}

	consensusVersion := func(r basics.Round) (protocol.ConsensusVersion, error) {
		return protocol.ConsensusFuture, nil
	}
	simulateAgreementWithConsensusVersion(t, 1, 5, disabled, consensusVersion)
}

func TestAgreementSynchronousFuture5(t *testing.T) {
	partitiontest.PartitionTest(t)

	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	consensusVersion := func(r basics.Round) (protocol.ConsensusVersion, error) {
		return protocol.ConsensusFuture, nil
	}
	simulateAgreementWithConsensusVersion(t, 5, 5, disabled, consensusVersion)
}

func TestAgreementSynchronousFutureUpgrade(t *testing.T) {
	partitiontest.PartitionTest(t)

	if testing.Short() {
		t.Skip("Skipping agreement integration test")
	}

	consensusVersion := func(r basics.Round) (protocol.ConsensusVersion, error) {
		if r >= 5 {
			return protocol.ConsensusFuture, nil
		}
		return protocol.ConsensusCurrentVersion, nil
	}
	simulateAgreementWithConsensusVersion(t, 5, 10, disabled, consensusVersion)
}

func TestAgreementFastRecoveryDownEarly(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(startRound)
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// force fast partition recovery into bottom
	{
		baseNetwork.dropAllSoftVotes()
		baseNetwork.dropAllSlowNextVotes()

		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeoutType(TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(0, TimeoutFastRecovery, clocks, activityMonitor) // activates fast partition recovery timer
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(firstFPR, TimeoutFastRecovery, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// terminate on period 1
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementFastRecoveryDownMiss(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// force fast partition recovery into bottom
	{
		// fail all steps
		baseNetwork.dropAllVotes()
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(0, TimeoutFastRecovery, clocks, activityMonitor) // activates fast partition recovery timer
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		firstClocks := clocks[:4]
		restClocks := clocks[4:]

		for i := range firstClocks {
			firstClocks[i].(*testingClock).prepareToFire()
		}
		for i := range firstClocks {
			firstClocks[i].(*testingClock).fire(TimeoutFastRecovery)
		}
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		baseNetwork.repairAll()
		for i := range restClocks {
			restClocks[i].(*testingClock).prepareToFire()
		}
		for i := range restClocks {
			restClocks[i].(*testingClock).fire(TimeoutFastRecovery)
		}
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(secondFPR, TimeoutFastRecovery, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// terminate on period 1
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementFastRecoveryLate(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// force fast partition recovery into value
	var expected proposalValue
	{
		pocket := make(chan multicastParams, 100)
		closeFn := baseNetwork.pocketAllCertVotes(pocket)
		baseNetwork.dropAllSlowNextVotes()
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()

		for msg := range pocket {
			var uv unauthenticatedVote
			err := protocol.DecodeStream(bytes.NewBuffer(msg.data), &uv)
			require.NoError(t, err)

			if expected == (proposalValue{}) {
				expected = uv.R.Proposal
			} else {
				require.Equal(t, expected, uv.R.Proposal, "unexpected proposal")
			}
		}

		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(0, TimeoutFastRecovery, clocks, activityMonitor) // activates fast partition recovery timer
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		baseNetwork.dropAllVotes()

		firstClocks := clocks[:4]
		restClocks := clocks[4:]

		for i := range firstClocks {
			firstClocks[i].(*testingClock).prepareToFire()
		}
		for i := range firstClocks {
			firstClocks[i].(*testingClock).fire(TimeoutFastRecovery)
		}
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		baseNetwork.repairAll()
		for i := range restClocks {
			restClocks[i].(*testingClock).prepareToFire()
		}
		for i := range restClocks {
			restClocks[i].(*testingClock).fire(TimeoutFastRecovery)
		}
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(secondFPR, TimeoutFastRecovery, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// terminate on period 1
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	for _, l := range ledgers {
		lastHash, err := l.LookupDigest(l.NextRound() - 1)
		require.NoError(t, err)
		require.Equal(t, expected.BlockDigest, lastHash, "converged on wrong block")
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementFastRecoveryRedo(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// force fast partition recovery into value
	var expected proposalValue
	{
		pocket := make(chan multicastParams, 100)
		closeFn := baseNetwork.pocketAllCertVotes(pocket)
		baseNetwork.dropAllSlowNextVotes()
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()

		for msg := range pocket {
			var uv unauthenticatedVote
			err := protocol.DecodeStream(bytes.NewBuffer(msg.data), &uv)
			require.NoError(t, err)

			if expected == (proposalValue{}) {
				expected = uv.R.Proposal
			} else {
				require.Equal(t, expected, uv.R.Proposal, "unexpected proposal")
			}
		}

		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(0, TimeoutFastRecovery, clocks, activityMonitor) // activates fast partition recovery timer
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		baseNetwork.dropAllVotes()

		firstClocks := clocks[:4]
		restClocks := clocks[4:]

		for i := range firstClocks {
			firstClocks[i].(*testingClock).prepareToFire()
		}
		for i := range firstClocks {
			firstClocks[i].(*testingClock).fire(TimeoutFastRecovery)
		}
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		baseNetwork.repairAll()
		for i := range restClocks {
			restClocks[i].(*testingClock).prepareToFire()
		}
		for i := range restClocks {
			restClocks[i].(*testingClock).fire(TimeoutFastRecovery)
		}
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(secondFPR, TimeoutFastRecovery, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// fail period 1 with value again
	{
		baseNetwork.dropAllVotes()
		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(DeadlineTimeout(1, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(0, TimeoutFastRecovery, clocks, activityMonitor) // activates fast partition recovery timer
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		baseNetwork.dropAllVotes()

		firstClocks := clocks[:4]
		restClocks := clocks[4:]

		for i := range firstClocks {
			firstClocks[i].(*testingClock).prepareToFire()
		}
		for i := range firstClocks {
			firstClocks[i].(*testingClock).fire(TimeoutFastRecovery)
		}
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		baseNetwork.repairAll()
		for i := range restClocks {
			restClocks[i].(*testingClock).prepareToFire()
		}
		for i := range restClocks {
			restClocks[i].(*testingClock).fire(TimeoutFastRecovery)
		}
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(secondFPR, TimeoutFastRecovery, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// terminate on period 2
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(2, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	for _, l := range ledgers {
		lastHash, err := l.LookupDigest(l.NextRound() - 1)
		require.NoError(t, err)
		require.Equal(t, expected.BlockDigest, lastHash, "converged on wrong block")
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementBlockReplayBug_b29ea57(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 2
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// fail period 0
	{
		baseNetwork.dropAllSoftVotes()
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// fail period 1 on bottom with block
	{
		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(DeadlineTimeout(1, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// terminate on period 2
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(2, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementLateCertBug(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// delay minority cert votes to force period 1
	pocket := make(chan multicastParams, 100)
	{
		closeFn := baseNetwork.pocketAllCertVotes(pocket)
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()
		baseNetwork.repairAll()

		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// terminate on period 0 in period 1
	{
		baseNetwork.prepareAllMulticast()
		for p := range pocket {
			baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
		}
		baseNetwork.finishAllMulticast()
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementRecoverGlobalStartingValue(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// force partition recovery into value
	var expected proposalValue
	{
		pocket := make(chan multicastParams, 100)
		closeFn := baseNetwork.pocketAllCertVotes(pocket)

		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()

		for msg := range pocket {
			var uv unauthenticatedVote
			err := protocol.DecodeStream(bytes.NewBuffer(msg.data), &uv)
			require.NoError(t, err)

			if expected == (proposalValue{}) {
				expected = uv.R.Proposal
			} else {
				require.Equal(t, expected, uv.R.Proposal, "unexpected proposal")
			}
		}

		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
		require.Equal(t, 4, int(zeroes))
	}

	// now, enter period 1; check that the pocket cert is for the same value
	{
		pocket := make(chan multicastParams, 100)
		closeFn := baseNetwork.pocketAllCertVotes(pocket)

		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()

		for msg := range pocket {
			var uv unauthenticatedVote
			err := protocol.DecodeStream(bytes.NewBuffer(msg.data), &uv)
			require.NoError(t, err)
			require.Equal(t, expected, uv.R.Proposal, "unexpected proposal")
		}

		triggerGlobalTimeout(DeadlineTimeout(1, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
		require.Equal(t, 5, int(zeroes))
	}

	// now, enter period 2, and ensure agreement.
	// todo: make more transparent, I want to kow what v we agreed on
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(2, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
		require.Equal(t, 6, int(zeroes))
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}
	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementRecoverGlobalStartingValueBadProposal(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// force partition recovery into value.
	var expected proposalValue
	{
		pocket := make(chan multicastParams, 100)
		closeFn := baseNetwork.pocketAllCertVotes(pocket)
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()

		for msg := range pocket {
			var uv unauthenticatedVote
			err := protocol.DecodeStream(bytes.NewBuffer(msg.data), &uv)
			require.NoError(t, err)

			if expected == (proposalValue{}) {
				expected = uv.R.Proposal
			} else {
				require.Equal(t, expected, uv.R.Proposal, "unexpected proposal")
			}
		}
		// intercept all proposals for the next period; replace with unexpected
		baseNetwork.intercept(func(params multicastParams) multicastParams {
			if params.tag == protocol.ProposalPayloadTag {
				params.tag = UnknownMsgTag
			}
			return params
		})
		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
		require.Equal(t, 4, int(zeroes))
	}

	// Now, try again in period 1. Bad proposal should not make it and starting value should be preserved
	{
		baseNetwork.repairAll()
		pocket := make(chan multicastParams, 100)
		closeFn := baseNetwork.pocketAllCertVotes(pocket)
		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()

		for msg := range pocket {
			var uv unauthenticatedVote
			err := protocol.DecodeStream(bytes.NewBuffer(msg.data), &uv)
			require.NoError(t, err)
			require.Equal(t, expected, uv.R.Proposal, "unexpected proposal")
		}
		triggerGlobalTimeout(DeadlineTimeout(1, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)

	}

	// Finish in period 2
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(2, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
		require.Equal(t, 6, int(zeroes))
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}
	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementRecoverBothVAndBotQuorums(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// force partition recovery into both bottom and value. one node enters bottom, the rest enter value
	var expected proposalValue
	{
		pocket := make(chan multicastParams, 100)
		closeFn := baseNetwork.pocketAllSoftVotes(pocket)
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()
		pocketedSoft := make([]multicastParams, len(pocket))
		i := 0
		for params := range pocket {
			r := bytes.NewBuffer(params.data)
			var uv unauthenticatedVote
			err := protocol.DecodeStream(r, &uv)
			require.NoError(t, err)
			if expected == (proposalValue{}) {
				expected = uv.R.Proposal
			} else {
				require.Equal(t, expected, uv.R.Proposal, "unexpected soft vote")
			}
			pocketedSoft[i] = params
			i++
		}
		// generate a bottom quorum; let only one node see it.
		baseNetwork.crown(0)
		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		require.Equal(t, zeroes+1, clocks[0].(*testingClock).zeroes,
			"node 0 did not enter new period from bot quorum")
		zeroes = expectNoNewPeriod(t, clocks[1:], zeroes)

		// enable creation of a value quorum; let everyone else see it
		baseNetwork.repairAll()
		baseNetwork.prepareAllMulticast()
		for _, p := range pocketedSoft {
			baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
		}
		baseNetwork.finishAllMulticast()
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()

		// actually create the value quorum
		_, upper := (next).nextVoteRanges(DeadlineTimeout(0, version))
		triggerGlobalTimeout(upper, TimeoutDeadline, clocks[1:], activityMonitor) // activates next timers
		zeroes = expectNoNewPeriod(t, clocks[1:], zeroes)

		lower, upper := (next + 1).nextVoteRanges(DeadlineTimeout(0, version))
		delta := time.Duration(testingRand{}.Uint64() % uint64(upper-lower))
		triggerGlobalTimeout(lower+delta, TimeoutDeadline, clocks[1:], activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
		require.Equal(t, 4, int(zeroes))
	}

	// Now, try again in period 1. We should vote on reproposal due to non-propagation of bottom bundle.
	{
		baseNetwork.repairAll()
		pocket := make(chan multicastParams, 100)
		closeFn := baseNetwork.pocketAllCertVotes(pocket)
		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		closeFn()

		for msg := range pocket {
			var uv unauthenticatedVote
			err := protocol.DecodeStream(bytes.NewBuffer(msg.data), &uv)
			require.NoError(t, err)
			require.Equal(t, expected, uv.R.Proposal, "got unexpected proposal")
		}

		triggerGlobalTimeout(DeadlineTimeout(1, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// Finish in period 2
	{
		baseNetwork.repairAll()
		triggerGlobalTimeout(FilterTimeout(2, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
		require.Equal(t, 6, int(zeroes))
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}
	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 5, ledgers)
}

func TestAgreementSlowPayloadsPreDeadline(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// run round and then start pocketing payloads
	pocket := make(chan multicastParams, 100)
	closeFn := baseNetwork.pocketAllCompound(pocket) // (takes effect next round)
	{
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// run round with late payload
	{
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		// release payloads; expect new round
		closeFn()
		baseNetwork.repairAll()
		baseNetwork.prepareAllMulticast()
		for p := range pocket {
			baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
		}
		baseNetwork.finishAllMulticast()
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}
	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 6, ledgers)
}

func TestAgreementSlowPayloadsPostDeadline(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// run round and then start pocketing payloads
	pocket := make(chan multicastParams, 100)
	closeFn := baseNetwork.pocketAllCompound(pocket) // (takes effect next round)
	{
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// force network into period 1 by delaying proposals
	{
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNoNewPeriod(t, clocks, zeroes)
		triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// recover in period 1
	{
		closeFn()
		baseNetwork.repairAll()
		baseNetwork.prepareAllMulticast()
		for p := range pocket {
			baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
		}
		baseNetwork.finishAllMulticast()
		activityMonitor.waitForActivity()
		activityMonitor.waitForQuiet()
		zeroes = expectNoNewPeriod(t, clocks, zeroes)

		triggerGlobalTimeout(FilterTimeout(1, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}
	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	sanityCheck(startRound, 6, ledgers)
}

func TestAgreementLargePeriods(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()
	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}

	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// partition the network, run until period 60
	for p := 0; p < 60; p++ {
		{
			baseNetwork.partition(0, 1, 2)
			triggerGlobalTimeout(FilterTimeout(period(p), version), TimeoutFilter, clocks, activityMonitor)
			zeroes = expectNoNewPeriod(t, clocks, zeroes)

			baseNetwork.repairAll()
			triggerGlobalTimeout(DeadlineTimeout(period(p), version), TimeoutDeadline, clocks, activityMonitor)
			zeroes = expectNewPeriod(t, clocks, zeroes)
			require.Equal(t, 4+p, int(zeroes))
		}
	}

	// terminate
	{
		triggerGlobalTimeout(FilterTimeout(60, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// run two more rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}
	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	const expectNumRounds = 5
	for i := 0; i < numNodes; i++ {
		require.Equal(t, startRound+round(expectNumRounds), ledgers[i].NextRound(),
			"did not progress 5 rounds")
	}

	for j := 0; j < expectNumRounds; j++ {
		ledger := ledgers[0].(*testLedger)
		reference := ledger.entries[startRound+round(j)].Digest()
		for i := 0; i < numNodes; i++ {
			ledger := ledgers[i].(*testLedger)
			require.Equal(t, reference, ledger.entries[startRound+round(j)].Digest(), "wrong block confirmed")
		}
	}
}

type testSuspendableBlockValidator struct {
	mu      deadlock.Mutex
	x       chan struct{}
	pending int // calls currently blocked inside Validate
}

func makeTestSuspendableBlockValidator() (v *testSuspendableBlockValidator) {
	v = new(testSuspendableBlockValidator)
	v.x = make(chan struct{})
	close(v.x)
	return
}

func (v *testSuspendableBlockValidator) Validate(ctx context.Context, e bookkeeping.Block) (ValidatedBlock, error) {
	v.mu.Lock()
	ch := v.x
	v.pending++
	v.mu.Unlock()

	<-ch

	v.mu.Lock()
	v.pending--
	v.mu.Unlock()
	return testValidatedBlock{Inside: e}, nil
}

// pendingValidations returns the number of Validate calls blocked by suspend.
func (v *testSuspendableBlockValidator) pendingValidations() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.pending
}

// returns a channel which when closed terminates validation
func (v *testSuspendableBlockValidator) suspend() chan struct{} {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.x = make(chan struct{})
	return v.x
}

func TestAgreementRegression_WrongPeriodPayloadVerificationCancellation_8ba23942(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	validator := makeTestSuspendableBlockValidator()
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreementWithValidator(t, numNodes, disabled, validator, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// run round and then start pocketing payloads, suspending validation
	pocket0 := make(chan multicastParams, 100)
	ch := validator.suspend()
	closeFn := baseNetwork.pocketAllCompound(pocket0) // (takes effect next round)
	{
		triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
		zeroes = expectNewPeriod(t, clocks, zeroes)
	}

	// force network into period 1 by failing period 0, entering with bottom and no soft threshold (to prevent proposal value pinning)
	baseNetwork.dropAllSoftVotes()
	triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
	zeroes = expectNoNewPeriod(t, clocks, zeroes)

	// resume delivery of payloads in following period
	baseNetwork.repairAll()
	closeFn()

	// trigger the deadlineTimeout to enter the new period
	// release proposed blocks in a controlled manner to prevent oversubscription of verification
	pocket1 := make(chan multicastParams, 100)
	closeFn = baseNetwork.pocketAllCompound(pocket1)
	triggerGlobalTimeout(DeadlineTimeout(0, version), TimeoutDeadline, clocks, activityMonitor)
	baseNetwork.repairAll()
	close(pocket1)
	{
		// setup synchronization channel
		var csmu deadlock.Mutex
		closed := false
		vch := make(chan struct{})
		cryptoStates := make(map[nodeID]uint)
		activityMonitor.setCallback(func(id nodeID, v map[coserviceType]uint) {
			csmu.Lock()
			defer csmu.Unlock()
			cryptoStates[id] = v[cryptoVerifierCoserviceType]

			var s uint
			for _, c := range cryptoStates {
				s += c
			}
			if s == uint(numNodes-1) && !closed {
				closed = true
				close(vch)
			}
		})

		baseNetwork.prepareAllMulticast()
		for p := range pocket1 {
			baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
		}
		baseNetwork.finishAllMulticast()

		// wait for numNodes-1 pending crypto verification requests
		<-vch
	}

	// attack the network with the stale payloads
	{
		// setup synchronization channel
		var csmu deadlock.Mutex
		closed := false
		vch := make(chan struct{})
		cryptoStates := make(map[nodeID]uint)
		activityMonitor.setCallback(func(id nodeID, v map[coserviceType]uint) {
			csmu.Lock()
			defer csmu.Unlock()
			cryptoStates[id] = v[cryptoVerifierCoserviceType]

			var s uint
			for _, c := range cryptoStates {
				s += c
			}
			if s == uint(numNodes-1)*2 && !closed {
				closed = true
				close(vch)
			}
		})

		baseNetwork.prepareAllMulticast()
		for p := range pocket0 {
			baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
		}
		baseNetwork.finishAllMulticast()

		// wait for (numNodes-1)*2 pending crypto verification requests
		<-vch
	}

	// resume block verification, replay potentially cancelled blocks to ensure good caching
	// then wait for network to converge (round should terminate at this point)
	activityMonitor.setCallback(nil)
	close(ch)

	baseNetwork.prepareAllMulticast()
	for p := range pocket1 {
		baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
	}
	baseNetwork.finishAllMulticast()

	zeroes = expectNewPeriod(t, clocks, zeroes)
	activityMonitor.waitForQuiet()

	// run two more rounds
	//for j := 0; j < 2; j++ {
	//	zeroes = runRound(t, clocks, activityMonitor, zeroes, period(1-j))
	//}
	zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(1, version))
	zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}

	const expectNumRounds = 5
	for i := 0; i < numNodes; i++ {
		require.Equal(t, startRound+round(expectNumRounds), ledgers[i].NextRound(),
			"did not progress 5 rounds")
	}

	for j := 0; j < expectNumRounds; j++ {
		ledger := ledgers[0].(*testLedger)
		reference := ledger.entries[startRound+round(j)].Digest()
		for i := 0; i < numNodes; i++ {
			ledger := ledgers[i].(*testLedger)
			require.Equal(t, reference, ledger.entries[startRound+round(j)].Digest(), "wrong block confirmed")
		}
	}
}

// Receiving a certificate should not cause a node to stop relaying important messages
// (such as blocks and pipelined messages for the next round)
// Note that the stall will be resolved by catchup even if the relay blocks.
func TestAgreementCertificateDoesNotStallSingleRelay(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5 // single relay, four leaf nodes
	relayID := nodeID(0)
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)

	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()
	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)
	// run two rounds
	zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	// make sure relay does not see block proposal for round 3
	baseNetwork.intercept(func(params multicastParams) multicastParams {
		if params.tag == protocol.ProposalPayloadTag {
			var tp transmittedPayload
			err := protocol.DecodeStream(bytes.NewBuffer(params.data), &tp)
			require.NoError(t, err)
			if tp.Round() == basics.Round(startRound+2) {
				params.exclude = relayID
			}
		}
		if params.source == relayID {
			// must also drop relay's proposal so it cannot win leadership
			r := bytes.NewBuffer(params.data)
			if params.tag == protocol.AgreementVoteTag {
				var uv unauthenticatedVote
				err := protocol.DecodeStream(r, &uv)
				require.NoError(t, err)
				if uv.R.Step != propose {
					return params
				}
			}
			params.tag = UnknownMsgTag
		}

		return params
	})
	zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))

	// Round 3:
	// First partition the relay to prevent it from seeing certificate or block
	baseNetwork.repairAll()
	baseNetwork.partition(relayID)
	// Get a copy of the certificate
	pocketCert := make(chan multicastParams, 100)
	baseNetwork.intercept(func(params multicastParams) multicastParams {
		if params.tag == protocol.AgreementVoteTag {
			r := bytes.NewBuffer(params.data)
			var uv unauthenticatedVote
			err := protocol.DecodeStream(r, &uv)
			require.NoError(t, err)
			if uv.R.Step == cert {
				pocketCert <- params
			}
		}
		return params
	})
	// And with some hypothetical second relay the network achieves consensus on a certificate and block.
	triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
	zeroes = expectNewPeriod(t, clocks[1:], zeroes)
	require.Equal(t, uint(3), clocks[0].(*testingClock).zeroes)
	close(pocketCert)

	// Round 4:
	// Return to the relay topology
	baseNetwork.repairAll()
	baseNetwork.makeRelays(relayID)
	// Trigger ensureDigest on the relay
	baseNetwork.prepareAllMulticast()
	for p := range pocketCert {
		baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
	}
	baseNetwork.finishAllMulticast()
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	// this relay must still relay initial messages. Note that payloads were already relayed with
	// the previous global timeout.
	triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks[1:], activityMonitor)
	zeroes = expectNewPeriod(t, clocks[1:], zeroes)
	require.Equal(t, uint(3), clocks[0].(*testingClock).zeroes)

	for i := 0; i < numNodes; i++ {
		services[i].Shutdown()
	}
	const expectNumRounds = 4
	for i := 1; i < numNodes; i++ {
		require.Equal(t, startRound+round(expectNumRounds), ledgers[i].NextRound(),
			"did not progress 4 rounds")
	}
	for j := 0; j < expectNumRounds; j++ {
		ledger := ledgers[1].(*testLedger)
		reference := ledger.entries[startRound+round(j)].Digest()
		for i := 1; i < numNodes; i++ {
			ledger := ledgers[i].(*testLedger)
			require.Equal(t, reference, ledger.entries[startRound+round(j)].Digest(), "wrong block confirmed")
		}
	}
}

// persistFailureHook calls notify when an agreement service logs a failed
// crash-state write.
type persistFailureHook struct {
	notify func()
}

func (h persistFailureHook) Levels() []logrus.Level {
	return []logrus.Level{logrus.ErrorLevel}
}

func (h persistFailureHook) Fire(e *logrus.Entry) error {
	if e.Data["Type"] == logspec.Persisted.String() {
		h.notify()
	}
	return nil
}

// A failed crash-state write must not stop a node whose keys were not selected
// for the step. checkpointAction.do reports the failure on the persistStateDone
// channel, and pseudonodeVotesTask.execute reads that channel only when it has
// verified votes to send.
func TestAgreementPersistenceFailureUnselectedNode(t *testing.T) {
	partitiontest.PartitionTest(t)

	const numNodes = 4
	_, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreement(t, numNodes, disabled, makeTestLedger)
	defer cleanupFn()
	startRound := baseLedger.NextRound()
	version, err := baseLedger.ConsensusVersion(startRound)
	require.NoError(t, err)

	// Node 0 keeps its participation key but has no stake, so it is never
	// selected and its pseudonode never reads persistStateDone.
	node0 := services[0].KeyManager.(*recordingKeyManager).keys[0].Parent
	for _, l := range ledgers {
		tl := l.(*testLedger)
		acct := tl.state[node0]
		acct.MicroAlgos = basics.MicroAlgos{}
		tl.state[node0] = acct
	}

	// checkpointAction.do logs a failed write at error level just before it
	// sends the error on persistStateDone.
	checkpointFailed := make(chan struct{})
	node0Log := logging.NewLogger()
	node0Log.SetOutput(io.Discard)
	node0Log.AddHook(persistFailureHook{notify: sync.OnceFunc(func() { close(checkpointFailed) })})
	services[0].log = makeServiceLogger(node0Log)

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	// Node 0 is shut down below. If it is stuck, its goroutines stay parked.
	defer func() {
		stopped := make(chan struct{})
		go func() {
			for i := 1; i < numNodes; i++ {
				services[i].Shutdown()
			}
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			t.Errorf("nodes 1-%d did not shut down", numNodes-1)
		}
	}()
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// One round with a working crash database.
	runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	r := ledgers[0].NextRound()
	require.Equal(t, startRound+1, r)

	// Node 0's next crash-state write fails. runRound would wait in
	// waitForQuiet, which panics if node 0 is stuck, so fire the filter timeout
	// directly and poll instead.
	services[0].Accessor.Close()
	for i := range clocks {
		clocks[i].(*testingClock).prepareToFire()
	}
	for i := range clocks {
		clocks[i].(*testingClock).fire(TimeoutFilter)
	}
	select {
	case <-checkpointFailed:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "node 0's crash-state write did not fail")
	}
	require.Eventually(t, func() bool {
		for i := 1; i < numNodes; i++ {
			if ledgers[i].NextRound() <= r {
				return false
			}
		}
		return true
	}, 10*time.Second, 10*time.Millisecond, "nodes 1-%d did not complete round %d", numNodes-1, r)
	require.Eventually(t, func() bool {
		return ledgers[0].NextRound() > r
	}, 10*time.Second, 10*time.Millisecond, "node 0 did not complete round %d after its crash-state write failed", r)
	// A node stuck in checkpointAction.do never goes quiet. Waiting for quiet
	// also leaves no vote verification results pending, which can keep
	// Service.Shutdown from returning.
	require.Eventually(t, func() bool {
		return activityMonitor.total() == 0
	}, 10*time.Second, 10*time.Millisecond, "the nodes did not go quiet after node 0's crash-state write failed")

	stopped := make(chan struct{})
	go func() {
		services[0].Shutdown()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "node 0 did not shut down after its crash-state write failed")
	}
}

func TestAgreementServiceStartDeadline(t *testing.T) {
	partitiontest.PartitionTest(t)

	accessor, err := db.MakeAccessor(t.Name()+"_crash.db", false, true)
	require.NoError(t, err)

	_, balances := createTestAccountsAndBalances(t, 1, (&[32]byte{})[:])
	baseLedger := makeTestLedger(balances).(*testLedger)

	testConsensusProtocolVersion := protocol.ConsensusVersion("TestAgreementServiceStartDeadline-testversion")
	testConsensusParams := config.Consensus[protocol.ConsensusCurrentVersion]
	testConsensusParams.AgreementFilterTimeoutPeriod0 *= 100
	config.Consensus[testConsensusProtocolVersion] = testConsensusParams
	defer func() {
		delete(config.Consensus, testConsensusProtocolVersion)
	}()

	baseLedger.consensusVersion = func(basics.Round) (protocol.ConsensusVersion, error) {
		return testConsensusProtocolVersion, nil
	}

	s := Service{
		log: serviceLogger{Logger: logging.TestingLog(t)},
		parameters: parameters{
			Accessor: accessor,
			Ledger:   baseLedger,
		},
	}
	s.log.Logger.SetLevel(logging.Error)

	inputCh := make(chan externalEvent, 1)
	close(inputCh)
	output := make(chan []action, 10)
	ready := make(chan externalDemuxSignals, 1)
	s.wg.Add(1)
	s.mainLoop(inputCh, output, ready)

	// check the ready channel:
	var demuxSignal externalDemuxSignals
	var ok bool
	select {
	case demuxSignal, ok = <-ready:
		require.True(t, ok)
	default:
		require.Fail(t, "ready channel was empty while it should have contained a single entry")
	}
	require.Equal(t, testConsensusParams.AgreementFilterTimeoutPeriod0, demuxSignal.Deadline.Duration)
	require.Equal(t, baseLedger.NextRound(), demuxSignal.CurrentRound)
}

// TestAgreementServiceRestoreSeedsPersistedState checks that a Service that
// starts from a restored crash state persists that same state if the replayed
// actions persist again (they carry the attest that caused the snapshot), rather
// than an empty one.
func TestAgreementServiceRestoreSeedsPersistedState(t *testing.T) {
	partitiontest.PartitionTest(t)

	accessor, err := db.MakeAccessor(t.Name()+"_crash.db", false, true)
	require.NoError(t, err)
	defer accessor.Close()

	_, balances := createTestAccountsAndBalances(t, 1, (&[32]byte{})[:])
	baseLedger := makeTestLedger(balances).(*testLedger)

	// store a snapshot of the kind the attest action persists: the state of the
	// ledger's next round, with the attest itself pending
	log := serviceLogger{Logger: logging.TestingLog(t)}
	log.Logger.SetLevel(logging.Error)
	clock := timers.MakeMonotonicClock[TimeoutType](time.Date(2015, 1, 2, 5, 6, 7, 8, time.UTC))
	status := player{Round: baseLedger.NextRound(), Period: 3, Step: next, Deadline: Deadline{Duration: 23 * time.Second, Type: TimeoutDeadline}, lowestCredentialArrivals: makeCredentialArrivalHistory(dynamicFilterCredentialArrivalHistory)}
	router := makeRootRouter(status)
	a := []action{pseudonodeAction{T: attest, Round: status.Round, Period: status.Period, Step: status.Step, Proposal: bottom}}
	require.True(t, persistent(a))
	accessor.Atomic(func(ctx context.Context, tx *sql.Tx) error {
		return agreeInstallDatabase(tx)
	}) // ignore error
	require.NoError(t, persist(log, accessor, status.Round, status.Period, status.Step, encode(clock, router, status, a, false)))

	s := Service{
		log: log,
		parameters: parameters{
			Accessor: accessor,
			Ledger:   baseLedger,
			Clock:    timers.MakeMonotonicClock[TimeoutType](time.Now()),
		},
	}

	inputCh := make(chan externalEvent, 1)
	close(inputCh)
	output := make(chan []action, 10)
	ready := make(chan externalDemuxSignals, 1)
	s.wg.Add(1)
	s.mainLoop(inputCh, output, ready)

	// the restored actions are handed out for execution...
	require.Equal(t, a, <-output)
	// ...and the state they would persist is the restored one, not a zero one
	require.Equal(t, clock, s.Clock)
	require.Equal(t, status, s.persistStatus)
	require.Equal(t, router, s.persistRouter)
	require.Equal(t, a, s.persistActions)
}

// TestRestartKeepsCrashState stops and starts a participating node twice within
// one round, on the same ledger, keys and crash database, as an operator
// restarting algod would. After the first restart the crash database must still
// describe that round, and after the second one the node must not soft-vote
// for a different block in a period it has already soft-voted in.
func TestRestartKeepsCrashState(t *testing.T) {
	partitiontest.PartitionTest(t)

	// set up
	// With this seed account 0 draws the better proposer credential in round 1.
	// Each account holds half of the stake, so no vote reaches a threshold and
	// both ledgers stay at NextRound() == 1 for the whole test.
	const peer, node = nodeID(0), nodeID(1)
	accounts, balances := createTestAccountsAndBalances(t, 2, make([]byte, 32))
	network := makeTestingNetwork(2, 100, testBlockValidator{})
	ledgers := []Ledger{makeTestLedger(balances), makeTestLedger(balances)}
	crashDBs := make([]db.Accessor, 2)
	for i := range crashDBs {
		var err error
		crashDBs[i], err = db.MakeAccessor(t.Name()+"_crash_"+strconv.Itoa(i), false, true)
		require.NoError(t, err)
		defer crashDBs[i].Close()
	}
	silent := logging.NewLogger()
	silent.SetOutput(io.Discard)

	startService := func(id nodeID) (*Service, *testingClock) {
		clock := makeTestingClock(nil)
		service, err := MakeService(Parameters{
			Logger:         silent,
			Ledger:         ledgers[id],
			Network:        network.testingNetworkEndpoint(id),
			KeyManager:     makeRecordingKeyManager([]account.Participation{accounts[id]}),
			BlockValidator: testBlockValidator{},
			BlockFactory:   testBlockFactory{Owner: int(id)},
			Clock:          clock,
			Accessor:       crashDBs[id],
			RandomSource:   &testingRand{},
		})
		require.NoError(t, err)
		service.Start()
		return service, clock
	}

	// storedPlayer reads a crash DB the way a starting Service does; it does not write to it.
	storedPlayer := func(id nodeID) player {
		log := makeServiceLogger(silent)
		raw, err := restore(log, crashDBs[id])
		require.NoError(t, err)
		_, _, p, _, err := decode(raw, makeTestingClock(nil), log, false)
		require.NoError(t, err)
		return p
	}

	type sentVote struct {
		from nodeID
		vote rawVote
	}
	var mu deadlock.Mutex
	var wire []sentVote
	network.intercept(func(m multicastParams) multicastParams {
		if m.tag == protocol.AgreementVoteTag {
			var uv unauthenticatedVote
			if err := protocol.Decode(m.data, &uv); err != nil {
				panic(err)
			}
			mu.Lock()
			wire = append(wire, sentVote{from: m.source, vote: uv.R})
			mu.Unlock()
		}
		return m
	})
	// votesSent returns the votes for step s that signer signed and node `from`
	// sent or relayed, in the order they went out.
	votesSent := func(from, signer nodeID, s step) []rawVote {
		mu.Lock()
		defer mu.Unlock()
		var votes []rawVote
		for _, sent := range wire {
			if sent.from == from && sent.vote.Sender == accounts[signer].Parent && sent.vote.Step == s {
				votes = append(votes, sent.vote)
			}
		}
		return votes
	}
	waitUntil := func(what string, happened func() bool) {
		require.Eventually(t, happened, 30*time.Second, 10*time.Millisecond, "timed out waiting for "+what)
	}

	// first run: the node sees only its own proposal and soft-votes for it
	service, clock := startService(node)
	waitUntil("the node's proposal", func() bool { return len(votesSent(node, node, propose)) == 1 })
	clock.fire(TimeoutFilter)
	waitUntil("soft vote 1", func() bool { return len(votesSent(node, node, soft)) == 1 })
	storedBeforeRestart := storedPlayer(node)
	service.Shutdown()

	// first restart: the node restores its crash state and sends its soft vote again
	service, _ = startService(node)
	waitUntil("soft vote 2", func() bool { return len(votesSent(node, node, soft)) == 2 })
	storedAfterRestart := storedPlayer(node)
	service.Shutdown()

	// while the node is down, the peer's proposal (the better credential) is queued for it
	peerService, _ := startService(peer)
	defer peerService.Shutdown()
	waitUntil("the peer's proposal", func() bool { return len(votesSent(peer, peer, propose)) == 1 })

	// second restart
	service, clock = startService(node)
	defer service.Shutdown()
	waitUntil("the node to relay the peer's proposal", func() bool { return len(votesSent(node, peer, propose)) == 1 })
	// A node that restored its crash state runs on the clock decoded from it and
	// replays its soft vote. Only a node that starts round 1 from scratch arms a
	// filter timeout on the clock passed to it here.
	if _, err := clock.when(TimeoutFilter); err == nil {
		clock.fire(TimeoutFilter)
	}
	waitUntil("soft vote 3", func() bool { return len(votesSent(node, node, soft)) == 3 })

	// check
	t.Logf("stored in the crash DB before the first restart: round=%d period=%d step=%d",
		storedBeforeRestart.Round, storedBeforeRestart.Period, storedBeforeRestart.Step)
	t.Logf("stored in the crash DB after the first restart:  round=%d period=%d step=%d",
		storedAfterRestart.Round, storedAfterRestart.Period, storedAfterRestart.Step)
	softVotes := votesSent(node, node, soft)
	for i, v := range softVotes {
		t.Logf("soft vote %d signed by the node: round=%d period=%d step=%d block=%v",
			i+1, v.Round, v.Period, v.Step, v.Proposal.BlockDigest)
	}
	assert.Equal(t, storedBeforeRestart.Round, storedAfterRestart.Round,
		"the first restart replaced the crash state with an empty one")
	assert.Equal(t, softVotes[0].Proposal.BlockDigest.String(), softVotes[2].Proposal.BlockDigest.String(),
		"the node signed soft votes for two different blocks in the same round and period")
}

// total returns the number of outstanding coservice tasks across all nodes.
func (m *activityMonitor) total() uint {
	m.Lock()
	defer m.Unlock()
	return m.sum()
}

// TestAgreementFutureBundlesDoNotCancelPayloadVerification checks that bundles
// from far-future periods, which pass freshness while still unauthenticated,
// cannot cancel the round's pending payload verification when the crypto
// verifier admits them. Payload validation is suspended so the pending
// verifications are observable, invalid future-period bundles are injected, and
// the round is then expected to finish once validation resumes. Before bundle
// verification contexts were isolated from the bundle's period, admitting each
// bundle cancelled every pending vote and payload verification for the round.
func TestAgreementFutureBundlesDoNotCancelPayloadVerification(t *testing.T) {
	partitiontest.PartitionTest(t)

	numNodes := 5
	validator := makeTestSuspendableBlockValidator()
	baseNetwork, baseLedger, cleanupFn, services, clocks, ledgers, activityMonitor := setupAgreementWithValidator(t, numNodes, disabled, validator, makeTestLedger)
	startRound := baseLedger.NextRound()
	version, _ := baseLedger.ConsensusVersion(baseLedger.NextRound())
	defer cleanupFn()

	// The injected bundles fail verification, and every receiver responds by
	// asking the network to disconnect the sender. Counting those hints instead
	// of honoring them keeps the network intact and gives a completion signal.
	baseNetwork.ignoreDisconnects()

	for i := 0; i < numNodes; i++ {
		services[i].Start()
	}
	// Shutdown waits for the crypto verifier workers, so it must run after any
	// suspended validation has been released (see the deferred resume below)
	// and before cleanupFn closes the databases, including on a failed assertion.
	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			for i := 0; i < numNodes; i++ {
				services[i].Shutdown()
			}
		})
	}
	defer shutdown()
	activityMonitor.waitForActivity()
	activityMonitor.waitForQuiet()
	zeroes := expectNewPeriod(t, clocks, 0)

	// run two rounds
	for j := 0; j < 2; j++ {
		zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))
	}

	// Suspend validation and pocket the next round's payloads, so the round
	// starts with its proposal votes known but no payload delivered yet.
	pocket := make(chan multicastParams, 100)
	resumeValidation := validator.suspend()
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(resumeValidation) }) }
	// Deferred after shutdown, so it runs first and unblocks the verifier workers.
	defer resume()
	closeFn := baseNetwork.pocketAllCompound(pocket) // (takes effect next round)
	triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
	zeroes = expectNewPeriod(t, clocks, zeroes)
	baseNetwork.repairAll()
	closeFn()

	attackedRound := ledgers[0].NextRound()
	for i := 0; i < numNodes; i++ {
		require.Equal(t, attackedRound, ledgers[i].NextRound())
	}

	// Release the payloads. Only the winning proposal keeps an assembler on
	// each node, so every node other than its proposer starts exactly one
	// payload verification and blocks inside the suspended validator.
	baseNetwork.prepareAllMulticast()
	for p := range pocket {
		baseNetwork.multicast(p.tag, p.data, p.source, p.exclude)
	}
	baseNetwork.finishAllMulticast()
	activityMonitor.waitForActivity()

	expectedPending := numNodes - 1
	settled := func() bool {
		return validator.pendingValidations() == expectedPending && activityMonitor.total() == uint(expectedPending)
	}
	require.Eventually(t, settled, 10*time.Second, 10*time.Millisecond, "payload verifications did not settle")

	// Inject invalid bundles from far-future periods. They are fresh for the
	// current round, so every node admits them to bundle verification.
	const numBundles = 3
	attackers := []nodeID{0, 1} // between them, every node receives each bundle
	for i := 0; i < numBundles; i++ {
		ub := unauthenticatedBundle{Round: attackedRound, Period: period(1000 + i), Step: soft}
		data := protocol.Encode(&ub)
		for _, src := range attackers {
			baseNetwork.multicast(protocol.VoteBundleTag, data, src, src)
		}
	}
	expectedDisconnects := numBundles * len(attackers) * (numNodes - 1)
	require.Eventually(t, func() bool {
		return baseNetwork.ignoredDisconnectCount() == expectedDisconnects && settled()
	}, 10*time.Second, 10*time.Millisecond, "bundle injection did not settle")

	// The injected bundles are fully processed, so the recovery below runs with
	// ordinary disconnect handling.
	baseNetwork.restoreDisconnects()

	// Resume validation. With the payload verifications intact, the filter
	// timeout leads to soft and cert thresholds and the round ends.
	resume()
	activityMonitor.waitForQuiet()
	triggerGlobalTimeout(FilterTimeout(0, version), TimeoutFilter, clocks, activityMonitor)
	zeroes = expectNewPeriod(t, clocks, zeroes)

	// one more ordinary round to show the network is healthy afterwards
	zeroes = runRound(t, clocks, activityMonitor, zeroes, FilterTimeout(0, version))

	shutdown()

	const expectNumRounds = 5
	for i := 0; i < numNodes; i++ {
		require.Equal(t, startRound+round(expectNumRounds), ledgers[i].NextRound(), "did not progress %d rounds", expectNumRounds)
	}
	sanityCheck(startRound, expectNumRounds, ledgers)
}
