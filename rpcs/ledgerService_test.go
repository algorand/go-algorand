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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/network"
	"github.com/algorand/go-algorand/test/partitiontest"
)

type fakeNetwork struct {
	network.GossipNode
	router *http.ServeMux
	*mock.Mock
}

func (fnet *fakeNetwork) RegisterHTTPHandler(path string, handler http.Handler) {
	fnet.router.Handle(path, handler)
	fnet.Called(path, handler)
}

type fakeLedger struct {
	*mock.Mock
}

func (fledger *fakeLedger) GetCatchpointStream(round basics.Round) (ledger.ReadCloseSizer, error) {
	args := fledger.Called(round)
	return args.Get(0).(ledger.ReadCloseSizer), args.Error(1)
}

type readCloseSizer struct {
	io.ReadCloser
	*mock.Mock
}

func (r readCloseSizer) Size() (int64, error) {
	args := r.Called()
	return int64(args.Int(0)), args.Error(1)
}

func (r readCloseSizer) Close() error {
	return nil
}

func TestLedgerService(t *testing.T) {
	partitiontest.PartitionTest(t)
	genesisID := "testGenesisID"
	cfg := config.GetDefaultLocal()
	l := fakeLedger{Mock: &mock.Mock{}}
	fnet := fakeNetwork{router: http.NewServeMux(), Mock: &mock.Mock{}}

	// Test LedgerService not enabled
	cfg.EnableLedgerService = false
	ledgerService := MakeLedgerService(cfg, &l, &fnet, genesisID)
	fnet.AssertNotCalled(t, "RegisterHTTPHandler", LedgerServiceLedgerPath, ledgerService)
	ledgerService.Start()
	require.Equal(t, int32(0), ledgerService.running.Load())

	// Test GET 404
	rr := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/", nil)
	require.NoError(t, err)
	ledgerService.ServeHTTP(rr, req)
	require.Equal(t, http.StatusNotFound, rr.Code)

	// Test LedgerService enabled
	cfg.EnableLedgerService = true
	fnet.On("RegisterHTTPHandler", LedgerServiceLedgerPath, mock.Anything).Return()
	ledgerService = MakeLedgerService(cfg, &l, &fnet, genesisID)
	fnet.AssertCalled(t, "RegisterHTTPHandler", LedgerServiceLedgerPath, ledgerService)
	ledgerService.Start()
	require.Equal(t, int32(1), ledgerService.running.Load())

	// Test GET 404 Unsupported Version: only /v1/ is registered
	rr = httptest.NewRecorder()
	req, err = http.NewRequest("GET", "/v2/foobar/ledger/23", nil)
	require.NoError(t, err)
	fnet.router.ServeHTTP(rr, req)
	require.Equal(t, http.StatusNotFound, rr.Code)

	// Test Get 400 Bad Genesis ID
	rr = httptest.NewRecorder()
	req, err = http.NewRequest("GET", "/v1/foobar/ledger/23", nil)
	require.NoError(t, err)
	fnet.router.ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	require.Contains(t, rr.Body.String(), "mismatching genesisID 'foobar'")

	// Test Get 400 No Path Vars
	rr = httptest.NewRecorder()
	req, err = http.NewRequest("GET", "", nil)
	require.NoError(t, err)
	ledgerService.ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	require.Contains(t, rr.Body.String(), "missing genesisID")

	// Test Get 400 round out of range
	rr = httptest.NewRecorder()
	req, err = http.NewRequest("GET", fmt.Sprintf("/v1/%s/ledger/zzzzzzzzzzzzzzzzzzzzzzz", genesisID), nil)
	require.NoError(t, err)
	fnet.router.ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	require.Contains(t, rr.Body.String(), "specified round number could not be parsed using base 36 : ")

	// Test Get Catchpoint Not Found
	rr = httptest.NewRecorder()
	rnd := 1111
	b36Rnd, err := strconv.ParseUint(fmt.Sprintf("%d", rnd), 36, 64)
	require.NoError(t, err)
	req, err = http.NewRequest("GET", fmt.Sprintf("/v1/%s/ledger/%d", genesisID, rnd), nil)
	require.NoError(t, err)
	rcs := readCloseSizer{Mock: &mock.Mock{}}
	gcp := l.On("GetCatchpointStream", basics.Round(b36Rnd)).Return(&rcs, ledgercore.ErrNoEntry{Round: basics.Round(rnd)})
	fnet.router.ServeHTTP(rr, req)
	require.Equal(t, http.StatusNotFound, rr.Code)
	require.Contains(t, rr.Body.String(), fmt.Sprintf("catchpoint file for round %d is not available", b36Rnd))

	// Test Get Catchpoint Unexpected Error
	rr = httptest.NewRecorder()
	require.NoError(t, err)
	req, err = http.NewRequest("GET", fmt.Sprintf("/v1/%s/ledger/%d", genesisID, rnd), nil)
	require.NoError(t, err)
	gcp.Unset()
	gcp = l.On("GetCatchpointStream", basics.Round(b36Rnd)).Return(&rcs, ledgercore.ErrNoSpace)
	fnet.router.ServeHTTP(rr, req)
	require.Equal(t, http.StatusInternalServerError, rr.Code)
	require.Contains(t, rr.Body.String(), fmt.Sprintf("catchpoint file for round %d could not be retrieved due to internal error : ", b36Rnd))

	// Test HEAD Catchpoint 200
	rr = httptest.NewRecorder()
	require.NoError(t, err)
	req, err = http.NewRequest("HEAD", fmt.Sprintf("/v1/%s/ledger/%d", genesisID, rnd), nil)
	require.NoError(t, err)
	gcp.Unset()
	gcp = l.On("GetCatchpointStream", basics.Round(b36Rnd)).Return(&rcs, nil)
	fnet.router.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)
	require.Equal(t, LedgerResponseContentType, rr.Header().Get("Content-Type"))

	// Test LedgerService Stopped
	ledgerService.Stop()
	require.Equal(t, int32(0), ledgerService.running.Load())
}

func TestLedgerServiceVersionErrors(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for _, tc := range []struct {
		name     string
		versions []string
		body     string
	}{
		{"unsupported version", []string{"<script>alert(1)</script>"}, "unsupported version specified '<script>alert(1)</script>'"},
		{"multiple versions", []string{"1", "2"}, "invalid number of version specified 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			service := &LedgerService{genesisID: "testGenesisID", enableService: true}
			service.Start()
			defer service.Stop()

			query := url.Values{"r": {"1"}, "v": tc.versions}
			request := httptest.NewRequest(http.MethodGet, "/?"+query.Encode(), nil)
			request.SetPathValue("genesisID", service.genesisID)
			recorder := httptest.NewRecorder()
			service.ServeHTTP(recorder, request)

			response := recorder.Result()
			defer response.Body.Close()
			require.Equal(t, http.StatusBadRequest, response.StatusCode)
			require.Equal(t, "text/plain; charset=utf-8", response.Header.Get("Content-Type"))
			require.Equal(t, "nosniff", response.Header.Get("X-Content-Type-Options"))
			require.Equal(t, tc.body, recorder.Body.String())
		})
	}
}

type mockSizedStream struct {
	*bytes.Buffer
}

func (mss mockSizedStream) Size() (int64, error) {
	return int64(mss.Len()), nil
}

func (mss mockSizedStream) Close() error {
	return nil
}

type mockLedgerForService struct {
}

func (l *mockLedgerForService) GetCatchpointStream(round basics.Round) (ledger.ReadCloseSizer, error) {
	buf := bytes.NewBuffer(nil)
	gz := gzip.NewWriter(buf)
	wtar := tar.NewWriter(gz)
	wtar.Close()
	gz.Close()

	buf2 := bytes.NewBuffer(buf.Bytes())
	return mockSizedStream{buf2}, nil
}

// TestLedgerServiceP2P creates a ledger service on a node, and a p2p client tries to download
// an empty catchpoint file from the ledger service.
func TestLedgerServiceP2P(t *testing.T) {
	partitiontest.PartitionTest(t)

	nodeA, nodeB := nodePairP2p(t)
	defer nodeA.Stop()
	defer nodeB.Stop()

	genesisID := "test GenesisID"
	cfg := config.GetDefaultLocal()
	cfg.EnableLedgerService = true
	l := mockLedgerForService{}
	ledgerService := MakeLedgerService(cfg, &l, nodeA, genesisID)
	ledgerService.Start()
	defer ledgerService.Stop()

	httpPeer := nodeA.GetHTTPPeer().(network.HTTPPeer)

	req, err := http.NewRequest("GET", fmt.Sprintf("/v1/%s/ledger/0", genesisID), nil)
	require.NoError(t, err)
	resp, err := httpPeer.GetHTTPClient().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
}

// writeDeadlineRecorder is a ResponseRecorder that records the write deadlines set through http.ResponseController.
type writeDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (r *writeDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.deadlines = append(r.deadlines, deadline)
	return nil
}

// TestCatchpointWriter checks the write deadline catchpointWriter sets before each write.
func TestCatchpointWriter(t *testing.T) {
	partitiontest.PartitionTest(t)

	start := time.Unix(1_700_000_000, 0)
	recorder := &writeDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	cw := makeCatchpointWriter(recorder, start)
	now := start
	cw.now = func() time.Time { return now }

	// second is the number of bytes that take one second at expectedWorstUploadSpeedBytesPerSecond.
	const second = expectedWorstUploadSpeedBytesPerSecond
	writes := []struct {
		at       time.Duration // when the write starts, after start
		size     int
		deadline time.Duration // the expected write deadline, after start
	}{
		// The first 4 seconds' worth of bytes are written at once, faster than the worst-case
		// speed, so each deadline is capped at catchpointWriteGracePeriod plus that write's own
		// time.
		{at: 0, size: second / 2, deadline: catchpointWriteGracePeriod},
		{at: 0, size: second / 2, deadline: catchpointWriteGracePeriod},
		{at: 0, size: 3 * second, deadline: catchpointWriteGracePeriod + 3*time.Second},
		// One second later the client is still ahead: the total budget would allow
		// catchpointWriteGracePeriod+5s, but the cap from now is catchpointWriteGracePeriod+2s.
		{at: time.Second, size: second, deadline: catchpointWriteGracePeriod + 2*time.Second},
		// After a minute-long pause the client is behind the worst-case speed, so the total
		// budget from start applies.
		{at: time.Minute, size: second, deadline: catchpointWriteGracePeriod + 6*time.Second},
	}
	var expected []time.Time
	for _, w := range writes {
		now = start.Add(w.at)
		n, err := cw.Write(make([]byte, w.size))
		require.NoError(t, err)
		require.Equal(t, w.size, n)
		expected = append(expected, start.Add(w.deadline))
	}
	require.Equal(t, expected, recorder.deadlines)
	require.Equal(t, int64(6*second), cw.written)
	require.Equal(t, 6*second, recorder.Body.Len())
}

// TestLedgerServiceWriteDeadline checks that LedgerService.ServeHTTP writes the catchpoint file, compressed
// or not, through a catchpointWriter.
func TestLedgerServiceWriteDeadline(t *testing.T) {
	partitiontest.PartitionTest(t)

	genesisID := "testGenesisID"
	cfg := config.GetDefaultLocal()
	cfg.EnableLedgerService = true
	fnet := fakeNetwork{router: http.NewServeMux(), Mock: &mock.Mock{}}
	fnet.On("RegisterHTTPHandler", LedgerServiceLedgerPath, mock.Anything).Return()
	ledgerService := MakeLedgerService(cfg, &mockLedgerForService{}, &fnet, genesisID)
	ledgerService.Start()
	defer ledgerService.Stop()

	for _, acceptEncoding := range []string{"gzip", ""} {
		t.Run("Accept-Encoding="+acceptEncoding, func(t *testing.T) {
			req, err := http.NewRequest("GET", fmt.Sprintf("/v1/%s/ledger/0", genesisID), nil)
			require.NoError(t, err)
			req.Header.Set("Accept-Encoding", acceptEncoding)
			recorder := &writeDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}

			before := time.Now()
			fnet.router.ServeHTTP(recorder, req)
			after := time.Now()

			require.Equal(t, http.StatusOK, recorder.Code)
			require.Equal(t, acceptEncoding, recorder.Header().Get("Content-Encoding"))
			require.NotEmpty(t, recorder.deadlines)
			for _, deadline := range recorder.deadlines {
				require.False(t, deadline.Before(before.Add(catchpointWriteGracePeriod)))
				require.False(t, deadline.After(after.Add(catchpointWriteGracePeriod)))
			}
		})
	}
}
