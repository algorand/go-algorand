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
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
)

const (
	// LedgerResponseContentType is the HTTP Content-Type header for a raw ledger block
	LedgerResponseContentType = "application/x-algorand-ledger-v2.1"

	ledgerServerMaxBodyLength = 512 // we don't really pass meaningful content here, so 512 bytes should be a safe limit

	// LedgerServiceLedgerPath is the http.ServeMux pattern to register LedgerService as a handler
	// e.g. .Handle(LedgerServiceLedgerPath, &ls)
	LedgerServiceLedgerPath = "/v1/{genesisID}/ledger/{round}"

	// catchpointWriteGracePeriod is the time a catchpoint file upload is allowed on top of the time
	// its bytes take at expectedWorstUploadSpeedBytesPerSecond. It also bounds how long a single
	// write may block beyond its own bytes' time, which has to cover a catchup client that stops
	// reading while it processes a chunk (catchup.ledgerFetcher.getPeerLedger).
	catchpointWriteGracePeriod = 2 * time.Minute

	// expectedWorstUploadSpeedBytesPerSecond defines the worst-case scenario upload speed we expect to get while uploading a catchpoint file
	expectedWorstUploadSpeedBytesPerSecond = 20 * 1024
)

// catchpointWriter writes a catchpoint file to an HTTP response. Before each write it sets the write
// deadline to catchpointWriteGracePeriod plus the time the bytes written so far take at
// expectedWorstUploadSpeedBytesPerSecond, counted from start. The deadline is capped at
// catchpointWriteGracePeriod plus the time this write's bytes take, counted from now. Without the
// cap, a client that reads fast and then stops would hold the connection for as long as its earlier
// bytes would have taken at the worst-case speed.
type catchpointWriter struct {
	response http.ResponseWriter
	rc       *http.ResponseController
	start    time.Time
	now      func() time.Time
	written  int64
	// deadlineFailed is set once SetWriteDeadline fails, to log the failure only once.
	deadlineFailed bool
}

func makeCatchpointWriter(response http.ResponseWriter, start time.Time) *catchpointWriter {
	return &catchpointWriter{response: response, rc: http.NewResponseController(response), start: start, now: time.Now}
}

// uploadTime is the time size bytes take at expectedWorstUploadSpeedBytesPerSecond, rounded down to
// a whole second.
func uploadTime(size int64) time.Duration {
	return time.Duration(size/expectedWorstUploadSpeedBytesPerSecond) * time.Second
}

// Write implements io.Writer.
func (cw *catchpointWriter) Write(p []byte) (int, error) {
	deadline := cw.start.Add(catchpointWriteGracePeriod + uploadTime(cw.written+int64(len(p))))
	if writeDeadline := cw.now().Add(catchpointWriteGracePeriod + uploadTime(int64(len(p)))); writeDeadline.Before(deadline) {
		deadline = writeDeadline
	}
	if err := cw.rc.SetWriteDeadline(deadline); err != nil && !cw.deadlineFailed {
		cw.deadlineFailed = true
		logging.Base().Warnf("LedgerService.ServeHTTP unable to set connection timeout")
	}
	n, err := cw.response.Write(p)
	cw.written += int64(n)
	return n, err
}

// LedgerForService defines the ledger interface required for the LedgerService
type LedgerForService interface {
	// GetCatchpointStream returns the ReadCloseSize for a request catchpoint round
	GetCatchpointStream(round basics.Round) (ledger.ReadCloseSizer, error)
}

// httpGossipNode is a reduced interface for the gossipNode that only includes the methods needed by the LedgerService
type httpGossipNode interface {
	RegisterHTTPHandler(path string, handler http.Handler)
}

// LedgerService represents the Ledger RPC API
type LedgerService struct {
	// running is non-zero once the service is running, and zero when it's not running. it needs to be at a 32-bit aligned address for RasPI support.
	running       atomic.Int32
	ledger        LedgerForService
	genesisID     string
	net           httpGossipNode
	enableService bool
	stopping      sync.WaitGroup
}

// MakeLedgerService creates a LedgerService around the provider Ledger and registers it with the HTTP router
func MakeLedgerService(config config.Local, ledger LedgerForService, net httpGossipNode, genesisID string) *LedgerService {
	service := &LedgerService{
		ledger:        ledger,
		genesisID:     genesisID,
		net:           net,
		enableService: config.EnableLedgerService,
	}
	// the underlying http.ServeMux doesn't support "unregister", so we're forced to implement it ourselves.
	if service.enableService {
		net.RegisterHTTPHandler(LedgerServiceLedgerPath, service)
	}
	return service
}

// Start listening to catchup requests
func (ls *LedgerService) Start() {
	if ls.enableService {
		ls.running.Store(1)
	}
}

// Stop servicing catchup requests
func (ls *LedgerService) Stop() {
	if ls.enableService {
		logging.Base().Debug("ledger service is stopping")
		defer logging.Base().Debug("ledger service has stopped")

		ls.running.Store(0)
		ls.stopping.Wait()
	}
}

// ServeHTTP returns ledgers for a particular round
// Either /v1/{genesisID}/ledger/{round} or ?r={round}&v={version}
// Uses http.ServeMux path values, set by LedgerServiceLedgerPath.
func (ls *LedgerService) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	ls.stopping.Add(1)
	defer ls.stopping.Done()
	if ls.running.Add(0) == 0 {
		response.WriteHeader(http.StatusNotFound)
		return
	}
	roundStr := request.PathValue("round")
	genesisID := request.PathValue("genesisID")
	if genesisID != "" {
		if ls.genesisID != genesisID {
			logging.Base().Debugf("LedgerService.ServeHTTP: bad genesisID mine=%#v theirs=%#v", ls.genesisID, genesisID)
			response.WriteHeader(http.StatusBadRequest)
			response.Write([]byte(fmt.Sprintf("mismatching genesisID '%s'", genesisID)))
			return
		}
	} else {
		logging.Base().Debug("LedgerService.ServeHTTP: no genesisID")
		response.WriteHeader(http.StatusBadRequest)
		response.Write([]byte("missing genesisID"))
		return
	}
	if roundStr == "" {
		// try query arg ?r={round}
		request.Body = http.MaxBytesReader(response, request.Body, ledgerServerMaxBodyLength)
		err := request.ParseForm()
		if err != nil {
			logging.Base().Debugf("LedgerService.ServeHTTP: parse form err : %v", err)
			response.WriteHeader(http.StatusBadRequest)
			response.Write([]byte(fmt.Sprintf("unable to parse form body : %v", err)))
			return
		}
		roundStrs, ok := request.Form["r"]
		if !ok || len(roundStrs) != 1 {
			logging.Base().Debugf("LedgerService.ServeHTTP: bad round number form arg '%s'", roundStrs)
			response.WriteHeader(http.StatusBadRequest)
			response.Write([]byte("invalid round number specified in 'r' form argument"))
			return
		}
		roundStr = roundStrs[0]
		versionStrs, ok := request.Form["v"]
		if ok {
			if len(versionStrs) == 1 {
				if versionStrs[0] != "1" {
					logging.Base().Debugf("LedgerService.ServeHTTP: bad version '%s'", versionStrs[0])
					response.Header().Set("Content-Type", "text/plain; charset=utf-8")
					response.Header().Set("X-Content-Type-Options", "nosniff")
					response.WriteHeader(http.StatusBadRequest)
					_, _ = fmt.Fprintf(response, "unsupported version specified '%s'", versionStrs[0]) //nolint:gosec // explicit text/plain content type; not rendered as HTML
					return
				}
			} else {
				logging.Base().Debugf("LedgerService.ServeHTTP: wrong number of v=%d args", len(versionStrs))
				response.Header().Set("Content-Type", "text/plain; charset=utf-8")
				response.Header().Set("X-Content-Type-Options", "nosniff")
				response.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(response, "invalid number of version specified %d", len(versionStrs)) //nolint:gosec // only an integer count is interpolated into the fixed response text
				return
			}
		}
	}
	round, err := strconv.ParseUint(roundStr, 36, 64)
	if err != nil {
		logging.Base().Debugf("LedgerService.ServeHTTP: round parse fail ('%s'): %v", roundStr, err)
		response.WriteHeader(http.StatusBadRequest)
		response.Write([]byte(fmt.Sprintf("specified round number could not be parsed using base 36 : %v", err)))
		return
	}
	logging.Base().Infof("LedgerService.ServeHTTP: serving catchpoint round %d", round)
	start := time.Now()
	cs, err := ls.ledger.GetCatchpointStream(basics.Round(round))
	if err != nil {
		switch err.(type) {
		case ledgercore.ErrNoEntry:
			// entry cound not be found.
			response.WriteHeader(http.StatusNotFound)
			response.Write([]byte(fmt.Sprintf("catchpoint file for round %d is not available", round)))
			return
		default:
			// unexpected error.
			logging.Base().Warnf("LedgerService.ServeHTTP : failed to retrieve catchpoint %d %v", round, err)
			response.WriteHeader(http.StatusInternalServerError)
			response.Write([]byte(fmt.Sprintf("catchpoint file for round %d could not be retrieved due to internal error : %v", round, err)))
			return
		}
	}
	defer cs.Close()
	response.Header().Set("Content-Type", LedgerResponseContentType)
	if request.Method == http.MethodHead {
		response.WriteHeader(http.StatusOK)
		return
	}
	catchpointResponse := makeCatchpointWriter(response, time.Now())

	requestedCompressedResponse := strings.Contains(request.Header.Get("Accept-Encoding"), "gzip")
	if requestedCompressedResponse {
		response.Header().Set("Content-Encoding", "gzip")
		written, err1 := io.Copy(catchpointResponse, cs)
		if err1 != nil {
			logging.Base().Infof("LedgerService.ServeHTTP : unable to write compressed catchpoint file for round %d, written bytes %d : %v", round, written, err1)
		}
		elapsed := time.Since(start)
		logging.Base().Infof("LedgerService.ServeHTTP: served catchpoint round %d in %d sec", round, int(elapsed.Seconds()))
		return
	}
	decompressedGzip, err := gzip.NewReader(cs)
	if err != nil {
		logging.Base().Warnf("LedgerService.ServeHTTP : failed to decompress catchpoint %d %v", round, err)
		response.WriteHeader(http.StatusInternalServerError)
		response.Write([]byte(fmt.Sprintf("catchpoint file for round %d could not be decompressed due to internal error : %v", round, err)))
		return
	}
	defer decompressedGzip.Close()
	written, err := io.Copy(catchpointResponse, decompressedGzip) //nolint:gosec // writing to the network from a local file, no "decompression bomb"
	if err != nil {
		logging.Base().Infof("LedgerService.ServeHTTP : unable to write decompressed catchpoint file for round %d, written bytes %d : %v", round, written, err)
	} else {
		elapsed := time.Since(start)
		logging.Base().Infof("LedgerService.ServeHTTP: served catchpoint round %d in %d sec", round, int(elapsed.Seconds()))
	}
}
