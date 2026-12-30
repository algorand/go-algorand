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

package dht

import (
	"context"
	"fmt"
	"math/rand"
	"time"

	dht "github.com/libp2p/go-libp2p-kad-dht"
	pb "github.com/libp2p/go-libp2p-kad-dht/pb"
	"github.com/libp2p/go-libp2p/core/discovery"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	crouting "github.com/libp2p/go-libp2p/core/routing"
	"github.com/libp2p/go-libp2p/p2p/discovery/backoff"
	"github.com/libp2p/go-libp2p/p2p/discovery/routing"
	"github.com/multiformats/go-multiaddr"
	"github.com/multiformats/go-multihash"

	"github.com/algorand/go-algorand/config"
	algoproto "github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util/metrics"
)

const minBackoff = time.Second * 5
const maxBackoff = time.Second * 20
const baseBackoff = float64(1.1)

func dhtProtocolPrefix(networkID algoproto.NetworkID) protocol.ID {
	return protocol.ID(fmt.Sprintf("/algorand/kad/%s", networkID))
}

// dhtMode returns the appropriate DHT mode based on config.
// If DHTMode is explicitly set, use that. Otherwise:
// - Nodes with listen addresses (NetAddress or P2PHybridNetAddress) default to ModeServer to be discoverable
// - Other nodes default to ModeClient
func dhtMode(cfg config.Local) dht.ModeOpt {
	switch cfg.DHTMode {
	case "server":
		return dht.ModeServer
	case "client":
		return dht.ModeClient
	case "":
		// Default behavior: nodes with listen addresses should be discoverable
		if cfg.IsListenServer() {
			return dht.ModeServer
		}
		return dht.ModeClient
	default:
		return dht.ModeClient
	}
}

// maxProviderAddrs is the number of addresses kept from a provider announcement.
const maxProviderAddrs = 16

// maxDNSNameLen is the longest DNS name, in bytes, accepted in an address.
const maxDNSNameLen = 253

// isHostTCPAddr reports whether addr is an IP address or a DNS name of at most
// maxDNSNameLen bytes, followed by a TCP port and nothing else.
// go-multiaddr does not limit the length of a DNS name, so a single address
// could otherwise be as large as a DHT message.
func isHostTCPAddr(addr multiaddr.Multiaddr) bool {
	if len(addr) != 2 || addr[1].Code() != multiaddr.P_TCP {
		return false
	}
	switch addr[0].Code() {
	case multiaddr.P_IP4, multiaddr.P_IP6:
		return true
	case multiaddr.P_DNS, multiaddr.P_DNS4, multiaddr.P_DNS6:
		return len(addr[0].RawValue()) <= maxDNSNameLen
	default:
		return false
	}
}

// filterAddrs returns the addresses the DHT may keep in the peerstore and send to other peers.
// Nodes listen on TCP only, and relays are configured as IP or DNS name with a port.
func filterAddrs(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
	return multiaddr.FilterAddrs(addrs, isHostTCPAddr)
}

// FilterProviderAddrs returns at most maxProviderAddrs of the addresses accepted by filterAddrs.
// kad-dht does not apply dht.AddressFilter to the addresses FindProvidersAsync returns
// from a GET_PROVIDERS reply, so the caller must filter them before storing them.
func FilterProviderAddrs(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
	addrs = filterAddrs(addrs)
	if len(addrs) > maxProviderAddrs {
		addrs = addrs[:maxProviderAddrs]
	}
	return addrs
}

// makeProviderRequestHook returns a dht.OnRequestHook that only lets ADD_PROVIDER
// messages through for the DHT keys derived from the given discovery namespaces.
func makeProviderRequestHook(namespaces []string) (func(context.Context, network.Stream, *pb.Message), error) {
	keys := make(map[string]struct{}, len(namespaces))
	for _, ns := range namespaces {
		// same key as routing.RoutingDiscovery derives from a namespace
		key, err := multihash.Sum([]byte(ns), multihash.SHA2_256, -1)
		if err != nil {
			return nil, err
		}
		keys[string(key)] = struct{}{}
	}
	return func(_ context.Context, _ network.Stream, req *pb.Message) {
		if req.GetType() != pb.Message_ADD_PROVIDER {
			return
		}
		if _, ok := keys[string(req.GetKey())]; !ok {
			// kad-dht has no option to refuse a request. Its ADD_PROVIDER handler
			// rejects a message without a key and resets the stream.
			req.Key = nil
			return
		}
		// the peerstore limits the addresses of all peers together, do not let one peer use it up
		for _, prov := range req.GetProviderPeers() {
			if len(prov.GetAddrs()) > maxProviderAddrs {
				prov.Addrs = prov.Addrs[:maxProviderAddrs]
			}
		}
	}, nil
}

// MakeDHT creates the dht.IpfsDHT object
func MakeDHT(h host.Host, networkID algoproto.NetworkID, cfg config.Local, bootstrapFunc func() []peer.AddrInfo, namespaces ...string) (*dht.IpfsDHT, error) {
	dhtCfg := []dht.Option{
		dht.Mode(dhtMode(cfg)),
		// We don't need the value store right now
		dht.DisableValues(),
		dht.ProtocolPrefix(dhtProtocolPrefix(networkID)),
		dht.BootstrapPeersFunc(bootstrapFunc),
		dht.AddressFilter(filterAddrs),
	}

	if len(namespaces) > 0 {
		hook, err := makeProviderRequestHook(namespaces)
		if err != nil {
			return nil, err
		}
		dhtCfg = append(dhtCfg, dht.OnRequestHook(hook))
	}

	if err := metrics.SetupOTelPrometheusExporter(); err != nil {
		return nil, err
	}

	return dht.New(h, dhtCfg...)
}

func backoffFactory() backoff.BackoffFactory {
	return backoff.NewExponentialDecorrelatedJitter(minBackoff, maxBackoff, baseBackoff, rand.NewSource(rand.Int63()))
}

// MakeDiscovery creates a discovery.Discovery object using backoff and caching
func MakeDiscovery(r crouting.ContentRouting) (discovery.Discovery, error) {
	return backoff.NewBackoffDiscovery(routing.NewRoutingDiscovery(r), backoffFactory())
}
