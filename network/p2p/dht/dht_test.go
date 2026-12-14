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
	"strings"
	"testing"
	"time"

	logging "github.com/ipfs/go-log"
	"github.com/libp2p/go-libp2p"
	kaddht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/test"
	"github.com/multiformats/go-multiaddr"
	"github.com/multiformats/go-multihash"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestDHTBasic(t *testing.T) {
	partitiontest.PartitionTest(t)

	h, err := libp2p.New()
	require.NoError(t, err)
	dht, err := MakeDHT(
		h,
		"devtestnet",
		config.GetDefaultLocal(),
		func() []peer.AddrInfo { return nil })
	require.NoError(t, err)
	_, err = MakeDiscovery(dht)
	require.NoError(t, err)
	err = dht.Bootstrap(context.Background())
	require.NoError(t, err)
}

func TestMakeDHTWithModes(t *testing.T) {
	partitiontest.PartitionTest(t)

	modes := []string{"", "server", "client"}
	for _, mode := range modes {
		t.Run("mode_"+mode, func(t *testing.T) {
			h, err := libp2p.New()
			require.NoError(t, err)
			defer h.Close()

			cfg := config.GetDefaultLocal()
			cfg.DHTMode = mode

			dht, err := MakeDHT(
				h,
				"devtestnet",
				cfg,
				func() []peer.AddrInfo { return nil })
			require.NoError(t, err)
			require.NotNil(t, dht)
			err = dht.Close()
			require.NoError(t, err)
		})
	}
}

func TestDHTModeDefaults(t *testing.T) {
	partitiontest.PartitionTest(t)

	t.Run("node with NetAddress defaults to server mode", func(t *testing.T) {
		cfg := config.GetDefaultLocal()
		cfg.NetAddress = ":4160"
		cfg.DHTMode = ""

		h, err := libp2p.New()
		require.NoError(t, err)
		defer h.Close()

		dht, err := MakeDHT(h, "devtestnet", cfg, func() []peer.AddrInfo { return nil })
		require.NoError(t, err)
		require.NotNil(t, dht)
		err = dht.Close()
		require.NoError(t, err)
	})

	t.Run("node without NetAddress defaults to client mode", func(t *testing.T) {
		cfg := config.GetDefaultLocal()
		cfg.NetAddress = ""
		cfg.DHTMode = ""

		h, err := libp2p.New()
		require.NoError(t, err)
		defer h.Close()

		dht, err := MakeDHT(h, "devtestnet", cfg, func() []peer.AddrInfo { return nil })
		require.NoError(t, err)
		require.NotNil(t, dht)
		err = dht.Close()
		require.NoError(t, err)
	})
}

func TestDHTBasicAlgodev(t *testing.T) {
	partitiontest.PartitionTest(t)

	logging.SetDebugLogging()
	h, err := libp2p.New()
	require.NoError(t, err)
	cfg := config.GetDefaultLocal()
	cfg.DNSBootstrapID = "<network>.algodev.network"
	dht, err := MakeDHT(h, "betanet", cfg, func() []peer.AddrInfo { return nil })
	require.NoError(t, err)
	_, err = MakeDiscovery(dht)
	require.NoError(t, err)
	err = dht.Bootstrap(context.Background())
	require.NoError(t, err)
}

func TestFilterAddrs(t *testing.T) {
	partitiontest.PartitionTest(t)

	pid, err := test.RandPeerID()
	require.NoError(t, err)

	accepted := []string{
		"/ip4/1.2.3.4/tcp/4160",
		"/ip6/2001:db8::1/tcp/4160",
		"/dns/relay.example.com/tcp/4160",
		"/dns4/relay.example.com/tcp/4160",
		"/dns6/relay.example.com/tcp/4160",
		"/dns4/" + strings.Repeat("a", maxDNSNameLen) + "/tcp/4160",
	}
	rejected := []string{
		"/dns4/" + strings.Repeat("a", maxDNSNameLen+1) + "/tcp/4160",
		"/dns4/" + strings.Repeat("a", 200_000) + "/tcp/4160",
		"/dnsaddr/relay.example.com",
		"/dnsaddr/relay.example.com/tcp/4160",
		"/ip4/1.2.3.4",
		"/ip4/1.2.3.4/udp/4160",
		"/ip4/1.2.3.4/udp/4160/quic-v1",
		"/ip4/1.2.3.4/tcp/4160/ws",
		"/ip4/1.2.3.4/tcp/4160/p2p/" + pid.String(),
		"/ip4/1.2.3.4/tcp/4160/p2p/" + pid.String() + "/p2p-circuit",
		"/ip6zone/eth0/ip6/fe80::1/tcp/4160",
		"/tcp/4160",
	}

	var addrs []multiaddr.Multiaddr
	for _, s := range append(append([]string{}, rejected...), accepted...) {
		addrs = append(addrs, multiaddr.StringCast(s))
	}
	// an empty multiaddr must not panic
	addrs = append(addrs, multiaddr.Multiaddr{})

	var got []string
	for _, a := range filterAddrs(addrs) {
		got = append(got, a.String())
	}
	require.Equal(t, accepted, got)
}

// TestDHTProviderAddrsFiltered checks that a DHT server keeps only the addresses
// accepted by filterAddrs from an ADD_PROVIDER message.
func TestDHTProviderAddrsFiltered(t *testing.T) {
	partitiontest.PartitionTest(t)

	ctx := context.Background()
	const ns = "testcap"
	const networkID = "devtestnet"

	cfg := config.GetDefaultLocal()
	cfg.DHTMode = "server"

	tcpAddr := multiaddr.StringCast("/ip4/127.0.0.1/tcp/0")
	server, err := libp2p.New(libp2p.ListenAddrs(tcpAddr))
	require.NoError(t, err)
	defer server.Close()
	serverDHT, err := MakeDHT(server, networkID, cfg, func() []peer.AddrInfo { return nil }, ns)
	require.NoError(t, err)
	defer serverDHT.Close()

	announcer, err := libp2p.New(libp2p.ListenAddrs(tcpAddr))
	require.NoError(t, err)
	defer announcer.Close()

	// The announcer does not use MakeDHT, so filterAddrs does not apply to what it sends.
	// Its address filter adds addresses to announce instead.
	goodAddr := multiaddr.StringCast("/dns4/relay.example.com/tcp/4160")
	// The long address is last: kad-dht cuts the record it sends at the first address that
	// takes it over pb.MaxPeerRecordSize.
	extra := []multiaddr.Multiaddr{
		goodAddr,
		multiaddr.StringCast("/ip4/1.2.3.4/udp/4160/quic-v1"),
		multiaddr.StringCast("/dns4/" + strings.Repeat("a", 200_000) + "/tcp/4160"),
	}
	announcerDHT, err := kaddht.New(announcer,
		kaddht.Mode(kaddht.ModeClient),
		kaddht.ProtocolPrefix(dhtProtocolPrefix(networkID)),
		kaddht.AddressFilter(func(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
			return append(append([]multiaddr.Multiaddr{}, addrs...), extra...)
		}),
	)
	require.NoError(t, err)
	defer announcerDHT.Close()
	require.Len(t, announcerDHT.FilteredAddrs(), len(announcer.Addrs())+len(extra))

	require.NoError(t, announcer.Connect(ctx, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()}))
	disc, err := MakeDiscovery(announcerDHT)
	require.NoError(t, err)

	// Advertise fails until the server is in the announcer's routing table.
	// goodAddr is only known from ADD_PROVIDER, so it shows the message was handled.
	require.Eventually(t, func() bool {
		if _, err := disc.Advertise(ctx, ns); err != nil {
			return false
		}
		for _, a := range server.Peerstore().Addrs(announcer.ID()) {
			if a.Equal(goodAddr) {
				return true
			}
		}
		return false
	}, 20*time.Second, 100*time.Millisecond)

	for _, a := range server.Peerstore().Addrs(announcer.ID()) {
		require.True(t, isHostTCPAddr(a), "unexpected address of %d bytes", len(a.Bytes()))
	}
}

func TestFilterProviderAddrs(t *testing.T) {
	partitiontest.PartitionTest(t)

	var addrs []multiaddr.Multiaddr
	for i := range 2 * maxProviderAddrs {
		addrs = append(addrs,
			multiaddr.StringCast(fmt.Sprintf("/ip4/1.2.3.4/udp/%d/quic-v1", 4000+i)),
			multiaddr.StringCast(fmt.Sprintf("/ip4/1.2.3.4/tcp/%d", 4000+i)),
		)
	}
	got := FilterProviderAddrs(addrs)
	require.Len(t, got, maxProviderAddrs)
	for i, a := range got {
		require.Equal(t, fmt.Sprintf("/ip4/1.2.3.4/tcp/%d", 4000+i), a.String())
	}

	require.Empty(t, FilterProviderAddrs(nil))
	require.Len(t, FilterProviderAddrs(addrs[:4]), 2)
}

// TestDHTProviderNamespaces checks that a DHT server made with namespaces stores provider
// records for those namespaces only.
func TestDHTProviderNamespaces(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	ctx := context.Background()
	makeNode := func(mode string, namespaces ...string) *kaddht.IpfsDHT {
		h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		require.NoError(t, err)
		t.Cleanup(func() { h.Close() })
		cfg := config.GetDefaultLocal()
		cfg.DHTMode = mode
		d, err := MakeDHT(h, "devtestnet", cfg, func() []peer.AddrInfo { return nil }, namespaces...)
		require.NoError(t, err)
		t.Cleanup(func() { d.Close() })
		return d
	}
	server := makeNode("server", "gossip")
	client := makeNode("client")

	err := client.Host().Connect(ctx, peer.AddrInfo{ID: server.Host().ID(), Addrs: server.Host().Addrs()})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return client.RoutingTable().Find(server.Host().ID()) != ""
	}, 10*time.Second, 50*time.Millisecond)

	providers := func(ns string) []peer.AddrInfo {
		key, err := multihash.Sum([]byte(ns), multihash.SHA2_256, -1)
		require.NoError(t, err)
		provs, err := server.ProviderStore().GetProviders(ctx, key)
		require.NoError(t, err)
		return provs
	}

	disc, err := MakeDiscovery(client)
	require.NoError(t, err)
	// The refused announcement goes first, so that it has been handled by the time the
	// accepted one shows up in the store.
	_, err = disc.Advertise(ctx, "other")
	require.NoError(t, err)
	_, err = disc.Advertise(ctx, "gossip")
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		provs := providers("gossip")
		return len(provs) == 1 && provs[0].ID == client.Host().ID()
	}, 10*time.Second, 50*time.Millisecond)
	require.Empty(t, providers("other"))
}
