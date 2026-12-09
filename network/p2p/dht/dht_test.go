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
	"testing"
	"time"

	logging "github.com/ipfs/go-log"
	"github.com/libp2p/go-libp2p"
	kaddht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/peer"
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
