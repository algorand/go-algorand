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

package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/encoded"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestRawDumpCatchpointFileShortKVs(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "catchpoint.tar")
	f, err := os.Create(path)
	require.NoError(t, err)
	tw := tar.NewWriter(f)
	writeEntry := func(name string, data []byte) {
		t.Helper()
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(data))}))
		_, err := tw.Write(data)
		require.NoError(t, err)
	}

	writeEntry(ledger.CatchpointContentFileName, protocol.Encode(&ledger.CatchpointFileHeader{
		Version:     ledger.CatchpointFileVersionV8,
		TotalChunks: 1,
		TotalKVs:    2,
	}))
	writeEntry("balances.1.msgpack", protocol.Encode(&ledger.CatchpointSnapshotChunkV6{
		KVs: []encoded.KVRecordV6{
			{Key: []byte("k"), Value: []byte("v")},
			{Key: []byte("x"), Value: []byte("y")},
		},
	}))
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())

	output := filepath.Join(dir, "dump.txt")
	require.NoError(t, rawDumpCatchpointFile(path, output))
	got, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, "aw== : dg==\neA== : eQ==\n", string(got))
}
