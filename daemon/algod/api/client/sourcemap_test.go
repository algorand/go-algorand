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

package client

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/daemon/algod/api/server/v2/generated/model"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/test/partitiontest"
)

// TestLogicSourceMapFromModelRoundTrip encodes a fully populated logic.SourceMap,
// decodes it through model.SourceMap, and converts it back. This fails if a field
// is added to logic.SourceMap but not copied by logicSourceMapFromModel.
func TestLogicSourceMapFromModelRoundTrip(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	want := logic.SourceMap{
		Version:    3,
		File:       "out.teal",
		SourceRoot: "/",
		Sources:    []string{"<body>"},
		Names:      []string{"name"},
		Mappings:   "AAAA",
	}
	// A field left at its zero value would round-trip even if logicSourceMapFromModel
	// never copied it, so require that want sets every field.
	wantValue := reflect.ValueOf(want)
	for i := 0; i < wantValue.NumField(); i++ {
		require.False(t, wantValue.Field(i).IsZero(), "set logic.SourceMap.%s in want", wantValue.Type().Field(i).Name)
	}
	raw, err := json.Marshal(want)
	require.NoError(t, err)
	var m model.SourceMap
	require.NoError(t, json.Unmarshal(raw, &m))
	require.Equal(t, want, *logicSourceMapFromModel(&m))

	// Omitted optional strings stay empty rather than becoming non-empty pointers.
	raw, err = json.Marshal(logic.SourceMap{Version: 3})
	require.NoError(t, err)
	m = model.SourceMap{}
	require.NoError(t, json.Unmarshal(raw, &m))
	require.Equal(t, logic.SourceMap{Version: 3}, *logicSourceMapFromModel(&m))
}
