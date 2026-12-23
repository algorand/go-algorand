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
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSpecUpToDate(t *testing.T) {
	apiDir := ".."
	metaPath := "metadata.json"
	restPath := filepath.Join(apiDir, "algod.rest.oas3.yml")
	protoPath := filepath.Join(apiDir, "protocol.oas3.yml")
	combinedPath := filepath.Join(apiDir, "algod.oas3.yml")

	// Verify hand-maintained inputs are canonical JSON.
	for _, path := range []string{restPath, metaPath} {
		doc, err := readJSONObject(path)
		if err != nil {
			t.Fatal(err)
		}
		want, err := CanonicalJSON(doc)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s is not canonical JSON; run `make -C daemon/algod/api fmt-spec`", path)
		}
	}

	// Verify protocol.oas3.yml is up to date with Go structs and metadata.json.
	wantProto, err := GenerateProtocol(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	gotProto, err := os.ReadFile(protoPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotProto, wantProto) {
		t.Fatalf("%s is stale; run `make -C daemon/algod/api generate`", protoPath)
	}

	// Verify algod.oas3.yml is up to date with algod.rest.oas3.yml + protocol.oas3.yml.
	wantCombined, err := CombineSpecs(restPath, protoPath)
	if err != nil {
		t.Fatal(err)
	}
	gotCombined, err := os.ReadFile(combinedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotCombined, wantCombined) {
		t.Fatalf("%s is stale; run `make -C daemon/algod/api generate`", combinedPath)
	}
}
