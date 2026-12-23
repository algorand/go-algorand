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
	"reflect"
	"strings"
	"testing"
)

func TestSpecUpToDate(t *testing.T) {
	apiDir := ".."
	metaPath := "metadata.json"
	restPath := filepath.Join(apiDir, "algod.rest.oas3.yml")
	protoPath := filepath.Join(apiDir, "protocol.oas3.yml")
	combinedPath := filepath.Join(apiDir, "algod.oas3.yml")
	oas2Path := filepath.Join(apiDir, "algod.oas2.json")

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
	wantCombined, err := CombineSpecs(restPath, wantProto)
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

	// Verify algod.oas2.json is up to date with algod.oas3.yml.
	oas3Doc, err := decodeJSONObject(wantCombined, combinedPath)
	if err != nil {
		t.Fatal(err)
	}
	oas2Doc, err := ConvertAlgodOAS3ToOAS2(oas3Doc)
	if err != nil {
		t.Fatal(err)
	}
	wantOAS2, err := CanonicalJSON(oas2Doc)
	if err != nil {
		t.Fatal(err)
	}
	gotOAS2, err := os.ReadFile(oas2Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotOAS2, wantOAS2) {
		t.Fatalf("%s is stale; run `make -C daemon/algod/api generate`", oas2Path)
	}
}

func TestConvertOAS3ToOAS2_RefsAndNullability(t *testing.T) {
	doc := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "t", "version": "1"},
		"paths": map[string]any{
			"/x": map[string]any{
				"get": map[string]any{
					"parameters": []any{
						map[string]any{"$ref": "#/components/parameters/p"},
						map[string]any{
							"name": "tags", "in": "query", "style": "form", "explode": false,
							"schema": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						},
					},
					"responses": map[string]any{
						"200": map[string]any{"$ref": "#/components/responses/r", "description": "override desc"},
					},
				},
			},
		},
		"components": map[string]any{
			"parameters": map[string]any{
				"p": map[string]any{"name": "p", "in": "query", "schema": map[string]any{"type": "string"}},
			},
			"responses": map[string]any{
				"r": map[string]any{
					"description": "ok",
					"content": map[string]any{
						"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/W"}},
					},
				},
			},
			"schemas": map[string]any{
				"Inner": map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": []any{"string", "null"}}}},
				"W": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"ref": map[string]any{
							"$ref":        "#/components/schemas/Inner",
							"description": "kept",
							"title":       "dropped",
							"x-go-name":   "Dropped",
						},
						"nullref": map[string]any{
							"description": "nullable ref",
							"anyOf": []any{
								map[string]any{"$ref": "#/components/schemas/Inner"},
								map[string]any{"type": "null"},
							},
						},
					},
				},
			},
		},
	}

	oas2, err := convertOAS3ToOAS2(doc, oas2Options{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	defs := oas2["definitions"].(map[string]any)
	wProps := defs["W"].(map[string]any)["properties"].(map[string]any)
	if !reflect.DeepEqual(wProps["ref"], map[string]any{"$ref": "#/definitions/Inner", "description": "kept"}) {
		t.Fatalf("unexpected ref: %#v", wProps["ref"])
	}
	if !reflect.DeepEqual(wProps["nullref"], map[string]any{"$ref": "#/definitions/Inner", "description": "nullable ref", "x-nullable": true}) {
		t.Fatalf("unexpected nullref: %#v", wProps["nullref"])
	}
	innerA := defs["Inner"].(map[string]any)["properties"].(map[string]any)["a"].(map[string]any)
	if innerA["type"] != "string" || innerA["x-nullable"] != true {
		t.Fatalf("unexpected nullable string: %#v", innerA)
	}

	getOp := oas2["paths"].(map[string]any)["/x"].(map[string]any)["get"].(map[string]any)
	params := getOp["parameters"].([]any)
	if params[1].(map[string]any)["collectionFormat"] != "csv" {
		t.Fatalf("expected csv collectionFormat, got %#v", params[1])
	}
	resp200 := getOp["responses"].(map[string]any)["200"].(map[string]any)
	if !reflect.DeepEqual(resp200, map[string]any{"$ref": "#/responses/r", "description": "override desc"}) {
		t.Fatalf("unexpected 200 response: %#v", resp200)
	}
}

func TestConvertOAS3ToOAS2_OpaqueAndEnumInlining(t *testing.T) {
	doc := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "t", "version": "1"},
		"paths": map[string]any{
			"/x": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"description": "ok",
							"content": map[string]any{
								"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/Resp"}},
							},
						},
					},
				},
			},
		},
		"components": map[string]any{
			"schemas": map[string]any{
				"Resp": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"txn":   map[string]any{"$ref": "#/components/schemas/SignedTxn", "description": "the txn"},
						"delta": map[string]any{"$ref": "#/components/schemas/Delta"},
						"sm":    map[string]any{"$ref": "#/components/schemas/SourceMap", "description": "map"},
						"kind":  map[string]any{"$ref": "#/components/schemas/Kind", "description": "kind desc"},
					},
				},
				"SignedTxn": map[string]any{
					"type":              "object",
					"x-algorand-format": "SignedTransaction",
					"properties":        map[string]any{"h": map[string]any{"$ref": "#/components/schemas/Hidden"}},
				},
				"Hidden": map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "string"}}},
				"Delta": map[string]any{
					"type":              "object",
					"description":       "delta desc",
					"x-algorand-format": "StateDelta",
					"properties":        map[string]any{"a": map[string]any{"type": "integer"}},
				},
				"SourceMap": map[string]any{
					"type":       "object",
					"properties": map[string]any{"version": map[string]any{"type": "integer"}},
				},
				"Kind": map[string]any{
					"type":                "string",
					"description":         "enum desc",
					"enum":                []any{"a", "b"},
					"x-enum-varnames":     []any{"A", "B"},
					"x-enum-descriptions": []any{"da", "db"},
				},
			},
		},
	}

	oas2, err := convertOAS3ToOAS2(doc, oas2Options{
		namedOpaqueSchemas: map[string]bool{"Delta": true},
		untypedSchemas:     map[string]bool{"SourceMap": true},
		inlinedEnumSchemas: map[string]bool{"Kind": true},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	defs := oas2["definitions"].(map[string]any)
	for _, dropped := range []string{"SignedTxn", "Hidden", "SourceMap", "Kind"} {
		if _, exists := defs[dropped]; exists {
			t.Fatalf("expected unreachable definition %q to be pruned", dropped)
		}
	}
	if !reflect.DeepEqual(defs["Delta"], map[string]any{
		"type": "object", "x-algorand-format": "StateDelta", "description": "delta desc",
	}) {
		t.Fatalf("unexpected named opaque Delta: %#v", defs["Delta"])
	}
	props := defs["Resp"].(map[string]any)["properties"].(map[string]any)
	if !reflect.DeepEqual(props["txn"], map[string]any{
		"type": "object", "x-algorand-format": "SignedTransaction", "description": "the txn",
	}) {
		t.Fatalf("unexpected inlined txn: %#v", props["txn"])
	}
	if !reflect.DeepEqual(props["sm"], map[string]any{"type": "object", "description": "map"}) {
		t.Fatalf("unexpected inlined SourceMap: %#v", props["sm"])
	}
	if !reflect.DeepEqual(props["kind"], map[string]any{
		"type": "string", "enum": []any{"a", "b"}, "description": "kind desc",
	}) {
		t.Fatalf("unexpected inlined enum: %#v", props["kind"])
	}
}

func TestConvertOAS3ToOAS2_RejectsUnsupported(t *testing.T) {
	cases := []struct {
		name string
		fn   func() error
		want string
	}{
		{
			name: "semantic $ref sibling",
			fn: func() error {
				_, err := convertSchema(map[string]any{"$ref": "#/components/schemas/X", "readOnly": true})
				return err
			},
			want: "$ref sibling",
		},
		{
			name: "multi-type union",
			fn: func() error {
				_, err := convertSchema(map[string]any{"type": []any{"string", "integer"}})
				return err
			},
			want: "type list",
		},
		{
			name: "non-nullable anyOf",
			fn: func() error {
				_, err := convertSchema(map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}})
				return err
			},
			want: "anyOf",
		},
		{
			name: "unmapped components ref",
			fn: func() error {
				_, err := convertSchema(map[string]any{"$ref": "#/components/headers/H"})
				return err
			},
			want: "has no OAS 2.0 equivalent",
		},
		{
			name: "differing media type schemas",
			fn: func() error {
				_, err := convertResponse(map[string]any{
					"description": "ok",
					"content": map[string]any{
						"application/json":    map[string]any{"schema": map[string]any{"type": "string"}},
						"application/msgpack": map[string]any{"schema": map[string]any{"type": "integer"}},
					},
				}, nil)
				return err
			},
			want: "different schemas",
		},
		{
			name: "noop override rejected",
			fn: func() error {
				return applyOverrides(
					map[string]any{"a": map[string]any{"x": "same"}},
					map[string]map[string]any{"/a": {"x": "same"}},
					nil,
				)
			},
			want: "does not change it",
		},
		{
			name: "missing parameter override rejected",
			fn: func() error {
				return applyOverrides(
					map[string]any{"paths": map[string]any{}},
					nil,
					map[paramKey]map[string]any{{"get", "/missing", "p"}: {"format": nil}},
				)
			},
			want: "not found",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err %v, want substring %q", err, tc.want)
			}
		})
	}
}
