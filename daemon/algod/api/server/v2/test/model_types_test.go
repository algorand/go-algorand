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

package test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-codec/codec"

	"github.com/algorand/go-algorand/daemon/algod/api/server/common"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func loadSpecJSON(t *testing.T, relPath string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", relPath))
	require.NoError(t, err)
	var spec map[string]any
	require.NoError(t, json.Unmarshal(data, &spec))
	return spec
}

func lookupJSONPointer(doc map[string]any, ref string) (any, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	var cur any = doc
	for part := range strings.SplitSeq(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[part]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func resolveJSONPointer(doc map[string]any, ref string) bool {
	_, ok := lookupJSONPointer(doc, ref)
	return ok
}

func schemaTypes(raw any) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func nestedMap(t *testing.T, root map[string]any, keys ...string) map[string]any {
	t.Helper()
	cur := root
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		require.True(t, ok, "expected object at key %q in path %v", k, keys)
		cur = next
	}
	return cur
}

func enumStrings(t *testing.T, schema map[string]any) []string {
	t.Helper()
	raw, ok := schema["enum"].([]any)
	require.True(t, ok, "expected enum slice in schema %v", schema)
	out := make([]string, len(raw))
	for i, v := range raw {
		s, ok := v.(string)
		require.True(t, ok, "expected string enum value, got %T", v)
		out[i] = s
	}
	slices.Sort(out)
	return out
}

// TestOpenAPIRestEnumsInSync verifies that hand-maintained REST enums in algod.rest.oas3.yml
// match their canonical Go definitions. Protocol enums, x-algorand-exclusive, and
// x-algorand-tagged are generated and validated directly by specgen.
func TestOpenAPIRestEnumsInSync(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	oas3 := loadSpecJSON(t, "algod.rest.oas3.yml")

	var expected []string
	for s := basics.Status(0); s.String() != ""; s++ {
		expected = append(expected, s.String())
	}
	slices.Sort(expected)

	statusSchema := nestedMap(t, oas3, "components", "schemas", "AccountStatus")
	require.Equal(t, expected, enumStrings(t, statusSchema), "AccountStatus enum out of sync with basics.Status")
}

var httpMethods = []string{"get", "put", "post", "delete", "options", "head", "patch"}

// TestOpenAPISpecValidity enforces typing, reference, and route-coverage invariants on
// algod.oas3.yml. Canonical formatting and OAS 2.0 conversion are tested in specgen.
func TestOpenAPISpecValidity(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	oas3 := loadSpecJSON(t, "algod.oas3.yml")
	require.Equal(t, "3.1.0", oas3["openapi"])
	require.NotContains(t, oas3, "x-original-swagger-version")

	oas3Paths := nestedMap(t, oas3, "paths")

	// Every common route (except CORS OPTIONS) must be documented in algod.oas3.yml.
	for _, route := range common.Routes {
		if route.Method == "OPTIONS" {
			continue
		}
		pathItem, ok := oas3Paths[route.Path].(map[string]any)
		require.True(t, ok, "common route %s %s missing from algod.oas3.yml", route.Method, route.Path)
		_, ok = pathItem[strings.ToLower(route.Method)]
		require.True(t, ok, "method %s missing on path %s in algod.oas3.yml", route.Method, route.Path)
	}

	for pathKey, rawItem := range oas3Paths {
		item, ok := rawItem.(map[string]any)
		require.True(t, ok)
		for method, rawOp := range item {
			if !slices.Contains(httpMethods, method) {
				continue
			}
			op, ok := rawOp.(map[string]any)
			require.True(t, ok)
			responses, ok := op["responses"].(map[string]any)
			require.True(t, ok, "%s %s missing responses", method, pathKey)
			require.NotEmpty(t, responses, "%s %s has empty responses", method, pathKey)
			for code, rawResp := range responses {
				resp, ok := rawResp.(map[string]any)
				require.True(t, ok)
				_, hasType := resp["type"]
				require.False(t, hasType, "%s %s response %s must not have top-level 'type'", method, pathKey, code)
				if _, hasRef := resp["$ref"]; !hasRef {
					_, hasDesc := resp["description"]
					require.True(t, hasDesc, "%s %s response %s missing description", method, pathKey, code)
				}
			}
		}
	}
	for name, rawResp := range nestedMap(t, oas3, "components", "responses") {
		resp, ok := rawResp.(map[string]any)
		require.True(t, ok)
		_, hasDesc := resp["description"]
		require.True(t, hasDesc, "components.responses.%s missing description", name)
	}

	refs := make(map[string]bool)
	var walkSpec func(v any, path string)
	walkSpec = func(v any, path string) {
		t.Helper()
		switch node := v.(type) {
		case map[string]any:
			if rawRef, hasRef := node["$ref"]; hasRef {
				ref, ok := rawRef.(string)
				require.True(t, ok, "$ref at %s must be a string", path)
				require.True(t, resolveJSONPointer(oas3, ref), "broken $ref %q at %s", ref, path)
				refs[ref] = true
			}
			if rawAnyOf, hasAnyOf := node["anyOf"]; hasAnyOf && !strings.HasSuffix(path, ".properties") {
				// Protocol schemas only use anyOf for a nullable reference: anyOf [{$ref}, {type: null}].
				branches, ok := rawAnyOf.([]any)
				require.True(t, ok, "anyOf at %s must be a list", path)
				require.Len(t, branches, 2, "anyOf at %s must have a $ref branch and a null branch", path)
				var refCount, nullCount int
				for _, rawBranch := range branches {
					branch, ok := rawBranch.(map[string]any)
					require.True(t, ok, "anyOf branch at %s must be an object", path)
					if _, ok := branch["$ref"]; ok {
						refCount++
					} else {
						require.Equal(t, map[string]any{"type": "null"}, branch, "anyOf at %s may only add null to a $ref", path)
						nullCount++
					}
				}
				require.Equal(t, 1, refCount, "anyOf at %s must have exactly one $ref branch", path)
				require.Equal(t, 1, nullCount, "anyOf at %s must have exactly one null branch", path)
			}
			for _, typ := range schemaTypes(node["type"]) {
				require.NotEqual(t, "number", typ, "disallowed 'number' type at %s; use 'integer' with format", path)
				if typ == "integer" {
					_, hasFmt := node["format"].(string)
					require.True(t, hasFmt, "integer at %s must specify format (e.g. uint64 or int64)", path)
				}
				if typ == "object" {
					_, hasProps := node["properties"]
					_, hasAddl := node["additionalProperties"]
					_, hasRef := node["$ref"]
					_, hasAllOf := node["allOf"]
					require.True(t, hasProps || hasAddl || hasRef || hasAllOf,
						"untyped object at %s must declare properties, additionalProperties, or allOf", path)
				}
				if typ == "array" {
					_, hasItems := node["items"]
					require.True(t, hasItems, "array at %s must declare items", path)
				}
			}
			if goType, ok := node["x-go-type"].(string); ok && goType == "int" {
				if format, hasFormat := node["format"].(string); hasFormat {
					require.Equal(t, "int64", format, "x-go-type int at %s must use format int64", path)
				}
			}
			for k, child := range node {
				walkSpec(child, path+"."+k)
			}
		case []any:
			for i, child := range node {
				walkSpec(child, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}

	walkSpec(oas3, "oas3")
	for name := range nestedMap(t, oas3, "components", "schemas") {
		require.True(t, refs["#/components/schemas/"+name], "components.schemas.%s is unreferenced", name)
	}
	for name := range nestedMap(t, oas3, "components", "parameters") {
		require.True(t, refs["#/components/parameters/"+name], "components.parameters.%s is unreferenced", name)
	}
	for name := range nestedMap(t, oas3, "components", "responses") {
		require.True(t, refs["#/components/responses/"+name], "components.responses.%s is unreferenced", name)
	}
}

// schemaAllowsNull reports whether an OAS3 schema accepts JSON null, either through a
// type list containing "null" or through an anyOf branch of type null.
func schemaAllowsNull(schema map[string]any) bool {
	if slices.Contains(schemaTypes(schema["type"]), "null") {
		return true
	}
	branches, _ := schema["anyOf"].([]any)
	for _, rawBranch := range branches {
		if branch, ok := rawBranch.(map[string]any); ok && slices.Contains(schemaTypes(branch["type"]), "null") {
			return true
		}
	}
	return false
}

// derefSchema follows $ref and the non-null branch of anyOf until it reaches a concrete schema.
func derefSchema(t *testing.T, spec, schema map[string]any) map[string]any {
	t.Helper()
	for {
		if ref, ok := schema["$ref"].(string); ok {
			target, found := lookupJSONPointer(spec, ref)
			require.True(t, found, "broken $ref %q", ref)
			schema, ok = target.(map[string]any)
			require.True(t, ok, "$ref %q is not a schema", ref)
			continue
		}
		branches, ok := schema["anyOf"].([]any)
		if !ok {
			return schema
		}
		var next map[string]any
		for _, rawBranch := range branches {
			if branch, ok := rawBranch.(map[string]any); ok && !slices.Contains(schemaTypes(branch["type"]), "null") {
				next = branch
			}
		}
		require.NotNil(t, next, "anyOf has no non-null branch: %v", schema)
		schema = next
	}
}

// schemaProperties returns the properties of an object schema, including those of the schemas
// it composes with allOf, which describe Go structs embedded in it.
func schemaProperties(t *testing.T, spec, schema map[string]any) map[string]any {
	t.Helper()
	schema = derefSchema(t, spec, schema)
	props := make(map[string]any)
	parts, _ := schema["allOf"].([]any)
	for _, rawPart := range parts {
		part, ok := rawPart.(map[string]any)
		require.True(t, ok, "allOf part is not a schema: %v", rawPart)
		for name, prop := range schemaProperties(t, spec, part) {
			_, dup := props[name]
			require.False(t, dup, "property %q is defined by more than one allOf part", name)
			props[name] = prop
		}
	}
	own, _ := schema["properties"].(map[string]any)
	for name, prop := range own {
		_, dup := props[name]
		require.False(t, dup, "property %q is defined by more than one allOf part", name)
		props[name] = prop
	}
	return props
}

// requireNullsAllowed walks a decoded JSON payload alongside its OAS3 schema and fails
// for any null value whose schema does not accept null.
func requireNullsAllowed(t *testing.T, spec, schema map[string]any, value any, path string) {
	t.Helper()
	if value == nil {
		require.True(t, schemaAllowsNull(schema), "%s is null on the wire but its schema does not allow null: %v", path, schema)
		return
	}
	schema = derefSchema(t, spec, schema)
	switch v := value.(type) {
	case map[string]any:
		props := schemaProperties(t, spec, schema)
		addl, _ := schema["additionalProperties"].(map[string]any)
		for k, child := range v {
			childSchema, ok := props[k].(map[string]any)
			if !ok {
				childSchema = addl
			}
			require.NotNil(t, childSchema, "%s.%s is not described by the schema", path, k)
			requireNullsAllowed(t, spec, childSchema, child, path+"."+k)
		}
	case []any:
		items, ok := schema["items"].(map[string]any)
		require.True(t, ok, "%s is an array but its schema has no items", path)
		for i, child := range v {
			requireNullsAllowed(t, spec, items, child, fmt.Sprintf("%s[%d]", path, i))
		}
	}
}

// TestOpenAPIWireNullability encodes protocol structs with unset pointer, slice, and map
// fields the way the REST handlers do, and verifies that algod.oas3.yml allows null for
// every field that the encoder emits as null.
func TestOpenAPIWireNullability(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	spec := loadSpecJSON(t, "algod.oas3.yml")

	encodeJSONStrict := func(t *testing.T, v any) any {
		t.Helper()
		var out []byte
		enc := codec.NewEncoderBytes(&out, protocol.JSONStrictHandle)
		require.NoError(t, enc.Encode(v))
		var decoded any
		require.NoError(t, json.Unmarshal(out, &decoded))
		return decoded
	}

	// Resource records with no params, holding, or local state, as produced when only the
	// other half of a record changed or the resource was deleted. Hdr is nil, as in a
	// transaction group delta after ledgercore.StateDelta.Dehydrate.
	sparse := ledgercore.StateDelta{
		Accts: ledgercore.AccountDeltas{
			Accts:          []ledgercore.BalanceRecord{{}},
			AppResources:   []ledgercore.AppResourceRecord{{Aidx: 1, Params: ledgercore.AppParamsDelta{Deleted: true}}},
			AssetResources: []ledgercore.AssetResourceRecord{{Aidx: 2, Holding: ledgercore.AssetHoldingDelta{Deleted: true}}},
		},
		KvMods: map[string]ledgercore.KvValueDelta{"key": {}},
	}
	withHeader := sparse
	withHeader.Hdr = &bookkeeping.BlockHeader{Round: 1}

	for name, sd := range map[string]ledgercore.StateDelta{"Sparse": sparse, "WithHeader": withHeader} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			schema := nestedMap(t, spec, "components", "schemas", "LedgerStateDelta")
			requireNullsAllowed(t, spec, schema, encodeJSONStrict(t, sd), "LedgerStateDelta")
		})
	}
}
