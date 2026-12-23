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
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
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

func loadSpecRawAndJSON(t *testing.T, relPath string) ([]byte, map[string]any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", relPath))
	require.NoError(t, err)
	var spec map[string]any
	require.NoError(t, json.Unmarshal(data, &spec))
	return data, spec
}

func loadSpecJSON(t *testing.T, relPath string) map[string]any {
	t.Helper()
	_, spec := loadSpecRawAndJSON(t, relPath)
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
// match their canonical Go definitions. Protocol enums are generated directly by protocolspec.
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

// TestOpenAPIExclusiveProperties checks that x-algorand-exclusive marks exactly the property sets
// of which a valid structure sets at most one, and that the enum its kinds reference lists
// properties of the schema.
func TestOpenAPIExclusiveProperties(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	oas3 := loadSpecJSON(t, "algod.oas3.yml")
	expected := map[string]string{
		"LogicSignature":    "#/components/schemas/LogicSigDelegationType",
		"ResourceRef":       "#/components/schemas/ResourceRefType",
		"SignedTransaction": "#/components/schemas/SigType",
	}
	schemas := nestedMap(t, oas3, "components", "schemas")
	found := map[string]string{}
	for name, raw := range schemas {
		schema, ok := raw.(map[string]any)
		require.True(t, ok)
		ext, has := schema["x-algorand-exclusive"]
		if !has {
			continue
		}
		group, ok := ext.(map[string]any)
		require.True(t, ok, "%s: x-algorand-exclusive must be an object", name)
		require.NotEmpty(t, group["name"], "%s: x-algorand-exclusive needs a name", name)
		require.NotEmpty(t, group["description"], "%s: x-algorand-exclusive needs a description", name)
		kinds, ok := group["kinds"].(map[string]any)
		require.True(t, ok, "%s: x-algorand-exclusive needs kinds", name)
		ref, ok := kinds["$ref"].(string)
		require.True(t, ok, "%s: x-algorand-exclusive kinds must be a $ref", name)
		found[name] = ref
		kindSchema := nestedMap(t, schemas, strings.TrimPrefix(ref, "#/components/schemas/"))
		props := nestedMap(t, schema, "properties")
		for _, key := range enumStrings(t, kindSchema) {
			require.Contains(t, props, key, "%s: x-algorand-exclusive kind %s is not a property", name, key)
		}
	}
	require.Equal(t, expected, found, "x-algorand-exclusive must mark exactly the exclusive property sets")
}

// TestOpenAPITaggedUnions checks that x-algorand-tagged marks exactly the structures whose tag
// property decides which of their other properties are used: its tag references an enum, it has
// a variant for each of the enum's values, and each variant uses properties of the schema or one
// of its allOf parts.
func TestOpenAPITaggedUnions(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	oas3 := loadSpecJSON(t, "algod.oas3.yml")
	schemas := nestedMap(t, oas3, "components", "schemas")
	found := map[string]string{}
	for name, raw := range schemas {
		schema, ok := raw.(map[string]any)
		require.True(t, ok)
		ext, has := schema["x-algorand-tagged"]
		if !has {
			continue
		}
		union, ok := ext.(map[string]any)
		require.True(t, ok, "%s: x-algorand-tagged must be an object", name)
		tag, ok := union["tag"].(string)
		require.True(t, ok, "%s: x-algorand-tagged needs a tag", name)
		found[name] = tag
		props := nestedMap(t, schema, "properties")
		tagProp := nestedMap(t, props, tag)
		ref, ok := tagProp["$ref"].(string)
		require.True(t, ok, "%s: the tag %s must reference an enum", name, tag)
		enum := nestedMap(t, schemas, strings.TrimPrefix(ref, "#/components/schemas/"))
		enumValues, ok := enum["enum"].([]any)
		require.True(t, ok, "%s: the tag %s must reference an enum", name, tag)

		variants, ok := union["variants"].([]any)
		require.True(t, ok, "%s: x-algorand-tagged needs variants", name)
		parts := map[string]bool{}
		if allOf, ok := schema["allOf"].([]any); ok {
			for _, p := range allOf {
				if ref, ok := p.(map[string]any)["$ref"].(string); ok {
					parts[ref] = true
				}
			}
		}
		var values []any
		used := map[string]bool{tag: true}
		usedParts := map[string]bool{}
		for _, v := range variants {
			variant, ok := v.(map[string]any)
			require.True(t, ok)
			values = append(values, variant["value"])
			if part, ok := variant["schema"].(map[string]any); ok {
				ref, _ := part["$ref"].(string)
				require.True(t, parts[ref], "%s: variant %v uses %s, which is not an allOf part", name, variant["value"], ref)
				require.False(t, usedParts[ref], "%s: allOf part %s is used twice", name, ref)
				usedParts[ref] = true
				if name == "Transaction" {
					require.Equal(t, txnTypeFields[protocol.TxType(variant["value"].(string))], strings.TrimPrefix(ref, "#/components/schemas/"),
						"Transaction: the variant of type %v holds the wrong fields", variant["value"])
				}
				continue
			}
			keys, ok := variant["properties"].([]any)
			require.True(t, ok, "%s: variant %v needs properties or a schema", name, variant["value"])
			for _, k := range keys {
				require.Contains(t, props, k, "%s: variant %v uses %v, which is not a property", name, variant["value"], k)
				require.False(t, used[k.(string)], "%s: property %v is used twice", name, k)
				used[k.(string)] = true
			}
		}
		require.ElementsMatch(t, enumValues, values, "%s: x-algorand-tagged needs one variant per value of %s", name, ref)
		if _, named := union["name"]; !named {
			require.Empty(t, parts, "%s: an unnamed union cannot have allOf parts", name)
			require.Equal(t, mapKeys(props), slices.Sorted(maps.Keys(used)), "%s: an unnamed union must use all properties", name)
		} else {
			require.NotEmpty(t, union["description"], "%s: a named union needs a description", name)
		}
	}
	require.Equal(t, map[string]string{"Transaction": "type", "ValueDelta": "at"}, found, "x-algorand-tagged must mark exactly the tagged unions")
}

// txnTypeFields names, for each transaction type, the schema of the embedded struct of
// transactions.Transaction whose fields WellFormed allows for that type. A heartbeat's fields are
// the hb property instead.
var txnTypeFields = map[protocol.TxType]string{
	protocol.PaymentTx:         "PaymentTxnFields",
	protocol.KeyRegistrationTx: "KeyregTxnFields",
	protocol.AssetConfigTx:     "AssetConfigTxnFields",
	protocol.AssetTransferTx:   "AssetTransferTxnFields",
	protocol.AssetFreezeTx:     "AssetFreezeTxnFields",
	protocol.ApplicationCallTx: "ApplicationCallTxnFields",
	protocol.StateProofTx:      "StateProofTxnFields",
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

var httpMethods = []string{"get", "put", "post", "delete", "options", "head", "patch"}

// TestOpenAPISpecValidity enforces typing and structural invariants on both
// algod.oas3.yml (combined OpenAPI 3.1 spec) and generated algod.oas2.json.
func TestOpenAPISpecValidity(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	oas3Raw, oas3 := loadSpecRawAndJSON(t, "algod.oas3.yml")
	oas2 := loadSpecJSON(t, "algod.oas2.json")

	// algod.oas3.yml must be formatted as canonical JSON (2-space indent, sorted keys, trailing newline).
	var canonicalBuf bytes.Buffer
	enc := json.NewEncoder(&canonicalBuf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	require.NoError(t, enc.Encode(oas3))
	require.Equal(t, canonicalBuf.String(), string(oas3Raw), "algod.oas3.yml must be canonical JSON")

	require.Equal(t, "3.1.0", oas3["openapi"])
	require.NotContains(t, oas3, "x-original-swagger-version")
	require.Equal(t, "2.0", oas2["swagger"])

	// Verify OAS3 and generated OAS2 have matching top-level collections.
	oas3Paths := nestedMap(t, oas3, "paths")
	oas2Paths := nestedMap(t, oas2, "paths")
	require.Equal(t, mapKeys(oas3Paths), mapKeys(oas2Paths), "OAS3 and OAS2 paths differ")
	// oas3to2.py inlines references to schemas carrying x-algorand-format and drops the
	// definitions that are then unreferenced, so OAS2 definitions are a subset of OAS3 schemas.
	oas3Schemas := nestedMap(t, oas3, "components", "schemas")
	for name := range nestedMap(t, oas2, "definitions") {
		require.Contains(t, oas3Schemas, name, "OAS2 definition %s is not an OAS3 schema", name)
	}
	require.Equal(t,
		mapKeys(nestedMap(t, oas3, "components", "parameters")),
		mapKeys(nestedMap(t, oas2, "parameters")),
		"OAS3 and OAS2 parameters differ",
	)
	require.Equal(t,
		mapKeys(nestedMap(t, oas3, "components", "responses")),
		mapKeys(nestedMap(t, oas2, "responses")),
		"OAS3 and OAS2 responses differ",
	)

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

	checkResponses := func(t *testing.T, paths map[string]any) {
		t.Helper()
		for pathKey, rawItem := range paths {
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
	}

	var walkSpec func(t *testing.T, root map[string]any, v any, path string, isOAS2 bool, refs map[string]bool)
	walkSpec = func(t *testing.T, root map[string]any, v any, path string, isOAS2 bool, refs map[string]bool) {
		t.Helper()
		switch node := v.(type) {
		case map[string]any:
			if rawRef, hasRef := node["$ref"]; hasRef {
				ref, ok := rawRef.(string)
				require.True(t, ok, "$ref at %s must be a string", path)
				require.True(t, resolveJSONPointer(root, ref), "broken $ref %q at %s", ref, path)
				refs[ref] = true
				if isOAS2 {
					// oas3to2.py emits only x-nullable, for an OAS3 nullable reference, and the
					// description written next to the reference.
					for k, sibling := range node {
						if k == "x-nullable" {
							require.Equal(t, true, sibling, "OAS2 x-nullable at %s must be true", path)
							continue
						}
						if k == "description" {
							require.IsType(t, "", sibling, "OAS2 $ref description at %s must be a string", path)
							continue
						}
						require.Equal(t, "$ref", k, "OAS2 $ref at %s must not have sibling keys: %v", path, mapKeys(node))
					}
					require.NotContains(t, ref, "#/components/", "OAS2 $ref at %s still points to #/components/", path)
				}
			}
			if rawAnyOf, hasAnyOf := node["anyOf"]; hasAnyOf && !isOAS2 && !strings.HasSuffix(path, ".properties") {
				// oas3to2.py converts only a nullable reference: anyOf [{$ref}, {type: null}].
				branches, ok := rawAnyOf.([]any)
				require.True(t, ok, "anyOf at %s must be a list", path)
				require.Len(t, branches, 2, "anyOf at %s must have a $ref branch and a null branch", path)
				var refs, nulls int
				for _, rawBranch := range branches {
					branch, ok := rawBranch.(map[string]any)
					require.True(t, ok, "anyOf branch at %s must be an object", path)
					if _, ok := branch["$ref"]; ok {
						refs++
					} else {
						require.Equal(t, map[string]any{"type": "null"}, branch, "anyOf at %s may only add null to a $ref", path)
						nulls++
					}
				}
				require.Equal(t, 1, refs, "anyOf at %s must have exactly one $ref branch", path)
				require.Equal(t, 1, nulls, "anyOf at %s must have exactly one null branch", path)
			}
			if isOAS2 && !strings.HasSuffix(path, ".properties") {
				for _, forbidden := range []string{"requestBody", "content", "style", "explode", "nullable", "const", "anyOf", "oneOf"} {
					_, found := node[forbidden]
					require.False(t, found, "OAS2 contains OAS3-only key %q at %s", forbidden, path)
				}
				if inVal, hasIn := node["in"].(string); hasIn && inVal != "body" && !strings.HasPrefix(path, "oas2.securityDefinitions.") {
					_, hasSchema := node["schema"]
					require.False(t, hasSchema, "OAS2 non-body parameter at %s must not have 'schema'", path)
				}
			}
			for _, typ := range schemaTypes(node["type"]) {
				require.NotEqual(t, "number", typ, "disallowed 'number' type at %s; use 'integer' with format", path)
				// OAS2 integers follow the legacy OAS2 spec, which left format off most of them
				// (see drop_go_typed_integer_formats in oas3to2.py).
				if typ == "integer" && !isOAS2 {
					_, hasFmt := node["format"].(string)
					require.True(t, hasFmt, "integer at %s must specify format (e.g. uint64 or int64)", path)
				}
				_, hasHint := node["x-algorand-format"]
				if isOAS2 && hasHint {
					// oas3to2.py emits schemas carrying x-algorand-format as opaque values
					// that SDK generators map to hand-written types.
					_, hasProps := node["properties"]
					require.False(t, hasProps, "OAS2 schema with x-algorand-format at %s must be opaque", path)
				} else if typ == "object" && !isOAS2 {
					// Checking OAS3 covers the OAS2 objects converted from it. The only OAS2 objects
					// that declare neither are the untyped values oas3to2.py emits for ALGOD_UNTYPED_SCHEMAS.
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
				walkSpec(t, root, child, path+"."+k, isOAS2, refs)
			}
		case []any:
			for i, child := range node {
				walkSpec(t, root, child, fmt.Sprintf("%s[%d]", path, i), isOAS2, refs)
			}
		}
	}

	t.Run("OAS3", func(t *testing.T) {
		checkResponses(t, oas3Paths)
		for name, rawResp := range nestedMap(t, oas3, "components", "responses") {
			resp, ok := rawResp.(map[string]any)
			require.True(t, ok)
			_, hasDesc := resp["description"]
			require.True(t, hasDesc, "components.responses.%s missing description", name)
		}
		refs := make(map[string]bool)
		walkSpec(t, oas3, oas3, "oas3", false, refs)
		for name := range nestedMap(t, oas3, "components", "schemas") {
			require.True(t, refs["#/components/schemas/"+name], "components.schemas.%s is unreferenced", name)
		}
		for name := range nestedMap(t, oas3, "components", "parameters") {
			require.True(t, refs["#/components/parameters/"+name], "components.parameters.%s is unreferenced", name)
		}
		for name := range nestedMap(t, oas3, "components", "responses") {
			require.True(t, refs["#/components/responses/"+name], "components.responses.%s is unreferenced", name)
		}
	})

	t.Run("OAS2", func(t *testing.T) {
		checkResponses(t, oas2Paths)
		for name, rawResp := range nestedMap(t, oas2, "responses") {
			resp, ok := rawResp.(map[string]any)
			require.True(t, ok)
			_, hasDesc := resp["description"]
			require.True(t, hasDesc, "responses.%s missing description", name)
		}
		refs := make(map[string]bool)
		walkSpec(t, oas2, oas2, "oas2", true, refs)
		for name := range nestedMap(t, oas2, "definitions") {
			require.True(t, refs["#/definitions/"+name], "definitions.%s is unreferenced", name)
		}
	})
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
