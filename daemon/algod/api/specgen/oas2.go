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
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
)

func setOf(items ...string) map[string]bool {
	s := make(map[string]bool, len(items))
	for _, item := range items {
		s[item] = true
	}
	return s
}

var (
	httpMethods   = []string{"get", "put", "post", "delete", "options", "head", "patch"}
	topLevelKeys  = setOf("openapi", "info", "servers", "paths", "components", "security", "tags", "externalDocs")
	componentKeys = setOf("schemas", "parameters", "responses", "securitySchemes")
	operationKeys = setOf("tags", "summary", "description", "externalDocs", "operationId", "parameters", "requestBody", "responses", "deprecated", "security")
	refPrefixMap  = [][2]string{
		{"#/components/schemas/", "#/definitions/"},
		{"#/components/parameters/", "#/parameters/"},
		{"#/components/responses/", "#/responses/"},
	}
	// Annotation/codegen keywords safe to drop when converting to OAS 2.0.
	oas3OnlySchemaKeys = setOf("examples", "deprecated", "writeOnly")
	// Validation keywords OAS 2.0 cannot represent; fail instead of silently dropping.
	unsupportedOAS3SchemaKeys = setOf(
		"contentEncoding", "contentMediaType", "oneOf", "anyOf", "allOf", "not", "discriminator",
		"prefixItems", "contains", "minContains", "maxContains", "if", "then", "else",
		"patternProperties", "propertyNames", "dependentSchemas", "dependentRequired",
		"unevaluatedProperties", "unevaluatedItems", "$defs", "$id", "$schema", "$anchor",
		"$dynamicRef", "$dynamicAnchor", "$vocabulary", "const", "nullable",
	)
	// Non-semantic $ref siblings dropped in OAS 2.0. readOnly is excluded because OAS 2.0
	// supports it and forbids $ref siblings.
	droppableRefSiblings = setOf("description", "title", "deprecated", "example", "examples", "writeOnly")

	// Protocol schemas pulled into algod.oas2.json from the Go-reflected protocol schemas.
	// All other protocol boundary schemas stay opaque stubs from algod.rest.oas3.yml.
	oas2ProtocolSchemas = []string{"Genesis", "GenesisAccountData", "GenesisAllocation", "SigType"}
)

type paramKey struct {
	method, path, name string
}

type oas2Options struct {
	// Schemas inlined at every $ref site as their type (+ x-algorand-format, if any)
	// and removed from definitions.
	inlinedOpaqueSchemas map[string]bool
	// Schemas inlined at every $ref site as their type alone and removed from definitions.
	inlinedUntypedSchemas map[string]bool
	// Enum schemas inlined at every $ref site (without schema-level enum docs/varnames)
	// and removed from definitions.
	inlinedEnumSchemas    map[string]bool
	dropGoTypedIntFormats bool
	keptGoTypedIntParams  map[paramKey]bool
	pointerOverrides      map[string]map[string]any
	paramOverrides        map[paramKey]map[string]any
}

var algodOAS2Options = oas2Options{
	inlinedOpaqueSchemas:  setOf("Block", "BlockCertificate", "SignedTransaction"),
	inlinedUntypedSchemas: setOf("SourceMap"),
	inlinedEnumSchemas: setOf(
		"AccountApplicationsInclude", "AccountInformationExclude", "AccountStatus",
		"BoxesInclude", "JsonResponseFormat", "PeerStatusConnectionType",
		"PeerStatusNetworkType", "ProofHashType", "ResponseFormat", "SigType",
	),
	dropGoTypedIntFormats: true,
	keptGoTypedIntParams: map[paramKey]bool{
		{"get", "/v2/applications/{application-id}/boxes", "round"}: true,
		{"post", "/v2/participation/generate/{address}", "first"}:   true,
		{"post", "/v2/participation/generate/{address}", "last"}:    true,
	},
	pointerOverrides: map[string]map[string]any{
		"/definitions/LedgerStateDelta":                                               {"description": "Ledger StateDelta object"},
		"/definitions/SimulateRequestTransactionGroup/properties/txns/items":          {"type": "string", "format": "json"},
		"/responses/BlockResponse/schema/properties/block":                            {"description": "Block header data."},
		"/responses/BlockResponse/schema/properties/cert":                             {"description": "Optional certificate object. This is only included when the format is set to message pack."},
		"/responses/CompileResponse/schema/properties/sourcemap":                      {"description": "JSON of the source map"},
		"/definitions/Account/properties/status":                                      {"enum": nil},
		"/definitions/DebugSettingsProf":                                              {"tags": []any{"private"}},
		"/responses/CatchpointAbortResponse":                                          {"tags": []any{"private"}},
		"/responses/CatchpointStartResponse":                                          {"tags": []any{"private"}},
		"/definitions/EvalDelta/properties/bytes":                                     {"format": nil},
		"/definitions/EvalDeltaKeyValue/properties/key":                               {"format": nil},
		"/definitions/GenesisAccountData/properties/onl":                              {"format": nil},
		"/definitions/LightBlockHeaderProof/properties/treedepth":                     {"format": nil},
		"/definitions/PendingTransactionResponse/properties/close-rewards":            {"format": nil},
		"/definitions/TealKeyValue/properties/key":                                    {"format": nil},
		"/definitions/TealValue/properties/bytes":                                     {"format": nil},
		"/responses/CompileResponse/schema/properties/result":                         {"format": nil},
		"/responses/PendingTransactionsResponse/schema/properties/total-transactions": {"format": nil},
		"/definitions/Account/properties/address":                                     {"x-algorand-format": nil},
		"/definitions/AccountStateDelta/properties/address":                           {"x-algorand-format": nil},
		"/definitions/AssetParams/properties/clawback":                                {"x-algorand-format": nil},
		"/definitions/AssetParams/properties/creator":                                 {"x-algorand-format": nil},
		"/definitions/AssetParams/properties/freeze":                                  {"x-algorand-format": nil},
		"/definitions/AssetParams/properties/manager":                                 {"x-algorand-format": nil},
		"/definitions/AssetParams/properties/reserve":                                 {"x-algorand-format": nil},
		"/definitions/GenesisAllocation/properties/addr":                              {"x-algorand-format": nil},
		"/parameters/address":                                                         {"x-algorand-format": nil},
	},
	paramOverrides: map[paramKey]map[string]any{
		{"get", "/v2/accounts/{address}", "format"}:                               {"$ref": "#/parameters/format", "description": nil, "enum": nil, "in": nil, "name": nil, "type": nil},
		{"get", "/v2/accounts/{address}/applications/{application-id}", "format"}: {"$ref": "#/parameters/format", "description": nil, "enum": nil, "in": nil, "name": nil, "type": nil},
		{"get", "/v2/accounts/{address}/assets/{asset-id}", "format"}:             {"$ref": "#/parameters/format", "description": nil, "enum": nil, "in": nil, "name": nil, "type": nil},
		{"get", "/v2/blocks/{round}/transactions/{txid}/proof", "format"}:         {"$ref": "#/parameters/format", "description": nil, "enum": nil, "in": nil, "name": nil, "type": nil},
		{"get", "/v2/blocks/{round}/transactions/{txid}/proof", "txid"}:           {"x-algorand-format": nil},
		{"get", "/v2/deltas/txn/group/{id}", "id"}:                                {"x-algorand-format": nil},
		{"get", "/v2/transactions/pending/{txid}", "txid"}:                        {"x-algorand-format": nil},
	},
}

// ConvertAlgodRESTToOAS2 converts algod.rest.oas3.yml (augmented only with the protocol schemas
// that OAS 2.0 exposes: Genesis* and SigType) directly to algod.oas2.json, avoiding the need to
// merge and then strip the remaining 79 protocol schemas.
func ConvertAlgodRESTToOAS2(restDoc, protoDoc map[string]any) (map[string]any, error) {
	doc := cloneMap(restDoc)
	restSchemas, _ := doc["components"].(map[string]any)["schemas"].(map[string]any)
	protoSchemas, _ := protoDoc["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range oas2ProtocolSchemas {
		s, ok := protoSchemas[name]
		if !ok {
			return nil, fmt.Errorf("protocol spec missing required OAS 2.0 schema %q", name)
		}
		restSchemas[name] = cloneAny(s)
	}
	return convertOAS3ToOAS2(doc, algodOAS2Options)
}

func convertOAS3ToOAS2(src map[string]any, opts oas2Options) (map[string]any, error) {
	if bad := unsupportedKeys(src, topLevelKeys, true); len(bad) > 0 {
		return nil, fmt.Errorf("OAS 3.1 top-level keys %v cannot be represented in OAS 2.0", bad)
	}
	origComponents, _ := src["components"].(map[string]any)
	if bad := unsupportedKeys(origComponents, componentKeys, false); len(bad) > 0 {
		return nil, fmt.Errorf("OAS 3.1 components keys %v cannot be represented in OAS 2.0", bad)
	}

	origSchemas, _ := origComponents["schemas"].(map[string]any)
	inlined, err := buildInlinedSchemas(origSchemas, opts)
	if err != nil {
		return nil, err
	}

	// Single cloning walk that inlines opaque, untyped, and enum schema references.
	rewritten, err := inlineSchemaRefs(src, inlined)
	if err != nil {
		return nil, err
	}
	oas3 := rewritten.(map[string]any)
	components, _ := oas3["components"].(map[string]any)
	componentSchemas, _ := components["schemas"].(map[string]any)
	componentResponses, _ := components["responses"].(map[string]any)

	rawServers, _ := oas3["servers"].([]any)
	host, basePath, schemes, err := convertServers(rawServers)
	if err != nil {
		return nil, err
	}
	info, _ := oas3["info"].(map[string]any)
	if info == nil {
		info = map[string]any{}
	}
	oas2 := map[string]any{
		"swagger":  "2.0",
		"info":     info,
		"host":     host,
		"basePath": basePath,
		"schemes":  schemes,
		"consumes": []any{"application/json"},
		"produces": []any{"application/json"},
	}
	for k, v := range oas3 {
		if strings.HasPrefix(k, "x-") || k == "externalDocs" || k == "security" || k == "tags" {
			oas2[k] = v
		}
	}

	paths := map[string]any{}
	if rawPaths, ok := oas3["paths"].(map[string]any); ok {
		for pathKey, rawItem := range rawPaths {
			item, ok := rawItem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("path item %q is not an object", pathKey)
			}
			outItem := map[string]any{}
			for k := range item {
				if !slices.Contains(httpMethods, k) && k != "parameters" && k != "summary" && k != "description" {
					return nil, fmt.Errorf("path item %q key %q cannot be represented in OAS 2.0", pathKey, k)
				}
			}
			if rawParams, ok := item["parameters"].([]any); ok {
				if outItem["parameters"], err = convertParamList(rawParams, componentSchemas); err != nil {
					return nil, err
				}
			}
			for _, method := range httpMethods {
				if rawOp, ok := item[method]; ok {
					op, ok := rawOp.(map[string]any)
					if !ok {
						return nil, fmt.Errorf("%s %s is not an object", method, pathKey)
					}
					if outItem[method], err = convertOperation(op, componentResponses, componentSchemas); err != nil {
						return nil, fmt.Errorf("%s %s: %w", method, pathKey, err)
					}
				}
			}
			paths[pathKey] = outItem
		}
	}
	oas2["paths"] = paths

	if componentSchemas != nil {
		defs := make(map[string]any, len(componentSchemas))
		for name, rawSchema := range componentSchemas {
			if _, wasInlined := inlined[name]; wasInlined {
				continue
			}
			if defs[name], err = convertSchema(rawSchema); err != nil {
				return nil, fmt.Errorf("schema %s: %w", name, err)
			}
		}
		oas2["definitions"] = defs
	}
	if compParams, ok := components["parameters"].(map[string]any); ok {
		outParams := make(map[string]any, len(compParams))
		for name, rawParam := range compParams {
			p, ok := rawParam.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("parameter %s is not an object", name)
			}
			if outParams[name], err = convertParameter(p, componentSchemas); err != nil {
				return nil, fmt.Errorf("parameter %s: %w", name, err)
			}
		}
		oas2["parameters"] = outParams
	}
	if len(componentResponses) > 0 {
		outResps := make(map[string]any, len(componentResponses))
		for name, rawResp := range componentResponses {
			r, ok := rawResp.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("response %s is not an object", name)
			}
			if outResps[name], err = convertResponse(r, componentSchemas); err != nil {
				return nil, fmt.Errorf("response %s: %w", name, err)
			}
		}
		oas2["responses"] = outResps
	}
	if rawSec, ok := components["securitySchemes"].(map[string]any); ok {
		if oas2["securityDefinitions"], err = convertSecuritySchemes(rawSec); err != nil {
			return nil, err
		}
	}

	if opts.dropGoTypedIntFormats {
		kept := map[uintptr]bool{}
		for pk := range opts.keptGoTypedIntParams {
			p, err := findOperationParam(oas2, pk)
			if err != nil {
				return nil, err
			}
			kept[reflect.ValueOf(p).Pointer()] = true
		}
		dropGoTypedIntegerFormats(oas2, kept)
	}
	if err := applyOverrides(oas2, opts.pointerOverrides, opts.paramOverrides); err != nil {
		return nil, err
	}
	return oas2, nil
}

// buildInlinedSchemas constructs the replacement schema for every component schema that
// algod.oas2.json inlines at its reference sites instead of emitting as a named definition.
func buildInlinedSchemas(schemas map[string]any, opts oas2Options) (map[string]map[string]any, error) {
	out := map[string]map[string]any{}
	for name := range opts.inlinedOpaqueSchemas {
		s, _ := schemas[name].(map[string]any)
		if s == nil || s["x-algorand-format"] == nil || s["type"] == nil {
			return nil, fmt.Errorf("inlined opaque schema %q must have type and x-algorand-format", name)
		}
		out[name] = map[string]any{"type": s["type"], "x-algorand-format": s["x-algorand-format"]}
	}
	for name := range opts.inlinedUntypedSchemas {
		s, _ := schemas[name].(map[string]any)
		if s == nil || s["type"] == nil || s["x-algorand-format"] != nil {
			return nil, fmt.Errorf("inlined untyped schema %q must have type and no x-algorand-format", name)
		}
		out[name] = map[string]any{"type": s["type"]}
	}
	for name := range opts.inlinedEnumSchemas {
		s, _ := schemas[name].(map[string]any)
		if s == nil || s["enum"] == nil || s["x-algorand-format"] != nil {
			return nil, fmt.Errorf("inlined enum schema %q must be an enum without x-algorand-format", name)
		}
		stripped := map[string]any{}
		for k, v := range s {
			if k != "description" && k != "x-enum-descriptions" && k != "x-enum-varnames" {
				stripped[k] = cloneAny(v)
			}
		}
		out[name] = stripped
	}
	return out, nil
}

func inlineSchemaRefs(node any, inlined map[string]map[string]any) (any, error) {
	switch v := node.(type) {
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			c, err := inlineSchemaRefs(elem, inlined)
			if err != nil {
				return nil, err
			}
			out[i] = c
		}
		return out, nil
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if name, ok := strings.CutPrefix(ref, schemaRefPrefix); ok {
				if target, found := inlined[name]; found {
					if err := checkRefSiblings(v); err != nil {
						return nil, err
					}
					out := cloneMap(target)
					// Preserve $ref siblings (description, x-* hints) on the inlined schema.
					for k, val := range v {
						if k == "description" || (strings.HasPrefix(k, "x-") && target["enum"] != nil) {
							out[k] = cloneAny(val)
						}
					}
					return out, nil
				}
			}
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			c, err := inlineSchemaRefs(val, inlined)
			if err != nil {
				return nil, err
			}
			out[k] = c
		}
		return out, nil
	default:
		return node, nil
	}
}

func unsupportedKeys(m map[string]any, allowed map[string]bool, allowExtensions bool) []string {
	var bad []string
	for k := range m {
		if !allowed[k] && !(allowExtensions && strings.HasPrefix(k, "x-")) {
			bad = append(bad, k)
		}
	}
	sort.Strings(bad)
	return bad
}

func checkRefSiblings(obj map[string]any) error {
	for k := range obj {
		if k != "$ref" && !droppableRefSiblings[k] && !strings.HasPrefix(k, "x-") {
			return fmt.Errorf("OAS 3.1 $ref sibling %q cannot be represented in OAS 2.0", k)
		}
	}
	return nil
}

func rewriteRef(ref string) (string, error) {
	for _, pair := range refPrefixMap {
		if strings.HasPrefix(ref, pair[0]) {
			return pair[1] + strings.TrimPrefix(ref, pair[0]), nil
		}
	}
	if strings.HasPrefix(ref, "#/components/") {
		return "", fmt.Errorf("OAS 3.1 $ref %q has no OAS 2.0 equivalent", ref)
	}
	return ref, nil
}

func refWithDescription(ref string, siblings map[string]any) (map[string]any, error) {
	rewritten, err := rewriteRef(ref)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"$ref": rewritten}
	if desc, ok := siblings["description"]; ok {
		out["description"] = desc
	}
	return out, nil
}

func convertSchema(raw any) (any, error) {
	schema, ok := raw.(map[string]any)
	if !ok {
		return raw, nil
	}
	if rawRef, hasRef := schema["$ref"]; hasRef {
		if err := checkRefSiblings(schema); err != nil {
			return nil, err
		}
		ref, _ := rawRef.(string)
		return refWithDescription(ref, schema)
	}

	out := make(map[string]any, len(schema))
	for k, v := range schema {
		if unsupportedOAS3SchemaKeys[k] {
			return nil, fmt.Errorf("OAS 3.1 schema keyword %q cannot be represented in OAS 2.0", k)
		}
		if oas3OnlySchemaKeys[k] {
			continue
		}
		switch k {
		case "type":
			if _, isList := v.([]any); isList {
				return nil, fmt.Errorf("OAS 3.1 type list %v cannot be represented in OAS 2.0", v)
			}
			out[k] = v
		case "exclusiveMinimum", "exclusiveMaximum":
			if _, isBool := v.(bool); !isBool {
				return nil, fmt.Errorf("OAS 3.1 numeric %q cannot be represented in OAS 2.0", k)
			}
			out[k] = v
		case "properties":
			props, ok := v.(map[string]any)
			if !ok {
				out[k] = v
				continue
			}
			convProps := make(map[string]any, len(props))
			for pk, pv := range props {
				cv, err := convertSchema(pv)
				if err != nil {
					return nil, err
				}
				convProps[pk] = cv
			}
			out[k] = convProps
		case "additionalProperties":
			if _, isMap := v.(map[string]any); isMap {
				cv, err := convertSchema(v)
				if err != nil {
					return nil, err
				}
				out[k] = cv
			} else {
				out[k] = v
			}
		case "items":
			cv, err := convertSchema(v)
			if err != nil {
				return nil, err
			}
			out[k] = cv
		default:
			out[k] = v
		}
	}
	return out, nil
}

func containsRef(node any) string {
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			return ref
		}
		for _, child := range v {
			if ref := containsRef(child); ref != "" {
				return ref
			}
		}
	case []any:
		for _, child := range v {
			if ref := containsRef(child); ref != "" {
				return ref
			}
		}
	}
	return ""
}

func convertParamList(params []any, componentSchemas map[string]any) ([]any, error) {
	out := make([]any, len(params))
	for i, raw := range params {
		p, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("parameter[%d] is not an object", i)
		}
		var err error
		if out[i], err = convertParameter(p, componentSchemas); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func convertParameter(param, componentSchemas map[string]any) (map[string]any, error) {
	if rawRef, hasRef := param["$ref"]; hasRef {
		if err := checkRefSiblings(param); err != nil {
			return nil, err
		}
		ref, _ := rawRef.(string)
		rewritten, err := rewriteRef(ref)
		if err != nil {
			return nil, err
		}
		return map[string]any{"$ref": rewritten}, nil
	}
	if param["in"] == "cookie" {
		return nil, fmt.Errorf("parameter %v is a cookie parameter, which OAS 2.0 cannot represent", param["name"])
	}
	if _, hasContent := param["content"]; hasContent {
		return nil, fmt.Errorf("parameter %v uses 'content', which OAS 2.0 cannot represent", param["name"])
	}

	out := map[string]any{}
	for k, v := range param {
		if k != "schema" && k != "style" && k != "explode" && k != "allowReserved" && k != "example" && k != "examples" {
			out[k] = v
		}
	}
	if schema, ok := param["schema"].(map[string]any); ok {
		var conv any
		var err error
		if rawRef, hasRef := schema["$ref"]; hasRef {
			if err := checkRefSiblings(schema); err != nil {
				return nil, err
			}
			ref, _ := rawRef.(string)
			targetName, isSchemaRef := strings.CutPrefix(ref, schemaRefPrefix)
			target, exists := componentSchemas[targetName]
			if !isSchemaRef || !exists {
				return nil, fmt.Errorf("non-body parameter %v uses unresolvable schema $ref %q", param["name"], ref)
			}
			conv, err = convertSchema(target)
		} else {
			conv, err = convertSchema(schema)
		}
		if err != nil {
			return nil, err
		}
		if ref := containsRef(conv); ref != "" {
			return nil, fmt.Errorf("non-body parameter %v resolves to schema $ref %q, which OAS 2.0 cannot represent", param["name"], ref)
		}
		if convMap, ok := conv.(map[string]any); ok {
			for sk, sv := range convMap {
				if _, exists := out[sk]; !exists {
					out[sk] = sv
				}
			}
		}
	}
	if out["type"] == "array" {
		style, _ := param["style"].(string)
		explode, hasExplode := param["explode"].(bool)
		switch {
		case style == "form" && hasExplode && !explode:
			out["collectionFormat"] = "csv"
		case out["in"] == "query" && (style == "" || style == "form") && (!hasExplode || explode):
			out["collectionFormat"] = "multi"
		}
	}
	return out, nil
}

func pickContentSchema(content map[string]any) (any, bool, error) {
	var first any
	hasFirst := false
	for _, ct := range slices.Sorted(maps.Keys(content)) {
		mediaObj, _ := content[ct].(map[string]any)
		rawSchema, hasSchema := mediaObj["schema"]
		if !hasSchema {
			continue
		}
		conv, err := convertSchema(rawSchema)
		if err != nil {
			return nil, false, err
		}
		if !hasFirst {
			first, hasFirst = conv, true
		} else if !reflect.DeepEqual(conv, first) {
			return nil, false, fmt.Errorf("OAS 3.1 media types with different schemas cannot be represented in OAS 2.0")
		}
	}
	return first, hasFirst, nil
}

func convertResponse(resp, componentSchemas map[string]any) (map[string]any, error) {
	if rawRef, hasRef := resp["$ref"]; hasRef {
		if err := checkRefSiblings(resp); err != nil {
			return nil, err
		}
		ref, _ := rawRef.(string)
		return refWithDescription(ref, resp)
	}
	out := map[string]any{}
	for k, v := range resp {
		switch k {
		case "links":
			return nil, fmt.Errorf("OAS 3.1 response 'links' cannot be represented in OAS 2.0")
		case "content":
			content, _ := v.(map[string]any)
			schema, hasSchema, err := pickContentSchema(content)
			if err != nil {
				return nil, err
			}
			if hasSchema {
				out["schema"] = schema
			}
		case "headers":
			headers, ok := v.(map[string]any)
			if !ok {
				out[k] = v
				continue
			}
			outHeaders := make(map[string]any, len(headers))
			for hk, hv := range headers {
				hm, ok := hv.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("response header %q is not an object", hk)
				}
				ch, err := convertParameter(hm, componentSchemas)
				if err != nil {
					return nil, err
				}
				outHeaders[hk] = ch
			}
			out["headers"] = outHeaders
		default:
			out[k] = v
		}
	}
	if _, ok := out["description"]; !ok {
		out["description"] = ""
	}
	return out, nil
}

func responseMediaTypes(resp, componentResponses map[string]any) []string {
	if ref, ok := resp["$ref"].(string); ok {
		if name, ok := strings.CutPrefix(ref, "#/components/responses/"); ok {
			if target, ok := componentResponses[name].(map[string]any); ok {
				content, _ := target["content"].(map[string]any)
				return slices.Sorted(maps.Keys(content))
			}
		}
		return nil
	}
	content, _ := resp["content"].(map[string]any)
	return slices.Sorted(maps.Keys(content))
}

func convertOperation(op, componentResponses, componentSchemas map[string]any) (map[string]any, error) {
	if bad := unsupportedKeys(op, operationKeys, true); len(bad) > 0 {
		return nil, fmt.Errorf("operation keys %v cannot be represented in OAS 2.0", bad)
	}
	var params []any
	if rawParams, ok := op["parameters"].([]any); ok {
		var err error
		if params, err = convertParamList(rawParams, componentSchemas); err != nil {
			return nil, err
		}
	}
	var consumes []any
	if rawRB, ok := op["requestBody"]; ok {
		rb, ok := rawRB.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("requestBody is not an object")
		}
		if ref, hasRef := rb["$ref"]; hasRef {
			return nil, fmt.Errorf("requestBody $ref %v is not supported", ref)
		}
		content, _ := rb["content"].(map[string]any)
		for _, ct := range slices.Sorted(maps.Keys(content)) {
			consumes = append(consumes, ct)
		}
		bodySchema, hasSchema, err := pickContentSchema(content)
		if err != nil {
			return nil, err
		}
		bodyName, _ := op["x-codegen-request-body-name"].(string)
		if bodyName == "" {
			bodyName, _ = rb["x-body-name"].(string)
		}
		if bodyName == "" {
			bodyName = "body"
		}
		bodyParam := map[string]any{"in": "body", "name": bodyName}
		if desc, ok := rb["description"]; ok {
			bodyParam["description"] = desc
		}
		if req, ok := rb["required"]; ok {
			bodyParam["required"] = req
		}
		if hasSchema {
			bodyParam["schema"] = bodySchema
		}
		params = append(params, bodyParam)
	}

	var produces []any
	producesSeen := map[string]bool{}
	responses := map[string]any{}
	if rawResponses, ok := op["responses"].(map[string]any); ok {
		for _, code := range slices.Sorted(maps.Keys(rawResponses)) {
			resp, ok := rawResponses[code].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("response %s is not an object", code)
			}
			for _, ct := range responseMediaTypes(resp, componentResponses) {
				if !producesSeen[ct] {
					producesSeen[ct] = true
					produces = append(produces, ct)
				}
			}
			var err error
			if responses[code], err = convertResponse(resp, componentSchemas); err != nil {
				return nil, fmt.Errorf("response %s: %w", code, err)
			}
		}
	}

	out := map[string]any{}
	for k, v := range op {
		if k != "parameters" && k != "requestBody" && k != "responses" {
			out[k] = v
		}
	}
	if len(consumes) > 0 {
		out["consumes"] = consumes
	}
	if len(produces) > 0 {
		out["produces"] = produces
	}
	if len(params) > 0 {
		out["parameters"] = params
	}
	out["responses"] = responses
	return out, nil
}

func convertServers(servers []any) (host, basePath string, schemes []any, err error) {
	seen, hosts, paths := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, raw := range servers {
		srv, _ := raw.(map[string]any)
		rawURL, _ := srv["url"].(string)
		u, err := url.Parse(rawURL)
		if err != nil {
			return "", "", nil, fmt.Errorf("invalid server URL %q: %w", rawURL, err)
		}
		if u.Scheme != "" && !seen[u.Scheme] {
			seen[u.Scheme] = true
			schemes = append(schemes, u.Scheme)
		}
		if u.Host != "" {
			hosts[u.Host] = true
		}
		if u.Path != "" {
			paths[u.Path] = true
		}
	}
	if len(hosts) > 1 || len(paths) > 1 {
		return "", "", nil, fmt.Errorf("OAS 3.1 servers differ in host or path, which OAS 2.0 cannot represent")
	}
	if len(schemes) == 0 {
		schemes = []any{"http", "https"}
	}
	host, basePath = "localhost", "/"
	for h := range hosts {
		host = h
	}
	for p := range paths {
		basePath = p
	}
	return host, basePath, schemes, nil
}

func convertSecuritySchemes(schemes map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(schemes))
	for name, raw := range schemes {
		s, ok := raw.(map[string]any)
		if !ok || s["type"] != "apiKey" || (s["in"] != "query" && s["in"] != "header") {
			return nil, fmt.Errorf("security scheme %q is not a supported apiKey scheme", name)
		}
		out[name] = cloneMap(s)
	}
	return out, nil
}

func dropGoTypedIntegerFormats(node any, kept map[uintptr]bool) {
	switch v := node.(type) {
	case map[string]any:
		if v["type"] == "integer" && v["x-go-type"] != nil && !kept[reflect.ValueOf(v).Pointer()] {
			delete(v, "format")
		}
		for _, child := range v {
			dropGoTypedIntegerFormats(child, kept)
		}
	case []any:
		for _, child := range v {
			dropGoTypedIntegerFormats(child, kept)
		}
	}
}

func resolveJSONPointer(doc any, pointer string) any {
	node := doc
	for _, token := range strings.Split(pointer, "/")[1:] {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		m, ok := node.(map[string]any)
		if !ok {
			return nil
		}
		next, exists := m[token]
		if !exists {
			return nil
		}
		node = next
	}
	return node
}

func findOperationParam(oas2 map[string]any, pk paramKey) (map[string]any, error) {
	paths, _ := oas2["paths"].(map[string]any)
	item, _ := paths[pk.path].(map[string]any)
	op, _ := item[pk.method].(map[string]any)
	params, _ := op["parameters"].([]any)
	for _, raw := range params {
		if p, ok := raw.(map[string]any); ok && p["name"] == pk.name {
			return p, nil
		}
	}
	return nil, fmt.Errorf("override target parameter %s %s %q not found", pk.method, pk.path, pk.name)
}

func mergeOverride(label string, target, keys map[string]any) error {
	changed := false
	for k, v := range keys {
		cur, exists := target[k]
		if v == nil {
			if !exists {
				return fmt.Errorf("override of %s removes missing key %q", label, k)
			}
			changed = true
		} else if !exists || !reflect.DeepEqual(cur, v) {
			changed = true
		}
	}
	if !changed {
		return fmt.Errorf("override of %s does not change it", label)
	}
	for k, v := range keys {
		if v == nil {
			delete(target, k)
		} else {
			target[k] = cloneAny(v)
		}
	}
	return nil
}

func applyOverrides(doc map[string]any, ptrOverrides map[string]map[string]any, paramOverrides map[paramKey]map[string]any) error {
	for pointer, keys := range ptrOverrides {
		target, ok := resolveJSONPointer(doc, pointer).(map[string]any)
		if !ok {
			return fmt.Errorf("override target %q is not an object", pointer)
		}
		if err := mergeOverride(pointer, target, keys); err != nil {
			return err
		}
	}
	for pk, keys := range paramOverrides {
		target, err := findOperationParam(doc, pk)
		if err != nil {
			return err
		}
		if err := mergeOverride(fmt.Sprintf("%s %s param %q", pk.method, pk.path, pk.name), target, keys); err != nil {
			return err
		}
	}
	return nil
}

func cloneAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneMap(x)
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = cloneAny(elem)
		}
		return out
	default:
		return v
	}
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneAny(v)
	}
	return out
}
