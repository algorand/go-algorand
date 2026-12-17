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

// Command protocolspec adds or updates the OpenAPI schemas for the Go protocol types that the
// algod API exposes. It walks the types with reflection, preserving descriptions, hints, enums,
// and other hand-written schema metadata in algod.oas3.yml.
//
// Run it from daemon/algod/api with:
//
//	go run ./protocolspec -spec algod.oas3.yml
package main

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/crypto/stateproof"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/stateproofmsg"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger/ledgercore"
)

const schemaRefPrefix = "#/components/schemas/"

var (
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	microAlgosType    = reflect.TypeFor[basics.MicroAlgos]()
)

type rootType struct {
	typ    reflect.Type
	tagKey string
}

// roots are the Go types the algod REST API exposes. Walking their fields finds every protocol
// struct they reference, including embedded structs.
var roots = []rootType{
	{reflect.TypeFor[transactions.SignedTxn](), "codec"},
	{reflect.TypeFor[bookkeeping.Genesis](), "codec"},
	{reflect.TypeFor[bookkeeping.Block](), "codec"},
	{reflect.TypeFor[bookkeeping.BlockHeader](), "codec"},
	{reflect.TypeFor[agreement.Certificate](), "codec"},
	{reflect.TypeFor[ledgercore.StateDelta](), "codec"},
	{reflect.TypeFor[logic.SourceMap](), "json"},
	{reflect.TypeFor[config.Local](), "json"},
}

// schemaNames maps Go types whose schema is not named after the type to their schema name.
// Most of these names predate the OpenAPI 3 spec and are kept for SDK compatibility.
var schemaNames = func() map[string]string {
	m := map[string]string{
		"agreement.Certificate":                   "BlockCertificate",
		"agreement.equivocationVoteAuthenticator": "EquivocationVoteAuthenticator",
		"agreement.proposalValue":                 "ProposalValue",
		"agreement.voteAuthenticator":             "VoteAuthenticator",
		"config.Local":                            "NodeConfig",
		"crypto/stateproof.Reveal":                "StateProofReveal",
		"crypto/stateproof.StateProof":            "RawStateProof",
		"crypto/stateproof.sigslotCommit":         "SigSlotCommit",
		"data/basics.AppLocalState":               "RawAppLocalState",
		"data/basics.AppParams":                   "RawAppParams",
		"data/basics.AssetHolding":                "RawAssetHolding",
		"data/basics.AssetParams":                 "RawAssetParams",
		"data/basics.Participant":                 "StateProofParticipant",
		"data/basics.StateSchema":                 "RawStateSchema",
		"data/basics.TealValue":                   "RawTealValue",
		"data/stateproofmsg.Message":              "RawStateProofMessage",
		"data/transactions.EvalDelta":             "TxnEvalDelta",
		"data/transactions.Header":                "TransactionHeader",
		"data/transactions.LogicSig":              "LogicSignature",
		"data/transactions.MultisigSig":           "MultisigSignature",
		"data/transactions.SaltedKeySig":          "SaltedKeySignature",
		"data/transactions.SignedTxn":             "SignedTransaction",
		"data/transactions.SignedTxnInBlock":      "SignedTransactionInBlock",
		"data/transactions.SignedTxnWithAD":       "SignedTransactionWithApplyData",
		"crypto/merklearray.SingleLeafProof":      "MerkleArrayProof",
		"crypto/merklearray.Proof":                "MerkleArrayProof",
		"crypto/merklesignature.Signature":        "MerkleSignature",
		"crypto/merklesignature.Verifier":         "MerkleSignatureVerifier",
		"ledger/ledgercore.StateDelta":            "LedgerStateDelta",
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		pkg, name, ok := strings.Cut(k, ".")
		if !ok {
			panic("bad type key " + k)
		}
		out[pkgPath(pkg)+"."+name] = v
	}
	// Types whose schema name is their Go type name.
	for _, t := range []reflect.Type{
		reflect.TypeFor[crypto.Falcon1024Verifier](),
		reflect.TypeFor[crypto.HashFactory](),
		reflect.TypeFor[crypto.HeartbeatProof](),
		reflect.TypeFor[crypto.OneTimeSignature](),
		reflect.TypeFor[basics.StateSchemas](),
		reflect.TypeFor[basics.ValueDelta](),
		reflect.TypeFor[basics.VotingData](),
		reflect.TypeFor[bookkeeping.Block](),
		reflect.TypeFor[bookkeeping.BlockHeader](),
		reflect.TypeFor[bookkeeping.Genesis](),
		reflect.TypeFor[bookkeeping.GenesisAccountData](),
		reflect.TypeFor[bookkeeping.GenesisAllocation](),
		reflect.TypeFor[bookkeeping.ParticipationUpdates](),
		reflect.TypeFor[bookkeeping.RewardsState](),
		reflect.TypeFor[bookkeeping.StateProofTrackingData](),
		reflect.TypeFor[bookkeeping.TxnCommitments](),
		reflect.TypeFor[bookkeeping.UpgradeState](),
		reflect.TypeFor[bookkeeping.UpgradeVote](),
		reflect.TypeFor[committee.UnauthenticatedCredential](),
		reflect.TypeFor[transactions.ApplicationCallTxnFields](),
		reflect.TypeFor[transactions.ApplyData](),
		reflect.TypeFor[transactions.AssetConfigTxnFields](),
		reflect.TypeFor[transactions.AssetFreezeTxnFields](),
		reflect.TypeFor[transactions.AssetTransferTxnFields](),
		reflect.TypeFor[transactions.BoxRef](),
		reflect.TypeFor[transactions.HeartbeatTxnFields](),
		reflect.TypeFor[transactions.HoldingRef](),
		reflect.TypeFor[transactions.KeyregTxnFields](),
		reflect.TypeFor[transactions.LocalsRef](),
		reflect.TypeFor[transactions.MultisigSubsig](),
		reflect.TypeFor[transactions.PaymentTxnFields](),
		reflect.TypeFor[transactions.ResourceRef](),
		reflect.TypeFor[transactions.StateProofTxnFields](),
		reflect.TypeFor[transactions.Transaction](),
		reflect.TypeFor[logic.SourceMap](),
		reflect.TypeFor[ledgercore.AccountBaseData](),
		reflect.TypeFor[ledgercore.AccountData](),
		reflect.TypeFor[ledgercore.AccountDeltas](),
		reflect.TypeFor[ledgercore.AccountTotals](),
		reflect.TypeFor[ledgercore.AlgoCount](),
		reflect.TypeFor[ledgercore.AppLocalStateDelta](),
		reflect.TypeFor[ledgercore.AppParamsDelta](),
		reflect.TypeFor[ledgercore.AppResourceRecord](),
		reflect.TypeFor[ledgercore.AssetHoldingDelta](),
		reflect.TypeFor[ledgercore.AssetParamsDelta](),
		reflect.TypeFor[ledgercore.AssetResourceRecord](),
		reflect.TypeFor[ledgercore.BalanceRecord](),
		reflect.TypeFor[ledgercore.IncludedTransactions](),
		reflect.TypeFor[ledgercore.KvValueDelta](),
		reflect.TypeFor[ledgercore.ModifiedCreatable](),
	} {
		out[typeKey(t)] = t.Name()
	}
	return out
}()

// aliases maps Go types that encode identically to another schema's type onto that type.
var aliases = map[reflect.Type]reflect.Type{
	reflect.TypeFor[merklearray.SingleLeafProof](): reflect.TypeFor[merklearray.Proof](),
}

func pkgPath(pkg string) string {
	switch pkg {
	case "agreement":
		return reflect.TypeFor[agreement.Certificate]().PkgPath()
	case "config":
		return reflect.TypeFor[config.Local]().PkgPath()
	case "crypto":
		return reflect.TypeFor[crypto.HashFactory]().PkgPath()
	case "crypto/stateproof":
		return reflect.TypeFor[stateproof.StateProof]().PkgPath()
	case "crypto/merklearray":
		return reflect.TypeFor[merklearray.Proof]().PkgPath()
	case "crypto/merklesignature":
		return reflect.TypeFor[merklesignature.Signature]().PkgPath()
	case "data/basics":
		return reflect.TypeFor[basics.Address]().PkgPath()
	case "data/bookkeeping":
		return reflect.TypeFor[bookkeeping.Block]().PkgPath()
	case "data/committee":
		return reflect.TypeFor[committee.Seed]().PkgPath()
	case "data/stateproofmsg":
		return reflect.TypeFor[stateproofmsg.Message]().PkgPath()
	case "data/transactions":
		return reflect.TypeFor[transactions.Transaction]().PkgPath()
	case "data/transactions/logic":
		return reflect.TypeFor[logic.SourceMap]().PkgPath()
	case "ledger/ledgercore":
		return reflect.TypeFor[ledgercore.StateDelta]().PkgPath()
	}
	return pkg
}

func typeKey(t reflect.Type) string {
	return t.PkgPath() + "." + t.Name()
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func isNilable(t reflect.Type) bool {
	return t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map || t.Kind() == reflect.Interface
}

func isByteSliceOrArray(t reflect.Type) bool {
	return (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) && t.Elem().Kind() == reflect.Uint8
}

func isWireTextMarshaler(t reflect.Type) bool {
	return t.Implements(textMarshalerType) || reflect.PointerTo(t).Implements(textMarshalerType)
}

func schemaName(t reflect.Type) string {
	t = deref(t)
	if alias, ok := aliases[t]; ok {
		t = alias
	}
	if name, ok := schemaNames[typeKey(t)]; ok {
		return name
	}
	return t.Name()
}

type generator struct {
	schemas    map[string]any
	oldSchemas map[string]any
	done       map[reflect.Type]bool
	tagKeys    map[reflect.Type]string
}

// Generate rewrites the protocol component schemas in specPath and returns the canonical JSON.
func Generate(specPath string) ([]byte, error) {
	data, err := os.ReadFile(specPath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var oldDoc map[string]any
	if err := json.Unmarshal(data, &oldDoc); err != nil {
		return nil, err
	}
	components, ok := doc["components"].(map[string]any)
	if !ok {
		return nil, errors.New("spec has no components object")
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		return nil, errors.New("spec has no components.schemas object")
	}
	oldComponents := oldDoc["components"].(map[string]any)
	oldSchemas := oldComponents["schemas"].(map[string]any)
	g := &generator{
		schemas:    schemas,
		oldSchemas: oldSchemas,
		done:       make(map[reflect.Type]bool),
		tagKeys:    make(map[reflect.Type]string),
	}
	for _, r := range roots {
		t := deref(r.typ)
		if alias, ok := aliases[t]; ok {
			t = alias
		}
		if err := g.ensureType(t, r.tagKey, nil, nil); err != nil {
			return nil, err
		}
	}
	var out strings.Builder
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}

func (g *generator) resolveOldSchema(schema map[string]any) map[string]any {
	seen := map[string]bool{}
	for schema != nil {
		if ref, ok := schema["$ref"].(string); ok {
			name := strings.TrimPrefix(ref, schemaRefPrefix)
			if seen[name] {
				return nil
			}
			seen[name] = true
			next, _ := g.oldSchemas[name].(map[string]any)
			schema = next
			continue
		}
		break
	}
	return schema
}

func (g *generator) oldFlattenedProps(schema map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	if schema == nil {
		return out
	}
	if ref, ok := schema["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, schemaRefPrefix)
		target, _ := g.oldSchemas[name].(map[string]any)
		return g.oldFlattenedProps(target)
	}
	if parts, ok := schema["allOf"].([]any); ok {
		for _, raw := range parts {
			if part, ok := raw.(map[string]any); ok {
				for k, v := range g.oldFlattenedProps(part) {
					out[k] = v
				}
			}
		}
	}
	if props, ok := schema["properties"].(map[string]any); ok {
		for k, raw := range props {
			if m, ok := raw.(map[string]any); ok {
				out[k] = m
			}
		}
	}
	return out
}

func schemaAllowsNull(schema map[string]any) bool {
	if schema == nil {
		return false
	}
	switch v := schema["type"].(type) {
	case string:
		return v == "null"
	case []any:
		for _, item := range v {
			if item == "null" {
				return true
			}
		}
	case []string:
		for _, item := range v {
			if item == "null" {
				return true
			}
		}
	}
	if branches, ok := schema["anyOf"].([]any); ok {
		for _, raw := range branches {
			if branch, ok := raw.(map[string]any); ok && schemaAllowsNull(branch) {
				return true
			}
		}
	}
	return false
}

func isMetadataKey(k string) bool {
	switch k {
	case "description", "title", "pattern", "format", "enum", "default", "example", "examples",
		"deprecated", "readOnly", "writeOnly", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
		"minItems", "maxItems", "minLength", "maxLength":
		return true
	}
	return strings.HasPrefix(k, "x-")
}

func copyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = copyValue(v)
	}
	return out
}

func copyValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return copyMap(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = copyValue(item)
		}
		return out
	default:
		return v
	}
}

func overlayMetadata(dst, old map[string]any) {
	if old == nil {
		return
	}
	for k, v := range old {
		if isMetadataKey(k) {
			dst[k] = copyValue(v)
		}
	}
}

func nullableType(base string) []any {
	return []any{base, "null"}
}

func (g *generator) ensureType(t reflect.Type, tagKey string, inheritedOld map[string]any, inheritedProps map[string]map[string]any) error {
	t = deref(t)
	if alias, ok := aliases[t]; ok {
		t = alias
	}
	if g.done[t] {
		return nil
	}
	if prev, ok := g.tagKeys[t]; ok && prev != tagKey {
		return fmt.Errorf("type %v reached with both %s and %s tags", t, prev, tagKey)
	}
	g.tagKeys[t] = tagKey
	g.done[t] = true

	name := schemaName(t)
	var old map[string]any
	if raw, ok := g.oldSchemas[name].(map[string]any); ok {
		old = raw
	} else if inheritedOld != nil {
		old = inheritedOld
	}
	var oldProps map[string]map[string]any
	if old != nil {
		oldProps = g.oldFlattenedProps(old)
	}
	if len(oldProps) == 0 && inheritedProps != nil {
		oldProps = inheritedProps
	}
	if oldProps == nil {
		oldProps = map[string]map[string]any{}
	}

	oldAllOf := map[string]map[string]any{}
	if old != nil {
		if parts, ok := old["allOf"].([]any); ok {
			for _, raw := range parts {
				part, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if ref, ok := part["$ref"].(string); ok {
					oldAllOf[ref] = part
				}
			}
		}
	}

	structOmitempty := false
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Name == "_struct" {
			tag := f.Tag.Get(tagKey)
			for _, opt := range strings.Split(tag, ",") {
				if opt == "omitempty" {
					structOmitempty = true
				}
			}
		}
	}

	var allOf []any
	props := map[string]any{}
	var explicitRequired []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tagVal := f.Tag.Get(tagKey)
		parts := strings.Split(tagVal, ",")
		explicitName := ""
		if tagVal != "" {
			explicitName = parts[0]
			if explicitName == "-" {
				continue
			}
		}
		ft := deref(f.Type)
		if f.Anonymous && explicitName == "" && ft.Kind() == reflect.Struct && ft != microAlgosType && !isWireTextMarshaler(ft) {
			et := ft
			if alias, ok := aliases[et]; ok {
				et = alias
			}
			if err := g.ensureType(et, tagKey, nil, oldProps); err != nil {
				return err
			}
			// oapi-codegen resolves a nested allOf only when the referenced schema has no
			// properties of its own. Move the schema's own properties into an inline allOf part
			// so a parent can still compose it with allOf.
			if child, ok := g.schemas[schemaName(ft)].(map[string]any); ok && hasAllOfAndProperties(child) {
				childProps, _ := child["properties"].(map[string]any)
				childAllOf, _ := child["allOf"].([]any)
				childAllOf = append(childAllOf, map[string]any{
					"properties": childProps,
					"type":       "object",
				})
				child["allOf"] = childAllOf
				delete(child, "properties")
			}
			ref := schemaRefPrefix + schemaName(ft)
			part := map[string]any{"$ref": ref}
			if oldPart, ok := oldAllOf[ref]; ok {
				for k, v := range oldPart {
					if k != "$ref" {
						part[k] = copyValue(v)
					}
				}
			} else {
				part["x-go-name"] = f.Name
			}
			allOf = append(allOf, part)
			continue
		}
		wireName := explicitName
		if wireName == "" {
			wireName = f.Name
		}
		omitempty := structOmitempty
		required := false
		if tagVal != "" {
			for _, opt := range parts[1:] {
				switch opt {
				case "omitempty":
					omitempty = true
				case "required":
					required = true
				}
			}
		}
		if tagKey != "codec" && tagVal != "" {
			for _, opt := range parts[1:] {
				if opt == "omitempty" {
					omitempty = true
				}
			}
		}
		if tagKey == "json" && tagVal == "" {
			omitempty = false
		}
		oldProp := oldProps[wireName]
		fs, err := g.typeSchema(f.Type, tagKey, oldProp, omitempty)
		if err != nil {
			return fmt.Errorf("%v.%s: %w", t, f.Name, err)
		}
		if oldProp == nil {
			fs["x-go-name"] = f.Name
		}
		props[wireName] = fs
		if required {
			explicitRequired = append(explicitRequired, wireName)
		}
	}

	out := map[string]any{}
	if old != nil {
		for k, v := range old {
			switch k {
			case "properties", "allOf", "required", "type", "x-go-name":
				continue
			}
			out[k] = copyValue(v)
		}
	}
	var oldRequired []string
	if old != nil {
		if arr, ok := old["required"].([]any); ok {
			for _, raw := range arr {
				if s, ok := raw.(string); ok {
					oldRequired = append(oldRequired, s)
				}
			}
		}
	}
	// Keep an existing schema's required list so regenerating does not change the generated
	// models' pointer fields. New schemas use the required codec tags.
	required := explicitRequired
	if old != nil {
		required = oldRequired
	}
	if len(required) > 0 {
		sort.Strings(required)
		arr := make([]any, 0, len(required))
		seen := map[string]bool{}
		for _, r := range required {
			if _, ok := props[r]; !ok || seen[r] {
				continue
			}
			seen[r] = true
			arr = append(arr, r)
		}
		if len(arr) > 0 {
			out["required"] = arr
		}
	}
	if len(props) > 0 {
		out["properties"] = props
	}
	if len(allOf) > 0 {
		out["allOf"] = allOf
	}
	if old == nil || old["type"] != nil || len(props) > 0 {
		out["type"] = "object"
	}
	g.schemas[name] = out
	return nil
}

func hasAllOfAndProperties(schema map[string]any) bool {
	allOf, _ := schema["allOf"].([]any)
	props, _ := schema["properties"].(map[string]any)
	return len(allOf) > 0 && len(props) > 0
}

func (g *generator) typeSchema(t reflect.Type, tagKey string, old map[string]any, omitempty bool) (map[string]any, error) {
	t0 := deref(t)
	nullable := isNilable(t) && !omitempty
	if old != nil {
		nullable = schemaAllowsNull(old)
	}

	// Scalar and enum references keep the referenced enum schema (such as TransactionType or
	// OnCompletion) instead of being replaced by their underlying primitive type.
	if old != nil && t0.Kind() != reflect.Struct && !isByteSliceOrArray(t0) && t0 != microAlgosType && !isWireTextMarshaler(t0) {
		if _, ok := old["$ref"]; ok {
			return copyMap(old), nil
		}
		if _, ok := old["anyOf"]; ok {
			return copyMap(old), nil
		}
	}

	var base map[string]any
	switch {
	case t0 == microAlgosType:
		base = map[string]any{"type": "integer", "format": "uint64"}
	case isWireTextMarshaler(t0):
		base = map[string]any{"type": "string"}
		switch t0.PkgPath() + "." + t0.Name() {
		case reflect.TypeFor[basics.Address]().PkgPath() + "." + reflect.TypeFor[basics.Address]().Name():
			base["x-algorand-format"] = "Address"
		case reflect.TypeFor[bookkeeping.BlockHash]().PkgPath() + "." + reflect.TypeFor[bookkeeping.BlockHash]().Name():
			base["x-algorand-format"] = "BlockHash"
		}
	case isByteSliceOrArray(t0):
		base = map[string]any{
			"type":    "string",
			"format":  "byte",
			"pattern": "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$",
		}
		if t0 == reflect.TypeFor[crypto.Digest]() || t0 == reflect.TypeFor[transactions.Txid]() {
			base["x-algorand-format"] = "Digest"
		}
	case t0.Kind() == reflect.Bool:
		base = map[string]any{"type": "boolean"}
	case t0.Kind() == reflect.String:
		base = map[string]any{"type": "string"}
	case t0.Kind() >= reflect.Int && t0.Kind() <= reflect.Int64:
		base = map[string]any{"type": "integer", "format": "int64"}
	case t0.Kind() >= reflect.Uint && t0.Kind() <= reflect.Uint64:
		base = map[string]any{"type": "integer", "format": "uint64"}
	case t0.Kind() == reflect.Slice || t0.Kind() == reflect.Array:
		var oldItems map[string]any
		if old != nil {
			oldItems, _ = old["items"].(map[string]any)
		}
		items, err := g.typeSchema(t0.Elem(), tagKey, oldItems, false)
		if err != nil {
			return nil, err
		}
		base = map[string]any{"type": "array", "items": items}
	case t0.Kind() == reflect.Map:
		var oldAddl map[string]any
		if old != nil {
			oldAddl, _ = old["additionalProperties"].(map[string]any)
		}
		val, err := g.typeSchema(t0.Elem(), tagKey, oldAddl, false)
		if err != nil {
			return nil, err
		}
		base = map[string]any{"type": "object", "additionalProperties": val}
		if old == nil {
			switch {
			case t0.Key().Kind() >= reflect.Uint && t0.Key().Kind() <= reflect.Uint64:
				base["x-algorand-key-format"] = "uint64"
			case t0.Key().Kind() == reflect.String:
				base["x-algorand-key-format"] = "string"
			case isByteSliceOrArray(t0.Key()):
				base["x-algorand-key-format"] = "bytes"
			case deref(t0.Key()).Kind() == reflect.Struct:
				base["x-algorand-key-format"] = "object"
			}
		}
	case t0.Kind() == reflect.Struct:
		var inheritedOld map[string]any
		if old != nil && old["properties"] != nil {
			if _, hasRef := old["$ref"]; !hasRef {
				if _, hasAny := old["anyOf"]; !hasAny {
					inheritedOld = old
				}
			}
		}
		if err := g.ensureType(t0, tagKey, inheritedOld, nil); err != nil {
			return nil, err
		}
		if nullable {
			base = map[string]any{"anyOf": []any{
				map[string]any{"$ref": schemaRefPrefix + schemaName(t0)},
				map[string]any{"type": "null"},
			}}
		} else {
			base = map[string]any{"$ref": schemaRefPrefix + schemaName(t0)}
		}
	default:
		return nil, fmt.Errorf("unsupported kind %v", t0.Kind())
	}

	// Apply metadata from the existing property, then adjust nullability. For existing fields the
	// old schema decides nullability so unrelated spec changes do not adopt nullable types.
	overlayMetadata(base, old)
	if nullable {
		switch {
		case base["anyOf"] != nil:
		case base["$ref"] != nil:
			ref := base["$ref"]
			delete(base, "$ref")
			base["anyOf"] = []any{map[string]any{"$ref": ref}, map[string]any{"type": "null"}}
		default:
			if typ, ok := base["type"].(string); ok {
				base["type"] = nullableType(typ)
			}
		}
	} else if old != nil {
		if typ, ok := base["type"].([]any); ok {
			var nonNull []any
			for _, item := range typ {
				if item != "null" {
					nonNull = append(nonNull, item)
				}
			}
			if len(nonNull) == 1 {
				base["type"] = nonNull[0]
			}
		}
	}
	return base, nil
}

func main() {
	spec := flag.String("spec", "algod.oas3.yml", "path to algod.oas3.yml")
	flag.Parse()
	out, err := Generate(*spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "protocolspec: %v\n", err)
		os.Exit(1)
	}
	old, err := os.ReadFile(*spec)
	if err == nil && bytes.Equal(old, out) {
		return
	}
	if err := os.WriteFile(*spec, out, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "protocolspec: %v\n", err)
		os.Exit(1)
	}
}
