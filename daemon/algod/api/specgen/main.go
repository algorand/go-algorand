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

// Command specgen generates protocol.oas3.yml from Go protocol structs and
// specgen/metadata.json, combines it with the hand-maintained algod.rest.oas3.yml
// into algod.oas3.yml, converts algod.oas3.yml to legacy OpenAPI 2.0 (algod.oas2.json),
// and formats OpenAPI spec files as canonical JSON.
//
// Usage from daemon/algod/api:
//
//	go run ./specgen -meta specgen/metadata.json -rest algod.rest.oas3.yml \
//		-protocol protocol.oas3.yml -oas3 algod.oas3.yml -oas2 algod.oas2.json
//	go run ./specgen -fmt algod.rest.oas3.yml
package main

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/protocol"
)

const (
	schemaRefPrefix = "#/components/schemas/"
	modulePrefix    = "github.com/algorand/go-algorand/"
	base64Pattern   = "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$"
)

var (
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	microAlgosType    = reflect.TypeFor[basics.MicroAlgos]()
	addressType       = reflect.TypeFor[basics.Address]()
	blockHashType     = reflect.TypeFor[bookkeeping.BlockHash]()
	digestType        = reflect.TypeFor[crypto.Digest]()
	txidType          = reflect.TypeFor[transactions.Txid]()
	onCompletionType  = reflect.TypeFor[transactions.OnCompletion]()
	txTypeType        = reflect.TypeFor[protocol.TxType]()
	deltaActionType   = reflect.TypeFor[basics.DeltaAction]()
)

type rootType struct {
	typ       reflect.Type
	tagKey    string
	format    string // x-algorand-format on the root schema, if any
	consensus bool   // x-algorand-consensus: true
}

// roots are the Go protocol types exposed by the algod REST API.
// Walking their fields discovers every reachable protocol struct and embedded struct.
var roots = []rootType{
	{reflect.TypeFor[transactions.SignedTxn](), "codec", "SignedTransaction", true},
	{reflect.TypeFor[bookkeeping.Genesis](), "codec", "", false},
	{reflect.TypeFor[bookkeeping.Block](), "codec", "BlockHeader", true},
	{reflect.TypeFor[bookkeeping.BlockHeader](), "codec", "", false},
	{reflect.TypeFor[agreement.Certificate](), "codec", "BlockCertificate", true},
	{reflect.TypeFor[ledgercore.StateDelta](), "codec", "StateDelta", false},
	{reflect.TypeFor[logic.SourceMap](), "json", "", false},
}

// schemaNames maps Go types whose OpenAPI schema name differs from their Go type name.
// Any type not listed here uses t.Name().
var schemaNames = map[string]string{
	modulePrefix + "agreement.Certificate":                   "BlockCertificate",
	modulePrefix + "agreement.equivocationVoteAuthenticator": "EquivocationVoteAuthenticator",
	modulePrefix + "agreement.proposalValue":                 "ProposalValue",
	modulePrefix + "agreement.voteAuthenticator":             "VoteAuthenticator",
	modulePrefix + "crypto/merklearray.Proof":                "MerkleArrayProof",
	modulePrefix + "crypto/merklearray.SingleLeafProof":      "MerkleArrayProof",
	modulePrefix + "crypto/merklesignature.Signature":        "MerkleSignature",
	modulePrefix + "crypto/merklesignature.Verifier":         "MerkleSignatureVerifier",
	modulePrefix + "crypto/stateproof.Reveal":                "StateProofReveal",
	modulePrefix + "crypto/stateproof.StateProof":            "RawStateProof",
	modulePrefix + "crypto/stateproof.sigslotCommit":         "SigSlotCommit",
	modulePrefix + "data/basics.AppLocalState":               "RawAppLocalState",
	modulePrefix + "data/basics.AppParams":                   "RawAppParams",
	modulePrefix + "data/basics.AssetHolding":                "RawAssetHolding",
	modulePrefix + "data/basics.AssetParams":                 "RawAssetParams",
	modulePrefix + "data/basics.Participant":                 "StateProofParticipant",
	modulePrefix + "data/basics.StateSchema":                 "RawStateSchema",
	modulePrefix + "data/basics.TealValue":                   "RawTealValue",
	modulePrefix + "data/stateproofmsg.Message":              "RawStateProofMessage",
	modulePrefix + "data/transactions.EvalDelta":             "TxnEvalDelta",
	modulePrefix + "data/transactions.Header":                "TransactionHeader",
	modulePrefix + "data/transactions.LogicSig":              "LogicSignature",
	modulePrefix + "data/transactions.MultisigSig":           "MultisigSignature",
	modulePrefix + "data/transactions.SaltedKeySig":          "SaltedKeySignature",
	modulePrefix + "data/transactions.SignedTxn":             "SignedTransaction",
	modulePrefix + "data/transactions.SignedTxnInBlock":      "SignedTransactionInBlock",
	modulePrefix + "data/transactions.SignedTxnWithAD":       "SignedTransactionWithApplyData",
	modulePrefix + "ledger/ledgercore.StateDelta":            "LedgerStateDelta",
}

// aliases maps Go types that encode identically to another schema's Go type.
var aliases = map[reflect.Type]reflect.Type{
	reflect.TypeFor[merklearray.SingleLeafProof](): reflect.TypeFor[merklearray.Proof](),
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

// schemaMeta holds hand-maintained metadata for a generated protocol schema that
// Go reflection cannot derive (descriptions, semantic hints, etc.).
type schemaMeta struct {
	Description      string                    `json:"description,omitempty"`
	Title            string                    `json:"title,omitempty"`
	Required         []string                  `json:"required,omitempty"`
	LossyJSON        bool                      `json:"x-algorand-lossy-json,omitempty"`
	Exclusive        map[string]any            `json:"x-algorand-exclusive,omitempty"`
	Tagged           map[string]any            `json:"x-algorand-tagged,omitempty"`
	EnumDescriptions []string                  `json:"x-enum-descriptions,omitempty"`
	Properties       map[string]map[string]any `json:"properties,omitempty"`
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
	if name, ok := schemaNames[t.PkgPath()+"."+t.Name()]; ok {
		return name
	}
	return t.Name()
}

// CanonicalJSON marshals v as canonical JSON (2-space indent, sorted keys, raw UTF-8, trailing newline).
func CanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type generator struct {
	schemas    map[string]map[string]any
	fieldTypes map[string]map[string]reflect.Type
	done       map[reflect.Type]bool
	tagKeys    map[reflect.Type]string
}

// GenerateProtocol builds protocol.oas3.yml from the Go protocol types, enums, and metadata file.
func GenerateProtocol(metaPath string) ([]byte, error) {
	metaData, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, err
	}
	var meta map[string]schemaMeta
	dec := json.NewDecoder(bytes.NewReader(metaData))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&meta); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", metaPath, err)
	}
	return generateProtocolFromMeta(meta)
}

func generateProtocolFromMeta(meta map[string]schemaMeta) ([]byte, error) {
	g := &generator{
		schemas:    make(map[string]map[string]any),
		fieldTypes: make(map[string]map[string]reflect.Type),
		done:       make(map[reflect.Type]bool),
		tagKeys:    make(map[reflect.Type]string),
	}

	for _, r := range roots {
		t := deref(r.typ)
		if alias, ok := aliases[t]; ok {
			t = alias
		}
		if err := g.ensureType(t, r.tagKey); err != nil {
			return nil, err
		}
		s := g.schemas[schemaName(t)]
		if r.format != "" {
			s["x-algorand-format"] = r.format
		}
		if r.consensus {
			s["x-algorand-consensus"] = true
		}
	}

	if err := g.addEnums(); err != nil {
		return nil, err
	}

	if err := g.applyMetadata(meta); err != nil {
		return nil, err
	}

	if err := g.validateExtensions(); err != nil {
		return nil, err
	}

	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "Algorand Protocol Schemas",
			"version":     "1.0.0",
			"description": "Generated from Go protocol structs by daemon/algod/api/specgen. Do not edit by hand; edit specgen/metadata.json for descriptions and hints.",
		},
		"components": map[string]any{
			"schemas": g.schemas,
		},
	}
	return CanonicalJSON(doc)
}

func (g *generator) addEnums() error {
	// OnCompletion: derived from transactions.OnCompletion constants.
	var ocValues, ocNames []any
	for oc := transactions.OnCompletion(0); ; oc++ {
		name := oc.String()
		if strings.HasPrefix(name, "OnCompletion(") {
			break
		}
		ocValues = append(ocValues, int(oc))
		ocNames = append(ocNames, strings.TrimSuffix(name, "OC"))
	}
	g.schemas["OnCompletion"] = map[string]any{
		"type":              "integer",
		"format":            "uint64",
		"enum":              ocValues,
		"x-enum-varnames":   ocNames,
		"x-algorand-format": "OnCompletion",
	}

	// TransactionType: derived from protocol.TxType constants and checked against logic.TxnTypeNames.
	txTypes := []struct {
		val  protocol.TxType
		name string
	}{
		{protocol.PaymentTx, "Payment"},
		{protocol.KeyRegistrationTx, "KeyRegistration"},
		{protocol.AssetConfigTx, "AssetConfig"},
		{protocol.AssetTransferTx, "AssetTransfer"},
		{protocol.AssetFreezeTx, "AssetFreeze"},
		{protocol.ApplicationCallTx, "ApplicationCall"},
		{protocol.StateProofTx, "StateProof"},
		{protocol.HeartbeatTx, "Heartbeat"},
	}
	var wantTx, gotTx []string
	for _, name := range logic.TxnTypeNames {
		if name != string(protocol.UnknownTx) {
			wantTx = append(wantTx, name)
		}
	}
	var txValues, txNames []any
	for _, tt := range txTypes {
		gotTx = append(gotTx, string(tt.val))
		txValues = append(txValues, string(tt.val))
		txNames = append(txNames, tt.name)
	}
	slices.Sort(wantTx)
	slices.Sort(gotTx)
	if !slices.Equal(wantTx, gotTx) {
		return fmt.Errorf("TransactionType list %v is out of sync with logic.TxnTypeNames %v", gotTx, wantTx)
	}
	g.schemas["TransactionType"] = map[string]any{
		"type":            "string",
		"enum":            txValues,
		"x-enum-varnames": txNames,
	}

	// SigType: signature fields of transactions.SignedTxn.
	g.schemas["SigType"] = structFieldEnum(
		reflect.TypeFor[transactions.SignedTxn](),
		map[string]bool{"txn": true, "sgnr": true},
		map[string]string{"SKsig": "SaltedKeySig"},
	)

	// LogicSigDelegationType: delegation signature fields of transactions.LogicSig.
	g.schemas["LogicSigDelegationType"] = structFieldEnum(
		reflect.TypeFor[transactions.LogicSig](),
		map[string]bool{"l": true, "arg": true},
		map[string]string{"LMsig": "Lmsig", "SKsig": "SaltedKeySig"},
	)

	// ResourceRefType: fields of transactions.ResourceRef.
	g.schemas["ResourceRefType"] = structFieldEnum(
		reflect.TypeFor[transactions.ResourceRef](),
		nil,
		nil,
	)

	// DeltaAction: derived from basics.DeltaAction constants.
	g.schemas["DeltaAction"] = map[string]any{
		"type":   "integer",
		"format": "uint64",
		"enum": []any{
			int(basics.SetBytesAction),
			int(basics.SetUintAction),
			int(basics.DeleteAction),
		},
		"x-enum-varnames": []any{"SetBytes", "SetUint", "Delete"},
	}

	return nil
}

func structFieldEnum(t reflect.Type, exclude map[string]bool, varnameOverrides map[string]string) map[string]any {
	var values, varnames []any
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := strings.Split(f.Tag.Get("codec"), ",")[0]
		if tag == "" || tag == "-" || exclude[tag] {
			continue
		}
		values = append(values, tag)
		vname := f.Name
		if override, ok := varnameOverrides[vname]; ok {
			vname = override
		}
		varnames = append(varnames, vname)
	}
	return map[string]any{
		"type":            "string",
		"enum":            values,
		"x-enum-varnames": varnames,
	}
}

func hasStructOmitempty(t reflect.Type, tagKey string) bool {
	t = deref(t)
	if t.Kind() != reflect.Struct {
		return false
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Name == "_struct" {
			for _, opt := range strings.Split(f.Tag.Get(tagKey), ",") {
				if opt == "omitempty" {
					return true
				}
			}
		}
		if f.Anonymous && f.IsExported() {
			if hasStructOmitempty(f.Type, tagKey) {
				return true
			}
		}
	}
	return false
}

func (g *generator) ensureType(t reflect.Type, tagKey string) error {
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

	structOmitempty := hasStructOmitempty(t, tagKey)

	var allOf []any
	props := map[string]any{}
	ftypes := map[string]reflect.Type{}
	var required []string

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
			if err := g.ensureType(et, tagKey); err != nil {
				return err
			}
			allOf = append(allOf, map[string]any{"$ref": schemaRefPrefix + schemaName(ft)})
			continue
		}

		wireName := explicitName
		if wireName == "" {
			wireName = f.Name
		}
		omitempty := structOmitempty
		isRequired := false
		if tagVal != "" {
			for _, opt := range parts[1:] {
				switch opt {
				case "omitempty":
					omitempty = true
				case "required":
					isRequired = true
				}
			}
		}
		if tagKey == "json" {
			isRequired = !omitempty
		}

		fs, err := g.typeSchema(f.Type, tagKey, omitempty)
		if err != nil {
			return fmt.Errorf("%v.%s: %w", t, f.Name, err)
		}
		if strings.ToLower(f.Name) != strings.ToLower(wireName) {
			fs["x-go-name"] = f.Name
		}
		props[wireName] = fs
		ftypes[wireName] = deref(f.Type)
		if isRequired {
			required = append(required, wireName)
		}
	}

	out := map[string]any{"type": "object"}
	if len(allOf) > 0 {
		out["allOf"] = allOf
	}
	if len(props) > 0 {
		out["properties"] = props
	}
	if len(required) > 0 {
		sort.Strings(required)
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		out["required"] = req
	}
	g.schemas[schemaName(t)] = out
	g.fieldTypes[schemaName(t)] = ftypes
	return nil
}

func (g *generator) typeSchema(t reflect.Type, tagKey string, omitempty bool) (map[string]any, error) {
	t0 := deref(t)
	nullable := isNilable(t) && !omitempty && tagKey == "codec"

	var base map[string]any
	switch {
	case t0 == microAlgosType:
		base = map[string]any{"type": "integer", "format": "uint64"}
	case t0 == onCompletionType:
		base = map[string]any{"$ref": schemaRefPrefix + "OnCompletion"}
	case t0 == txTypeType:
		base = map[string]any{"$ref": schemaRefPrefix + "TransactionType"}
	case t0 == deltaActionType:
		base = map[string]any{"$ref": schemaRefPrefix + "DeltaAction"}
	case isWireTextMarshaler(t0):
		base = map[string]any{"type": "string"}
		switch t0 {
		case addressType:
			base["x-algorand-format"] = "Address"
		case blockHashType:
			base["x-algorand-format"] = "BlockHash"
		}
	case isByteSliceOrArray(t0):
		base = map[string]any{
			"type":    "string",
			"format":  "byte",
			"pattern": base64Pattern,
		}
		if t0 == digestType || t0 == txidType {
			base["x-algorand-format"] = "Digest"
		} else if t0.Kind() == reflect.Array && t0.Name() == "" {
			base["x-algorand-byte-length"] = t0.Len()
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
		items, err := g.typeSchema(t0.Elem(), tagKey, true)
		if err != nil {
			return nil, err
		}
		base = map[string]any{"type": "array", "items": items}
		if t0.Kind() == reflect.Array {
			base["minItems"] = t0.Len()
			base["maxItems"] = t0.Len()
		}
	case t0.Kind() == reflect.Map:
		val, err := g.typeSchema(t0.Elem(), tagKey, true)
		if err != nil {
			return nil, err
		}
		base = map[string]any{"type": "object", "additionalProperties": val}
		switch {
		case t0.Key().Kind() >= reflect.Uint && t0.Key().Kind() <= reflect.Uint64:
			base["x-algorand-key-format"] = "uint64"
		case t0.Key().Kind() == reflect.String:
			base["x-algorand-key-format"] = "string"
		case isByteSliceOrArray(t0.Key()):
			base["x-algorand-key-format"] = "bytes"
		case deref(t0.Key()).Kind() == reflect.Struct:
			base["x-algorand-key-format"] = "object"
		default:
			return nil, fmt.Errorf("unsupported map key type %v", t0.Key())
		}
	case t0.Kind() == reflect.Struct:
		if err := g.ensureType(t0, tagKey); err != nil {
			return nil, err
		}
		base = map[string]any{"$ref": schemaRefPrefix + schemaName(t0)}
	default:
		return nil, fmt.Errorf("unsupported kind %v", t0.Kind())
	}

	if nullable {
		if ref, ok := base["$ref"]; ok {
			delete(base, "$ref")
			base["anyOf"] = []any{
				map[string]any{"$ref": ref},
				map[string]any{"type": "null"},
			}
		} else if typ, ok := base["type"].(string); ok {
			base["type"] = []any{typ, "null"}
		}
	}
	return base, nil
}

func (g *generator) applyMetadata(meta map[string]schemaMeta) error {
	allowedPropKeys := map[string]bool{
		"description":             true,
		"x-algorand-format":       true,
		"x-algorand-zero-is-none": true,
		"x-algorand-lossy-json":   true,
	}

	for name, m := range meta {
		schema, ok := g.schemas[name]
		if !ok {
			return fmt.Errorf("metadata references unknown schema %q", name)
		}
		if m.Description != "" {
			schema["description"] = m.Description
		}
		if m.Title != "" {
			schema["title"] = m.Title
		}
		if m.LossyJSON {
			schema["x-algorand-lossy-json"] = true
		}
		if m.Exclusive != nil {
			schema["x-algorand-exclusive"] = m.Exclusive
		}
		if m.Tagged != nil {
			schema["x-algorand-tagged"] = m.Tagged
		}
		if len(m.EnumDescriptions) > 0 {
			enumVals, ok := schema["enum"].([]any)
			if !ok {
				return fmt.Errorf("metadata sets x-enum-descriptions on non-enum schema %q", name)
			}
			if len(m.EnumDescriptions) != len(enumVals) {
				return fmt.Errorf("metadata x-enum-descriptions for %q has %d entries, want %d", name, len(m.EnumDescriptions), len(enumVals))
			}
			descs := make([]any, len(m.EnumDescriptions))
			for i, d := range m.EnumDescriptions {
				descs[i] = d
			}
			schema["x-enum-descriptions"] = descs
		}
		props, _ := schema["properties"].(map[string]any)
		if len(m.Required) > 0 {
			req := make([]any, 0, len(m.Required))
			sorted := slices.Clone(m.Required)
			sort.Strings(sorted)
			for _, r := range sorted {
				if _, exists := props[r]; !exists {
					return fmt.Errorf("metadata required property %q does not exist on schema %q", r, name)
				}
				req = append(req, r)
			}
			schema["required"] = req
		}
		for propName, propMeta := range m.Properties {
			prop, ok := props[propName].(map[string]any)
			if !ok {
				return fmt.Errorf("metadata references unknown property %q.%q", name, propName)
			}
			for k, v := range propMeta {
				if !allowedPropKeys[k] {
					return fmt.Errorf("metadata key %q on %q.%q is not allowed (structural fields are derived from Go)", k, name, propName)
				}
				if k == "x-algorand-zero-is-none" {
					if v != true {
						return fmt.Errorf("%s.%s: x-algorand-zero-is-none must be true", name, propName)
					}
					ft := g.fieldTypes[name][propName]
					if ft == nil || (ft.Kind() != reflect.Array && ft.Kind() != reflect.Uint64) {
						return fmt.Errorf("%s.%s: x-algorand-zero-is-none is only valid for byte arrays or uint64 integers, not %v", name, propName, ft)
					}
				}
				prop[k] = v
			}
		}
	}
	return nil
}

// validateExtensions checks x-algorand-exclusive and x-algorand-tagged invariants
// against the generated schemas and Go protocol definitions.
func (g *generator) validateExtensions() error {
	expectedExclusive := map[string]string{
		"LogicSignature":    schemaRefPrefix + "LogicSigDelegationType",
		"ResourceRef":       schemaRefPrefix + "ResourceRefType",
		"SignedTransaction": schemaRefPrefix + "SigType",
	}
	foundExclusive := map[string]string{}

	expectedTagged := map[string]string{
		"Transaction": "type",
		"ValueDelta":  "at",
	}
	foundTagged := map[string]string{}

	for name, schema := range g.schemas {
		if ext, has := schema["x-algorand-exclusive"]; has {
			group, ok := ext.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: x-algorand-exclusive must be an object", name)
			}
			if s, _ := group["name"].(string); s == "" {
				return fmt.Errorf("%s: x-algorand-exclusive needs a non-empty name", name)
			}
			if s, _ := group["description"].(string); s == "" {
				return fmt.Errorf("%s: x-algorand-exclusive needs a non-empty description", name)
			}
			kinds, ok := group["kinds"].(map[string]any)
			if !ok {
				return fmt.Errorf("%s: x-algorand-exclusive needs kinds", name)
			}
			ref, ok := kinds["$ref"].(string)
			if !ok || !strings.HasPrefix(ref, schemaRefPrefix) {
				return fmt.Errorf("%s: x-algorand-exclusive kinds must be a schema $ref", name)
			}
			foundExclusive[name] = ref
			kindSchema, ok := g.schemas[strings.TrimPrefix(ref, schemaRefPrefix)]
			if !ok {
				return fmt.Errorf("%s: x-algorand-exclusive kinds references unknown schema %q", name, ref)
			}
			enumVals, ok := kindSchema["enum"].([]any)
			if !ok {
				return fmt.Errorf("%s: x-algorand-exclusive kinds %q is not an enum", name, ref)
			}
			props, _ := schema["properties"].(map[string]any)
			for _, rawVal := range enumVals {
				key, ok := rawVal.(string)
				if !ok {
					return fmt.Errorf("%s: x-algorand-exclusive kind %v must be a string", name, rawVal)
				}
				if _, exists := props[key]; !exists {
					return fmt.Errorf("%s: x-algorand-exclusive kind %q is not a property", name, key)
				}
			}
		}

		if ext, has := schema["x-algorand-tagged"]; has {
			union, ok := ext.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: x-algorand-tagged must be an object", name)
			}
			tag, ok := union["tag"].(string)
			if !ok || tag == "" {
				return fmt.Errorf("%s: x-algorand-tagged needs a tag", name)
			}
			foundTagged[name] = tag

			props, _ := schema["properties"].(map[string]any)
			tagProp, ok := props[tag].(map[string]any)
			if !ok {
				return fmt.Errorf("%s: x-algorand-tagged tag %q is not a property", name, tag)
			}
			ref, ok := tagProp["$ref"].(string)
			if !ok || !strings.HasPrefix(ref, schemaRefPrefix) {
				return fmt.Errorf("%s: tag %q must reference an enum schema", name, tag)
			}
			enumSchema, ok := g.schemas[strings.TrimPrefix(ref, schemaRefPrefix)]
			if !ok {
				return fmt.Errorf("%s: tag %q references unknown schema %q", name, tag, ref)
			}
			enumValues, ok := enumSchema["enum"].([]any)
			if !ok {
				return fmt.Errorf("%s: tag %q does not reference an enum", name, tag)
			}

			variants, ok := union["variants"].([]any)
			if !ok {
				return fmt.Errorf("%s: x-algorand-tagged needs variants", name)
			}
			parts := map[string]bool{}
			if allOf, ok := schema["allOf"].([]any); ok {
				for _, rawPart := range allOf {
					if part, ok := rawPart.(map[string]any); ok {
						if partRef, ok := part["$ref"].(string); ok {
							parts[partRef] = true
						}
					}
				}
			}

			var wantVals, gotVals []string
			for _, ev := range enumValues {
				wantVals = append(wantVals, fmt.Sprint(ev))
			}
			usedProps := map[string]bool{tag: true}
			usedParts := map[string]bool{}
			for _, rawVar := range variants {
				variant, ok := rawVar.(map[string]any)
				if !ok {
					return fmt.Errorf("%s: x-algorand-tagged variant must be an object", name)
				}
				valStr := fmt.Sprint(variant["value"])
				gotVals = append(gotVals, valStr)

				if part, ok := variant["schema"].(map[string]any); ok {
					partRef, _ := part["$ref"].(string)
					if !parts[partRef] {
						return fmt.Errorf("%s: variant %s uses %q, which is not an allOf part", name, valStr, partRef)
					}
					if usedParts[partRef] {
						return fmt.Errorf("%s: allOf part %q is used twice", name, partRef)
					}
					usedParts[partRef] = true
					if name == "Transaction" {
						want := txnTypeFields[protocol.TxType(valStr)]
						got := strings.TrimPrefix(partRef, schemaRefPrefix)
						if got != want {
							return fmt.Errorf("Transaction: variant %s holds %q, want %q", valStr, got, want)
						}
					}
					continue
				}

				keys, ok := variant["properties"].([]any)
				if !ok {
					return fmt.Errorf("%s: variant %s needs properties or a schema", name, valStr)
				}
				for _, rawKey := range keys {
					k, ok := rawKey.(string)
					if !ok {
						return fmt.Errorf("%s: variant %s property %v must be a string", name, valStr, rawKey)
					}
					if _, exists := props[k]; !exists {
						return fmt.Errorf("%s: variant %s uses %q, which is not a property", name, valStr, k)
					}
					if usedProps[k] {
						return fmt.Errorf("%s: property %q is used twice", name, k)
					}
					usedProps[k] = true
				}
			}

			slices.Sort(wantVals)
			slices.Sort(gotVals)
			if !slices.Equal(wantVals, gotVals) {
				return fmt.Errorf("%s: x-algorand-tagged variants %v do not match %s values %v", name, gotVals, ref, wantVals)
			}
			if _, named := union["name"]; !named {
				if len(parts) > 0 {
					return fmt.Errorf("%s: an unnamed x-algorand-tagged union cannot have allOf parts", name)
				}
				propKeys := slices.Sorted(maps.Keys(props))
				usedKeys := slices.Sorted(maps.Keys(usedProps))
				if !slices.Equal(propKeys, usedKeys) {
					return fmt.Errorf("%s: an unnamed x-algorand-tagged union must use all properties (%v vs %v)", name, usedKeys, propKeys)
				}
			} else if desc, _ := union["description"].(string); desc == "" {
				return fmt.Errorf("%s: a named x-algorand-tagged union needs a description", name)
			}
		}
	}

	if !maps.Equal(expectedExclusive, foundExclusive) {
		return fmt.Errorf("x-algorand-exclusive marks %v, want %v", foundExclusive, expectedExclusive)
	}
	if !maps.Equal(expectedTagged, foundTagged) {
		return fmt.Errorf("x-algorand-tagged marks %v, want %v", foundTagged, expectedTagged)
	}
	return nil
}

// CombineSpecs merges the generated protocol schemas from protocolBytes into the
// hand-maintained REST spec at restPath and returns canonical JSON.
// Any schema present in both must be a boundary stub (no properties, allOf, or enum)
// in restPath, and is replaced by the full schema from protocolBytes.
func CombineSpecs(restPath string, protocolBytes []byte) ([]byte, error) {
	restDoc, err := readJSONObject(restPath)
	if err != nil {
		return nil, err
	}
	protoDoc, err := decodeJSONObject(protocolBytes, "protocol spec")
	if err != nil {
		return nil, err
	}

	restComponents, ok := restDoc["components"].(map[string]any)
	if !ok {
		return nil, errors.New("REST spec has no components object")
	}
	restSchemas, ok := restComponents["schemas"].(map[string]any)
	if !ok {
		return nil, errors.New("REST spec has no components.schemas object")
	}
	protoComponents, ok := protoDoc["components"].(map[string]any)
	if !ok {
		return nil, errors.New("protocol spec has no components object")
	}
	protoSchemas, ok := protoComponents["schemas"].(map[string]any)
	if !ok {
		return nil, errors.New("protocol spec has no components.schemas object")
	}

	for name, protoSchema := range protoSchemas {
		if existing, exists := restSchemas[name]; exists {
			m, ok := existing.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("REST schema %q is not an object", name)
			}
			for _, forbidden := range []string{"properties", "allOf", "enum"} {
				if _, has := m[forbidden]; has {
					return nil, fmt.Errorf("REST schema %q collides with protocol schema (has %q); keep only a stub in the REST spec", name, forbidden)
				}
			}
		}
		restSchemas[name] = protoSchema
	}

	return CanonicalJSON(restDoc)
}

func decodeJSONObject(data []byte, label string) (map[string]any, error) {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", label, err)
	}
	return doc, nil
}

func readJSONObject(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodeJSONObject(data, path)
}

func writeIfChanged(path string, data []byte) error {
	old, err := os.ReadFile(path)
	if err == nil && bytes.Equal(old, data) {
		return nil
	}
	return os.WriteFile(path, data, 0o644)
}

func main() {
	metaPath := flag.String("meta", "specgen/metadata.json", "path to protocol schema metadata JSON")
	restPath := flag.String("rest", "", "path to hand-maintained REST spec (algod.rest.oas3.yml)")
	protocolPath := flag.String("protocol", "", "path to generated protocol spec (protocol.oas3.yml)")
	oas3Path := flag.String("oas3", "", "path to combined OpenAPI 3.1 output (algod.oas3.yml)")
	oas2Path := flag.String("oas2", "", "path to OpenAPI 2.0 output (algod.oas2.json)")
	fmtPath := flag.String("fmt", "", "format a JSON-formatted OpenAPI spec as canonical JSON in place")
	flag.Parse()

	if *fmtPath != "" {
		doc, err := readJSONObject(*fmtPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		out, err := CanonicalJSON(doc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		if err := writeIfChanged(*fmtPath, out); err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *protocolPath == "" && *oas3Path == "" && *oas2Path == "" {
		flag.Usage()
		os.Exit(2)
	}

	var protoBytes []byte
	if *protocolPath != "" {
		var err error
		protoBytes, err = GenerateProtocol(*metaPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		if err := writeIfChanged(*protocolPath, protoBytes); err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
	}

	var oas3Bytes []byte
	if *oas3Path != "" {
		if *restPath == "" {
			fmt.Fprintln(os.Stderr, "specgen: -rest is required when generating -oas3")
			os.Exit(1)
		}
		if protoBytes == nil {
			var err error
			protoBytes, err = GenerateProtocol(*metaPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
				os.Exit(1)
			}
		}
		var err error
		oas3Bytes, err = CombineSpecs(*restPath, protoBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		if err := writeIfChanged(*oas3Path, oas3Bytes); err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
	}

	if *oas2Path != "" {
		if *restPath == "" {
			fmt.Fprintln(os.Stderr, "specgen: -rest is required when generating -oas2")
			os.Exit(1)
		}
		if protoBytes == nil {
			var err error
			protoBytes, err = GenerateProtocol(*metaPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
				os.Exit(1)
			}
		}
		restDoc, err := readJSONObject(*restPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		protoDoc, err := decodeJSONObject(protoBytes, "protocol spec")
		if err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		oas2Doc, err := ConvertAlgodRESTToOAS2(restDoc, protoDoc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		oas2Bytes, err := CanonicalJSON(oas2Doc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
		if err := writeIfChanged(*oas2Path, oas2Bytes); err != nil {
			fmt.Fprintf(os.Stderr, "specgen: %v\n", err)
			os.Exit(1)
		}
	}
}
