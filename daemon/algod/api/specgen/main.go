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

// Command specgen generates protocol schemas from Go protocol structs and
// specgen/metadata.json, combines them with the hand-maintained algod.rest.oas3.yml
// into algod.oas3.yml, converts algod.rest.oas3.yml (+ Genesis* and SigType) to
// legacy OpenAPI 2.0 (algod.oas2.json), and formats OpenAPI spec files as canonical JSON.
//
// Usage from daemon/algod/api:
//
//	go run ./specgen -meta specgen/metadata.json -rest algod.rest.oas3.yml \
//		-oas3 algod.oas3.yml -oas2 algod.oas2.json
//	go run ./specgen -fmt algod.rest.oas3.yml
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

// schemaMeta holds hand-maintained metadata for a generated protocol schema that
// Go reflection cannot derive (descriptions, semantic hints, etc.).
type schemaMeta struct {
	Description      string                    `json:"description,omitempty"`
	Title            string                    `json:"title,omitempty"`
	Required         []string                  `json:"required,omitempty"`
	LossyJSON        bool                      `json:"x-algorand-lossy-json,omitempty"`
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

// GenerateProtocolDoc builds the protocol OpenAPI 3.1 schema document in memory from
// Go protocol types, enums, and the metadata file.
func GenerateProtocolDoc(metaPath string) (map[string]any, error) {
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

func generateProtocolFromMeta(meta map[string]schemaMeta) (map[string]any, error) {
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

	if err := g.addEnumsAndUnions(); err != nil {
		return nil, err
	}

	if err := g.applyMetadata(meta); err != nil {
		return nil, err
	}

	schemas := make(map[string]any, len(g.schemas))
	for k, v := range g.schemas {
		schemas[k] = v
	}
	return map[string]any{
		"components": map[string]any{
			"schemas": schemas,
		},
	}, nil
}

func (g *generator) addEnumsAndUnions() error {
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

	// TransactionType and Transaction's x-algorand-tagged union: derived from protocol.TxType
	// constants and checked against logic.TxnTypeNames.
	txTypes := []struct {
		val        protocol.TxType
		name       string
		fieldsType reflect.Type // embedded struct type, or nil when using prop
		prop       string
	}{
		{protocol.PaymentTx, "Payment", reflect.TypeFor[transactions.PaymentTxnFields](), ""},
		{protocol.KeyRegistrationTx, "KeyRegistration", reflect.TypeFor[transactions.KeyregTxnFields](), ""},
		{protocol.AssetConfigTx, "AssetConfig", reflect.TypeFor[transactions.AssetConfigTxnFields](), ""},
		{protocol.AssetTransferTx, "AssetTransfer", reflect.TypeFor[transactions.AssetTransferTxnFields](), ""},
		{protocol.AssetFreezeTx, "AssetFreeze", reflect.TypeFor[transactions.AssetFreezeTxnFields](), ""},
		{protocol.ApplicationCallTx, "ApplicationCall", reflect.TypeFor[transactions.ApplicationCallTxnFields](), ""},
		{protocol.StateProofTx, "StateProof", reflect.TypeFor[transactions.StateProofTxnFields](), ""},
		{protocol.HeartbeatTx, "Heartbeat", nil, "hb"},
	}
	var wantTx, gotTx []string
	for _, name := range logic.TxnTypeNames {
		if name != string(protocol.UnknownTx) {
			wantTx = append(wantTx, name)
		}
	}
	var txValues, txNames, txVariants []any
	for _, tt := range txTypes {
		gotTx = append(gotTx, string(tt.val))
		txValues = append(txValues, string(tt.val))
		txNames = append(txNames, tt.name)
		if tt.fieldsType != nil {
			txVariants = append(txVariants, map[string]any{
				"value":  string(tt.val),
				"schema": map[string]any{"$ref": schemaRefPrefix + schemaName(tt.fieldsType)},
			})
		} else {
			txVariants = append(txVariants, map[string]any{
				"value":      string(tt.val),
				"properties": []any{tt.prop},
			})
		}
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
	g.schemas["Transaction"]["x-algorand-tagged"] = map[string]any{
		"name":        "TransactionFields",
		"field":       "Fields",
		"description": "The fields of the transaction's type. A node rejects a transaction with fields of another type.",
		"tag":         "type",
		"variants":    txVariants,
	}

	// Exclusive property groups and their corresponding kinds enums, derived directly from Go structs.
	exclusiveGroups := []struct {
		schema           string
		typ              reflect.Type
		enumName         string
		unionName        string
		description      string
		exclude          map[string]bool
		varnameOverrides map[string]string
	}{
		{
			schema:           "SignedTransaction",
			typ:              reflect.TypeFor[transactions.SignedTxn](),
			enumName:         "SigType",
			unionName:        "Signature",
			description:      "The signature that authorizes the transaction. A transaction carries at most one; only a state proof transaction is valid without one.",
			exclude:          map[string]bool{"txn": true, "sgnr": true},
			varnameOverrides: map[string]string{"SKsig": "SaltedKeySig"},
		},
		{
			schema:           "LogicSignature",
			typ:              reflect.TypeFor[transactions.LogicSig](),
			enumName:         "LogicSigDelegationType",
			unionName:        "Delegation",
			description:      "The signature that delegates the authority of the account that signed it to the program, if any. A LogicSig carries at most one; without one, the program is the account, whose address is the program's hash.",
			exclude:          map[string]bool{"l": true, "arg": true},
			varnameOverrides: map[string]string{"LMsig": "Lmsig", "SKsig": "SaltedKeySig"},
		},
		{
			schema:      "ResourceRef",
			typ:         reflect.TypeFor[transactions.ResourceRef](),
			enumName:    "ResourceRefType",
			unionName:   "Resource",
			description: "The resource that the entry references. An entry references at most one; an empty entry adds box quota.",
		},
	}
	for _, eg := range exclusiveGroups {
		g.schemas[eg.enumName] = structFieldEnum(eg.typ, eg.exclude, eg.varnameOverrides)
		g.schemas[eg.schema]["x-algorand-exclusive"] = map[string]any{
			"name":        eg.unionName,
			"description": eg.description,
			"kinds":       map[string]any{"$ref": schemaRefPrefix + eg.enumName},
		}
	}

	// DeltaAction and ValueDelta's x-algorand-tagged union: derived from basics.DeltaAction constants.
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
	g.schemas["ValueDelta"]["x-algorand-tagged"] = map[string]any{
		"tag": "at",
		"variants": []any{
			map[string]any{"value": int(basics.SetBytesAction), "properties": []any{"bs"}},
			map[string]any{"value": int(basics.SetUintAction), "properties": []any{"ui"}},
			map[string]any{"value": int(basics.DeleteAction), "properties": []any{}},
		},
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

// CombineSpecs merges the generated protocol schemas from protoDoc into a copy of
// restDoc and returns canonical JSON. Any schema present in both must be a boundary
// stub (no properties, allOf, or enum) in restDoc, and is replaced by the full schema
// from protoDoc.
func CombineSpecs(restDoc, protoDoc map[string]any) ([]byte, error) {
	combined := cloneMap(restDoc)

	restComponents, ok := combined["components"].(map[string]any)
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

	return CanonicalJSON(combined)
}

func readJSONObject(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return doc, nil
}

func writeIfChanged(path string, data []byte) error {
	old, err := os.ReadFile(path)
	if err == nil && bytes.Equal(old, data) {
		return nil
	}
	return os.WriteFile(path, data, 0o644)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "specgen: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	metaPath := flag.String("meta", "specgen/metadata.json", "path to protocol schema metadata JSON")
	restPath := flag.String("rest", "algod.rest.oas3.yml", "path to hand-maintained REST spec")
	oas3Path := flag.String("oas3", "algod.oas3.yml", "path to combined OpenAPI 3.1 output")
	oas2Path := flag.String("oas2", "algod.oas2.json", "path to OpenAPI 2.0 output")
	fmtPath := flag.String("fmt", "", "format a JSON-formatted OpenAPI spec as canonical JSON in place")
	flag.Parse()

	if *fmtPath != "" {
		doc, err := readJSONObject(*fmtPath)
		if err != nil {
			fatalf("%v", err)
		}
		out, err := CanonicalJSON(doc)
		if err != nil {
			fatalf("%v", err)
		}
		if err := writeIfChanged(*fmtPath, out); err != nil {
			fatalf("%v", err)
		}
		return
	}

	restDoc, err := readJSONObject(*restPath)
	if err != nil {
		fatalf("%v", err)
	}
	protoDoc, err := GenerateProtocolDoc(*metaPath)
	if err != nil {
		fatalf("%v", err)
	}

	oas3Bytes, err := CombineSpecs(restDoc, protoDoc)
	if err != nil {
		fatalf("%v", err)
	}
	if err := writeIfChanged(*oas3Path, oas3Bytes); err != nil {
		fatalf("%v", err)
	}

	oas2Doc, err := ConvertAlgodRESTToOAS2(restDoc, protoDoc)
	if err != nil {
		fatalf("%v", err)
	}
	oas2Bytes, err := CanonicalJSON(oas2Doc)
	if err != nil {
		fatalf("%v", err)
	}
	if err := writeIfChanged(*oas2Path, oas2Bytes); err != nil {
		fatalf("%v", err)
	}
}
