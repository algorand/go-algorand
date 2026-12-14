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
	"encoding"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-codec/codec"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/crypto/stateproof"
	"github.com/algorand/go-algorand/daemon/algod/api/server/common"
	"github.com/algorand/go-algorand/daemon/algod/api/server/v2/generated/model"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/stateproofmsg"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

var (
	wireTextMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	wireMicroAlgosType    = reflect.TypeFor[basics.MicroAlgos]()
)

func isWireTextMarshaler(t reflect.Type) bool {
	return t.Implements(wireTextMarshalerType) || reflect.PointerTo(t).Implements(wireTextMarshalerType)
}

func isByteSliceOrArray(t reflect.Type) bool {
	return (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) && t.Elem().Kind() == reflect.Uint8
}

func isUnsignedIntKind(k reflect.Kind) bool {
	switch k {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return true
	default:
		return false
	}
}

func isSignedIntKind(k reflect.Kind) bool {
	switch k {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return true
	default:
		return false
	}
}

func collectWireFields(t reflect.Type, tagKey string, out map[string]reflect.Type) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tagVal, hasTag := f.Tag.Lookup(tagKey)
		explicitName := ""
		if hasTag {
			explicitName = strings.Split(tagVal, ",")[0]
			if explicitName == "-" {
				continue
			}
		}
		if f.Anonymous && explicitName == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct && ft != wireMicroAlgosType && !isWireTextMarshaler(ft) {
				collectWireFields(ft, tagKey, out)
				continue
			}
		}
		name := explicitName
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
}

type typePair struct {
	src, dst reflect.Type
}

func verifyWireCompatibility(t *testing.T, srcType, modelType reflect.Type, srcTagKey, path string, seen map[typePair]bool) {
	t.Helper()

	for srcType.Kind() == reflect.Pointer {
		srcType = srcType.Elem()
	}
	for modelType.Kind() == reflect.Pointer {
		modelType = modelType.Elem()
	}

	pair := typePair{src: srcType, dst: modelType}
	if seen[pair] {
		return
	}
	seen[pair] = true

	// MicroAlgos encodes on the wire as uint64.
	if srcType == wireMicroAlgosType {
		require.True(t, isUnsignedIntKind(modelType.Kind()),
			"%s: expected unsigned integer for MicroAlgos, got %v", path, modelType)
		return
	}

	// TextMarshaler types (Address, BlockHash) encode as strings.
	if isWireTextMarshaler(srcType) {
		require.Equal(t, reflect.String, modelType.Kind(),
			"%s: expected string for TextMarshaler %v, got %v", path, srcType, modelType)
		return
	}

	// Byte slices and fixed-size byte arrays encode as base64 []byte in generated models.
	if isByteSliceOrArray(srcType) {
		require.True(t, isByteSliceOrArray(modelType),
			"%s: expected byte slice for %v, got %v", path, srcType, modelType)
		return
	}

	switch srcType.Kind() {
	case reflect.Bool:
		require.Equal(t, reflect.Bool, modelType.Kind(),
			"%s: expected bool, got %v", path, modelType)

	case reflect.String:
		require.Equal(t, reflect.String, modelType.Kind(),
			"%s: expected string for %v, got %v", path, srcType, modelType)

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		require.True(t, isUnsignedIntKind(modelType.Kind()),
			"%s: expected unsigned integer for %v, got %v", path, srcType, modelType)

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		require.True(t, isSignedIntKind(modelType.Kind()),
			"%s: expected signed integer for %v, got %v", path, srcType, modelType)

	case reflect.Slice, reflect.Array:
		require.True(t, modelType.Kind() == reflect.Slice || modelType.Kind() == reflect.Array,
			"%s: expected slice/array for %v, got %v", path, srcType, modelType)
		verifyWireCompatibility(t, srcType.Elem(), modelType.Elem(), srcTagKey, path+"[]", seen)

	case reflect.Map:
		require.Equal(t, reflect.Map, modelType.Kind(),
			"%s: expected map for %v, got %v", path, srcType, modelType)
		require.Equal(t, reflect.String, modelType.Key().Kind(),
			"%s: expected string map key in OpenAPI model, got %v", path, modelType.Key())
		verifyWireCompatibility(t, srcType.Elem(), modelType.Elem(), srcTagKey, path+"[*]", seen)

	case reflect.Struct:
		require.Equal(t, reflect.Struct, modelType.Kind(),
			"%s: expected struct for %v, got %v", path, srcType, modelType)

		srcFields := make(map[string]reflect.Type)
		collectWireFields(srcType, srcTagKey, srcFields)

		modelFields := make(map[string]reflect.Type)
		collectWireFields(modelType, "json", modelFields)

		for fieldName, srcFieldType := range srcFields {
			modelFieldType, ok := modelFields[fieldName]
			require.True(t, ok, "%s: model %s is missing field %q (from %s)",
				path, modelType.Name(), fieldName, srcType.String())
			verifyWireCompatibility(t, srcFieldType, modelFieldType, srcTagKey, path+"."+fieldName, seen)
		}

		for fieldName := range modelFields {
			_, ok := srcFields[fieldName]
			require.True(t, ok, "%s: model %s has extra field %q not present in %s",
				path, modelType.Name(), fieldName, srcType.String())
		}

	default:
		t.Fatalf("%s: unsupported kind %v for %v", path, srcType.Kind(), srcType)
	}
}

// TestProtocolModelTypeCompatibility verifies that the OpenAPI-generated models
// match the wire field names and types of the underlying protocol and node structs.
func TestProtocolModelTypeCompatibility(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	cases := []struct {
		name      string
		srcType   reflect.Type
		modelType reflect.Type
		tagKey    string
	}{
		{"SignedTransaction", reflect.TypeFor[transactions.SignedTxn](), reflect.TypeFor[model.SignedTransaction](), "codec"},
		{"Genesis", reflect.TypeFor[bookkeeping.Genesis](), reflect.TypeFor[model.Genesis](), "codec"},
		{"Block", reflect.TypeFor[bookkeeping.Block](), reflect.TypeFor[model.Block](), "codec"},
		{"BlockHeader", reflect.TypeFor[bookkeeping.BlockHeader](), reflect.TypeFor[model.BlockHeader](), "codec"},
		{"BlockCertificate", reflect.TypeFor[agreement.Certificate](), reflect.TypeFor[model.BlockCertificate](), "codec"},
		{"LedgerStateDelta", reflect.TypeFor[ledgercore.StateDelta](), reflect.TypeFor[model.LedgerStateDelta](), "codec"},
		{"SourceMap", reflect.TypeFor[logic.SourceMap](), reflect.TypeFor[model.SourceMap](), "json"},
		{"NodeConfig", reflect.TypeFor[config.Local](), reflect.TypeFor[model.NodeConfig](), "json"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			verifyWireCompatibility(t, tc.srcType, tc.modelType, tc.tagKey, tc.name, make(map[typePair]bool))
		})
	}
}

// wireKeyFormat returns the x-algorand-key-format that describes a Go map key type.
func wireKeyFormat(t reflect.Type) string {
	switch {
	case isUnsignedIntKind(t.Kind()):
		return "uint64"
	case t.Kind() == reflect.String:
		return "string"
	case isByteSliceOrArray(t):
		return "bytes"
	case t.Kind() == reflect.Struct:
		return "object"
	}
	return ""
}

var (
	wireAddressType      = reflect.TypeFor[basics.Address]()
	wireBlockHashType    = reflect.TypeFor[bookkeeping.BlockHash]()
	wireDigestType       = reflect.TypeFor[crypto.Digest]()
	wireTxidType         = reflect.TypeFor[transactions.Txid]()
	wireOnCompletionType = reflect.TypeFor[transactions.OnCompletion]()
)

// verifySpecHints walks a protocol or node struct alongside its algod.oas3.yml schema and checks
// the hints that the schema's JSON types cannot express: x-algorand-format on addresses and
// block hashes, whose msgpack and JSON forms differ, x-algorand-format on SHA-512/256 digests
// and OnCompletion values, which SDKs give types of their own, and x-algorand-key-format on
// maps, whose msgpack keys keep the Go key type.
func verifySpecHints(t *testing.T, spec, schema map[string]any, srcType reflect.Type, tagKey, path string, seen map[reflect.Type]bool) {
	t.Helper()
	for srcType.Kind() == reflect.Pointer {
		srcType = srcType.Elem()
	}

	if n, ok := schema["x-algorand-byte-length"]; ok {
		require.True(t, srcType.Kind() == reflect.Array && srcType.Elem().Kind() == reflect.Uint8,
			"%s: x-algorand-byte-length is only for a byte array, not %v", path, srcType)
		require.EqualValues(t, srcType.Len(), n, "%s: x-algorand-byte-length must be the length of %v", path, srcType)
	}
	if marked, ok := schema["x-algorand-zero-is-none"]; ok {
		// Only a fixed-size value has a single zero value that can stand for an unset field: an
		// address, a digest, a byte array, or an integer such as an application index.
		require.Equal(t, true, marked, "%s: x-algorand-zero-is-none must be true or absent", path)
		require.Contains(t, []reflect.Kind{reflect.Array, reflect.Uint64}, srcType.Kind(),
			"%s: x-algorand-zero-is-none is only for a byte array or an integer, not %v", path, srcType)
	}

	switch srcType {
	case wireAddressType:
		require.Equal(t, "Address", schema["x-algorand-format"], "%s: basics.Address needs x-algorand-format Address", path)
		return
	case wireBlockHashType:
		require.Equal(t, "BlockHash", schema["x-algorand-format"], "%s: bookkeeping.BlockHash needs x-algorand-format BlockHash", path)
		return
	case wireDigestType, wireTxidType:
		require.Equal(t, "Digest", schema["x-algorand-format"], "%s: %v needs x-algorand-format Digest", path, srcType)
		return
	case wireOnCompletionType:
		// The OnCompletion schema carries the hints; the property refers to it.
		schema = derefSchema(t, spec, schema)
		require.Equal(t, "OnCompletion", schema["x-algorand-format"], "%s: transactions.OnCompletion needs x-algorand-format OnCompletion", path)
		verifyOnCompletionEnum(t, schema, path)
		return
	}
	if srcType == wireMicroAlgosType || isWireTextMarshaler(srcType) || isByteSliceOrArray(srcType) {
		return
	}
	schema = derefSchema(t, spec, schema)

	switch srcType.Kind() {
	case reflect.Slice, reflect.Array:
		items, ok := schema["items"].(map[string]any)
		require.True(t, ok, "%s: array schema has no items", path)
		verifySpecHints(t, spec, items, srcType.Elem(), tagKey, path+"[]", seen)

	case reflect.Map:
		want := wireKeyFormat(srcType.Key())
		require.NotEmpty(t, want, "%s: no x-algorand-key-format for Go key type %v", path, srcType.Key())
		require.Equal(t, want, schema["x-algorand-key-format"],
			"%s: map with Go key type %v needs x-algorand-key-format %s", path, srcType.Key(), want)
		values, ok := schema["additionalProperties"].(map[string]any)
		require.True(t, ok, "%s: map schema has no additionalProperties schema", path)
		verifySpecHints(t, spec, values, srcType.Elem(), tagKey, path+"[*]", seen)

	case reflect.Struct:
		if seen[srcType] {
			return
		}
		seen[srcType] = true
		props := schemaProperties(t, spec, schema)
		fields := make(map[string]reflect.Type)
		collectWireFields(srcType, tagKey, fields)
		for name, fieldType := range fields {
			// TestProtocolModelTypeCompatibility checks that every field is in the schema.
			if prop, ok := props[name].(map[string]any); ok {
				verifySpecHints(t, spec, prop, fieldType, tagKey, path+"."+name, seen)
			}
		}
	}
}

// verifyOnCompletionEnum checks that the schema of a transactions.OnCompletion lists every
// OnCompletion constant, in order, in enum, with its name (the constant's name without "OC") in
// x-enum-varnames and a description in x-enum-descriptions, so that SDKs can name the values.
func verifyOnCompletionEnum(t *testing.T, schema map[string]any, path string) {
	t.Helper()
	var values, names []any
	for oc := transactions.OnCompletion(0); ; oc++ {
		name := oc.String()
		if strings.HasPrefix(name, "OnCompletion(") {
			break
		}
		values = append(values, float64(oc))
		names = append(names, strings.TrimSuffix(name, "OC"))
	}
	require.Equal(t, values, schema["enum"], "%s: enum must list the OnCompletion constants", path)
	require.Equal(t, names, schema["x-enum-varnames"], "%s: x-enum-varnames must name the OnCompletion constants", path)
	descriptions, ok := schema["x-enum-descriptions"].([]any)
	require.True(t, ok, "%s: OnCompletion needs x-enum-descriptions", path)
	require.Len(t, descriptions, len(values), "%s: x-enum-descriptions must describe each OnCompletion constant", path)
}

// TestOpenAPIProtocolHints checks the address, block hash, map key, byte length, and zero-is-none
// hints of the schemas that describe protocol and node structs against the structs, and that
// x-algorand-consensus marks exactly the structures fixed by consensus.
func TestOpenAPIProtocolHints(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	spec := loadSpecJSON(t, "algod.oas3.yml")
	cases := []struct {
		schema  string
		srcType reflect.Type
		tagKey  string
		// consensus is true for the structures fixed by consensus, whose encoding can only gain
		// fields because nodes must keep decoding old blocks. A node's own structures, such as
		// LedgerStateDelta, can change.
		consensus bool
	}{
		{"SignedTransaction", reflect.TypeFor[transactions.SignedTxn](), "codec", true},
		{"Genesis", reflect.TypeFor[bookkeeping.Genesis](), "codec", false},
		{"Block", reflect.TypeFor[bookkeeping.Block](), "codec", true},
		{"BlockHeader", reflect.TypeFor[bookkeeping.BlockHeader](), "codec", false},
		{"BlockCertificate", reflect.TypeFor[agreement.Certificate](), "codec", true},
		{"LedgerStateDelta", reflect.TypeFor[ledgercore.StateDelta](), "codec", false},
		{"NodeConfig", reflect.TypeFor[config.Local](), "json", false},
	}
	consensus := map[string]bool{}
	for _, tc := range cases {
		if tc.consensus {
			consensus[tc.schema] = true
		}
		t.Run(tc.schema, func(t *testing.T) {
			t.Parallel()
			schema := nestedMap(t, spec, "components", "schemas", tc.schema)
			verifySpecHints(t, spec, schema, tc.srcType, tc.tagKey, tc.schema, make(map[reflect.Type]bool))
		})
	}
	for name, raw := range nestedMap(t, spec, "components", "schemas") {
		schema, ok := raw.(map[string]any)
		require.True(t, ok)
		marked, has := schema["x-algorand-consensus"]
		require.True(t, !has || marked == true, "%s: x-algorand-consensus must be true or absent", name)
		require.Equal(t, consensus[name], has, "%s: x-algorand-consensus must mark exactly the structures fixed by consensus", name)
	}
}

// TestProtocolModelWireRoundTrip encodes populated protocol and node structs using
// the same encoders as the REST handlers and strictly decodes them into the generated
// OpenAPI models to verify wire-level compatibility.
func TestProtocolModelWireRoundTrip(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	encodeJSONStrict := func(t *testing.T, v any) []byte {
		t.Helper()
		var out []byte
		enc := codec.NewEncoderBytes(&out, protocol.JSONStrictHandle)
		require.NoError(t, enc.Encode(v))
		return out
	}

	decodeStrictJSON := func(t *testing.T, data []byte, dst any) {
		t.Helper()
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		require.NoError(t, dec.Decode(dst), "payload:\n%s", string(data))
	}

	var addr basics.Address
	addr[0] = 1
	var sig crypto.Signature
	sig[0] = 2
	var digest crypto.Digest
	digest[0] = 3
	var bh bookkeeping.BlockHash
	bh[0] = 4
	var txid transactions.Txid
	txid[0] = 5
	var sch protocol.SigScheme
	copy(sch[:], "ed")

	stxn := transactions.SignedTxn{
		Sig: sig,
		Msig: transactions.MultisigSig{
			Version:   1,
			Threshold: 2,
			Subsigs:   []transactions.MultisigSubsig{{Sig: sig}},
		},
		Lsig: transactions.LogicSig{
			Logic: []byte{1, 2, 3},
			Args:  [][]byte{{4, 5}},
		},
		SKsig: transactions.SaltedKeySig{
			Scheme:    sch,
			Salt:      1,
			PublicKey: []byte{6, 7},
			Signature: []byte{8, 9},
		},
		AuthAddr: addr,
		Txn: transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      addr,
				Fee:         basics.MicroAlgos{Raw: 1000},
				FirstValid:  10,
				LastValid:   20,
				Note:        []byte("note"),
				GenesisID:   "test-v1",
				GenesisHash: digest,
				Group:       digest,
				Lease:       [32]byte{9},
				RekeyTo:     addr,
			},
			PaymentTxnFields: transactions.PaymentTxnFields{
				Receiver:         addr,
				Amount:           basics.MicroAlgos{Raw: 500},
				CloseRemainderTo: addr,
			},
			StateProofTxnFields: transactions.StateProofTxnFields{
				StateProof: stateproof.StateProof{
					SigCommit:    []byte{1},
					SignedWeight: 10,
					SigProofs:    merklearray.Proof{Path: []crypto.GenericDigest{{1}}, TreeDepth: 2},
					Reveals: map[uint64]stateproof.Reveal{
						1: {
							Part: basics.Participant{
								PK:     merklesignature.Verifier{KeyLifetime: 10},
								Weight: 5,
							},
						},
					},
					PositionsToReveal: []uint64{1},
				},
				Message: stateproofmsg.Message{
					BlockHeadersCommitment: []byte{1},
					VotersCommitment:       []byte{2},
					LnProvenWeight:         3,
					FirstAttestedRound:     4,
					LastAttestedRound:      5,
				},
			},
			HeartbeatTxnFields: &transactions.HeartbeatTxnFields{
				HbAddress:           addr,
				HbSeed:              committee.Seed{1},
				HbKeyDilution:       10,
				HbChallengeDiscount: true,
			},
		},
	}

	t.Run("SignedTransaction", func(t *testing.T) {
		raw := encodeJSONStrict(t, stxn)
		var m model.SignedTransaction
		decodeStrictJSON(t, raw, &m)
		require.Equal(t, model.TransactionTypePayment, m.Transaction.Type)
		require.Equal(t, addr.String(), m.Transaction.Sender)
		require.NotNil(t, m.Transaction.Amount)
		require.Equal(t, uint64(500), *m.Transaction.Amount)
		require.NotNil(t, m.Transaction.Heartbeat)
		require.Equal(t, true, *m.Transaction.Heartbeat.ChallengeDiscount)
	})

	blk := bookkeeping.Block{
		BlockHeader: bookkeeping.BlockHeader{
			Round:         42,
			Branch:        bh,
			TimeStamp:     1700000000,
			GenesisID:     "test-v1",
			GenesisHash:   digest,
			Proposer:      addr,
			FeesCollected: basics.MicroAlgos{Raw: 1000},
			StateProofTracking: map[protocol.StateProofType]bookkeeping.StateProofTrackingData{
				0: {
					StateProofVotersCommitment:  []byte{1},
					StateProofOnlineTotalWeight: basics.MicroAlgos{Raw: 99},
					StateProofNextRound:         256,
				},
			},
			Load:          1000,
			CongestionTax: 50,
		},
		Payset: transactions.Payset{
			transactions.SignedTxnInBlock{
				SignedTxnWithAD: transactions.SignedTxnWithAD{
					SignedTxn: transactions.SignedTxn{
						Txn: transactions.Transaction{
							Type:   protocol.PaymentTx,
							Header: transactions.Header{Sender: addr},
						},
					},
					ApplyData: transactions.ApplyData{
						ClosingAmount: basics.MicroAlgos{Raw: 10},
						EvalDelta: transactions.EvalDelta{
							GlobalDelta: basics.StateDelta{"k": {Action: 1, Bytes: "v", Uint: 2}},
							LocalDeltas: map[uint64]basics.StateDelta{0: {"lk": {Action: 2, Uint: 3}}},
							Logs:        []string{"log1"},
						},
					},
				},
				HasGenesisID:   true,
				HasGenesisHash: true,
			},
		},
	}

	t.Run("Block", func(t *testing.T) {
		raw := encodeJSONStrict(t, blk)
		var m model.Block
		decodeStrictJSON(t, raw, &m)
		require.NotNil(t, m.Round)
		require.Equal(t, basics.Round(42), *m.Round)
		require.NotNil(t, m.Transactions)
		require.Len(t, *m.Transactions, 1)
		require.Equal(t, addr.String(), (*m.Transactions)[0].Transaction.Sender)
	})

	t.Run("BlockHeader", func(t *testing.T) {
		raw := encodeJSONStrict(t, blk.BlockHeader)
		var m model.BlockHeader
		decodeStrictJSON(t, raw, &m)
		require.NotNil(t, m.Round)
		require.Equal(t, basics.Round(42), *m.Round)
	})

	t.Run("BlockCertificate", func(t *testing.T) {
		var cert agreement.Certificate
		cert.Round = 42
		raw := encodeJSONStrict(t, cert)
		var m model.BlockCertificate
		decodeStrictJSON(t, raw, &m)
		require.NotNil(t, m.Round)
		require.Equal(t, basics.Round(42), *m.Round)
	})

	t.Run("LedgerStateDelta", func(t *testing.T) {
		sd := ledgercore.StateDelta{
			Accts: ledgercore.AccountDeltas{
				Accts: []ledgercore.BalanceRecord{
					{
						Addr: addr,
						AccountData: ledgercore.AccountData{
							AccountBaseData: ledgercore.AccountBaseData{
								MicroAlgos: basics.MicroAlgos{Raw: 42},
								Status:     basics.Online,
							},
						},
					},
				},
				AppResources: []ledgercore.AppResourceRecord{
					{
						Aidx: 7,
						Addr: addr,
						Params: ledgercore.AppParamsDelta{
							Params: &basics.AppParams{
								ApprovalProgram: []byte{1},
								GlobalState:     basics.TealKeyValue{"gk": {Type: 1, Bytes: "bv"}},
							},
						},
					},
				},
				AssetResources: []ledgercore.AssetResourceRecord{
					{
						Aidx: 8,
						Addr: addr,
						Holding: ledgercore.AssetHoldingDelta{
							Holding: &basics.AssetHolding{Amount: 5, Frozen: true},
						},
					},
				},
			},
			KvMods:         map[string]ledgercore.KvValueDelta{"key": {Data: []byte{1}, OldData: []byte{2}}},
			Txids:          map[transactions.Txid]ledgercore.IncludedTransactions{txid: {LastValid: 100, Intra: 1}},
			Creatables:     map[basics.CreatableIndex]ledgercore.ModifiedCreatable{1: {Ctype: basics.AssetCreatable, Created: true, Creator: addr, Ndeltas: 1}},
			Hdr:            &blk.BlockHeader,
			StateProofNext: 50,
			PrevTimestamp:  999,
			Totals:         ledgercore.AccountTotals{Online: ledgercore.AlgoCount{Money: basics.MicroAlgos{Raw: 1000}, RewardUnits: 1}},
		}
		raw := encodeJSONStrict(t, sd)
		var m model.LedgerStateDelta
		decodeStrictJSON(t, raw, &m)
		require.NotNil(t, m.Header)
		require.Equal(t, basics.Round(42), *m.Header.Round)
		require.NotNil(t, m.Accounts)
		require.NotNil(t, m.Accounts.Accounts)
		require.Len(t, *m.Accounts.Accounts, 1)
		require.Equal(t, uint64(42), *(*m.Accounts.Accounts)[0].MicroAlgos)
	})

	t.Run("SourceMap", func(t *testing.T) {
		sm := logic.SourceMap{
			Version:    3,
			File:       "out.teal",
			SourceRoot: "/",
			Sources:    []string{"<body>"},
			Names:      []string{},
			Mappings:   "AAAA",
		}
		raw, err := json.Marshal(sm)
		require.NoError(t, err)
		var m model.SourceMap
		decodeStrictJSON(t, raw, &m)
		require.Equal(t, 3, m.Version)
		require.Equal(t, "AAAA", m.Mappings)
	})

	t.Run("NodeConfig", func(t *testing.T) {
		cfg := config.GetDefaultLocal()
		raw, err := json.Marshal(cfg)
		require.NoError(t, err)
		var m model.NodeConfig
		decodeStrictJSON(t, raw, &m)
		require.NotNil(t, m.Version)
		require.Equal(t, uint64(cfg.Version), *m.Version)
	})
}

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

// TestOpenAPIEnumsInSync verifies that protocol enum lists in algod.oas3.yml
// match the canonical Go definitions (TxType, basics.Status, SignedTxn sig types).
func TestOpenAPIEnumsInSync(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	oas3 := loadSpecJSON(t, "algod.oas3.yml")

	t.Run("TxType", func(t *testing.T) {
		var expected []string
		for _, name := range logic.TxnTypeNames {
			if name == string(protocol.UnknownTx) {
				continue
			}
			expected = append(expected, name)
		}
		slices.Sort(expected)

		txnTypeSchema := nestedMap(t, oas3, "components", "schemas", "TransactionType")
		require.Equal(t, expected, enumStrings(t, txnTypeSchema), "TransactionType enum out of sync with logic.TxnTypeNames")

		// Each value's name is the protocol constant's name without "Tx".
		names := map[protocol.TxType]string{
			protocol.PaymentTx:         "Payment",
			protocol.KeyRegistrationTx: "KeyRegistration",
			protocol.AssetConfigTx:     "AssetConfig",
			protocol.AssetTransferTx:   "AssetTransfer",
			protocol.AssetFreezeTx:     "AssetFreeze",
			protocol.ApplicationCallTx: "ApplicationCall",
			protocol.StateProofTx:      "StateProof",
			protocol.HeartbeatTx:       "Heartbeat",
		}
		values, _ := txnTypeSchema["enum"].([]any)
		varnames, ok := txnTypeSchema["x-enum-varnames"].([]any)
		require.True(t, ok, "TransactionType needs x-enum-varnames")
		require.Len(t, varnames, len(values))
		got := map[protocol.TxType]string{}
		for i, v := range values {
			got[protocol.TxType(v.(string))] = varnames[i].(string)
		}
		require.Equal(t, names, got, "TransactionType x-enum-varnames out of sync with the protocol constants")
	})

	t.Run("AccountStatus", func(t *testing.T) {
		var expected []string
		for s := basics.Status(0); s.String() != ""; s++ {
			expected = append(expected, s.String())
		}
		slices.Sort(expected)

		statusSchema := nestedMap(t, oas3, "components", "schemas", "AccountStatus")
		require.Equal(t, expected, enumStrings(t, statusSchema), "AccountStatus enum out of sync with basics.Status")
	})

	t.Run("SigType", func(t *testing.T) {
		stxnFields := make(map[string]reflect.Type)
		collectWireFields(reflect.TypeFor[transactions.SignedTxn](), "codec", stxnFields)
		var expected []string
		for tag := range stxnFields {
			if tag == "txn" || tag == "sgnr" {
				continue
			}
			expected = append(expected, tag)
		}
		slices.Sort(expected)

		acctSigSchema := nestedMap(t, oas3, "components", "schemas", "SigType")
		require.Equal(t, expected, enumStrings(t, acctSigSchema), "SigType enum out of sync with transactions.SignedTxn")
	})

	t.Run("LogicSigDelegationType", func(t *testing.T) {
		lsigFields := make(map[string]reflect.Type)
		collectWireFields(reflect.TypeFor[transactions.LogicSig](), "codec", lsigFields)
		var expected []string
		for tag := range lsigFields {
			if tag == "l" || tag == "arg" {
				continue
			}
			expected = append(expected, tag)
		}
		slices.Sort(expected)

		schema := nestedMap(t, oas3, "components", "schemas", "LogicSigDelegationType")
		require.Equal(t, expected, enumStrings(t, schema), "LogicSigDelegationType enum out of sync with transactions.LogicSig")
	})

	t.Run("DeltaAction", func(t *testing.T) {
		// Each value's name is the Go constant's name without "Action".
		expected := map[basics.DeltaAction]string{
			basics.SetBytesAction: "SetBytes",
			basics.SetUintAction:  "SetUint",
			basics.DeleteAction:   "Delete",
		}
		schema := nestedMap(t, oas3, "components", "schemas", "DeltaAction")
		values, ok := schema["enum"].([]any)
		require.True(t, ok)
		names, ok := schema["x-enum-varnames"].([]any)
		require.True(t, ok, "DeltaAction needs x-enum-varnames")
		require.Len(t, names, len(values))
		got := map[basics.DeltaAction]string{}
		for i, v := range values {
			got[basics.DeltaAction(v.(float64))] = names[i].(string)
		}
		require.Equal(t, expected, got, "DeltaAction enum out of sync with basics.DeltaAction")
	})

	t.Run("ResourceRefType", func(t *testing.T) {
		// Each value is a field's codec tag, and its x-enum-varnames entry is the field's name.
		rr := reflect.TypeFor[transactions.ResourceRef]()
		expected := map[string]string{}
		for i := 0; i < rr.NumField(); i++ {
			f := rr.Field(i)
			if f.IsExported() {
				expected[strings.Split(f.Tag.Get("codec"), ",")[0]] = f.Name
			}
		}
		schema := nestedMap(t, oas3, "components", "schemas", "ResourceRefType")
		values, ok := schema["enum"].([]any)
		require.True(t, ok)
		names, ok := schema["x-enum-varnames"].([]any)
		require.True(t, ok, "ResourceRefType needs x-enum-varnames")
		require.Len(t, names, len(values))
		got := map[string]string{}
		for i, v := range values {
			got[v.(string)] = names[i].(string)
		}
		require.Equal(t, expected, got, "ResourceRefType enum out of sync with transactions.ResourceRef")
	})
}

// TestOpenAPIExclusiveProperties checks that x-algorand-exclusive marks exactly the property sets
// of which a valid structure sets at most one, and that the enum its kinds reference lists
// properties of the schema. TestOpenAPIEnumsInSync checks the enums against the Go structs:
// SigType lists the signature fields of transactions.SignedTxn, which checkTxnSigTypeCounts in
// data/transactions/verify allows at most one of; LogicSigDelegationType the delegation fields
// of transactions.LogicSig, which logicSigSanityCheckBatchPrep allows at most one of; and
// ResourceRefType the fields of transactions.ResourceRef, which ResourceRef.wellFormed allows
// at most one of.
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
// of its allOf parts. Without a name, the schema itself is the union, so the tag and the variants'
// properties must be all of its properties. For Transaction, each type's variant must be the
// embedded struct whose fields transactions.Transaction.WellFormed allows for that type.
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
// algod.oas3.yml (OpenAPI 3.1 source of truth) and generated algod.oas2.json.
func TestOpenAPISpecValidity(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	oas3Raw, oas3 := loadSpecRawAndJSON(t, "algod.oas3.yml")
	oas2 := loadSpecJSON(t, "algod.oas2.json")

	// algod.oas3.yml must be formatted as canonical JSON (2-space indent, sorted keys, trailing newline).
	// canonicalize.py writes this format; keep the two implementations in sync.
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
