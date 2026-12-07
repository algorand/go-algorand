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
	"reflect"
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
		require.Equal(t, model.TransactionTypePay, m.Transaction.Type)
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
