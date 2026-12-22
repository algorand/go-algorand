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

package v2

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/daemon/algod/api/server/v2/generated/model"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/ledger/simulation"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestConvertAccountOverride(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	authAddr := basics.Address{1}
	authAddrStr := authAddr.String()
	voteKey := make([]byte, 32)
	voteKey[0] = 2
	selectionKey := make([]byte, 32)
	selectionKey[0] = 3
	stateProofKey := make([]byte, 64)
	stateProofKey[0] = 4
	balance := uint64(5)
	first, last := basics.Round(6), basics.Round(7)
	dilution := uint64(8)
	yes := true
	lastProposed, lastHeartbeat := basics.Round(9), basics.Round(10)
	status := "Online"

	override, err := convertAccountOverride(model.SimulateAccountOverride{
		Balance:                   &balance,
		AuthAddr:                  &authAddrStr,
		Status:                    &status,
		VoteParticipationKey:      &voteKey,
		SelectionParticipationKey: &selectionKey,
		StateProofKey:             &stateProofKey,
		VoteFirstValid:            &first,
		VoteLastValid:             &last,
		VoteKeyDilution:           &dilution,
		IncentiveEligible:         &yes,
		LastProposed:              &lastProposed,
		LastHeartbeat:             &lastHeartbeat,
	})
	require.NoError(t, err)
	online := basics.Online
	require.Equal(t, simulation.AccountOverride{
		Balance:           &basics.MicroAlgos{Raw: balance},
		AuthAddr:          &authAddr,
		Status:            &online,
		VoteID:            &crypto.OneTimeSignatureVerifier{2},
		SelectionID:       &crypto.VRFVerifier{3},
		StateProofID:      &merklesignature.Commitment{4},
		VoteFirstValid:    &first,
		VoteLastValid:     &last,
		VoteKeyDilution:   &dilution,
		IncentiveEligible: &yes,
		LastProposed:      &lastProposed,
		LastHeartbeat:     &lastHeartbeat,
	}, override)

	// Omitted fields are left unset
	override, err = convertAccountOverride(model.SimulateAccountOverride{})
	require.NoError(t, err)
	require.Equal(t, simulation.AccountOverride{}, override)

	statuses := map[string]basics.Status{
		"Offline":           basics.Offline,
		"Online":            basics.Online,
		"NotParticipating":  basics.NotParticipating,
		"Not Participating": basics.NotParticipating,
	}
	for str, expected := range statuses {
		override, err = convertAccountOverride(model.SimulateAccountOverride{Status: &str})
		require.NoError(t, err, str)
		require.Equal(t, expected, *override.Status, str)
	}

	badStatus := "Asleep"
	badAddr := "not an address"
	short := []byte{1}
	invalid := []struct {
		name     string
		override model.SimulateAccountOverride
		expected string
	}{
		{"bad status", model.SimulateAccountOverride{Status: &badStatus}, "unknown account status"},
		{"bad auth addr", model.SimulateAccountOverride{AuthAddr: &badAddr}, "auth-addr"},
		{"short vote key", model.SimulateAccountOverride{VoteParticipationKey: &short}, "vote participation key must be 32 bytes"},
		{"short selection key", model.SimulateAccountOverride{SelectionParticipationKey: &short}, "selection participation key must be 32 bytes"},
		{"short state proof key", model.SimulateAccountOverride{StateProofKey: &short}, "state proof key must be 64 bytes"},
	}
	for _, tc := range invalid {
		_, err = convertAccountOverride(tc.override)
		require.ErrorContains(t, err, tc.expected, tc.name)
	}
}

// setZeroValues sets every pointer reachable from v to a zero value. Byte slices are set to be empty,
// and other slices to a single element.
func setZeroValues(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		setZeroValues(v.Elem())
	case reflect.Slice:
		n := 1
		if v.Type().Elem().Kind() == reflect.Uint8 {
			n = 0
		}
		v.Set(reflect.MakeSlice(v.Type(), n, n))
		for i := range n {
			setZeroValues(v.Index(i))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			setZeroValues(v.Field(i))
		}
	}
}

func TestEncodeSimulateRequest(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	request := PreEncodedSimulateRequest{
		TxnGroups: []PreEncodedSimulateRequestTransactionGroup{{Txns: []transactions.SignedTxn{{
			Txn: transactions.Transaction{
				Type:             protocol.PaymentTx,
				Header:           transactions.Header{Sender: basics.Address{1}, Fee: basics.MicroAlgos{Raw: 1000}},
				PaymentTxnFields: transactions.PaymentTxnFields{Receiver: basics.Address{2}},
			},
		}}}},
		Round:             3,
		ExtraOpcodeBudget: 4,
		ExecTraceConfig:   simulation.ExecTraceConfig{Enable: true, Stack: true},
		FixSigners:        true,
	}

	// The encoding only differs from protocol.EncodeReflect for overrides with zero values
	encoded, err := EncodeSimulateRequest(request)
	require.NoError(t, err)
	require.Equal(t, protocol.EncodeReflect(&request), encoded)
	balance, addr := uint64(5), basics.Address{1}.String()
	request.StateOverrides = &model.SimulateStateOverrides{Accounts: &[]model.SimulateAccountOverride{{Address: addr, Balance: &balance}}}
	encoded, err = EncodeSimulateRequest(request)
	require.NoError(t, err)
	require.Equal(t, protocol.EncodeReflect(&request), encoded)

	// Every field of every override type survives when it is set to a zero value
	request.StateOverrides = nil
	setZeroValues(reflect.ValueOf(&request.StateOverrides).Elem())
	require.Zero(t, *(*request.StateOverrides.Accounts)[0].Balance)
	require.Zero(t, *(*(*request.StateOverrides.Accounts)[0].Apps)[0].Schema)
	encoded, err = EncodeSimulateRequest(request)
	require.NoError(t, err)
	decoded, err := decodeSimulateRequest(encoded)
	require.NoError(t, err)
	require.Equal(t, request, decoded)
}

// TestDecodeSimulateRequestOverrideLimit checks that the number of overrides is limited before they
// are decoded, for every list in a request.
func TestDecodeSimulateRequestOverrideLimit(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// wrap returns the encoding of a request in which overrides is the value of state-overrides
	wrapMsgpack := func(overrides []byte) []byte {
		b := msgp.AppendMapHeader(nil, 2)
		b = msgp.AppendString(b, "state-overrides")
		b = append(b, overrides...)
		b = msgp.AppendString(b, "txn-groups")
		return append(msgp.AppendArrayHeader(b, 1), 0x80)
	}
	wrapJSON := func(overrides string) []byte {
		return fmt.Appendf(nil, `{"state-overrides":%s,"txn-groups":[{}]}`, overrides)
	}

	paths := []string{
		"accounts", "accounts/assets", "accounts/apps", "apps", "apps/global-state-delta",
		"apps/local-state-delta", "apps/local-state-delta/delta", "apps/box-delta", "assets", "blocks",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			names := strings.Split(path, "/")
			// Each list above the innermost one has a single element
			limit := maxStateOverrideEntries - (len(names) - 1)
			for _, element := range []struct {
				msgpack byte
				json    string
			}{{0x80, "{}"}, {0xc0, "null"}} {
				encode := func(n int) [][]byte {
					list := msgp.AppendArrayHeader(nil, uint32(n))
					list = append(list, bytes.Repeat([]byte{element.msgpack}, n)...)
					jsonList := "[" + strings.TrimSuffix(strings.Repeat(element.json+",", n), ",") + "]"
					for i, name := range slices.Backward(names) {
						list = append(msgp.AppendString(msgp.AppendMapHeader(nil, 1), name), list...)
						jsonList = fmt.Sprintf("{%q:%s}", name, jsonList)
						if i > 0 {
							list = append(msgp.AppendArrayHeader(nil, 1), list...)
							jsonList = "[" + jsonList + "]"
						}
					}
					return [][]byte{wrapMsgpack(list), wrapJSON(jsonList)}
				}
				for _, data := range encode(limit) {
					_, err := decodeSimulateRequest(data)
					require.NoError(t, err)
				}
				for _, data := range encode(limit + 1) {
					_, err := decodeSimulateRequest(data)
					require.ErrorIs(t, err, errTooManyStateOverrides)
				}
			}
		})
	}

	// The largest valid request has the maximum number of both items and keys
	require.Zero(t, simulation.MaxStateOverrideKeys%simulation.MaxStateOverrides)
	keys := make(model.StateDelta, simulation.MaxStateOverrideKeys)
	for i := range keys {
		keys[i].Key = base64.StdEncoding.EncodeToString(fmt.Append(nil, i))
	}
	accounts := make([]model.SimulateAccountOverride, simulation.MaxStateOverrides-1)
	for i := range accounts {
		accounts[i].Address = basics.Address{byte(i), byte(i >> 8)}.String()
	}
	overrides := &model.SimulateStateOverrides{
		Accounts: &accounts,
		Apps:     &[]model.SimulateAppOverride{{Id: 1, GlobalStateDelta: &keys}},
	}
	encoded, err := EncodeSimulateRequest(PreEncodedSimulateRequest{
		TxnGroups:      []PreEncodedSimulateRequestTransactionGroup{{}},
		StateOverrides: overrides,
	})
	require.NoError(t, err)
	encodedJSON, err := json.Marshal(overrides)
	require.NoError(t, err)
	for _, data := range [][]byte{encoded, wrapJSON(string(encodedJSON))} {
		require.Less(t, len(data), MaxSimulateBytes)
		request, err := decodeSimulateRequest(data)
		require.NoError(t, err)
		require.Equal(t, overrides, request.StateOverrides)
		_, err = convertSimulationRequest(request)
		require.NoError(t, err)
	}

	// A map in place of a list could otherwise hold elements that are not counted
	entries := bytes.Repeat([]byte{0xc0}, 2*maxStateOverrideEntries)
	list := msgp.AppendMapHeader(msgp.AppendString([]byte{0x81}, "accounts"), maxStateOverrideEntries)
	_, err = decodeSimulateRequest(wrapMsgpack(append(list, entries...)))
	require.ErrorContains(t, err, "nil map key")
	list = msgp.AppendMapHeader(msgp.AppendString([]byte{0x81}, "accounts"), maxStateOverrideEntries)
	entries = bytes.Repeat([]byte{0x80}, 2*maxStateOverrideEntries)
	_, err = decodeSimulateRequest(wrapMsgpack(append(list, entries...)))
	require.ErrorAs(t, err, &msgp.TypeError{})
	_, err = decodeSimulateRequest(wrapJSON(`{"accounts":{null:null}}`))
	require.Error(t, err)

	// Nesting is limited
	_, err = decodeSimulateRequest(wrapMsgpack(append(bytes.Repeat([]byte{0x81, 0xa0}, 1000), 0xc0)))
	require.ErrorAs(t, err, &msgp.ErrMaxDepthExceeded{})

	// An omitted or null state-overrides is not an error
	for _, data := range [][]byte{wrapMsgpack([]byte{0xc0}), wrapJSON("null"), []byte(`{"txn-groups":[{}]}`)} {
		request, err := decodeSimulateRequest(data)
		require.NoError(t, err)
		require.Nil(t, request.StateOverrides)
	}
}
