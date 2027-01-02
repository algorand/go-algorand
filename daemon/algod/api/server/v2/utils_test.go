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
	"math"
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
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/ledger/simulation"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

// requireEveryFieldConverted checks that each field of full affects the result of convert, so that a
// field added to the API but not to the conversion is caught. Every field of full must be set, except
// for those excluded.
func requireEveryFieldConverted[M, S any](t *testing.T, full M, convert func(M) (S, error), excluded ...string) {
	t.Helper()
	expected, err := convert(full)
	require.NoError(t, err)
	for i := range reflect.TypeFor[M]().NumField() {
		name := reflect.TypeFor[M]().Field(i).Name
		if slices.Contains(excluded, name) {
			continue
		}
		require.False(t, reflect.ValueOf(full).Field(i).IsZero(), "%T.%s is not tested", full, name)
		without := full
		reflect.ValueOf(&without).Elem().Field(i).SetZero()
		converted, err := convert(without)
		require.NoError(t, err)
		require.NotEqual(t, expected, converted, "%T.%s is not converted", full, name)
	}
}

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

	holdingAmount, localUints := uint64(11), uint64(12)
	full := model.SimulateAccountOverride{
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
		Assets:                    &[]model.SimulateAssetHoldingOverride{{AssetID: 13, Amount: &holdingAmount, IsFrozen: &yes}},
		Apps: &[]model.SimulateAppLocalStateOverride{
			{AppID: 14, Schema: &model.ApplicationStateSchema{NumUint: localUints, NumByteSlice: 15}},
			{AppID: 16, OptOut: &yes},
		},
	}
	override, err := convertAccountOverride(full)
	require.NoError(t, err)
	requireEveryFieldConverted(t, full, convertAccountOverride, "Address")
	requireEveryFieldConverted(t, (*full.Assets)[0], func(holding model.SimulateAssetHoldingOverride) (simulation.AccountOverride, error) {
		return convertAccountOverride(model.SimulateAccountOverride{Assets: &[]model.SimulateAssetHoldingOverride{holding}})
	})
	requireEveryFieldConverted(t, model.SimulateAppLocalStateOverride{AppID: 14, Schema: (*full.Apps)[0].Schema, OptOut: &yes},
		func(local model.SimulateAppLocalStateOverride) (simulation.AccountOverride, error) {
			return convertAccountOverride(model.SimulateAccountOverride{Apps: &[]model.SimulateAppLocalStateOverride{local}})
		})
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
		Assets:            map[basics.AssetIndex]simulation.AssetHoldingOverride{13: {Amount: &holdingAmount, Frozen: &yes}},
		Apps: map[basics.AppIndex]simulation.AppLocalStateOverride{
			14: {Schema: &basics.StateSchema{NumUint: localUints, NumByteSlice: 15}},
			16: {OptOut: true},
		},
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

func TestConvertAppOverride(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	creator, sponsor, local := basics.Address{1}, basics.Address{2}, basics.Address{3}
	creatorStr, sponsorStr := creator.String(), sponsor.String()
	approval, clear := []byte{4}, []byte{5}
	extraPages, version := uint32(6), uint64(7)
	yes := true
	number := uint64(8)
	value := base64.StdEncoding.EncodeToString([]byte("value"))
	delta := func(key string, value model.EvalDelta) model.StateDelta {
		return model.StateDelta{{Key: base64.StdEncoding.EncodeToString([]byte(key)), Value: value}}
	}
	globalDelta := delta("global", model.EvalDelta{Action: uint64(basics.SetUintAction), Uint: &number})
	boxDelta := delta("box", model.EvalDelta{Action: uint64(basics.SetBytesAction), Bytes: &value})
	full := model.SimulateAppOverride{
		Creator:           &creatorStr,
		ApprovalProgram:   &approval,
		ClearStateProgram: &clear,
		GlobalStateSchema: &model.ApplicationStateSchema{NumUint: 9, NumByteSlice: 10},
		LocalStateSchema:  &model.ApplicationStateSchema{NumUint: 11, NumByteSlice: 12},
		ExtraProgramPages: &extraPages,
		Version:           &version,
		SizeSponsor:       &sponsorStr,
		ForeignBoxReads:   &yes,
		GlobalStateDelta:  &globalDelta,
		LocalStateDelta: &[]model.AccountStateDelta{{
			Address: local.String(),
			Delta:   delta("local", model.EvalDelta{Action: uint64(basics.DeleteAction)}),
		}},
		BoxDelta: &boxDelta,
	}
	expected := simulation.AppOverride{
		Creator:           creator,
		ApprovalProgram:   approval,
		ClearStateProgram: clear,
		GlobalStateSchema: &basics.StateSchema{NumUint: 9, NumByteSlice: 10},
		LocalStateSchema:  &basics.StateSchema{NumUint: 11, NumByteSlice: 12},
		ExtraProgramPages: &extraPages,
		Version:           &version,
		SizeSponsor:       &sponsor,
		ForeignBoxReads:   &yes,
		GlobalDelta:       basics.StateDelta{"global": {Action: basics.SetUintAction, Uint: number}},
		LocalDeltas:       map[basics.Address]basics.StateDelta{local: {"local": {Action: basics.DeleteAction}}},
		BoxDelta:          basics.StateDelta{"box": {Action: basics.SetBytesAction, Bytes: "value"}},
	}
	// FamilyBoxAccess is set separately, to tell it apart from ForeignBoxReads
	override, err := convertAppOverride(full)
	require.NoError(t, err)
	require.Equal(t, expected, override)
	full.FamilyBoxAccess, expected.FamilyBoxAccess = &yes, &yes
	override, err = convertAppOverride(full)
	require.NoError(t, err)
	require.Equal(t, expected, override)
	requireEveryFieldConverted(t, full, convertAppOverride, "Id")

	// Omitted fields are left unset, but an empty program is not the same as an omitted one
	override, err = convertAppOverride(model.SimulateAppOverride{ApprovalProgram: &[]byte{}})
	require.NoError(t, err)
	require.Equal(t, simulation.AppOverride{ApprovalProgram: []byte{}}, override)
}

func TestConvertAssetOverride(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	addrs := []basics.Address{{1}, {2}, {3}, {4}, {5}}
	strs := make([]string, len(addrs))
	for i, addr := range addrs {
		strs[i] = addr.String()
	}
	total, decimals, yes := uint64(6), uint32(7), true
	unitName, name, url := "unit", "name", "url"
	hash := []byte{31: 8}
	full := model.SimulateAssetOverride{
		Creator:       &strs[0],
		Total:         &total,
		Decimals:      &decimals,
		DefaultFrozen: &yes,
		UnitName:      &unitName,
		Name:          &name,
		Url:           &url,
		MetadataHash:  &hash,
		Manager:       &strs[1],
		Reserve:       &strs[2],
		Freeze:        &strs[3],
		Clawback:      &strs[4],
	}
	expected := simulation.AssetOverride{
		Creator:       addrs[0],
		Total:         &total,
		Decimals:      &decimals,
		DefaultFrozen: &yes,
		UnitName:      &unitName,
		AssetName:     &name,
		URL:           &url,
		MetadataHash:  &[32]byte{31: 8},
		Manager:       &addrs[1],
		Reserve:       &addrs[2],
		Freeze:        &addrs[3],
		Clawback:      &addrs[4],
	}
	override, err := convertAssetOverride(full)
	require.NoError(t, err)
	require.Equal(t, expected, override)
	requireEveryFieldConverted(t, full, convertAssetOverride, "Id", "UnitNameB64", "NameB64", "UrlB64")

	unitNameB64, nameB64, urlB64 := []byte(unitName), []byte(name), []byte(url)
	full.UnitName, full.Name, full.Url = nil, nil, nil
	full.UnitNameB64, full.NameB64, full.UrlB64 = &unitNameB64, &nameB64, &urlB64
	override, err = convertAssetOverride(full)
	require.NoError(t, err)
	require.Equal(t, expected, override)

	override, err = convertAssetOverride(model.SimulateAssetOverride{})
	require.NoError(t, err)
	require.Equal(t, simulation.AssetOverride{}, override)
}

// TestConvertZeroCreator checks that an explicit zero creator is not taken to be an omitted one.
func TestConvertZeroCreator(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	zero := basics.Address{}.String()
	for name, overrides := range map[string]model.SimulateStateOverrides{
		"app 1":   {Apps: &[]model.SimulateAppOverride{{Id: 1, Creator: &zero}}},
		"asset 1": {Assets: &[]model.SimulateAssetOverride{{Id: 1, Creator: &zero}}},
	} {
		_, err := convertStateOverrides(&overrides)
		require.EqualError(t, err, "invalid state override: "+name+": creator must not be the zero address")
	}
}

func TestConvertBlockOverride(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	timestamp := int64(1)
	seed := []byte{31: 2}
	proposer, feeSink := basics.Address{3}, basics.Address{4}
	proposerStr, feeSinkStr := proposer.String(), feeSink.String()
	fees, bonus, payout := uint64(5), uint64(6), uint64(7)
	full := model.SimulateBlockOverride{
		Timestamp:      &timestamp,
		Seed:           &seed,
		Proposer:       &proposerStr,
		FeeSink:        &feeSinkStr,
		FeesCollected:  &fees,
		Bonus:          &bonus,
		ProposerPayout: &payout,
	}
	override, err := convertBlockOverride(full)
	require.NoError(t, err)
	require.Equal(t, simulation.BlockOverride{
		TimeStamp:      &timestamp,
		Seed:           &committee.Seed{31: 2},
		Proposer:       &proposer,
		FeeSink:        &feeSink,
		FeesCollected:  &basics.MicroAlgos{Raw: fees},
		Bonus:          &basics.MicroAlgos{Raw: bonus},
		ProposerPayout: &basics.MicroAlgos{Raw: payout},
	}, override)
	requireEveryFieldConverted(t, full, convertBlockOverride, "Round")

	override, err = convertBlockOverride(model.SimulateBlockOverride{})
	require.NoError(t, err)
	require.Equal(t, simulation.BlockOverride{}, override)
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

// TestDecodeSimulateRequestSurrogates checks that strings in JSON state overrides may contain
// surrogate pair escapes, which go-codec decodes incorrectly.
func TestDecodeSimulateRequestSurrogates(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	decodeAsset := func(fields string) (model.SimulateAssetOverride, error) {
		request, err := decodeSimulateRequest(fmt.Appendf(nil,
			`{"state-overrides":{"assets":[{"id":1,%s}]},"txn-groups":[{}]}`, fields))
		if err != nil {
			return model.SimulateAssetOverride{}, err
		}
		return (*request.StateOverrides.Assets)[0], nil
	}

	for _, tc := range []struct{ escaped, expected string }{
		{`\ud83d\ude00`, "\U0001f600"},
		{`\uD83D\uDE00`, "\U0001f600"},
		{`a\ud83d\ude00\ud83d\ude01b`, "a\U0001f600\U0001f601b"},
		{`\ud800\udc00\udbff\udfff`, "\U00010000\U0010ffff"},
		// An escaped backslash is not part of the escape that seems to follow it
		{`\\ud83d\\ude00`, `\ud83d\ude00`},
		{`\\\ud83d\ude00`, "\\\U0001f600"},
		{`\u00e9\n\"\ufffd\u005c`, "\u00e9\n\"\ufffd\\"},
		{"\U0001f600", "\U0001f600"},
	} {
		// Integers are not affected
		asset, err := decodeAsset(fmt.Sprintf(`"name":"%s","unit-name":"%[1]s","total":18446744073709551615,"url":"%[1]s"`, tc.escaped))
		require.NoError(t, err, tc.escaped)
		require.Equal(t, tc.expected, *asset.Name, tc.escaped)
		require.Equal(t, tc.expected, *asset.UnitName, tc.escaped)
		require.Equal(t, tc.expected, *asset.Url, tc.escaped)
		require.Equal(t, uint64(math.MaxUint64), *asset.Total)
	}

	for _, unpaired := range []string{
		`\ud83d`, `\ude00`, `\ud83dx`, `\ud83d\u0041`, `\ud83d\ud83d`, `\ud83d\\ude00`, `\ude00\ud83d`,
	} {
		_, err := decodeAsset(fmt.Sprintf(`"name":"%s"`, unpaired))
		require.ErrorContains(t, err, "unpaired surrogate "+unpaired[:6], unpaired)
		require.ErrorContains(t, err, "use a -b64 field", unpaired)
	}
}

// TestDecodeSimulateRequestDuplicateKeys checks that duplicate keys in state overrides are rejected,
// since go-codec would merge their values.
func TestDecodeSimulateRequestDuplicateKeys(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	str := func(s string) []byte { return msgp.AppendString(nil, s) }
	object := func(keysAndValues ...[]byte) []byte {
		return append(msgp.AppendMapHeader(nil, uint32(len(keysAndValues)/2)), bytes.Join(keysAndValues, nil)...)
	}
	list := func(elements ...[]byte) []byte {
		return append(msgp.AppendArrayHeader(nil, uint32(len(elements))), bytes.Join(elements, nil)...)
	}
	one := msgp.AppendUint64(nil, 1)
	groups := list(object())

	for name, tc := range map[string]struct {
		json    string
		msgpack []byte
		err     string
	}{
		"list": {
			json: `{"accounts":[{"address":"A","assets":[{"asset-id":1}]}],"accounts":[{"address":"B"}]}`,
			msgpack: object(
				str("accounts"), list(object(str("address"), str("A"), str("assets"), list(object(str("asset-id"), one)))),
				str("accounts"), list(object(str("address"), str("B")))),
			err: `duplicate key "accounts"`,
		},
		"not adjacent": {
			json:    `{"accounts":[],"apps":[{"id":1}],"accounts":[]}`,
			msgpack: object(str("accounts"), list(), str("apps"), list(object(str("id"), one)), str("accounts"), list()),
			err:     `duplicate key "accounts"`,
		},
		"null": {
			json:    `{"accounts":[],"accounts":null}`,
			msgpack: object(str("accounts"), list(), str("accounts"), []byte{0xc0}),
			err:     `duplicate key "accounts"`,
		},
		"nested": {
			json:    `{"apps":[{"id":1},{"global-state-schema":{"num-uint":1,"num-uint":1}}]}`,
			msgpack: object(str("apps"), list(object(str("id"), one), object(str("global-state-schema"), object(str("num-uint"), one, str("num-uint"), one)))),
			err:     `duplicate key "num-uint"`,
		},
		"after nested": {
			json:    `{"apps":[{"id":1,"global-state-schema":{"num-uint":1},"id":1}]}`,
			msgpack: object(str("apps"), list(object(str("id"), one, str("global-state-schema"), object(str("num-uint"), one), str("id"), one))),
			err:     `duplicate key "id"`,
		},
		// The msgpack form is a key of binary type, which is decoded as a string
		"escaped": {
			json:    `{"accounts":[],"\u0061ccounts":[]}`,
			msgpack: object(str("accounts"), list(), msgp.AppendBytes(nil, []byte("accounts")), list()),
			err:     `duplicate key "accounts"`,
		},
		// Field names are case-sensitive
		"case": {
			json:    `{"accounts":[],"Accounts":[]}`,
			msgpack: object(str("accounts"), list(), str("Accounts"), list()),
			err:     "no matching struct field",
		},
		// The same key may occur in different objects
		"distinct objects": {
			json:    `{"apps":[{"id":1},{"id":1}],"assets":[{"id":1}]}`,
			msgpack: object(str("apps"), list(object(str("id"), one), object(str("id"), one)), str("assets"), list(object(str("id"), one))),
		},
		// Only keys are compared
		"values": {
			json:    `{"accounts":[{"address":"address","status":"address"}]}`,
			msgpack: object(str("accounts"), list(object(str("address"), str("address"), str("status"), str("address")))),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, data := range [][]byte{
				fmt.Appendf(nil, `{"state-overrides":%s,"txn-groups":[{}]}`, tc.json),
				object(str("state-overrides"), tc.msgpack, str("txn-groups"), groups),
			} {
				_, err := decodeSimulateRequest(data)
				if tc.err == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, tc.err)
				}
			}
		})
	}

	// go-codec finds a field by searching for its name in an encoded list of the sorted names, in which
	// each is preceded by a byte derived from its length and first character, and followed by 0xff and
	// a two byte index. A key that spans several entries of the list matches the last one, provided
	// that its own length gives the byte that precedes the first one.
	var alias, jsonAlias string
	for i, field := range []string{"extra-program-pages", "family-box-access", "foreign-box-reads", "global-state-delta"} {
		if i > 0 {
			index := 3 + i // that of the previous field in model.SimulateAppOverride
			preceding := string([]byte{0xfe - field[0]&63 - byte(len(field))})
			alias += "\xff\x00" + string(rune(index)) + preceding
			jsonAlias += fmt.Sprintf("\xff\\u0000\\u%04x", index) + preceding
		}
		alias += field
		jsonAlias += field
	}
	aliased := object(str("apps"), list(object(str("global-state-delta"), list(object()), str(alias), list())))
	aliasedJSON := `{"apps":[{"global-state-delta":[{}],"` + jsonAlias + `":[]}]}`
	var decoded model.SimulateStateOverrides
	require.NoError(t, decode(protocol.CodecHandle, aliased, &decoded))
	require.Empty(t, *(*decoded.Apps)[0].GlobalStateDelta)
	decoded = model.SimulateStateOverrides{}
	require.NoError(t, decode(protocol.JSONStrictHandle, []byte(aliasedJSON), &decoded))
	require.Empty(t, *(*decoded.Apps)[0].GlobalStateDelta)
	for _, data := range [][]byte{
		object(str("state-overrides"), aliased, str("txn-groups"), groups),
		[]byte(`{"state-overrides":` + aliasedJSON + `,"txn-groups":[{}]}`),
	} {
		_, err := decodeSimulateRequest(data)
		require.ErrorContains(t, err, "unknown key")
	}

	// state-overrides itself may not be repeated, even as null
	for _, data := range []string{
		`{"state-overrides":{},"txn-groups":[{}],"state-overrides":{}}`,
		`{"state-overrides":{},"state-overrides":null,"txn-groups":[{}]}`,
		` { "txn-groups" : [{}] , "state-overrides" : null , "state\u002doverrides" : {} } `,
	} {
		_, err := decodeSimulateRequest([]byte(data))
		require.ErrorIs(t, err, errRepeatedStateOverrides, data)
	}
	for _, second := range [][]byte{object(), {0xc0}} {
		_, err := decodeSimulateRequest(object(str("state-overrides"), object(), str("txn-groups"), groups, str("state-overrides"), second))
		require.ErrorIs(t, err, errRepeatedStateOverrides)
	}
	// Other fields may still be repeated, and may contain the name
	note := base64.StdEncoding.EncodeToString([]byte("x"))
	request, err := decodeSimulateRequest(fmt.Appendf(nil,
		`{"round":1,"round":2,"state-overrides":{},"txn-groups":[{"txns":[{"txn":{"note":"%s","type":"\"state-overrides\\"}},{"txn":{"type":"state-overrides"}}]}]}`, note))
	require.NoError(t, err)
	require.Equal(t, basics.Round(2), request.Round)
	_, err = decodeSimulateRequest(object(str("round"), one, str("round"), one, str("txn-groups"), groups))
	require.NoError(t, err)

	// The keys that are remembered are limited, both by object and by nesting
	var jsonKeys []string
	var msgpackKeys [][]byte
	for i := range maxStateOverrideFields + 1 {
		jsonKeys = append(jsonKeys, fmt.Sprintf(`"k%d":0`, i))
		msgpackKeys = append(msgpackKeys, str(fmt.Sprintf("k%d", i)), one)
	}
	for _, data := range [][]byte{
		fmt.Appendf(nil, `{"state-overrides":{%s},"txn-groups":[{}]}`, strings.Join(jsonKeys, ",")),
		object(str("state-overrides"), object(msgpackKeys...), str("txn-groups"), groups),
	} {
		_, err = decodeSimulateRequest(data)
		require.ErrorContains(t, err, "object has more than")
	}
	nested := strings.Repeat(`{"a":`, maxStateOverridesDepth+1) + "0" + strings.Repeat("}", maxStateOverridesDepth+1)
	_, err = decodeSimulateRequest([]byte(`{"state-overrides":` + nested + `,"txn-groups":[{}]}`))
	require.ErrorContains(t, err, "nested deeper")
}
