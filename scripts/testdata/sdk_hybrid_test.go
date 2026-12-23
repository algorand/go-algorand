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

package types_test

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Run from go-algorand-sdk after running scripts/export_sdk_types.py.
// go test ../go-algorand/scripts/testdata/sdk_hybrid_test.go
func TestSDKHybridWire(t *testing.T) {
	// Match TestHybridWire in data/transactions for a delegation to program 068101.
	const pkHex = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
	const sigHex = "3774cadc65fa7873c2fdea5f63e6f41329536f32ce26fcfcf60427a429d7b584" +
		"8783de2e9bbe93f41acdd1eb17382a02c0f3980dce7d61aa1851088f0b34e205"
	pk, err := hex.DecodeString(pkHex)
	require.NoError(t, err)
	sig, err := hex.DecodeString(sigHex)
	require.NoError(t, err)
	child := types.SaltedKeySig{Scheme: types.SigScheme{'e', 'd'}, PublicKey: pk, Signature: sig}
	address := func(s types.SaltedKeySig) types.Address {
		prefix := append([]byte("PQA"), s.Scheme[:]...)
		return sha512.Sum512_256(append(append(prefix, byte(s.Salt)), s.PublicKey...))
	}
	policy := types.HybridPolicy{
		Threshold: 1,
		Members:   []types.HybridMember{{Address: address(child)}},
	}

	const memberHex = "7f60189a6b1aed03c28a4f652b899ef60aa51d28a5291baf16201ee33055573e"
	const keyHex = "82a16d9181a161c420" + memberHex + "a17401"
	key := msgpack.Encode(policy)
	require.Equal(t, keyHex, hex.EncodeToString(key))

	proof := msgpack.Encode([]types.SaltedKeySig{child})
	const childHex = "83a2706bc420" + pkHex + "a3736368c4026564a3736967c440" + sigHex
	require.Equal(t, "91"+childHex, hex.EncodeToString(proof))
	hs := types.SaltedKeySig{Scheme: types.SigSchemeHybrid, Salt: 1, PublicKey: key, Signature: proof}
	root := address(hs)
	require.Equal(t, "7786e9bb9a5295c09e40183c43ba2cd4a6b3170ccf200e8cd5e763ad89e2a614", hex.EncodeToString(root[:]))
	message := append([]byte("PQProgram"), root[:]...)
	message = append(message, 0x06, 0x81, 0x01)
	require.True(t, ed25519.Verify(pk, message, sig))

	const hsHex = "84a2706bc42c" + keyHex + "a3736368c4026873a3736967c47591" + childHex + "a3736c7401"
	encoded := msgpack.Encode(hs)
	require.Equal(t, hsHex, hex.EncodeToString(encoded))
	var decoded types.SaltedKeySig
	require.NoError(t, msgpack.Decode(encoded, &decoded))
	require.Equal(t, hs, decoded)

	// Only nonzero extra weights carry the "e" field.
	policy.Members[0].ExtraWeight = 1
	policy.Threshold = 2
	const weightedHex = "82a16d9182a161c420" + memberHex + "a16501a17402"
	require.Equal(t, weightedHex, hex.EncodeToString(msgpack.Encode(policy)))

	partial := msgpack.Encode([]types.SaltedKeySig{{}, child, {}})
	require.Equal(t, "9380"+childHex+"80", hex.EncodeToString(partial))
}
