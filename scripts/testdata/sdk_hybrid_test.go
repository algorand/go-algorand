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
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// After running scripts/export_sdk_types.py, run from go-algorand-sdk:
// go test ../go-algorand/scripts/testdata/sdk_hybrid_test.go
func TestSDKHybridWire(t *testing.T) {
	// TestHybridWire in data/transactions uses one Ed25519 member and zero salts.
	const pkHex = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
	const sigHex = "c4913ffe81103e7d5b63dc2cdf214284231de5909d4b60a98ef86bac402a97f0" +
		"6c3b795bbef3574d66f62a4fd730d9c4f3d006c50b1dfb522bb520f9a4cfd704"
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

	// Only the proof and outer envelope use MessagePack.
	var key bytes.Buffer
	require.NoError(t, binary.Write(&key, binary.BigEndian, policy.Threshold))
	require.NoError(t, binary.Write(&key, binary.BigEndian, policy.Members))
	const keyHex = "00000000000000010000000000000000" +
		"7f60189a6b1aed03c28a4f652b899ef60aa51d28a5291baf16201ee33055573e"
	require.Equal(t, keyHex, hex.EncodeToString(key.Bytes()))

	proof := msgpack.Encode([]types.SaltedKeySig{child})
	const childHex = "83a2706bc420" + pkHex + "a3736368c4026564a3736967c440" + sigHex
	require.Equal(t, "91"+childHex, hex.EncodeToString(proof))
	hs := types.SaltedKeySig{Scheme: types.SigSchemeHybrid, PublicKey: key.Bytes(), Signature: proof}
	root := address(hs)
	require.Equal(t, "e50b0955d93a771cfe78809bcc05e62aa87d4a2a2f0f695a57415b174bb41be7", hex.EncodeToString(root[:]))
	const hsHex = "83a2706bc430" + keyHex + "a3736368c4026873a3736967c47591" + childHex
	require.Equal(t, hsHex, hex.EncodeToString(msgpack.Encode(hs)))

	partial := msgpack.Encode([]types.SaltedKeySig{child, {}, child})
	require.Equal(t, "93"+childHex+"80"+childHex, hex.EncodeToString(partial))
}
