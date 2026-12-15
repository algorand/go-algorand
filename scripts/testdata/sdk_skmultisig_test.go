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
// go test ../go-algorand/scripts/testdata/sdk_skmultisig_test.go
func TestSDKSKMultisigWire(t *testing.T) {
	// TestSKMultisigWire in data/transactions uses one Ed25519 member and zero salts.
	const pkHex = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
	const sigHex = "bf44041f3d87884709f619369508e21f37c9b5a8687c1d652b20a373e14727d9" +
		"4ab825fe3a13ff0f51b44e87ecd522c0680dafaa870bdd646bd8e8f40e5d8f01"
	pk, err := hex.DecodeString(pkHex)
	require.NoError(t, err)
	sig, err := hex.DecodeString(sigHex)
	require.NoError(t, err)
	child := types.SaltedKeySig{Scheme: types.SigScheme{'e', 'd'}, PublicKey: pk, Signature: sig}
	address := func(s types.SaltedKeySig) types.Address {
		prefix := append([]byte("PQA"), s.Scheme[:]...)
		return sha512.Sum512_256(append(append(prefix, byte(s.Salt)), s.PublicKey...))
	}
	policy := types.SKMultisigPolicy{
		Version:   types.SKMultisigVersion,
		Threshold: 1,
		Members:   []types.SKMultisigMember{{Address: address(child)}},
	}

	// Only the proof and outer envelope use MessagePack.
	var key bytes.Buffer
	require.NoError(t, binary.Write(&key, binary.BigEndian, policy.Version))
	require.NoError(t, binary.Write(&key, binary.BigEndian, policy.Threshold))
	require.NoError(t, binary.Write(&key, binary.BigEndian, policy.Members))
	const keyHex = "0100000000000000010000000000000000" +
		"7f60189a6b1aed03c28a4f652b899ef60aa51d28a5291baf16201ee33055573e"
	require.Equal(t, keyHex, hex.EncodeToString(key.Bytes()))

	proof := msgpack.Encode([]types.SaltedKeySig{child})
	const childHex = "83a2706bc420" + pkHex + "a3736368c4026564a3736967c440" + sigHex
	require.Equal(t, "91"+childHex, hex.EncodeToString(proof))
	ms := types.SaltedKeySig{Scheme: types.SigSchemeMultisig, PublicKey: key.Bytes(), Signature: proof}
	root := address(ms)
	require.Equal(t, "cba1b74954b49a3be0d672bf8c92664dd9746b34d69e43f63d2f33e1f2fe4754", hex.EncodeToString(root[:]))
	const msHex = "83a2706bc431" + keyHex + "a3736368c4026d73a3736967c47591" + childHex
	require.Equal(t, msHex, hex.EncodeToString(msgpack.Encode(ms)))

	partial := msgpack.Encode([]types.SaltedKeySig{child, {}, child})
	require.Equal(t, "93"+childHex+"80"+childHex, hex.EncodeToString(partial))
}
