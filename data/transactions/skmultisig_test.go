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

package transactions

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestSKMultisigWire(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// One Ed25519 member, zero salts, delegating to the program 068101.
	const pkHex = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
	const sigHex = "bf44041f3d87884709f619369508e21f37c9b5a8687c1d652b20a373e14727d9" +
		"4ab825fe3a13ff0f51b44e87ecd522c0680dafaa870bdd646bd8e8f40e5d8f01"
	pk, err := hex.DecodeString(pkHex)
	require.NoError(t, err)
	sig, err := hex.DecodeString(sigHex)
	require.NoError(t, err)
	child := SaltedKeySig{Scheme: protocol.SigSchemeEd25519, PublicKey: pk, Signature: sig}
	policy := SKMultisigPolicy{
		Version:   SKMultisigVersion,
		Threshold: 1,
		Members:   []SKMultisigMember{{Address: child.Address()}},
	}
	key, err := policy.Encode()
	require.NoError(t, err)
	require.Equal(t, "0100000000000000010000000000000000"+
		"7f60189a6b1aed03c28a4f652b899ef60aa51d28a5291baf16201ee33055573e", hex.EncodeToString(key))
	proof, err := EncodeSKMultisigProof([]SaltedKeySig{child})
	require.NoError(t, err)
	require.Equal(t, "9183a2706bc420"+pkHex+"a3736368c4026564a3736967c440"+sigHex, hex.EncodeToString(proof))

	ms := SaltedKeySig{Scheme: protocol.SigSchemeMultisig, PublicKey: key, Signature: proof}
	root := ms.Address()
	require.Equal(t, "cba1b74954b49a3be0d672bf8c92664dd9746b34d69e43f63d2f33e1f2fe4754", hex.EncodeToString(root[:]))
	encoded := protocol.Encode(&ms)
	require.Len(t, encoded, 186)
	var decoded SaltedKeySig
	require.NoError(t, protocol.Decode(encoded, &decoded))
	require.Equal(t, ms, decoded)
}

func TestSKMultisigPolicy(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	p := SKMultisigPolicy{Version: 1, Threshold: math.MaxUint64, Members: make([]SKMultisigMember, 255)}
	p.Members[0] = SKMultisigMember{ExtraWeight: math.MaxUint64, Address: basics.Address{1}}
	p.Members[254] = SKMultisigMember{ExtraWeight: 0x0102, Address: basics.Address{31: 2}}
	key, err := p.Encode()
	require.NoError(t, err)
	require.Len(t, key, 10209)
	require.Equal(t, []byte{0, 0, 0, 0, 0, 0, 1, 2}, key[len(key)-40:len(key)-32])
	decoded, err := DecodeSKMultisigPolicy(key)
	require.NoError(t, err)
	require.Equal(t, p, decoded)

	for _, bad := range [][]byte{nil, key[:8], key[:9], key[1:], key[:len(key)-1], append(key, make([]byte, 40)...)} {
		_, err = DecodeSKMultisigPolicy(bad)
		require.Error(t, err)
	}
	for _, version := range []byte{0, 2} {
		key[0] = version
		_, err = DecodeSKMultisigPolicy(key)
		require.Error(t, err)
	}
	key[0] = 1
	clear(key[1:9])
	_, err = DecodeSKMultisigPolicy(key)
	require.Error(t, err)
	for _, bad := range []SKMultisigPolicy{
		{Version: 2, Threshold: 1, Members: p.Members},
		{Version: 1, Members: p.Members},
		{Version: 1, Threshold: 1},
		{Version: 1, Threshold: 1, Members: make([]SKMultisigMember, 256)},
	} {
		_, err = bad.Encode()
		require.Error(t, err)
	}
}

func TestSKMultisigProof(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for _, n := range []int{1, 3, 15, 16, 255} {
		slots := make([]SaltedKeySig, n)
		slots[n/2] = SaltedKeySig{
			Scheme:    protocol.SigSchemeEd25519,
			Salt:      255,
			PublicKey: make([]byte, 32),
			Signature: make([]byte, 64),
		}
		sig, err := EncodeSKMultisigProof(slots)
		require.NoError(t, err)
		decoded, err := DecodeSKMultisigProof(sig, n)
		require.NoError(t, err)
		require.Equal(t, slots, decoded)
		if n > 1 {
			require.Equal(t, byte(0x80), sig[len(sig)-1])
			_, err = DecodeSKMultisigProof(sig, n-1)
			require.Error(t, err)
		}
	}

	for _, bad := range [][]byte{
		nil, {0xc0}, {0x90}, {0x91}, {0x91, 0x80, 0x80},
		{0x91, 0xc0},                         // nil instead of a blank
		{0xdc, 0, 1, 0x80},                   // nonminimal array header
		{0x91, 0x81, 0xa3, 's', 'l', 't', 0}, // explicit zero
		{0x91, 0x82, 0xa3, 's', 'l', 't', 1, 0xa3, 's', 'l', 't', 1},     // duplicate field
		{0x91, 0x82, 0xa3, 's', 'l', 't', 1, 0xa2, 'p', 'k', 0xc4, 1, 1}, // wrong key order
		{0xdd, 0xff, 0xff, 0xff, 0xff},
	} {
		_, err := DecodeSKMultisigProof(bad, 1)
		require.Error(t, err, "%x", bad)
	}
	_, err := DecodeSKMultisigProof(append([]byte{0xdc, 1, 0}, bytes.Repeat([]byte{0x80}, 256)...), 256)
	require.Error(t, err)
	_, err = EncodeSKMultisigProof(make([]SaltedKeySig, 256))
	require.Error(t, err)
	_, err = EncodeSKMultisigProof(nil)
	require.Error(t, err)
}

func TestSKMultisigProofBounds(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// One array header byte and eight bytes per single-field map with a bin16 value.
	slots := []SaltedKeySig{
		{Signature: make([]byte, 16384)},
		{Signature: make([]byte, 16384)},
		{Signature: make([]byte, 16384-1-3*8)},
	}
	sig, err := EncodeSKMultisigProof(slots)
	require.NoError(t, err)
	require.Len(t, sig, 48*1024)
	_, err = DecodeSKMultisigProof(sig, 3)
	require.NoError(t, err)

	slots[2].Signature = append(slots[2].Signature, 1)
	_, err = EncodeSKMultisigProof(slots)
	require.ErrorIs(t, err, errSaltedKeySigTooLarge)
	_, err = DecodeSKMultisigProof(append(sig, 1), 3)
	require.ErrorIs(t, err, errSaltedKeySigTooLarge)
}

func FuzzSKMultisigProof(f *testing.F) {
	f.Add([]byte{0x91, 0x80}, uint8(1))
	f.Add([]byte{0x93, 0x80, 0x81, 0xa3, 's', 'l', 't', 1, 0x80}, uint8(3))
	f.Fuzz(func(t *testing.T, sig []byte, n uint8) {
		slots, err := DecodeSKMultisigProof(sig, int(n))
		if err != nil {
			return
		}
		require.Len(t, slots, int(n))
		encoded, err := EncodeSKMultisigProof(slots)
		require.NoError(t, err)
		require.Equal(t, sig, encoded)
	})
}
