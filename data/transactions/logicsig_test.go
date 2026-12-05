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
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestEncodedLogicSigArgsLen(t *testing.T) {
	partitiontest.PartitionTest(t)

	many := make(LogicSigArgs, EvalMaxArgs+1)
	many[0] = []byte{1}
	canonical := EncodeLogicSigArgs(LogicSigArgs{{1, 2, 3}})
	binSizes := LogicSigArgs{make([]byte, math.MaxUint8), make([]byte, math.MaxUint8+1), make([]byte, MaxLogicSigArgSize)}
	const invalid = -1
	for _, test := range []struct {
		name    string
		encoded []byte
		want    int
	}{
		{"no args", nil, 0},
		{"nil and empty args", EncodeLogicSigArgs(LogicSigArgs{nil, {}, {1}}), 1},
		{"bin8 and bin16", EncodeLogicSigArgs(binSizes), binSizes.Len()},
		{"largest fixarray", EncodeLogicSigArgs(many[:15]), 1},
		{"smallest array16", EncodeLogicSigArgs(many[:16]), 1},
		{"maximum count", EncodeLogicSigArgs(many[:EvalMaxArgs]), 1},
		{"too many args", EncodeLogicSigArgs(many), invalid},
		{"oversized arg", EncodeLogicSigArgs(LogicSigArgs{make([]byte, MaxLogicSigArgSize+1)}), invalid},
		{"nonminimal array16", append([]byte{0xdc, 0, 1}, canonical[1:]...), invalid},
		{"nonminimal array32", append([]byte{0xdd, 0, 0, 0, 1}, canonical[1:]...), invalid},
		{"nonminimal bin16", []byte{0x91, 0xc5, 0, 1, 1}, invalid},
		{"nonminimal bin32", append([]byte{0x91, 0xc6, 0, 0, 1, 0}, binSizes[1]...), invalid},
		{"map", []byte{0x81, 0xc0, 0xc4, 1, 1}, invalid},
		{"string arg", []byte{0x91, 0xa1, 'a'}, invalid},
		{"array arg", []byte{0x91, 0x91, 1}, invalid},
		{"truncated payload", canonical[:len(canonical)-1], invalid},
		{"missing second arg", append([]byte{0x92}, canonical[1:]...), invalid},
		{"trailing data", append(slices.Clone(canonical), 0), invalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			decoded, err := DecodeLogicSigArgs(test.encoded)
			if test.want == invalid {
				require.Error(t, err)
				require.Zero(t, encodedLogicSigArgsLen(test.encoded))
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, decoded.Len())
			require.Equal(t, decoded.Len(), encodedLogicSigArgsLen(test.encoded))
		})
	}
}

func TestLogicSigBlankAndHasProgram(t *testing.T) {
	partitiontest.PartitionTest(t)

	nonblankSig := crypto.Signature{}
	nonblankSig[0] = 1

	sksigFixture := makeSaltedKeySigTestFixture(t, 13, protocol.SigSchemeFalcon1024)

	tests := []struct {
		name       string
		lsig       LogicSig
		blank      bool
		hasProgram bool
	}{
		{
			name:  "zero value",
			blank: true,
		},
		{
			name:       "program",
			lsig:       LogicSig{Logic: []byte{1}},
			hasProgram: true,
		},
		{
			name: "args",
			lsig: LogicSig{Args: [][]byte{{}}},
		},
		{
			name: "signature",
			lsig: LogicSig{Sig: nonblankSig},
		},
		{
			name: "multisig",
			lsig: LogicSig{Msig: crypto.MultisigSig{Version: 1}},
		},
		{
			name: "logic multisig",
			lsig: LogicSig{LMsig: crypto.MultisigSig{Version: 1}},
		},
		{
			name: "pqsig",
			lsig: LogicSig{SKsig: sksigFixture.sksig},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.blank, test.lsig.Blank())
			require.Equal(t, test.hasProgram, test.lsig.HasProgram())
		})
	}
}

func TestLogicSigSaltedKeySigMsgpackRoundTrip(t *testing.T) {
	partitiontest.PartitionTest(t)

	for _, fixture := range makeSaltedKeySigTestFixtures(t, 11) {
		t.Run(fixture.name, func(t *testing.T) {
			lsig := LogicSig{
				Logic: []byte{1, 32, 1},
				Args:  [][]byte{{2, 3}},
				SKsig: fixture.sksig,
			}

			var decoded LogicSig
			left, err := decoded.UnmarshalMsg(lsig.MarshalMsg(nil))
			require.NoError(t, err)
			require.Empty(t, left)
			require.True(t, lsig.Equal(&decoded))
		})
	}
}

func TestLogicSigBlankSaltedKeySigOmitted(t *testing.T) {
	partitiontest.PartitionTest(t)

	lsig := LogicSig{Logic: []byte{1}}
	bts := lsig.MarshalMsg(nil)
	fields, isNil, bts, err := msgp.ReadMapHeaderBytes(bts)
	require.NoError(t, err)
	require.False(t, isNil)

	for ; fields > 0; fields-- {
		var field []byte
		field, bts, err = msgp.ReadMapKeyZC(bts)
		require.NoError(t, err)
		require.NotEqual(t, "pqsig", string(field))

		bts, err = msgp.Skip(bts)
		require.NoError(t, err)
	}
	require.Empty(t, bts)
}
