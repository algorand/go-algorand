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

package basics

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestMark(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	var none protocol.SigScheme
	cases := []struct {
		mark   Mark
		str    string
		hashed bool
	}{
		{Mark{}, "", false},
		{MarkEd25519, "e", false},
		{MarkMsig, "m", true},
		{MarkLsig, "l", true},
		{MarkApp, "a", true},
		{SaltedMark(protocol.SigSchemeMLDSA44), "sm4", true},
		{SaltedMark(protocol.SigSchemeLogicSig), "sls", true},
	}
	for _, c := range cases {
		require.Equal(t, c.str, c.mark.String())
		require.Equal(t, c.hashed, c.mark.IsHashedAddress(), c.str)
		require.Equal(t, c.str == "", c.mark.IsZero(), c.str)
	}

	// Only a salted-key Mark carries a scheme.
	require.False(t, MarkLsig.IsSalted())
	require.Equal(t, none, MarkLsig.SigScheme())
	m := SaltedMark(protocol.SigSchemeFalcon1024)
	require.True(t, m.IsSalted())
	require.Equal(t, protocol.SigSchemeFalcon1024, m.SigScheme())
}

func TestMarkUpdated(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	salted := SaltedMark(protocol.SigSchemeFalcon512)
	all := []Mark{{}, MarkEd25519, MarkMsig, MarkLsig, MarkApp, salted}
	for _, m := range all {
		for _, used := range all {
			got := m.Updated(used)
			switch {
			case used.IsZero():
				// apply.Rekey passes the AuthAddr's own Mark, which may be
				// unknown. That adds nothing, so the Mark stays.
				require.Equal(t, m, got, "%q then %q", m, used)
			case m.IsZero():
				// An unmarked address takes the first authorization.
				require.Equal(t, used, got, "%q then %q", m, used)
			case m == MarkEd25519 && used.IsHashedAddress():
				// A hashed-address use shows the Ed25519 Mark was forged.
				require.Equal(t, used, got, "%q then %q", m, used)
			default:
				// Otherwise the Mark stays, so a hashed-address Mark is never
				// replaced, not even by another hashed-address kind.
				require.Equal(t, m, got, "%q then %q", m, used)
			}
		}
	}
}

func TestMarkEncoding(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// An unmarked account encodes exactly as it did before marks existed.
	ad := AccountData{MicroAlgos: MicroAlgos{Raw: 7}}
	before := protocol.Encode(&ad)
	require.NotContains(t, string(before), "mark")

	ad.Mark = SaltedMark(protocol.SigSchemeFalcon512)
	ad.AuthMark = MarkApp
	var decoded AccountData
	require.NoError(t, protocol.Decode(protocol.Encode(&ad), &decoded))
	require.Equal(t, ad, decoded)
}
