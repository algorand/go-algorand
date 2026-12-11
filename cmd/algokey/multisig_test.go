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

package main

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

// TestSignMultisig signs for a version 1 multisig that holds its public keys alone, and is
// refused for one that holds anything the multisig that signMultisig builds would not hold.
func TestSignMultisig(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	key := crypto.GenerateSignatureSecrets(crypto.Seed{1})
	other := crypto.GenerateSignatureSecrets(crypto.Seed{2})
	msig := transactions.MultisigPreimageFromPKs(1, 1, []crypto.PublicKey{key.SignatureVerifier, other.SignatureVerifier})
	addr, err := msig.Address()
	require.NoError(t, err)
	txn := transactions.Transaction{Type: protocol.PaymentTx, Header: transactions.Header{Sender: addr}}

	signed, err := signMultisig(txn, msig, *key)
	require.NoError(t, err)
	require.NoError(t, transactions.MultisigVerify(txn, crypto.Digest(addr), signed))

	for _, tc := range []struct {
		name   string
		change func(*transactions.MultisigSig)
		want   string
	}{
		{"salt", func(m *transactions.MultisigSig) { m.Salt = 1 }, "field not supported"},
		{"extra weight", func(m *transactions.MultisigSig) { m.Subsigs[0].ExtraWeight = 1 }, "field not supported"},
		{"sksig", func(m *transactions.MultisigSig) { m.Subsigs[1].SKsig.Scheme = protocol.SigSchemeEd25519 }, "field not supported"},
		{"version 2", func(m *transactions.MultisigSig) { m.Version = 2 }, "unknown version"},
	} {
		changed := msig
		changed.Subsigs = slices.Clone(msig.Subsigs)
		tc.change(&changed)
		_, err := signMultisig(txn, changed, *key)
		require.ErrorContains(t, err, tc.want, tc.name)
	}
}
