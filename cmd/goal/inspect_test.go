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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestInspect(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	var err error

	var empty transactions.SignedTxn
	_, err = inspectTxn(empty)
	require.NoError(t, err)

	var payment transactions.SignedTxn
	crypto.RandBytes(payment.Sig[:])
	payment.Txn.Type = protocol.PaymentTx
	crypto.RandBytes(payment.Txn.Sender[:])
	crypto.RandBytes(payment.Txn.Receiver[:])
	payment.Txn.Fee.Raw = crypto.RandUint64()
	payment.Txn.Amount.Raw = crypto.RandUint64()
	payment.Txn.FirstValid = basics.Round(crypto.RandUint64())
	payment.Txn.LastValid = basics.Round(crypto.RandUint64())
	_, err = inspectTxn(payment)
	require.NoError(t, err)

	var keyreg transactions.SignedTxn
	crypto.RandBytes(keyreg.Sig[:])
	keyreg.Txn.Type = protocol.KeyRegistrationTx
	crypto.RandBytes(keyreg.Txn.Sender[:])
	keyreg.Txn.Fee.Raw = crypto.RandUint64()
	keyreg.Txn.FirstValid = basics.Round(crypto.RandUint64())
	keyreg.Txn.LastValid = basics.Round(crypto.RandUint64())
	crypto.RandBytes(keyreg.Txn.VotePK[:])
	crypto.RandBytes(keyreg.Txn.SelectionPK[:])
	_, err = inspectTxn(keyreg)
	require.NoError(t, err)

	var full transactions.SignedTxn
	crypto.RandBytes(full.Sig[:])
	full.Msig.Version = uint8(crypto.RandUint64())
	full.Msig.Salt = basics.AddressSalt(crypto.RandUint64())
	full.Msig.Threshold = crypto.RandUint64()
	full.Msig.Subsigs = make([]transactions.MultisigSubsig, 2)
	crypto.RandBytes(full.Msig.Subsigs[0].Key[:])
	crypto.RandBytes(full.Msig.Subsigs[0].Sig[:])
	crypto.RandBytes(full.Msig.Subsigs[1].Key[:])
	crypto.RandBytes(full.Msig.Subsigs[1].Sig[:])
	full.Msig.Subsigs[1].Scheme = protocol.SigSchemeFalcon1024
	full.Msig.Subsigs[1].ExtraWeight = crypto.RandUint64()
	full.Msig.Subsigs[1].SKsig = transactions.SaltedKeySig{
		Scheme:    protocol.SigSchemeFalcon1024,
		Salt:      3,
		PublicKey: []byte{1, 2, 3},
		Signature: []byte{4, 5, 6},
	}
	full.Txn.Type = protocol.UnknownTx
	crypto.RandBytes(full.Txn.Sender[:])
	full.Txn.Fee.Raw = crypto.RandUint64()
	full.Txn.FirstValid = basics.Round(crypto.RandUint64())
	full.Txn.LastValid = basics.Round(crypto.RandUint64())
	full.Txn.Note = make([]byte, 256)
	crypto.RandBytes(full.Txn.Note[:])
	full.Txn.GenesisID = "testid"
	crypto.RandBytes(full.Txn.GenesisHash[:])
	crypto.RandBytes(full.Txn.VotePK[:])
	crypto.RandBytes(full.Txn.SelectionPK[:])
	full.Txn.VoteFirst = basics.Round(crypto.RandUint64())
	full.Txn.VoteLast = basics.Round(crypto.RandUint64())
	full.Txn.VoteKeyDilution = crypto.RandUint64()
	full.Txn.Amount.Raw = crypto.RandUint64()
	crypto.RandBytes(full.Txn.Receiver[:])
	crypto.RandBytes(full.Txn.CloseRemainderTo[:])
	_, err = inspectTxn(full)
	require.NoError(t, err)

	var sksigSigned transactions.SignedTxn
	sksigSigned.Txn.Type = protocol.PaymentTx
	crypto.RandBytes(sksigSigned.Txn.Sender[:])
	crypto.RandBytes(sksigSigned.Txn.Receiver[:])
	sksigSigned.SKsig = transactions.SaltedKeySig{
		Scheme:    protocol.SigSchemeFalcon1024,
		Salt:      7,
		PublicKey: []byte{1, 2, 3},
		Signature: []byte{4, 5, 6},
	}
	_, err = inspectTxn(sksigSigned)
	require.NoError(t, err)

	var delegated transactions.SignedTxn
	delegated.Txn.Type = protocol.PaymentTx
	crypto.RandBytes(delegated.Txn.Sender[:])
	delegated.Lsig.Logic = []byte{1}
	delegated.Lsig.LMsig.Version = uint8(crypto.RandUint64())
	delegated.Lsig.LMsig.Salt = basics.AddressSalt(crypto.RandUint64())
	delegated.Lsig.LMsig.Threshold = crypto.RandUint64()
	delegated.Lsig.LMsig.Subsigs = make([]transactions.MultisigSubsig, 1)
	crypto.RandBytes(delegated.Lsig.LMsig.Subsigs[0].Key[:])
	crypto.RandBytes(delegated.Lsig.LMsig.Subsigs[0].Sig[:])
	delegated.Lsig.SKsig = transactions.SaltedKeySig{
		Scheme:    protocol.SigSchemeFalcon1024,
		Salt:      2,
		PublicKey: []byte{7, 8, 9},
		Signature: []byte{10, 11, 12},
	}
	sti, err := inspectTxn(delegated)
	require.NoError(t, err)
	encoded := string(protocol.EncodeJSON(sti))
	require.Contains(t, encoded, `"lmsig"`)
	require.Contains(t, encoded, `"pqsig"`)
	require.Contains(t, encoded, `"sch": "ZjE="`)
}
