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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestEncoding(t *testing.T) {
	partitiontest.PartitionTest(t)

	secrets := keypair()
	zeroPayment := Transaction{Type: protocol.PaymentTx, Header: Header{Sender: basics.Address{0x01}}}
	zeroKeyReg := Transaction{Type: protocol.KeyRegistrationTx, Header: Header{Sender: basics.Address{0x01}}}
	require.NotEqual(t, zeroPayment.ID(), zeroKeyReg.ID(), "payment and key reg have the same Txid -- domain separation is broken")

	stxn1 := zeroPayment.Sign(secrets)
	stxn2 := zeroKeyReg.Sign(secrets)

	ids := make(map[Txid]bool)
	ids[stxn1.ID()] = true
	ids[stxn2.ID()] = true
	require.Len(t, ids, 2, "Signed payment and signed key reg have the same Txid -- either domain separation or txid caching is broken")

	paymentBytes := protocol.Encode(&stxn1)
	keyRegBytes := protocol.Encode(&stxn2)

	bytes := make(map[crypto.Digest]bool)
	bytes[crypto.Hash(paymentBytes)] = true
	bytes[crypto.Hash(keyRegBytes)] = true
	require.Len(t, bytes, 2, "Encoding of a signed payment and a signed key reg were identical")

	var decodedPayment, decodedKeyReg SignedTxn
	require.NoError(t, protocol.Decode(paymentBytes, &decodedPayment), "error decoding encoded signed payment")
	require.NoError(t, protocol.Decode(keyRegBytes, &decodedKeyReg), "error decoding encoded signed keyreg")

	if decodedPayment.Txn.Type != protocol.PaymentTx {
		t.Errorf("decoding a signed payment gave a signedtxn of the wrong type: %v", decodedPayment.Txn)
	}
	if decodedKeyReg.Txn.Type != protocol.KeyRegistrationTx {
		t.Errorf("decoding a signed keyreg gave a signedtxn of the wrong type: %v", decodedKeyReg.Txn)
	}
}

func TestDecodeNil(t *testing.T) {
	partitiontest.PartitionTest(t)

	// This is a regression test for improper decoding of a nil SignedTxn.
	// This is a subtle case because decoding a msgpack nil does not run
	// SignedTxn.CodecDecodeSelf().
	nilEncoding := []byte{0xc0}

	var st SignedTxn
	err := protocol.Decode(nilEncoding, &st)
	if err == nil {
		// This function used to panic when run on a zero value of SignedTxn.
		st.ID()
	}
}

func TestSignedTxnInBlockHash(t *testing.T) {
	partitiontest.PartitionTest(t)

	var stib SignedTxnInBlock
	crypto.RandBytes(stib.Txn.Sender[:])
	require.Equal(t, crypto.HashObj(&stib), stib.Hash())
}

// TestSignedTxnHasSignature pins that every signature category counts as a
// signature, including a salted-key signature nested in the LogicSig, which relies on
// LogicSig.Blank covering the SKsig field.
func TestSignedTxnHasSignature(t *testing.T) {
	partitiontest.PartitionTest(t)

	fixture := makeSaltedKeySigTestFixture(t, 14, protocol.SigSchemeFalcon1024)
	nonblankSig := crypto.Signature{}
	nonblankSig[0] = 1

	tests := []struct {
		name         string
		stxn         SignedTxn
		hasSignature bool
	}{
		{name: "unsigned"},
		{name: "sig", stxn: SignedTxn{Sig: nonblankSig}, hasSignature: true},
		{name: "msig", stxn: SignedTxn{Msig: MultisigSig{Version: 1}}, hasSignature: true},
		{name: "pqsig", stxn: SignedTxn{SKsig: fixture.sksig}, hasSignature: true},
		{name: "lsig program", stxn: SignedTxn{Lsig: LogicSig{Logic: []byte{1}}}, hasSignature: true},
		{name: "lsig nested sksig only", stxn: SignedTxn{Lsig: LogicSig{SKsig: fixture.sksig}}, hasSignature: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.hasSignature, test.stxn.HasSignature())
		})
	}
}

func TestSignedTxnFeeFactorSaltedKeySignatureContribution(t *testing.T) {
	partitiontest.PartitionTest(t)

	fixture := makeSaltedKeySigTestFixture(t, 0, protocol.SigSchemeFalcon1024)
	proto := fixture.proto
	const falconSurcharge basics.Micros = 315_200
	const falconFee = 1e6 + falconSurcharge

	baseTxn := SignedTxn{Txn: fixture.txn}
	regularSigned := baseTxn
	regularSigned.Sig[0] = 1
	msigSigned := baseTxn
	msigSigned.Msig = MultisigSig{Version: 1}
	lsigSigned := baseTxn
	lsigSigned.Lsig = LogicSig{Logic: []byte{1}}
	unknownSKsigSigned := baseTxn
	unknownSKsigSigned.SKsig = SaltedKeySig{Scheme: protocol.SigScheme{'x', '1'}}
	sksigSigned := SignedTxn{Txn: fixture.txn, SKsig: fixture.sksig}
	delegatedSKsigSigned := baseTxn
	delegatedSKsigSigned.Lsig = LogicSig{Logic: []byte{1}, SKsig: fixture.sksig}
	edSaltedKeySig := SaltedKeySig{Scheme: protocol.SigSchemeEd25519}
	edSKsigSigned := SignedTxn{Txn: fixture.txn, SKsig: edSaltedKeySig}
	edDelegatedSKsigSigned := baseTxn
	edDelegatedSKsigSigned.Lsig = LogicSig{Logic: []byte{1}, SKsig: edSaltedKeySig}
	unknownDelegatedSKsigSigned := baseTxn
	unknownDelegatedSKsigSigned.Lsig = LogicSig{Logic: []byte{1}, SKsig: SaltedKeySig{Scheme: protocol.SigScheme{'x', '1'}}}
	rekeyedDelegatedSKsigSigned := delegatedSKsigSigned
	rekeyedDelegatedSKsigSigned.AuthAddr = basics.Address{2}
	programlessLsigSKsigSigned := regularSigned
	programlessLsigSKsigSigned.Lsig = LogicSig{SKsig: fixture.sksig}
	sksigAndRegularSigned := sksigSigned
	sksigAndRegularSigned.Sig[0] = 1
	regularSingletonHeartbeat := regularSigned
	regularSingletonHeartbeat.Txn.Type = protocol.HeartbeatTx
	regularSingletonHeartbeat.Txn.HeartbeatTxnFields = &HeartbeatTxnFields{}
	regularSingletonHeartbeat.Txn.PaymentTxnFields = PaymentTxnFields{}
	sksigSingletonHeartbeat := sksigSigned
	sksigSingletonHeartbeat.Txn.Type = protocol.HeartbeatTx
	sksigSingletonHeartbeat.Txn.HeartbeatTxnFields = &HeartbeatTxnFields{}
	sksigSingletonHeartbeat.Txn.PaymentTxnFields = PaymentTxnFields{}
	mixedSingletonHeartbeat := sksigAndRegularSigned
	mixedSingletonHeartbeat.Txn.Type = protocol.HeartbeatTx
	mixedSingletonHeartbeat.Txn.HeartbeatTxnFields = &HeartbeatTxnFields{}
	mixedSingletonHeartbeat.Txn.PaymentTxnFields = PaymentTxnFields{}
	sksigPaidSingletonHeartbeat := sksigSingletonHeartbeat
	sksigPaidSingletonHeartbeat.Txn.Fee = proto.MinFee()
	sksigGroupedHeartbeat := sksigSingletonHeartbeat
	sksigGroupedHeartbeat.Txn.Group = crypto.Digest{1}
	// A challenged heartbeat gets one min fee off, but still owes any signature
	// surcharge: only the base fee is discounted.
	challengedHeartbeat := regularSingletonHeartbeat
	challengedHeartbeat.Txn.HeartbeatTxnFields = &HeartbeatTxnFields{HbChallengeDiscount: true}
	sksigChallengedHeartbeat := sksigSingletonHeartbeat
	sksigChallengedHeartbeat.Txn.HeartbeatTxnFields = &HeartbeatTxnFields{HbChallengeDiscount: true}
	sksigChallengedGrouped := sksigChallengedHeartbeat
	sksigChallengedGrouped.Txn.Group = crypto.Digest{1}
	delegatedSKsigSingletonHeartbeat := sksigSingletonHeartbeat
	delegatedSKsigSingletonHeartbeat.SKsig = SaltedKeySig{}
	delegatedSKsigSingletonHeartbeat.Lsig = delegatedSKsigSigned.Lsig
	delegatedSKsigPaidSingletonHeartbeat := delegatedSKsigSingletonHeartbeat
	delegatedSKsigPaidSingletonHeartbeat.Txn.Fee = proto.MinFee()
	delegatedSKsigGroupedHeartbeat := delegatedSKsigSingletonHeartbeat
	delegatedSKsigGroupedHeartbeat.Txn.Group = crypto.Digest{1}

	factor := func(stxn SignedTxn) basics.Micros {
		t.Helper()
		f, err := stxn.FeeFactor(proto)
		require.NoError(t, err)
		return f
	}
	for _, stxn := range []SignedTxn{baseTxn, regularSigned, msigSigned, lsigSigned} {
		require.Equal(t, basics.Micros(1e6), factor(stxn))
	}
	require.Equal(t, basics.Micros(1e6), factor(unknownSKsigSigned))
	require.Equal(t, basics.Micros(1e6), factor(unknownDelegatedSKsigSigned))
	require.Equal(t, basics.Micros(1_003_200), factor(edSKsigSigned))
	require.Equal(t, basics.Micros(1_003_200), factor(edDelegatedSKsigSigned))
	require.Equal(t, falconFee, factor(sksigSigned))
	require.Equal(t, falconFee, factor(delegatedSKsigSigned))
	require.Equal(t, factor(delegatedSKsigSigned), factor(rekeyedDelegatedSKsigSigned))
	require.Equal(t, falconFee, factor(programlessLsigSKsigSigned))
	require.Equal(t, falconFee, factor(sksigAndRegularSigned))
	// With the explicit-discount rule a plain heartbeat pays the base fee (plus surcharges),
	// whether or not it is a singleton.
	require.Equal(t, basics.Micros(1e6), factor(regularSingletonHeartbeat))
	require.Equal(t, falconFee, factor(sksigSingletonHeartbeat))
	require.Equal(t, falconFee, factor(mixedSingletonHeartbeat))
	require.Equal(t, falconFee, factor(sksigPaidSingletonHeartbeat))
	// A LogicSig delegated by a salted-key signature owes the same surcharge as a
	// top-level salted-key signature, so its heartbeat behaves like
	// sksigSingletonHeartbeat regardless of fee.
	require.Equal(t, falconFee, factor(delegatedSKsigSingletonHeartbeat))
	require.Equal(t, falconFee, factor(delegatedSKsigPaidSingletonHeartbeat))
	require.Equal(t, falconFee, factor(sksigGroupedHeartbeat))
	require.Equal(t, falconFee, factor(delegatedSKsigGroupedHeartbeat))
	// The challenge discount removes exactly one min fee, leaving surcharges.
	require.Equal(t, basics.Micros(0), factor(challengedHeartbeat))
	require.Equal(t, falconSurcharge, factor(sksigChallengedHeartbeat))
	require.Equal(t, falconSurcharge, factor(sksigChallengedGrouped))

	requiredFee, _, overflow := proto.MinFee().FeeForUsage(factor(sksigSigned), 1e6, 0)
	require.False(t, overflow)
	require.Equal(t, uint64(1316), requiredFee.Raw)

	requiredDelegatedFee, _, overflow := proto.MinFee().FeeForUsage(factor(delegatedSKsigSigned), 1e6, 0)
	require.False(t, overflow)
	require.Equal(t, requiredFee, requiredDelegatedFee)

	// Two payments of 1003.2 microAlgos each need 2007 when pooled.
	usage, _, err := SummarizeFees(WrapSignedTxnsWithAD([]SignedTxn{edSKsigSigned, edDelegatedSKsigSigned}), proto)
	require.NoError(t, err)
	require.Equal(t, basics.Micros(2_006_400), usage)
	groupFee, _, overflow := proto.MinFee().FeeForUsage(usage, 1e6, 0)
	require.False(t, overflow)
	require.Equal(t, uint64(2007), groupFee.Raw)
}

// TestLogicSigSaltedKeySigFee checks that a program authorizing from an ls-scheme
// SaltedKeySig and its args are priced by the byte like those in a LogicSig, and
// carry no scheme surcharge or charge for argument encoding overhead.
func TestLogicSigSaltedKeySigFee(t *testing.T) {
	partitiontest.PartitionTest(t)

	proto := config.Consensus[protocol.ConsensusFuture]
	require.True(t, proto.TxnSizePricingEnabled())

	// Charging the Falcon surcharge here would make the off-curve form cost
	// more than the on-curve LogicSig it exists to replace.
	lsSKsigSigned := SignedTxn{SKsig: SaltedKeySig{
		Scheme:    protocol.SigSchemeLogicSig,
		PublicKey: make([]byte, proto.LogicSigMaxSize),
	}}
	factor, err := lsSKsigSigned.FeeFactor(proto)
	require.NoError(t, err)
	require.Equal(t, basics.Micros(1e6), factor)

	// A program is free up to the group's per-transaction allowance, whether it
	// sits in the Lsig or stands in for a salted-key signature's public key.
	group := WrapSignedTxnsWithAD([]SignedTxn{lsSKsigSigned})
	usage, _, err := SummarizeFees(group, proto)
	require.NoError(t, err)
	require.Equal(t, basics.Micros(1e6), usage)

	// Beyond it, the bytes are surcharged exactly as a LogicSig's are.
	overBy := 500
	lsOver := lsSKsigSigned
	lsOver.SKsig.PublicKey = make([]byte, int(proto.LogicSigMaxSize)+overBy)
	lsigOver := SignedTxn{Lsig: LogicSig{Logic: make([]byte, int(proto.LogicSigMaxSize)+overBy)}}

	lsUsage, _, err := SummarizeFees(WrapSignedTxnsWithAD([]SignedTxn{lsOver}), proto)
	require.NoError(t, err)
	lsigUsage, _, err := SummarizeFees(WrapSignedTxnsWithAD([]SignedTxn{lsigOver}), proto)
	require.NoError(t, err)
	require.Equal(t, lsigUsage, lsUsage)

	surcharge, _ := proto.PerByteTxnSurcharge.MulInt(overBy)
	require.Equal(t, basics.AddSaturate(basics.Micros(1e6), surcharge), lsUsage)

	freeSize := int(proto.LogicSigMaxSize)
	for _, test := range []struct {
		name    string
		sizes   []int
		charged int
	}{
		{"args at allowance exclude framing", []int{freeSize / 2, freeSize / 2}, 0},
		{"args above allowance", []int{freeSize / 2, freeSize/2 + 1}, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var args LogicSigArgs
			for _, size := range test.sizes {
				args = append(args, make([]byte, size))
			}
			sksig := lsSKsigSigned
			sksig.SKsig.Signature = EncodeLogicSigArgs(args)
			require.Greater(t, len(sksig.SKsig.Signature), args.Len())
			legacy := SignedTxn{Lsig: LogicSig{Logic: sksig.SKsig.PublicKey, Args: args}}

			sksigGroup := WrapSignedTxnsWithAD([]SignedTxn{sksig})
			legacyGroup := WrapSignedTxnsWithAD([]SignedTxn{legacy})
			expected := surchargeForBytes(t, proto, test.charged)
			require.Equal(t, expected, logicSigArgsFeeContribution(sksigGroup, proto))
			require.Equal(t, expected, logicSigArgsFeeContribution(legacyGroup, proto))
			sksigUsage, _, err := SummarizeFees(sksigGroup, proto)
			require.NoError(t, err)
			legacyUsage, _, err := SummarizeFees(legacyGroup, proto)
			require.NoError(t, err)
			require.Equal(t, legacyUsage, sksigUsage)
			require.Equal(t, basics.AddSaturate(basics.Micros(1e6), expected), sksigUsage)
		})
	}

	t.Run("legacy and salted-key args share the allowance", func(t *testing.T) {
		legacy := SignedTxn{Lsig: LogicSig{Logic: lsSKsigSigned.SKsig.PublicKey, Args: LogicSigArgs{make([]byte, freeSize/2)}}}
		sksig := lsSKsigSigned
		sksig.SKsig.Signature = EncodeLogicSigArgs(LogicSigArgs{make([]byte, freeSize+freeSize/2+1)})
		mixed := WrapSignedTxnsWithAD([]SignedTxn{legacy, sksig})
		expected := surchargeForBytes(t, proto, 1)
		require.Equal(t, expected, logicSigArgsFeeContribution(mixed, proto))
		mixedUsage, _, err := SummarizeFees(mixed, proto)
		require.NoError(t, err)
		require.Equal(t, basics.AddSaturate(basics.Micros(2e6), expected), mixedUsage)
	})

	for _, test := range []struct {
		name      string
		signature []byte
	}{
		{"malformed args", []byte{0xc1}},
		{"noncanonical empty args", []byte{0x90}},
		{"chargeable args with trailing data", append(EncodeLogicSigArgs(LogicSigArgs{make([]byte, freeSize+1)}), 0)},
	} {
		t.Run(test.name, func(t *testing.T) {
			sksig := lsSKsigSigned
			sksig.SKsig.Signature = test.signature
			// Verification rejects these encodings; fee calculation must remain
			// safe for invalid inputs and charge no undecodable argument bytes.
			require.Zero(t, logicSigArgsFeeContribution(WrapSignedTxnsWithAD([]SignedTxn{sksig}), proto))
		})
	}
}

//TODO: test multisig

func TestGetEncodedLengthDecode(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	var stib SignedTxnInBlock
	stib.Txn.Type = protocol.PaymentTx
	stib.Txn.Sender = basics.Address{1}
	plain, err := stib.GetEncodedLength(false)
	require.NoError(t, err)
	require.Equal(t, len(protocol.Encode(&stib)), plain)
	checked, err := stib.GetEncodedLength(true)
	require.NoError(t, err)
	require.Equal(t, plain, checked)

	// Without its required sender, the transaction still encodes but no
	// longer decodes.
	stib.Txn.Sender = basics.Address{}
	plain, err = stib.GetEncodedLength(false)
	require.NoError(t, err)
	require.Equal(t, len(protocol.Encode(&stib)), plain)
	_, err = stib.GetEncodedLength(true)
	require.ErrorContains(t, err, "missing required field")
}

// TestSignedTxnFeeFactorSigCost checks that the signature surcharge is the
// same for a short payment, a large app call and a delegated program. App
// arguments and LogicSig programs still pay their own byte surcharges.
func TestSignedTxnFeeFactorSigCost(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	require.True(t, proto.SigCostPricingEnabled())
	payment := Transaction{Type: protocol.PaymentTx}
	app := Transaction{Type: protocol.ApplicationCallTx}
	app.ApplicationID = 1
	app.ApplicationArgs = [][]byte{make([]byte, 4096), make([]byte, 4096)}
	program := make([]byte, 8192)

	usage := func(stxn SignedTxn) basics.Micros {
		t.Helper()
		fees, _, err := SummarizeFees([]SignedTxnWithAD{stxn.WithAD()}, proto)
		require.NoError(t, err)
		return fees
	}
	appBase := usage(SignedTxn{Txn: app})
	programBase := usage(SignedTxn{Txn: payment, Lsig: LogicSig{Logic: program}})
	require.Greater(t, appBase, basics.Micros(1e6))
	require.Greater(t, programBase, basics.Micros(1e6))

	for scheme, ss := range sigSchemes {
		if ss.verifier == nil {
			continue
		}
		sig := SaltedKeySig{Scheme: scheme}
		surcharge := SigSchemeFeeContribution(proto, scheme)
		require.Equal(t, 1e6+surcharge, usage(SignedTxn{Txn: payment, SKsig: sig}), scheme)
		require.Equal(t, appBase+surcharge, usage(SignedTxn{Txn: app, SKsig: sig}), scheme)
		delegated := SignedTxn{Txn: payment, Lsig: LogicSig{Logic: program, SKsig: sig}}
		require.Equal(t, programBase+surcharge, usage(delegated), scheme)
	}
}
