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

	proto := config.Consensus[protocol.ConsensusFuture]
	fixture := makeSaltedKeySigTestFixture(t, 0, protocol.SigSchemeFalcon1024)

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

	for _, stxn := range []SignedTxn{baseTxn, regularSigned, msigSigned, lsigSigned} {
		require.Equal(t, basics.Micros(1e6), stxn.FeeFactor(proto))
	}
	require.Equal(t, basics.Micros(2e6), SigSchemeFeeContribution(proto, protocol.SigSchemeFalcon1024))
	require.Equal(t, basics.Micros(1e6), SigSchemeFeeContribution(proto, protocol.SigSchemeFalcon512))
	require.Equal(t, basics.Micros(0), SigSchemeFeeContribution(proto, protocol.SigSchemeEd25519))
	require.Equal(t, basics.Micros(2e6), SigSchemeFeeContribution(proto, protocol.SigSchemeMLDSA44))
	require.Equal(t, basics.Micros(3e6), SigSchemeFeeContribution(proto, protocol.SigSchemeMLDSA65))
	require.Equal(t, basics.Micros(4e6), SigSchemeFeeContribution(proto, protocol.SigSchemeMLDSA87))
	// Every scheme's surcharge applies alike to direct and delegated authorization.
	for scheme, ss := range sigSchemes {
		direct := SignedTxn{Txn: fixture.txn, SKsig: SaltedKeySig{Scheme: scheme}}
		delegated := SignedTxn{Txn: fixture.txn, Lsig: LogicSig{Logic: []byte{1}, SKsig: SaltedKeySig{Scheme: scheme}}}
		require.Equal(t, 1e6+ss.fee, direct.FeeFactor(proto), scheme)
		require.Equal(t, 1e6+ss.fee, delegated.FeeFactor(proto), scheme)
	}
	require.Equal(t, basics.Micros(1e6), unknownSKsigSigned.FeeFactor(proto))
	require.Equal(t, basics.Micros(1e6), unknownDelegatedSKsigSigned.FeeFactor(proto))
	require.Equal(t, basics.Micros(1e6), edSKsigSigned.FeeFactor(proto))
	require.Equal(t, basics.Micros(1e6), edDelegatedSKsigSigned.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), sksigSigned.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), delegatedSKsigSigned.FeeFactor(proto))
	require.Equal(t, sksigSigned.FeeFactor(proto), delegatedSKsigSigned.FeeFactor(proto))
	require.Equal(t, delegatedSKsigSigned.FeeFactor(proto), rekeyedDelegatedSKsigSigned.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), programlessLsigSKsigSigned.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), sksigAndRegularSigned.FeeFactor(proto))
	// With the explicit-discount rule a plain heartbeat pays the base fee (plus surcharges),
	// whether or not it is a singleton.
	require.Equal(t, basics.Micros(1e6), regularSingletonHeartbeat.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), sksigSingletonHeartbeat.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), mixedSingletonHeartbeat.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), sksigPaidSingletonHeartbeat.FeeFactor(proto))
	// A LogicSig delegated by a salted-key signature owes the same surcharge as a
	// top-level salted-key signature, so its heartbeat behaves like
	// sksigSingletonHeartbeat regardless of fee.
	require.Equal(t, basics.Micros(3e6), delegatedSKsigSingletonHeartbeat.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), delegatedSKsigPaidSingletonHeartbeat.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), sksigGroupedHeartbeat.FeeFactor(proto))
	require.Equal(t, basics.Micros(3e6), delegatedSKsigGroupedHeartbeat.FeeFactor(proto))
	// The challenge discount removes exactly one min fee, leaving surcharges.
	require.Equal(t, basics.Micros(0), challengedHeartbeat.FeeFactor(proto))
	require.Equal(t, basics.Micros(2e6), sksigChallengedHeartbeat.FeeFactor(proto))
	require.Equal(t, basics.Micros(2e6), sksigChallengedGrouped.FeeFactor(proto))

	requiredFee, _, overflow := proto.MinFee().FeeForUsage(sksigSigned.FeeFactor(proto), 1e6, 0)
	require.False(t, overflow)
	require.Equal(t, proto.MinFee().Raw*3, requiredFee.Raw)

	requiredDelegatedFee, _, overflow := proto.MinFee().FeeForUsage(delegatedSKsigSigned.FeeFactor(proto), 1e6, 0)
	require.False(t, overflow)
	require.Equal(t, requiredFee, requiredDelegatedFee)

	usage, _ := SummarizeFees(WrapSignedTxnsWithAD([]SignedTxn{regularSigned, delegatedSKsigSigned}), proto)
	require.Equal(t, basics.Micros(4e6), usage)
}

// TestLogicSigSaltedKeySigFee checks that a program authorizing from an ls-scheme
// SaltedKeySig is priced by the byte like one in a LogicSig, and carries no scheme
// surcharge of its own.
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
	require.Equal(t, basics.Micros(1e6), lsSKsigSigned.FeeFactor(proto))

	// A program is free up to the group's per-transaction allowance, whether it
	// sits in the Lsig or stands in for a salted-key signature's public key.
	group := WrapSignedTxnsWithAD([]SignedTxn{lsSKsigSigned})
	usage, _ := SummarizeFees(group, proto)
	require.Equal(t, basics.Micros(1e6), usage)

	// Beyond it, the bytes are surcharged exactly as a LogicSig's are.
	overBy := 500
	lsOver := lsSKsigSigned
	lsOver.SKsig.PublicKey = make([]byte, int(proto.LogicSigMaxSize)+overBy)
	lsigOver := SignedTxn{Lsig: LogicSig{Logic: make([]byte, int(proto.LogicSigMaxSize)+overBy)}}

	lsUsage, _ := SummarizeFees(WrapSignedTxnsWithAD([]SignedTxn{lsOver}), proto)
	lsigUsage, _ := SummarizeFees(WrapSignedTxnsWithAD([]SignedTxn{lsigOver}), proto)
	require.Equal(t, lsigUsage, lsUsage)

	surcharge, _ := proto.PerByteTxnSurcharge.MulInt(overBy)
	require.Equal(t, basics.AddSaturate(basics.Micros(1e6), surcharge), lsUsage)
}

// TestMultisigV2Fee checks what a transaction pays for a version 2 multisig. The checks are
// relations with PerByteTxnSurcharge and the charge for a single SKsig, so that they hold
// whatever those are.
func TestMultisigV2Fee(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	require.True(t, proto.MultisigV2Enabled())
	bytesFee := func(n int) basics.Micros {
		fee, overflow := proto.PerByteTxnSurcharge.MulInt(n)
		require.False(t, overflow)
		return fee
	}
	require.NotZero(t, bytesFee(1))
	// length is the size of the canonical encoding of a multisig. priced is the size that pays:
	// that of the encoding once every SKsig of a known scheme holds a signature of the maximum
	// size of its scheme, unless it holds a longer one. sizeFee is what those bytes pay.
	length := func(msig MultisigSig) int {
		return len(protocol.Encode(&msig))
	}
	priced := func(msig MultisigSig) int {
		msig.Subsigs = slices.Clone(msig.Subsigs)
		for i := range msig.Subsigs {
			sksig := &msig.Subsigs[i].SKsig
			if scheme, ok := sigSchemes[sksig.Scheme]; ok && len(sksig.Signature) < scheme.maxSignatureSize() {
				sksig.Signature = make([]byte, scheme.maxSignatureSize())
			}
		}
		return length(msig)
	}
	sizeFee := func(msig MultisigSig) basics.Micros {
		return bytesFee(priced(msig))
	}

	// signed is a subsig that holds an SKsig, unsigned one that does not. The charge reads the
	// scheme of an SKsig and the lengths of its fields, so the SKsigs hold nothing else.
	signed := func(scheme protocol.SigScheme) MultisigSubsig {
		return MultisigSubsig{Key: crypto.PublicKey{1}, SKsig: SaltedKeySig{Scheme: scheme}}
	}
	unsigned := MultisigSubsig{Key: crypto.PublicKey{1}}
	// The threshold is 1 throughout: the charge reads every SKsig, not only those it needs.
	multisig := func(subsigs ...MultisigSubsig) MultisigSig {
		return MultisigSig{Version: 2, Threshold: 1, Subsigs: subsigs}
	}
	// sized is a multisig that holds one SKsig of scheme and pays for size bytes: the
	// PublicKey of the SKsig is filler of the length that it takes.
	sized := func(scheme protocol.SigScheme, size int) MultisigSig {
		msig := multisig(signed(scheme))
		sksig := &msig.Subsigs[0].SKsig
		// The first pass overshoots by the name and the length prefix of the field, and the
		// second takes them back.
		for range 2 {
			sksig.PublicKey = make([]byte, max(0, len(sksig.PublicKey)+size-priced(msig)))
		}
		require.Equal(t, size, priced(msig))
		return msig
	}
	// direct authorizes with the multisig, delegated with a LogicSig that the multisig signed.
	direct := func(msig MultisigSig) SignedTxn {
		return SignedTxn{Msig: msig}
	}
	delegated := func(msig MultisigSig) SignedTxn {
		return SignedTxn{Lsig: LogicSig{Logic: []byte{1}, LMsig: msig}}
	}
	base := SignedTxn{}.FeeFactor(proto)

	// Each byte of the encoding pays PerByteTxnSurcharge, from the first. An SKsig of an unknown
	// scheme, which verification rejects, pays nothing of its own, and its signature pays for
	// the bytes that it holds.
	unknown := protocol.SigScheme{'x', '1'}
	big := sized(unknown, 6000)
	require.Equal(t, base+bytesFee(200), direct(sized(unknown, 200)).FeeFactor(proto))
	require.Equal(t, base+bytesFee(6000), direct(big).FeeFactor(proto))
	require.Equal(t, base+bytesFee(6000), delegated(big).FeeFactor(proto))
	big.Subsigs[0].SKsig.Signature = make([]byte, 10)
	require.Equal(t, base+bytesFee(length(big)), direct(big).FeeFactor(proto))
	big.Subsigs[0].SKsig.Signature = nil

	// sigFieldLength is the length that the encoder gives the sig field, at each header size.
	for _, n := range []int{0, 1, math.MaxUint8, math.MaxUint8 + 1, math.MaxUint16, math.MaxUint16 + 1} {
		sksig := SaltedKeySig{Signature: make([]byte, n)}
		require.Equal(t, len(protocol.Encode(&sksig))-len(protocol.Encode(&SaltedKeySig{})), sigFieldLength(n), n)
	}

	var dearest protocol.SigScheme
	for scheme := range sigSchemes {
		fee := SigSchemeFeeContribution(proto, scheme)
		if fee > SigSchemeFeeContribution(proto, dearest) {
			dearest = scheme
		}
		alone := SignedTxn{SKsig: SaltedKeySig{Scheme: scheme}}.FeeFactor(proto)
		require.Equal(t, base+fee, alone, scheme)

		// A multisig pays for its bytes or, if that is more, what its SKsig costs alone: the
		// larger of the two, not their sum.
		one := multisig(signed(scheme))
		require.Equal(t, base+max(fee, sizeFee(one)), direct(one).FeeFactor(proto), scheme)
		require.Equal(t, base+max(fee, sizeFee(one)), delegated(one).FeeFactor(proto), scheme)
		if fee > sizeFee(one) {
			// bytesFee(n) is the most that the bytes can cost without exceeding the scheme.
			n := int(fee / proto.PerByteTxnSurcharge)
			require.Equal(t, alone, direct(sized(scheme, n)).FeeFactor(proto), scheme)
			require.Equal(t, base+bytesFee(n+1), direct(sized(scheme, n+1)).FeeFactor(proto), scheme)
		}

		// The signature of an SKsig pays for the maximum size of its scheme, whether it holds
		// nothing, part of it or all of it, so that the fee is known before signing. A longer
		// one pays for its bytes. The PublicKey of over is filler: with it the bytes cost more
		// than the scheme.
		over := multisig(signed(scheme))
		sksig := &over.Subsigs[0].SKsig
		sksig.PublicKey = make([]byte, int(fee/proto.PerByteTxnSurcharge))
		sigMax := sigSchemes[scheme].maxSignatureSize()
		sksig.Signature = make([]byte, sigMax)
		atMax := base + bytesFee(length(over))
		require.Greater(t, atMax, alone, scheme)
		for _, n := range []int{0, 1, math.MaxUint8, math.MaxUint8 + 1, sigMax} {
			sksig.Signature = make([]byte, min(n, sigMax))
			require.Equal(t, atMax, direct(over).FeeFactor(proto), "%s, signature of %d bytes", scheme, n)
			require.Equal(t, atMax, delegated(over).FeeFactor(proto), "%s, signature of %d bytes", scheme, n)
		}
		sksig.Signature = make([]byte, sigMax+1)
		require.Equal(t, base+bytesFee(length(over)), direct(over).FeeFactor(proto), scheme)
		require.Greater(t, direct(over).FeeFactor(proto), atMax, scheme)
	}
	dearestFee := SigSchemeFeeContribution(proto, dearest)
	require.NotZero(t, dearestFee)

	// Among SKsigs of two schemes the dearer sets the charge, wherever it stands, and the
	// charge of the other does not add to it.
	other := protocol.SigSchemeFalcon512
	require.NotEqual(t, dearest, other)
	require.NotZero(t, SigSchemeFeeContribution(proto, other))
	first := multisig(signed(dearest), signed(other))
	last := multisig(signed(other), signed(dearest))
	require.Less(t, sizeFee(first), dearestFee)
	require.Equal(t, base+dearestFee, direct(first).FeeFactor(proto))
	require.Equal(t, base+dearestFee, direct(last).FeeFactor(proto))

	// A subsig without an SKsig pays for its bytes.
	pair := multisig(unsigned, unsigned)
	require.Equal(t, base+sizeFee(pair), direct(pair).FeeFactor(proto))

	// Version 1 pays nothing, whatever its size.
	v1 := MultisigSig{Version: 1, Threshold: 1, Subsigs: make([]MultisigSubsig, maxMultisig)}
	for i := range v1.Subsigs {
		v1.Subsigs[i].Key[0], v1.Subsigs[i].Sig[0] = 1, 1
	}
	require.Equal(t, base, direct(v1).FeeFactor(proto))

	// A group pays for each of its multisigs.
	group := WrapSignedTxnsWithAD([]SignedTxn{{}, direct(big), delegated(big)})
	usage, _ := SummarizeFees(group, proto)
	require.Equal(t, 3*base+2*bytesFee(6000), usage)

	// A protocol without version 2 charges a multisig nothing, whatever it holds. The last
	// transaction has a LogicSig without a program, whose LMsig a protocol without
	// transaction size pricing ignores.
	dearBig := sized(dearest, 6000)
	for version, params := range config.Consensus {
		if params.MultisigV2Enabled() {
			continue
		}
		unsignedFee := SignedTxn{}.FeeFactor(params)
		require.Equal(t, unsignedFee, direct(dearBig).FeeFactor(params), version)
		require.Equal(t, unsignedFee, delegated(dearBig).FeeFactor(params), version)
		require.Equal(t, unsignedFee, SignedTxn{Lsig: LogicSig{LMsig: dearBig}}.FeeFactor(params), version)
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
