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
	"crypto/ed25519"
	"encoding/hex"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestHybridWire(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// One Ed25519 member, zero salts, delegating to the program 068101.
	const pkHex = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
	const sigHex = "3d961c2cd452689b0f2226bcd742d6e9504e59505d01f4f90058369554a8525a" +
		"3004b03d5065962e2a788da0896d1053178d99cd123c34f872671654d761c10a"
	pk, err := hex.DecodeString(pkHex)
	require.NoError(t, err)
	sig, err := hex.DecodeString(sigHex)
	require.NoError(t, err)
	child := SaltedKeySig{Scheme: protocol.SigSchemeEd25519, PublicKey: pk, Signature: sig}
	policy := HybridPolicy{
		Version:   HybridVersion,
		Threshold: 1,
		Members:   []HybridMember{{Address: child.Address()}},
	}
	key, err := policy.Encode()
	require.NoError(t, err)
	require.Equal(t, "0100000000000000010000000000000000"+
		"7f60189a6b1aed03c28a4f652b899ef60aa51d28a5291baf16201ee33055573e", hex.EncodeToString(key))
	proof, err := EncodeHybridProof([]SaltedKeySig{child})
	require.NoError(t, err)
	require.Equal(t, "9183a2706bc420"+pkHex+"a3736368c4026564a3736967c440"+sigHex, hex.EncodeToString(proof))

	hs := SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: key, Signature: proof}
	root := hs.Address()
	require.Equal(t, "fadd1df48893ed89e7d5d1b0a1b4484d678667eec57e7ac6e6a15db9337748a0", hex.EncodeToString(root[:]))
	message := append([]byte(protocol.PostQuantumDelegatedProgram), root[:]...)
	message = append(message, 0x06, 0x81, 0x01)
	require.True(t, ed25519.Verify(pk, message, sig))
	encoded := protocol.Encode(&hs)
	require.Len(t, encoded, 186)
	var decoded SaltedKeySig
	require.NoError(t, protocol.Decode(encoded, &decoded))
	require.Equal(t, hs, decoded)
	decoded.Scheme = protocol.SigScheme{'m', 's'}
	require.ErrorIs(t, decoded.ValidateScheme(config.Consensus[protocol.ConsensusFuture]), ErrSigSchemeNotSupported)
}

func TestHybridPolicy(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	p := HybridPolicy{Version: 1, Threshold: math.MaxUint64, Members: make([]HybridMember, 255)}
	p.Members[0] = HybridMember{ExtraWeight: math.MaxUint64, Address: basics.Address{1}}
	p.Members[254] = HybridMember{ExtraWeight: 0x0102, Address: basics.Address{31: 2}}
	key, err := p.Encode()
	require.NoError(t, err)
	require.Len(t, key, 10209)
	require.Equal(t, []byte{0, 0, 0, 0, 0, 0, 1, 2}, key[len(key)-40:len(key)-32])
	decoded, err := DecodeHybridPolicy(key)
	require.NoError(t, err)
	require.Equal(t, p, decoded)

	for _, bad := range [][]byte{nil, key[:8], key[:9], key[1:], key[:len(key)-1], append(key, make([]byte, 40)...)} {
		_, err = DecodeHybridPolicy(bad)
		require.Error(t, err)
	}
	for _, version := range []byte{0, 2} {
		key[0] = version
		_, err = DecodeHybridPolicy(key)
		require.Error(t, err)
	}
	key[0] = 1
	clear(key[1:9])
	_, err = DecodeHybridPolicy(key)
	require.Error(t, err)
	for _, bad := range []HybridPolicy{
		{Version: 2, Threshold: 1, Members: p.Members},
		{Version: 1, Members: p.Members},
		{Version: 1, Threshold: 1},
		{Version: 1, Threshold: 1, Members: make([]HybridMember, 256)},
	} {
		_, err = bad.Encode()
		require.Error(t, err)
	}
}

func TestHybridProof(t *testing.T) {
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
		sig, err := EncodeHybridProof(slots)
		require.NoError(t, err)
		decoded, err := DecodeHybridProof(sig, n)
		require.NoError(t, err)
		require.Equal(t, slots, decoded)
		if n > 1 {
			require.Equal(t, byte(0x80), sig[len(sig)-1])
			_, err = DecodeHybridProof(sig, n-1)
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
		_, err := DecodeHybridProof(bad, 1)
		require.Error(t, err, "%x", bad)
	}
	_, err := DecodeHybridProof(append([]byte{0xdc, 1, 0}, bytes.Repeat([]byte{0x80}, 256)...), 256)
	require.Error(t, err)
	_, err = EncodeHybridProof(make([]SaltedKeySig, 256))
	require.Error(t, err)
	_, err = EncodeHybridProof(nil)
	require.Error(t, err)
}

func TestHybridProofBounds(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// One array header byte and eight bytes per single-field map with a bin16 value.
	slots := []SaltedKeySig{
		{Signature: make([]byte, 16384)},
		{Signature: make([]byte, 16384)},
		{Signature: make([]byte, 16384-1-3*8)},
	}
	sig, err := EncodeHybridProof(slots)
	require.NoError(t, err)
	require.Len(t, sig, 48*1024)
	_, err = DecodeHybridProof(sig, 3)
	require.NoError(t, err)

	// The outer decoder sees opaque bytes before it knows the scheme.
	hs := SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: make([]byte, 10_209), Signature: sig}
	proto := config.Consensus[protocol.ConsensusFuture]
	require.ErrorContains(t, hs.ValidateEnvelope(proto, hs.Address()), "policy version")
	hs.PublicKey[0], hs.PublicKey[8] = HybridVersion, 1 // threshold one
	require.NoError(t, hs.ValidateEnvelope(proto, hs.Address()))
	var decoded SaltedKeySig
	require.NoError(t, protocol.Decode(protocol.Encode(&hs), &decoded))
	require.Equal(t, hs, decoded)
	hs.Signature = append(sig, 1)
	require.Error(t, protocol.Decode(protocol.Encode(&hs), &decoded))
	hs.Signature = sig
	hs.PublicKey = append(hs.PublicKey, 1)
	require.NoError(t, protocol.Decode(protocol.Encode(&hs), &decoded))
	require.ErrorIs(t, hs.ValidateEnvelope(proto, hs.Address()), errSaltedKeySigTooLarge)

	slots[2].Signature = append(slots[2].Signature, 1)
	_, err = EncodeHybridProof(slots)
	require.ErrorIs(t, err, errSaltedKeySigTooLarge)
	_, err = DecodeHybridProof(append(sig, 1), 3)
	require.ErrorIs(t, err, errSaltedKeySigTooLarge)

	// SignedTxn.WellFormed caps protocols without hs at the ls bound.
	require.Equal(t, 17_280, sigSchemes[protocol.SigSchemeLogicSig].maxSignatureSize())
	// Any selection within the byte cap fits the hs bound.
	framing := msgp.ArrayHeaderSize + maxHybridMembers*(&SaltedKeySig{}).Msgsize()
	require.LessOrEqual(t, proto.MaxHybridBytes+framing, maxHybridSignatureSize)
}

func makeTestHybrid(t *testing.T, policy HybridPolicy, slots []SaltedKeySig) SaltedKeySig {
	t.Helper()
	pk, err := policy.Encode()
	require.NoError(t, err)
	sig, err := EncodeHybridProof(slots)
	require.NoError(t, err)
	return SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: pk, Signature: sig}
}

func TestHybridCost(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	ed := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519).sksig
	f1 := makeSaltedKeySigTestFixture(t, 2, protocol.SigSchemeFalcon1024).sksig
	policy := HybridPolicy{Version: 1, Threshold: 2, Members: []HybridMember{{}, {ExtraWeight: 1}, {}}}

	for _, tc := range []struct {
		slots []SaltedKeySig
		want  SigCost
	}{
		{[]SaltedKeySig{ed, {}, ed}, SigCost{Bytes: 321, OpBudget: 3444, BaseOpBudget: 3420}},
		{[]SaltedKeySig{ed, ed, ed}, SigCost{Bytes: 417, OpBudget: 5166, BaseOpBudget: 5130}},
		{[]SaltedKeySig{{}, f1, {}}, SigCost{Bytes: 3345, OpBudget: 1430, BaseOpBudget: 1410}},
		{[]SaltedKeySig{f1, {}, f1}, SigCost{Bytes: 6561, OpBudget: 2860, BaseOpBudget: 2820}},
		{[]SaltedKeySig{ed, f1, {}}, SigCost{Bytes: 3441, OpBudget: 3152, BaseOpBudget: 3120}},
	} {
		hs := makeTestHybrid(t, policy, tc.slots)
		plan := []protocol.SigScheme{tc.slots[0].Scheme, tc.slots[1].Scheme, tc.slots[2].Scheme}
		quote, err := HybridPlanCost(proto, hs.PublicKey, plan, 256)
		require.NoError(t, err)
		require.Equal(t, tc.want, quote)
		slots, actual, err := hs.checkHybrid(proto, 256)
		require.NoError(t, err)
		require.Equal(t, tc.slots, slots)
		require.Equal(t, quote, actual)
	}

	// Both weight additions saturate, even when the threshold is MaxUint64.
	policy.Threshold = math.MaxUint64
	for _, extra := range []uint64{math.MaxUint64, math.MaxUint64 - 1} {
		policy.Members[1].ExtraWeight = extra
		hs := makeTestHybrid(t, policy, []SaltedKeySig{{}, ed, ed})
		_, cost, err := hs.checkHybrid(proto, 256)
		require.NoError(t, err)
		require.Equal(t, SigCost{Bytes: 321, OpBudget: 3444, BaseOpBudget: 3420}, cost)
	}
}

func TestHybridMemberSchemes(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	policy := HybridPolicy{Version: 1, Threshold: 1, Members: make([]HybridMember, 1)}
	for _, f := range makeSaltedKeySigTestFixtures(t, 1) {
		t.Run(f.name, func(t *testing.T) {
			slot := f.sksig
			plan := []protocol.SigScheme{slot.Scheme}
			hs := makeTestHybrid(t, policy, []SaltedKeySig{slot})
			disabled := f.protoWithSchemeDisabled(t)
			_, err := HybridPlanCost(disabled, hs.PublicKey, plan, 65)
			require.ErrorIs(t, err, ErrSigSchemeNotEnabled)
			_, _, err = hs.checkHybrid(disabled, 65)
			require.ErrorIs(t, err, ErrSigSchemeNotEnabled)

			leaf, ok := SigSchemeCost(slot.Scheme, 65)
			require.True(t, ok)
			want := leaf.Add(SigCost{Bytes: 49})
			proto := f.proto
			proto.MaxHybridBytes = want.Bytes
			quote, err := HybridPlanCost(proto, hs.PublicKey, plan, 65)
			require.NoError(t, err)
			require.Equal(t, want, quote)
			_, cost, err := hs.checkHybrid(proto, 65)
			require.NoError(t, err)
			require.Equal(t, quote, cost)

			// A Falcon signature keeps the same cost at its maximum length.
			if slot.Scheme == protocol.SigSchemeFalcon1024 || slot.Scheme == protocol.SigSchemeFalcon512 {
				slot.Signature = make([]byte, sigSchemes[slot.Scheme].maxSignatureSize())
				hs = makeTestHybrid(t, policy, []SaltedKeySig{slot})
				_, cost, err = hs.checkHybrid(proto, 65)
				require.NoError(t, err)
				require.Equal(t, quote, cost)
			}
			proto.MaxHybridBytes--
			_, err = HybridPlanCost(proto, hs.PublicKey, plan, 65)
			require.Error(t, err)
			_, _, err = hs.checkHybrid(proto, 65)
			require.Error(t, err)
		})
	}
}

func TestHybridLogicalSize(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	require.Equal(t, 27_050, proto.MaxHybridBytes)
	f1 := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeFalcon1024).sksig
	slots := make([]SaltedKeySig, 33)
	for i := range slots[:8] {
		slots[i] = f1
	}
	policy := HybridPolicy{Version: 1, Threshold: 8, Members: make([]HybridMember, 32)}
	hs := makeTestHybrid(t, policy, slots[:32])
	_, cost, err := hs.checkHybrid(proto, 0)
	require.NoError(t, err)
	require.Equal(t, 27017, cost.Bytes)

	// An unsigned slot still adds 40 policy bytes, taking the total to 27057.
	policy.Members = append(policy.Members, HybridMember{})
	hs = makeTestHybrid(t, policy, slots)
	_, _, err = hs.checkHybrid(proto, 0)
	require.ErrorContains(t, err, "27050")
}

func TestHybridInvalidSelection(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	ed := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519).sksig
	policy := HybridPolicy{Version: 1, Threshold: 1, Members: make([]HybridMember, 2)}
	// The first member meets the threshold. Every additional slot must still be valid.
	for _, bad := range []SaltedKeySig{
		{Salt: 1},
		{Scheme: ed.Scheme},
		{Scheme: ed.Scheme, PublicKey: ed.PublicKey},
		{Scheme: ed.Scheme, PublicKey: ed.PublicKey[:31], Signature: ed.Signature},
		{Scheme: ed.Scheme, PublicKey: make([]byte, 33), Signature: ed.Signature},
		{Scheme: ed.Scheme, PublicKey: ed.PublicKey, Signature: ed.Signature[:63]},
		{Scheme: ed.Scheme, PublicKey: ed.PublicKey, Signature: make([]byte, 65)},
		{Scheme: protocol.SigSchemeFalcon1024, PublicKey: make([]byte, crypto.Falcon1024PublicKeySize), Signature: make([]byte, crypto.Falcon1024MaxSignatureSize+1)},
		{Scheme: protocol.SigScheme{'x', '1'}},
		{Scheme: protocol.SigSchemeHybrid},
		{Scheme: protocol.SigSchemeLogicSig},
	} {
		hs := makeTestHybrid(t, policy, []SaltedKeySig{ed, bad})
		_, _, err := hs.checkHybrid(proto, 256)
		require.ErrorContains(t, err, "slot 1")
	}
	hs := makeTestHybrid(t, policy, []SaltedKeySig{{}, {}})
	_, _, err := hs.checkHybrid(proto, 256)
	require.ErrorContains(t, err, "threshold")
	policy.Threshold = 2
	hs = makeTestHybrid(t, policy, []SaltedKeySig{ed, {}})
	_, _, err = hs.checkHybrid(proto, 256)
	require.ErrorContains(t, err, "threshold")
	for _, plan := range [][]protocol.SigScheme{
		nil, {ed.Scheme}, {ed.Scheme, {}}, {ed.Scheme, ed.Scheme, {}},
		{ed.Scheme, {'x', '1'}}, {ed.Scheme, protocol.SigSchemeHybrid}, {ed.Scheme, protocol.SigSchemeLogicSig},
	} {
		_, err = HybridPlanCost(proto, hs.PublicKey, plan, 256)
		require.Error(t, err)
	}
}

func TestHybridCostBounds(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	policy := HybridPolicy{Version: 1, Threshold: 1, Members: make([]HybridMember, 32)}
	pk, err := policy.Encode()
	require.NoError(t, err)
	plan := make([]protocol.SigScheme, len(policy.Members))
	for i := range plan {
		plan[i] = protocol.SigSchemeEd25519
	}

	// Both checks must fail before attempting to decode the missing proof.
	hs := SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: pk}
	proto := config.Consensus[protocol.ConsensusFuture]
	proto.MaxHybridBytes = 0
	_, _, err = hs.checkHybrid(proto, 0)
	require.ErrorIs(t, err, ErrSigSchemeNotEnabled)
	proto.MaxHybridBytes = len(pk) - 1
	_, _, err = hs.checkHybrid(proto, 0)
	require.ErrorContains(t, err, "policy")

	proto = config.Consensus[protocol.ConsensusFuture]
	for _, msgLen := range []int{-1, math.MaxInt, math.MaxInt - sigOpBudgetChunk} {
		_, err = HybridPlanCost(proto, pk, plan, msgLen)
		require.Error(t, err)
	}
	proto.PerSigOpBudgetSurcharge = 0
	_, err = HybridPlanCost(proto, pk, plan, 256)
	require.ErrorIs(t, err, ErrSigSchemeNotEnabled)
}

func TestHybridFeeFactor(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	ed := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519).sksig
	f1 := makeSaltedKeySigTestFixture(t, 2, protocol.SigSchemeFalcon1024).sksig
	policy := HybridPolicy{Version: 1, Threshold: 2, Members: make([]HybridMember, 3)}
	txn := Transaction{Type: protocol.PaymentTx}
	for _, tc := range []struct {
		slots []SaltedKeySig
		want  basics.Micros
	}{
		{[]SaltedKeySig{ed, {}, ed}, 1_100_000},
		{[]SaltedKeySig{ed, ed, ed}, 1_200_000},
		{[]SaltedKeySig{f1, {}, f1}, 1_700_000},
	} {
		hs := makeTestHybrid(t, policy, tc.slots)
		for _, stxn := range []SignedTxn{
			{Txn: txn, SKsig: hs},
			{Txn: txn, Lsig: LogicSig{Logic: []byte{1}, SKsig: hs}},
		} {
			factor, err := stxn.FeeFactor(proto)
			require.NoError(t, err)
			require.Equal(t, tc.want, factor)
		}
	}

	// Two ed approvals cross the 125,000 rounding midpoint at chunk 92.
	hs := makeTestHybrid(t, policy, []SaltedKeySig{ed, {}, ed})
	for _, tc := range []struct {
		length int
		extra  basics.Micros
	}{{5824, 100_000}, {5825, 150_000}} {
		program := make([]byte, tc.length-len(protocol.PostQuantumDelegatedProgram)-len(basics.Address{}))
		delegated := SignedTxn{Txn: txn, Lsig: LogicSig{Logic: program, SKsig: hs}}
		factor, err := delegated.FeeFactor(proto)
		require.NoError(t, err)
		require.Equal(t, 1e6+tc.extra, factor)

		direct := SignedTxn{Txn: txn, SKsig: hs}
		direct.Txn.Note = make([]byte, tc.length)
		overhead := len(crypto.HashRep(direct.Txn)) - len(direct.Txn.Note)
		direct.Txn.Note = direct.Txn.Note[:tc.length-overhead]
		require.Len(t, crypto.HashRep(direct.Txn), tc.length)
		factor, err = direct.FeeFactor(proto)
		require.NoError(t, err)
		require.Equal(t, direct.Txn.feeFactor(proto)+tc.extra, factor)
	}
}

func TestHybridFeeErrors(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	proto.MaxHybridBytes = 144 // A one-member ed proof needs 49 + 96.
	ed := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519).sksig
	policy := HybridPolicy{Version: 1, Threshold: 1, Members: []HybridMember{{Address: ed.Address()}}}
	hs := makeTestHybrid(t, policy, []SaltedKeySig{ed})
	group := make([]SignedTxnWithAD, 2)
	group[0].Txn.Fee.Raw = math.MaxUint64
	delegated := SignedTxn{Lsig: LogicSig{Logic: []byte{1}, SKsig: hs}}
	for _, stxn := range []SignedTxn{{SKsig: hs}, delegated} {
		group[1].SignedTxn = stxn
		usage, paid, err := SummarizeFees(group, proto)
		require.ErrorContains(t, err, "transaction 1 fee")
		require.ErrorContains(t, err, "logical bytes")
		require.Zero(t, usage)
		require.Zero(t, paid)
	}
	proto.MaxHybridBytes = 145
	group[1].SignedTxn = delegated
	group[1].Lsig.SKsig.Signature = []byte{0x91, 0x80}
	_, _, err := SummarizeFees(group, proto)
	require.ErrorContains(t, err, "threshold")
	group[1].Lsig.SKsig.Signature = []byte{0x91}
	_, _, err = SummarizeFees(group, proto)
	require.Error(t, err)

	// Before size pricing a regular signature could accompany arbitrary
	// SKsig bytes inside a LogicSig without a program.
	legacy := config.Consensus[protocol.ConsensusV41]
	ignored := SignedTxn{Sig: crypto.Signature{1}, Lsig: LogicSig{SKsig: group[1].Lsig.SKsig}}
	factor, err := ignored.FeeFactor(legacy)
	require.NoError(t, err)
	require.Equal(t, basics.Micros(1e6), factor)
}

// Both Ed25519 and Falcon call ToBeHashed when checking a signature inline.
type countedSKMessage struct {
	Transaction
	hashes int
}

func (m *countedSKMessage) ToBeHashed() (protocol.HashID, []byte) {
	m.hashes++
	return m.Transaction.ToBeHashed()
}

func TestHybridVerify(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	ed := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519)
	f1 := makeSaltedKeySigTestFixture(t, 2, protocol.SigSchemeFalcon1024)
	sig, err := f1.signer.Sign(ed.txn)
	require.NoError(t, err)
	f1.sksig.Signature = sig
	proto := ed.proto
	policy := HybridPolicy{Version: 1, Threshold: 2, Members: []HybridMember{
		{Address: ed.authorizer}, {}, {Address: f1.authorizer}, {Address: ed.authorizer},
	}}
	slots := []SaltedKeySig{ed.sksig, {}, f1.sksig, ed.sksig}
	hs := makeTestHybrid(t, policy, slots)
	root := hs.Address()
	msg := &countedSKMessage{Transaction: ed.txn}
	require.NoError(t, hs.Verify(proto, msg, root))
	require.Equal(t, 3, msg.hashes)

	batch := crypto.MakeBatchVerifier()
	require.NoError(t, hs.BatchPrep(proto, msg, root, batch))
	require.Equal(t, 2, batch.GetNumberOfEnqueuedSignatures())
	require.NoError(t, batch.Verify())

	// Even a surplus approval must sign the original message.
	slots[3].Signature = make([]byte, len(ed.sksig.Signature))
	bad := makeTestHybrid(t, policy, slots)
	require.ErrorIs(t, bad.Verify(proto, msg, root), crypto.ErrSigInvalid)
	batch = crypto.MakeBatchVerifier()
	require.NoError(t, bad.BatchPrep(proto, msg, root, batch))
	require.ErrorIs(t, batch.Verify(), crypto.ErrBatchHasFailedSigs)

	// A failure at the last slot must precede both the Ed25519 enqueue
	// and the inline Falcon check.
	reject := func(p SaltedKeySig, want string) {
		t.Helper()
		msg.hashes = 0
		batch := crypto.MakeBatchVerifier()
		require.ErrorContains(t, p.Verify(proto, msg, root), want)
		require.ErrorContains(t, p.BatchPrep(proto, msg, root, batch), want)
		require.Zero(t, msg.hashes)
		require.Zero(t, batch.GetNumberOfEnqueuedSignatures())
	}
	wrongRoot := hs
	wrongRoot.Salt++
	reject(wrongRoot, errSaltedKeySigAuthorizerMismatch.Error())
	noncanonical := hs
	noncanonical.Signature = append([]byte{0xdc, 0, 4}, hs.Signature[1:]...)
	reject(noncanonical, "noncanonical")
	slots[3] = ed.sksig
	slots[3].Salt++
	reject(makeTestHybrid(t, policy, slots), "slot 3")
	slots[3].Signature = nil
	reject(makeTestHybrid(t, policy, slots), errSaltedKeySigEmpty.Error())
	reject(makeTestHybrid(t, policy, []SaltedKeySig{ed.sksig, {}, {}, {}}), "threshold")
	proto.MaxHybridBytes = 3500
	reject(hs, "logical bytes")
	proto = ed.proto
	proto.EnablePQSchemeFalcon1024 = false
	reject(hs, ErrSigSchemeNotEnabled.Error())
	proto.EnablePQSchemeFalcon1024 = true
	proto.MaxHybridBytes = 0
	reject(hs, ErrSigSchemeNotEnabled.Error())
}

func FuzzHybridProof(f *testing.F) {
	f.Add([]byte{0x91, 0x80}, uint8(1))
	f.Add([]byte{0x93, 0x80, 0x81, 0xa3, 's', 'l', 't', 1, 0x80}, uint8(3))
	f.Fuzz(func(t *testing.T, sig []byte, n uint8) {
		slots, err := DecodeHybridProof(sig, int(n))
		if err != nil {
			return
		}
		require.Len(t, slots, int(n))
		encoded, err := EncodeHybridProof(slots)
		require.NoError(t, err)
		require.Equal(t, sig, encoded)
	})
}
