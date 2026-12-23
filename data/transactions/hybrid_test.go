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
	"slices"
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

	// One Ed25519 member with salt 0, delegating to the program 068101.
	const pkHex = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
	const sigHex = "3774cadc65fa7873c2fdea5f63e6f41329536f32ce26fcfcf60427a429d7b584" +
		"8783de2e9bbe93f41acdd1eb17382a02c0f3980dce7d61aa1851088f0b34e205"
	pk, err := hex.DecodeString(pkHex)
	require.NoError(t, err)
	sig, err := hex.DecodeString(sigHex)
	require.NoError(t, err)
	child := SaltedKeySig{Scheme: protocol.SigSchemeEd25519, PublicKey: pk, Signature: sig}
	policy := HybridPolicy{
		Threshold: 1,
		Members:   []HybridMember{{Address: child.Address()}},
	}
	key, err := policy.Encode()
	require.NoError(t, err)
	require.Equal(t, "82a16d9181a161c420"+
		"7f60189a6b1aed03c28a4f652b899ef60aa51d28a5291baf16201ee33055573ea17401", hex.EncodeToString(key))
	proof, err := EncodeHybridProof([]SaltedKeySig{child})
	require.NoError(t, err)
	require.Equal(t, "9183a2706bc420"+pkHex+"a3736368c4026564a3736967c440"+sigHex, hex.EncodeToString(proof))

	salt, root, err := basics.CanonicalAddressSalt(protocol.SigSchemeHybrid, key)
	require.NoError(t, err)
	require.Equal(t, basics.AddressSalt(1), salt)
	hs := SaltedKeySig{Scheme: protocol.SigSchemeHybrid, Salt: salt, PublicKey: key, Signature: proof}
	require.Equal(t, root, hs.Address())
	require.Equal(t, "7786e9bb9a5295c09e40183c43ba2cd4a6b3170ccf200e8cd5e763ad89e2a614", hex.EncodeToString(root[:]))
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

func makeTestHybridPolicy(threshold uint64, n int) HybridPolicy {
	p := HybridPolicy{Threshold: threshold, Members: make([]HybridMember, n)}
	for i := range p.Members {
		p.Members[i].Address = basics.Address{1, byte(i)}
	}
	return p
}

func TestHybridPolicy(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	p := makeTestHybridPolicy(2, 3)
	// Only nonzero extra weights carry "e".
	for _, tc := range []struct {
		extra [3]uint64
		size  int
	}{
		{[3]uint64{}, 118},
		{[3]uint64{0, 1, 0}, 121},
		{[3]uint64{1, 2, 3}, 127},
		{[3]uint64{127, 128, 256}, 130},
	} {
		for i, extra := range tc.extra {
			p.Members[i].ExtraWeight = extra
		}
		key, err := p.Encode()
		require.NoError(t, err)
		require.Len(t, key, tc.size)
		require.Equal(t, protocol.EncodeReflect(&p), key)
		decoded, err := DecodeHybridPolicy(key)
		require.NoError(t, err)
		require.Equal(t, p, decoded)
	}

	for _, bad := range []HybridPolicy{
		{Members: p.Members},
		{Threshold: 1},
		makeTestHybridPolicy(1, 256),
	} {
		_, err := bad.Encode()
		require.Error(t, err)
		_, err = DecodeHybridPolicy(protocol.Encode(&bad))
		require.Error(t, err)
	}
}

func TestHybridPolicyThreshold(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	p := makeTestHybridPolicy(2, 1)
	_, err := p.Encode()
	require.ErrorContains(t, err, "total weight 1 below threshold 2")
	_, err = DecodeHybridPolicy(protocol.Encode(&p))
	require.ErrorContains(t, err, "total weight 1 below threshold 2")

	p.Members[0].ExtraWeight = 1
	key, err := p.Encode()
	require.NoError(t, err)
	decoded, err := DecodeHybridPolicy(key)
	require.NoError(t, err)
	require.Equal(t, p, decoded)
}

func TestHybridMemberOrder(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// Compare all 32 bytes, irrespective of weight.
	a := HybridMember{Address: basics.Address{31: 1}, ExtraWeight: 2}
	b := HybridMember{Address: basics.Address{31: 2}}
	// 0xd0 starts with '2' in base32 and sorts before 'A' as text.
	p := HybridPolicy{Threshold: 1, Members: []HybridMember{a, b, {Address: basics.Address{0xd0}}}}
	key, err := p.Encode()
	require.NoError(t, err)
	decoded, err := DecodeHybridPolicy(key)
	require.NoError(t, err)
	require.Equal(t, p, decoded)

	proto := config.Consensus[protocol.ConsensusFuture]
	for _, members := range [][]HybridMember{
		{{}}, {{}, a}, {a, {}}, {b, a}, {a, a}, {b, {Address: b.Address, ExtraWeight: 1}},
	} {
		p.Members = members
		_, err := p.Encode()
		require.ErrorContains(t, err, "strictly increasing")
		// Bypass Encode to supply canonical MessagePack with invalid members.
		key := protocol.Encode(&p)
		_, err = DecodeHybridPolicy(key)
		require.ErrorContains(t, err, "strictly increasing")
		plan := make([]protocol.SigScheme, len(members))
		plan[0] = protocol.SigSchemeEd25519
		_, err = HybridPlanCost(proto, key, plan)
		require.ErrorContains(t, err, "strictly increasing")
	}
}

func TestHybridPolicyEncoding(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	p := makeTestHybridPolicy(1, 1)
	key, err := p.Encode()
	require.NoError(t, err)
	legacy := make([]byte, 48)
	legacy[7], legacy[16] = 1, 1 // threshold 1, extra weight 0, address {1}
	// Split the encoding at the member map and threshold field.
	header, member, threshold := key[:4], key[4:len(key)-3], key[len(key)-3:]
	p.Members[0].ExtraWeight = 1
	weighted, err := p.Encode()
	require.NoError(t, err)
	require.Equal(t, slices.Concat(header, []byte{0x82}, member[1:], []byte{0xa1, 'e', 1}, threshold), weighted)

	zero := bytes.Clone(key)
	clear(zero[9 : len(zero)-3])
	for _, bad := range [][]byte{
		nil, header, key[:len(key)-1], append(bytes.Clone(key), 0), legacy, zero,
		{0x82, 0xa1, 'm', 0xdc, 1, 0},                                                    // 256 members
		{0x82, 0xa1, 'm', 0x91, 0x80, 0xa1, 't', 1},                                      // missing address
		append(bytes.Clone(key[:len(key)-1]), 0xcc, 1),                                   // nonminimal threshold
		slices.Concat(header[:1], threshold, header[1:], member),                         // reversed keys
		slices.Concat([]byte{0x83}, key[1:], threshold),                                  // duplicate threshold
		slices.Concat(header, []byte{0x82}, member[1:], []byte{0xa1, 'e', 0}, threshold), // explicit zero extra weight
		slices.Concat(header, []byte{0x82}, member[1:], []byte{0xa1, 'w', 1}, threshold), // unknown weight field
	} {
		_, err = DecodeHybridPolicy(bad)
		require.Error(t, err, "%x", bad)
	}
}

func TestHybridProof(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for _, n := range []int{1, 3, 15, 16, 255} {
		pk, err := makeTestHybridPolicy(1, n).Encode()
		require.NoError(t, err)
		hs := SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: pk}
		require.EqualValues(t, n, hs.BatchSizeEstimate())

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
	policy := makeTestHybridPolicy(math.MaxUint64, 255)
	for i := range policy.Members {
		policy.Members[i].ExtraWeight = math.MaxUint64
	}
	pk, err := policy.Encode()
	require.NoError(t, err)
	require.Len(t, pk, 12_257)
	require.Len(t, pk, maxHybridPolicySize)
	decodedPolicy, err := DecodeHybridPolicy(pk)
	require.NoError(t, err)
	require.Equal(t, policy, decodedPolicy)
	hs := SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: pk, Signature: sig}
	proto := config.Consensus[protocol.ConsensusFuture]
	require.NoError(t, hs.ValidateEnvelope(proto, hs.Address()))
	var decoded SaltedKeySig
	require.NoError(t, protocol.Decode(protocol.Encode(&hs), &decoded))
	require.Equal(t, hs, decoded)
	hs.Signature = append(sig, 1)
	require.Error(t, protocol.Decode(protocol.Encode(&hs), &decoded))
	hs.Signature = sig
	hs.PublicKey = append(hs.PublicKey, 1)
	_, err = DecodeHybridPolicy(hs.PublicKey)
	require.ErrorIs(t, err, errSaltedKeySigTooLarge)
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
	policy := makeTestHybridPolicy(2, 3)
	policy.Members[1].ExtraWeight = 1

	for _, tc := range []struct {
		slots []SaltedKeySig
		want  SigCost
	}{
		{[]SaltedKeySig{ed, {}, ed}, SigCost{Bytes: 313, OpBudget: 3444}},
		{[]SaltedKeySig{ed, ed, ed}, SigCost{Bytes: 409, OpBudget: 5166}},
		{[]SaltedKeySig{{}, f1, {}}, SigCost{Bytes: 3337, OpBudget: 1430}},
		{[]SaltedKeySig{f1, {}, f1}, SigCost{Bytes: 6553, OpBudget: 2860}},
		{[]SaltedKeySig{ed, f1, {}}, SigCost{Bytes: 3433, OpBudget: 3152}},
	} {
		hs := makeTestHybrid(t, policy, tc.slots)
		plan := []protocol.SigScheme{tc.slots[0].Scheme, tc.slots[1].Scheme, tc.slots[2].Scheme}
		quote, err := HybridPlanCost(proto, hs.PublicKey, plan)
		require.NoError(t, err)
		require.Equal(t, tc.want, quote)
		selection, actual, err := hs.checkHybrid(proto)
		require.NoError(t, err)
		require.Equal(t, tc.slots, selection.slots)
		require.Equal(t, policy, selection.policy)
		require.Equal(t, quote, actual)
	}

	// Both weight additions saturate, even when the threshold is MaxUint64.
	policy.Threshold = math.MaxUint64
	for _, extra := range []uint64{math.MaxUint64, math.MaxUint64 - 1} {
		policy.Members[1].ExtraWeight = extra
		hs := makeTestHybrid(t, policy, []SaltedKeySig{{}, ed, ed})
		_, cost, err := hs.checkHybrid(proto)
		require.NoError(t, err)
		require.Equal(t, SigCost{Bytes: 329, OpBudget: 3444}, cost)
	}
}

func TestHybridMemberSchemes(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for _, f := range makeSaltedKeySigTestFixtures(t, 1) {
		t.Run(f.name, func(t *testing.T) {
			policy := HybridPolicy{Threshold: 1, Members: []HybridMember{{Address: f.authorizer}}}
			slot := f.sksig
			plan := []protocol.SigScheme{slot.Scheme}
			hs := makeTestHybrid(t, policy, []SaltedKeySig{slot})
			disabled := f.protoWithSchemeDisabled(t)
			_, err := HybridPlanCost(disabled, hs.PublicKey, plan)
			require.ErrorIs(t, err, ErrSigSchemeNotEnabled)
			_, _, err = hs.checkHybrid(disabled)
			require.ErrorIs(t, err, ErrSigSchemeNotEnabled)

			leaf, ok := SigSchemeCost(f.proto, slot.Scheme)
			require.True(t, ok)
			want := leaf.Add(SigCost{Bytes: 44})
			proto := f.proto
			proto.MaxHybridBytes = want.Bytes
			quote, err := HybridPlanCost(proto, hs.PublicKey, plan)
			require.NoError(t, err)
			require.Equal(t, want, quote)
			_, cost, err := hs.checkHybrid(proto)
			require.NoError(t, err)
			require.Equal(t, quote, cost)

			pending := slot
			pending.Signature = nil
			unsigned := makeTestHybrid(t, policy, []SaltedKeySig{pending})
			_, cost, err = unsigned.checkHybrid(proto)
			require.NoError(t, err)
			planned, err := unsigned.CheckHybridPlan(proto, f.txn)
			require.NoError(t, err)
			require.True(t, planned)
			require.Equal(t, quote, cost)
			_, err = unsigned.CheckHybridPlan(disabled, f.txn)
			require.ErrorIs(t, err, ErrSigSchemeNotEnabled)

			// A Falcon signature keeps the same cost at its maximum length.
			if slot.Scheme == protocol.SigSchemeFalcon1024 || slot.Scheme == protocol.SigSchemeFalcon512 {
				slot.Signature = make([]byte, sigSchemes[slot.Scheme].maxSignatureSize())
				hs = makeTestHybrid(t, policy, []SaltedKeySig{slot})
				_, cost, err = hs.checkHybrid(proto)
				require.NoError(t, err)
				require.Equal(t, quote, cost)
			}
			proto.MaxHybridBytes--
			_, err = unsigned.CheckHybridPlan(proto, f.txn)
			require.ErrorContains(t, err, "logical bytes")
			_, err = HybridPlanCost(proto, hs.PublicKey, plan)
			require.Error(t, err)
			_, _, err = hs.checkHybrid(proto)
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
	slots := make([]SaltedKeySig, 36)
	for i := range slots[:8] {
		slots[i] = f1
	}
	policy := makeTestHybridPolicy(8, 35)
	hs := makeTestHybrid(t, policy, slots[:35])
	_, cost, err := hs.checkHybrid(proto)
	require.NoError(t, err)
	require.Equal(t, 27032, cost.Bytes)

	// An unsigned unit-weight member adds 37 policy bytes, taking the total to 27069.
	policy.Members = append(policy.Members, HybridMember{Address: basics.Address{36}})
	hs = makeTestHybrid(t, policy, slots)
	_, _, err = hs.checkHybrid(proto)
	require.ErrorContains(t, err, "27050")
}

func TestHybridInvalidSelection(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	ed := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519).sksig
	policy := makeTestHybridPolicy(1, 2)
	// The first member meets the threshold. Every additional slot must still be valid.
	for _, bad := range []SaltedKeySig{
		{Salt: 1},
		{Scheme: ed.Scheme},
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
		_, _, err := hs.checkHybrid(proto)
		require.ErrorContains(t, err, "slot 1")
	}
	hs := makeTestHybrid(t, policy, []SaltedKeySig{{}, {}})
	_, _, err := hs.checkHybrid(proto)
	require.ErrorContains(t, err, "threshold")
	policy.Threshold = 2
	hs = makeTestHybrid(t, policy, []SaltedKeySig{ed, {}})
	_, _, err = hs.checkHybrid(proto)
	require.ErrorContains(t, err, "threshold")
	for _, plan := range [][]protocol.SigScheme{
		nil, {ed.Scheme}, {ed.Scheme, {}}, {ed.Scheme, ed.Scheme, {}},
		{ed.Scheme, {'x', '1'}}, {ed.Scheme, protocol.SigSchemeHybrid}, {ed.Scheme, protocol.SigSchemeLogicSig},
	} {
		_, err = HybridPlanCost(proto, hs.PublicKey, plan)
		require.Error(t, err)
	}
}

func TestHybridCostBounds(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	policy := makeTestHybridPolicy(1, 32)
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
	_, _, err = hs.checkHybrid(proto)
	require.ErrorIs(t, err, ErrSigSchemeNotEnabled)
	proto.MaxHybridBytes = len(pk) - 1
	_, _, err = hs.checkHybrid(proto)
	require.ErrorContains(t, err, "policy")

	proto = config.Consensus[protocol.ConsensusFuture]
	proto.SigCostVersion = 0
	_, err = HybridPlanCost(proto, pk, plan)
	require.ErrorIs(t, err, ErrSigSchemeNotEnabled)

	proto = config.Consensus[protocol.ConsensusFuture]
	proto.PerSigOpBudgetSurcharge = 0
	cost, err := HybridPlanCost(proto, pk, plan)
	require.NoError(t, err)
	require.Equal(t, basics.Micros((len(pk)+32*96-64)*100), SigCostFeeContribution(proto, cost))
}

func TestHybridFeeFactor(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	ed := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519).sksig
	f1 := makeSaltedKeySigTestFixture(t, 2, protocol.SigSchemeFalcon1024).sksig
	policy := makeTestHybridPolicy(2, 3)
	txn := Transaction{Type: protocol.PaymentTx}
	// Two ed approvals exceed the allowance by 118 + 2*96 - 64 bytes
	// and 1722 budget units, adding 24,600 + 86,100 micros.
	for _, tc := range []struct {
		slots []SaltedKeySig
		want  basics.Micros
	}{
		{[]SaltedKeySig{ed, {}, ed}, 1_110_700},
		{[]SaltedKeySig{ed, ed, ed}, 1_206_400},
		{[]SaltedKeySig{f1, {}, f1}, 1_705_500},
	} {
		hs := makeTestHybrid(t, policy, tc.slots)
		for _, stxn := range []SignedTxn{
			{Txn: txn, SKsig: hs},
			{Txn: txn, Lsig: LogicSig{Logic: make([]byte, 4096), SKsig: hs}},
		} {
			factor, err := stxn.FeeFactor(proto)
			require.NoError(t, err)
			require.Equal(t, tc.want, factor)
		}
	}
}

func TestHybridFeeErrors(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	proto.MaxHybridBytes = 139 // A one-member ed proof needs 44 + 96.
	ed := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519).sksig
	policy := HybridPolicy{Threshold: 1, Members: []HybridMember{{Address: ed.Address()}}}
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
	proto.MaxHybridBytes = 140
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

	// These seeds give ed < f1 < ed2 in raw address order.
	ed := makeSaltedKeySigTestFixture(t, 2, protocol.SigSchemeEd25519)
	f1 := makeSaltedKeySigTestFixture(t, 2, protocol.SigSchemeFalcon1024)
	ed2 := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519)
	sig, err := f1.signer.Sign(ed.txn)
	require.NoError(t, err)
	f1.sksig.Signature = sig
	ed2.sksig.Signature, err = ed2.signer.Sign(ed.txn)
	require.NoError(t, err)
	proto := ed.proto
	policy := HybridPolicy{Threshold: 2, Members: []HybridMember{
		{Address: basics.Address{1}}, {Address: ed.authorizer}, {Address: f1.authorizer}, {Address: ed2.authorizer},
	}}
	slots := []SaltedKeySig{{}, ed.sksig, f1.sksig, ed2.sksig}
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
	slots[3].Signature = make([]byte, len(ed2.sksig.Signature))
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
	slots[3] = ed2.sksig
	slots[3].Salt++
	reject(makeTestHybrid(t, policy, slots), "slot 3")
	slots[3].Signature = nil
	reject(makeTestHybrid(t, policy, slots), errSaltedKeySigEmpty.Error())
	reject(makeTestHybrid(t, policy, []SaltedKeySig{{}, ed.sksig, {}, {}}), "threshold")
	proto.MaxHybridBytes = 3500
	reject(hs, "logical bytes")
	proto = ed.proto
	proto.EnablePQSchemeFalcon1024 = false
	reject(hs, ErrSigSchemeNotEnabled.Error())
	proto.EnablePQSchemeFalcon1024 = true
	proto.MaxHybridBytes = 0
	reject(hs, ErrSigSchemeNotEnabled.Error())
}

func TestHybridPlan(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// These seeds give ed < f1 < ed2 in raw address order.
	ed := makeSaltedKeySigTestFixture(t, 2, protocol.SigSchemeEd25519)
	f1 := makeSaltedKeySigTestFixture(t, 2, protocol.SigSchemeFalcon1024)
	ed2 := makeSaltedKeySigTestFixture(t, 1, protocol.SigSchemeEd25519)
	policy := HybridPolicy{Threshold: 2, Members: []HybridMember{
		{Address: ed.authorizer}, {Address: f1.authorizer, ExtraWeight: 1}, {Address: ed2.authorizer},
	}}
	proto := ed.proto
	msg := &countedSKMessage{Transaction: ed.txn}
	pending := ed2.sksig
	pending.Signature = nil
	hs := makeTestHybrid(t, policy, []SaltedKeySig{ed.sksig, {}, pending})
	quote, err := HybridPlanCost(proto, hs.PublicKey, []protocol.SigScheme{ed.sksig.Scheme, {}, pending.Scheme})
	require.NoError(t, err)
	planned, err := hs.CheckHybridPlan(proto, msg)
	require.NoError(t, err)
	_, cost, err := hs.checkHybrid(proto)
	require.NoError(t, err)
	require.True(t, planned)
	require.Equal(t, quote, cost)
	require.ErrorIs(t, hs.Verify(proto, msg, hs.Address()), errSaltedKeySigEmpty)
	require.ErrorIs(t, hs.BatchPrep(proto, msg, hs.Address(), crypto.MakeBatchVerifier()), errSaltedKeySigEmpty)

	reject := func(p SaltedKeySig, want string) {
		t.Helper()
		msg.hashes = 0
		planned, err := p.CheckHybridPlan(proto, msg)
		require.ErrorContains(t, err, want)
		require.False(t, planned)
		require.Zero(t, msg.hashes)
	}
	proto = config.Consensus[protocol.ConsensusV43]
	reject(hs, ErrSigSchemeNotEnabled.Error())
	proto = ed.proto
	reject(ed.sksig, ErrSigSchemeNotSupported.Error())
	reject(SaltedKeySig{Scheme: hs.Scheme}, "invalid hs policy")
	reject(SaltedKeySig{Scheme: hs.Scheme, PublicKey: hs.PublicKey}, "empty hs proof")
	reject(makeTestHybrid(t, policy, []SaltedKeySig{{}, {}, pending}), "threshold")
	reject(makeTestHybrid(t, policy, []SaltedKeySig{ed.sksig, pending}), "proof count")
	bad := hs
	bad.Signature = append([]byte{0xdc, 0, 3}, hs.Signature[1:]...)
	reject(bad, "noncanonical hs proof")
	bad = hs
	bad.PublicKey = append(bytes.Clone(hs.PublicKey[:len(hs.PublicKey)-1]), 0xcc, 2)
	reject(bad, "noncanonical hs policy")

	// The pending Falcon alone meets the threshold. Surplus slots still bind and verify.
	falcon := f1.sksig
	falcon.Signature = nil
	wrongSalt := pending
	wrongSalt.Salt++
	for _, invalid := range []SaltedKeySig{
		wrongSalt,
		{Scheme: pending.Scheme},
		{Scheme: protocol.SigSchemeHybrid},
		{Scheme: protocol.SigSchemeLogicSig},
		{Scheme: pending.Scheme, PublicKey: pending.PublicKey, Signature: []byte{1}},
	} {
		reject(makeTestHybrid(t, policy, []SaltedKeySig{ed.sksig, falcon, invalid}), "slot 2")
	}
	bad = makeTestHybrid(t, policy, []SaltedKeySig{{}, falcon, ed2.sksig})
	planned, err = bad.CheckHybridPlan(proto, msg)
	require.ErrorIs(t, err, crypto.ErrSigInvalid)
	require.ErrorContains(t, err, "hs slot 2")
	require.False(t, planned)
	bad = makeTestHybrid(t, policy, []SaltedKeySig{{}, f1.sksig, pending})
	planned, err = bad.CheckHybridPlan(proto, msg)
	require.ErrorIs(t, err, crypto.ErrSigInvalid)
	require.ErrorContains(t, err, "hs slot 1")
	require.False(t, planned)
}

func FuzzHybridPolicy(f *testing.F) {
	for _, n := range []int{1, 15, 16, 255} {
		p := makeTestHybridPolicy(1, n)
		p.Members[n-1].ExtraWeight = uint64(n)
		f.Add(protocol.Encode(&p))
	}
	f.Fuzz(func(t *testing.T, pk []byte) {
		p, err := DecodeHybridPolicy(pk)
		if err != nil {
			return
		}
		encoded, err := p.Encode()
		require.NoError(t, err)
		require.Equal(t, pk, encoded)
		hs := SaltedKeySig{Scheme: protocol.SigSchemeHybrid, PublicKey: pk}
		require.EqualValues(t, len(p.Members), hs.BatchSizeEstimate())
	})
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
