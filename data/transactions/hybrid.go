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
	"errors"
	"fmt"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
)

const (
	maxHybridMembers = 255
	// At most 17 bytes for the policy map, array header and threshold,
	// plus 48 per member with a 32-byte address and a full uint64 weight.
	maxHybridPolicySize    = 17 + maxHybridMembers*48
	maxHybridSignatureSize = 48 * 1024
)

// HybridPolicy defines the members and threshold for a hybrid signature.
// Its canonical MessagePack encoding is the hs public key.
// Members must have strictly increasing raw addresses. Proofs follow that order.
type HybridPolicy struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	Threshold uint64         `codec:"t,required"`
	Members   []HybridMember `codec:"m,allocbound=maxHybridMembers,required"`
}

// HybridMember has weight one plus ExtraWeight. Its nonzero address commits to
// the member's scheme, salt and public key without revealing them.
type HybridMember struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	Address     basics.Address `codec:"a,required"`
	ExtraWeight uint64         `codec:"e"`
}

func (m HybridMember) addWeightTo(total uint64) uint64 {
	return basics.AddSaturate(total, basics.AddSaturate(m.ExtraWeight, 1))
}

func (p HybridPolicy) checkMembers() error {
	var totalWeight uint64
	// Starting at zero excludes the zero address even in the first slot.
	var prev basics.Address
	for i, m := range p.Members {
		if bytes.Compare(prev[:], m.Address[:]) >= 0 {
			return fmt.Errorf("hs slot %d: addresses must be nonzero and strictly increasing", i)
		}
		prev = m.Address
		totalWeight = m.addWeightTo(totalWeight)
	}
	if totalWeight < p.Threshold {
		return fmt.Errorf("hs total weight %d below threshold %d", totalWeight, p.Threshold)
	}
	return nil
}

// Encode returns the policy bytes for SaltedKeySig.PublicKey.
func (p HybridPolicy) Encode() ([]byte, error) {
	if p.Threshold == 0 {
		return nil, errors.New("hs threshold must be positive")
	}
	if n := len(p.Members); n < 1 || n > maxHybridMembers {
		return nil, fmt.Errorf("invalid hs member count %d", n)
	}
	if err := p.checkMembers(); err != nil {
		return nil, err
	}
	return protocol.Encode(&p), nil
}

// DecodeHybridPolicy requires exactly one canonical policy. The outer
// SaltedKeySig codec treats the public key as opaque bytes.
func DecodeHybridPolicy(pk []byte) (HybridPolicy, error) {
	if len(pk) > maxHybridPolicySize {
		return HybridPolicy{}, errSaltedKeySigTooLarge
	}
	var p HybridPolicy
	if err := protocol.Decode(pk, &p); err != nil {
		return HybridPolicy{}, fmt.Errorf("invalid hs policy: %w", err)
	}
	if err := p.checkMembers(); err != nil {
		return HybridPolicy{}, err
	}
	buf := protocol.GetEncodingBuf()
	canonical := p.MarshalMsg(buf.Bytes())
	defer protocol.PutEncodingBuf(buf.Update(canonical))
	if !bytes.Equal(pk, canonical) {
		return HybridPolicy{}, errors.New("noncanonical hs policy")
	}
	return p, nil
}

// EncodeHybridProof encodes one SKsig per policy member in order.
// A blank SKsig occupies its slot as an empty map, including at the end.
func EncodeHybridProof(slots []SaltedKeySig) ([]byte, error) {
	if len(slots) < 1 || len(slots) > maxHybridMembers {
		return nil, fmt.Errorf("invalid hs proof count %d", len(slots))
	}
	keyMax, sigMax := maxSigSchemePublicKeySize(), maxSigSchemeSignatureSize()
	payload := 0
	for _, slot := range slots {
		payload += len(slot.PublicKey) + len(slot.Signature)
		if len(slot.PublicKey) > keyMax || len(slot.Signature) > sigMax || payload > maxHybridSignatureSize {
			return nil, errSaltedKeySigTooLarge
		}
	}
	// Msgsize includes omitted fields, so only the encoded length decides fit.
	size := msgp.ArrayHeaderSize + payload + len(slots)*(&SaltedKeySig{}).Msgsize()
	b := appendHybridProof(make([]byte, 0, size), slots)
	if len(b) > maxHybridSignatureSize {
		return nil, errSaltedKeySigTooLarge
	}
	return b, nil
}

func appendHybridProof(b []byte, slots []SaltedKeySig) []byte {
	b = msgp.AppendArrayHeader(b, uint32(len(slots)))
	for i := range slots {
		b = slots[i].MarshalMsg(b)
	}
	return b
}

// DecodeHybridProof checks the canonical encoding of a possibly partial
// proof. It does not check the threshold, addresses or signatures.
func DecodeHybridProof(sig []byte, members int) ([]SaltedKeySig, error) {
	slots, err := decodeHybridSlots(sig)
	if err != nil {
		return nil, err
	}
	if len(slots) != members {
		return nil, fmt.Errorf("invalid hs proof count %d for %d members", len(slots), members)
	}
	if err := checkHybridEncoding(sig, slots); err != nil {
		return nil, err
	}
	return slots, nil
}

func checkHybridEncoding(sig []byte, slots []SaltedKeySig) error {
	buf := protocol.GetEncodingBuf()
	canonical := appendHybridProof(buf.Bytes(), slots)
	defer protocol.PutEncodingBuf(buf.Update(canonical))
	if !bytes.Equal(sig, canonical) {
		return errors.New("noncanonical hs proof")
	}
	return nil
}

// decodeHybridSlots reads the slots without requiring a canonical encoding.
// The count is bounded before allocating. A fresh slot per member also keeps
// omitted fields from inheriting values from a previous map.
func decodeHybridSlots(sig []byte) ([]SaltedKeySig, error) {
	if len(sig) > maxHybridSignatureSize {
		return nil, errSaltedKeySigTooLarge
	}
	n, isNil, rest, err := msgp.ReadArrayHeaderBytes(sig)
	if err != nil {
		return nil, err
	}
	if isNil || n < 1 || n > maxHybridMembers {
		return nil, fmt.Errorf("invalid hs proof count %d", n)
	}
	if n > len(rest) {
		return nil, msgp.ErrShortBytes
	}
	slots := make([]SaltedKeySig, n)
	for i := range slots {
		rest, err = slots[i].UnmarshalMsg(rest)
		if err != nil {
			return nil, fmt.Errorf("hs slot %d: %w", i, err)
		}
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing bytes in hs proof")
	}
	return slots, nil
}

// Reject a disabled scheme or an oversized policy before decoding it.
func checkHybridPolicy(proto config.ConsensusParams, pk []byte) (HybridPolicy, error) {
	if !SigSchemeEnabled(proto, protocol.SigSchemeHybrid) {
		return HybridPolicy{}, ErrSigSchemeNotEnabled
	}
	if len(pk) > proto.MaxHybridBytes {
		return HybridPolicy{}, fmt.Errorf("hs policy exceeds %d logical bytes", proto.MaxHybridBytes)
	}
	return DecodeHybridPolicy(pk)
}

// HybridPlanCost quotes a signing set for an encoded policy.
// Each position names the intended scheme or is zero for an unselected member.
// Only a proof can establish the address bindings.
func HybridPlanCost(proto config.ConsensusParams, pk []byte, schemes []protocol.SigScheme) (SigCost, error) {
	policy, err := checkHybridPolicy(proto, pk)
	if err != nil {
		return SigCost{}, err
	}
	if n := len(policy.Members); len(schemes) != n {
		return SigCost{}, fmt.Errorf("invalid hs plan count %d for %d members", len(schemes), n)
	}
	return policy.cost(proto, len(pk), schemes)
}

// hybridCost prices the policy bytes and the selected members' schemes. It
// checks nothing: verifyHybrid rejects any proof that this prices wrongly.
func hybridCost(proto config.ConsensusParams, policyLen int, slots []SaltedKeySig) SigCost {
	cost := SigCost{Bytes: policyLen}
	for _, slot := range slots {
		if leaf, ok := SigSchemeCost(proto, slot.Scheme); ok {
			cost = cost.Add(leaf)
		}
	}
	return cost
}

// cost requires a checked policy and one scheme per member.
func (p HybridPolicy) cost(proto config.ConsensusParams, policyLen int, schemes []protocol.SigScheme) (SigCost, error) {
	cost := SigCost{Bytes: policyLen}
	var weight uint64
	for i, tag := range schemes {
		if tag == (protocol.SigScheme{}) {
			continue
		}
		leaf, ok := SigSchemeCost(proto, tag)
		if !ok {
			return SigCost{}, fmt.Errorf("hs slot %d: %w", i, ErrSigSchemeNotSupported)
		}
		if !SigSchemeEnabled(proto, tag) {
			return SigCost{}, fmt.Errorf("hs slot %d: %w", i, ErrSigSchemeNotEnabled)
		}
		if leaf.Bytes > proto.MaxHybridBytes-cost.Bytes {
			return SigCost{}, fmt.Errorf("hs slot %d exceeds %d logical bytes", i, proto.MaxHybridBytes)
		}
		cost = cost.Add(leaf)
		weight = p.Members[i].addWeightTo(weight)
	}
	if weight < p.Threshold {
		return SigCost{}, fmt.Errorf("hs weight %d below threshold %d", weight, p.Threshold)
	}
	return cost, nil
}

// verifyHybrid checks the outer envelope, the policy, the proof, and then each
// selected member as an ordinary SaltedKeySig for its policy address.
func (p SaltedKeySig) verifyHybrid(proto config.ConsensusParams, message crypto.Hashable, authorizer basics.Address, batch crypto.BatchEnqueuer) error {
	if _, err := p.validateEnvelope(proto, authorizer); err != nil {
		return err
	}
	policy, err := DecodeHybridPolicy(p.PublicKey)
	if err != nil {
		return err
	}
	slots, err := DecodeHybridProof(p.Signature, len(policy.Members))
	if err != nil {
		return err
	}
	// Bound the work before verifying any member.
	if cost := hybridCost(proto, len(p.PublicKey), slots); cost.Bytes > proto.MaxHybridBytes {
		return fmt.Errorf("hs needs %d logical bytes, max %d", cost.Bytes, proto.MaxHybridBytes)
	}
	var weight uint64
	for i, slot := range slots {
		if !slot.Blank() {
			weight = policy.Members[i].addWeightTo(weight)
		}
	}
	if weight < policy.Threshold {
		return fmt.Errorf("hs weight %d below threshold %d", weight, policy.Threshold)
	}
	for i, slot := range slots {
		if slot.Blank() {
			continue
		}
		if slot.Scheme == protocol.SigSchemeHybrid {
			return fmt.Errorf("hs slot %d: %w", i, ErrSigSchemeNotSupported)
		}
		if err := slot.BatchPrep(proto, message, policy.Members[i].Address, batch); err != nil {
			return fmt.Errorf("hs slot %d: %w", i, err)
		}
	}
	return nil
}
