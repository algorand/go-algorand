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
	"slices"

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

	Address     basics.Address `codec:"a"`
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
	slots, err := readHybridProof(sig, members)
	if err != nil {
		return nil, err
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

// Check the policy count before allocating. A fresh slot per member also
// keeps omitted fields from inheriting values from a previous map.
func readHybridProof(sig []byte, members int) ([]SaltedKeySig, error) {
	if len(sig) == 0 {
		return nil, errors.New("empty hs proof: it must list the selected signers")
	}
	if len(sig) > maxHybridSignatureSize {
		return nil, errSaltedKeySigTooLarge
	}
	n, isNil, rest, err := msgp.ReadArrayHeaderBytes(sig)
	if err != nil {
		return nil, err
	}
	if isNil || n < 1 || n > maxHybridMembers || n != members {
		return nil, fmt.Errorf("invalid hs proof count %d for %d members", n, members)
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

// Reject a disabled scheme or an oversized policy before decoding the proof.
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

type hybridSelection struct {
	policy HybridPolicy
	slots  []SaltedKeySig
}

// pendingSlot returns the first selected slot without a signature, or -1.
func (selection hybridSelection) pendingSlot() int {
	return slices.IndexFunc(selection.slots, func(slot SaltedKeySig) bool {
		return !slot.Blank() && len(slot.Signature) == 0
	})
}

// checkHybrid checks the selection and computes its cost, which is the same
// before and after signing. Verification must still refuse missing signatures
// and check proof canonicality, address bindings and signatures.
func (p SaltedKeySig) checkHybrid(proto config.ConsensusParams) (hybridSelection, SigCost, error) {
	policy, err := checkHybridPolicy(proto, p.PublicKey)
	if err != nil {
		return hybridSelection{}, SigCost{}, err
	}
	slots, err := readHybridProof(p.Signature, len(policy.Members))
	if err != nil {
		return hybridSelection{}, SigCost{}, err
	}
	var schemes [maxHybridMembers]protocol.SigScheme
	for i, slot := range slots {
		if slot.Blank() {
			continue
		}
		s := sigSchemes[slot.Scheme]
		if s.verifier == nil {
			return hybridSelection{}, SigCost{}, fmt.Errorf("hs slot %d: %w", i, ErrSigSchemeNotSupported)
		}
		if len(slot.PublicKey) != s.maxPublicKeySize() {
			return hybridSelection{}, SigCost{}, fmt.Errorf("hs slot %d: invalid %s public key size %d", i, slot.Scheme, len(slot.PublicKey))
		}
		schemes[i] = slot.Scheme
		if len(slot.Signature) == 0 {
			continue
		}
		maxSig := s.maxSignatureSize()
		if size := len(slot.Signature); size > maxSig || (!s.variableSigSize && size != maxSig) {
			return hybridSelection{}, SigCost{}, fmt.Errorf("hs slot %d: invalid %s signature size %d", i, slot.Scheme, size)
		}
	}
	cost, err := policy.cost(proto, len(p.PublicKey), schemes[:len(slots)])
	if err != nil {
		return hybridSelection{}, SigCost{}, err
	}
	return hybridSelection{policy, slots}, cost, nil
}

// Both callers supply one scheme per member of a checked policy.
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

func (p SaltedKeySig) verifyHybrid(proto config.ConsensusParams, message crypto.Hashable, authorizer basics.Address, batch crypto.BatchEnqueuer) error {
	selection, _, err := p.checkHybrid(proto)
	if err != nil {
		return err
	}
	if i := selection.pendingSlot(); i >= 0 {
		return fmt.Errorf("hs slot %d: %w", i, errSaltedKeySigEmpty)
	}
	if err := checkHybridEncoding(p.Signature, selection.slots); err != nil {
		return err
	}
	if err := p.checkAuthorizer(authorizer); err != nil {
		return err
	}
	return selection.verifyMembers(message, batch)
}

// CheckHybridPlan reports whether p is an incomplete hs proof, for simulation,
// after binding every selected key and verifying all supplied signatures.
// If planned is false and err is nil, the caller must verify the complete proof
// normally. For a plan the simulator must match p.Address() to the final authorizer.
func (p SaltedKeySig) CheckHybridPlan(proto config.ConsensusParams, message crypto.Hashable) (planned bool, err error) {
	if p.Scheme != protocol.SigSchemeHybrid {
		return false, ErrSigSchemeNotSupported
	}
	selection, _, err := p.checkHybrid(proto)
	if err != nil || selection.pendingSlot() < 0 {
		return false, err
	}
	if err := checkHybridEncoding(p.Signature, selection.slots); err != nil {
		return false, err
	}
	// A failed batch would not tell which slot is invalid.
	if err := selection.verifyMembers(message, nil); err != nil {
		return false, err
	}
	return true, nil
}

// verifyMembers skips missing signatures, which verifyHybrid refuses first.
func (selection hybridSelection) verifyMembers(message crypto.Hashable, batch crypto.BatchEnqueuer) error {
	// Bind every selected key before verifying or enqueueing any signature.
	for i, slot := range selection.slots {
		if slot.Blank() {
			continue
		}
		member := selection.policy.Members[i]
		if err := slot.checkAuthorizer(member.Address); err != nil {
			return fmt.Errorf("hs slot %d: %w", i, err)
		}
	}
	for i, slot := range selection.slots {
		if len(slot.Signature) == 0 {
			continue
		}
		verifier := sigSchemes[slot.Scheme].verifier
		if err := slot.verifySignature(verifier, message, batch); err != nil {
			return fmt.Errorf("hs slot %d: %w", i, err)
		}
	}
	return nil
}
