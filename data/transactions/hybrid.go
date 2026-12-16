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
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
)

const (
	// HybridVersion selects both the policy and proof encoding.
	HybridVersion = 1

	maxHybridMembers = 255

	hybridPolicyHeaderSize = 1 + 8 // version and threshold
	hybridMemberSize       = 8 + len(basics.Address{})
	maxHybridSignatureSize = 48 * 1024
)

// HybridPolicy encodes the hs public key as a one-byte version,
// the threshold, then each member's extra weight and 32-byte address in order.
// The threshold and extra weights are big-endian uint64 values (8 bytes each).
// The address commits to the fixed-width encoding, including the version.
//
//msgp:ignore HybridPolicy
type HybridPolicy struct {
	Version   uint8
	Threshold uint64
	Members   []HybridMember
}

// HybridMember has weight one plus ExtraWeight. The address commits to
// the member's scheme, salt and public key without revealing them.
//
//msgp:ignore HybridMember
type HybridMember struct {
	ExtraWeight uint64
	Address     basics.Address
}

func checkHybridHeader(version uint8, threshold uint64, n int) error {
	if version != HybridVersion {
		return fmt.Errorf("unsupported hs policy version %d", version)
	}
	if threshold == 0 {
		return errors.New("hs threshold must be positive")
	}
	if n < 1 || n > maxHybridMembers {
		return fmt.Errorf("invalid hs member count %d", n)
	}
	return nil
}

// Encode returns the policy bytes for SaltedKeySig.PublicKey.
func (p HybridPolicy) Encode() ([]byte, error) {
	if err := checkHybridHeader(p.Version, p.Threshold, len(p.Members)); err != nil {
		return nil, err
	}
	pk := make([]byte, 1, hybridPolicyHeaderSize+hybridMemberSize*len(p.Members))
	pk[0] = p.Version
	pk = binary.BigEndian.AppendUint64(pk, p.Threshold)
	for _, m := range p.Members {
		pk = binary.BigEndian.AppendUint64(pk, m.ExtraWeight)
		pk = append(pk, m.Address[:]...)
	}
	return pk, nil
}

func readHybridHeader(pk []byte) (threshold uint64, n int, err error) {
	if len(pk) < hybridPolicyHeaderSize || (len(pk)-hybridPolicyHeaderSize)%hybridMemberSize != 0 {
		return 0, 0, fmt.Errorf("invalid hs policy length %d", len(pk))
	}
	threshold = binary.BigEndian.Uint64(pk[1:])
	n = (len(pk) - hybridPolicyHeaderSize) / hybridMemberSize
	return threshold, n, checkHybridHeader(pk[0], threshold, n)
}

// DecodeHybridPolicy decodes the fixed-width public key of an hs account.
func DecodeHybridPolicy(pk []byte) (HybridPolicy, error) {
	threshold, n, err := readHybridHeader(pk)
	if err != nil {
		return HybridPolicy{}, err
	}
	p := HybridPolicy{Version: pk[0], Threshold: threshold, Members: make([]HybridMember, n)}
	for i := range p.Members {
		p.Members[i] = readHybridMember(pk, i)
	}
	return p, nil
}

func readHybridMember(pk []byte, i int) HybridMember {
	slot := pk[hybridPolicyHeaderSize+i*hybridMemberSize:]
	return HybridMember{
		ExtraWeight: binary.BigEndian.Uint64(slot),
		Address:     basics.Address(slot[8:]),
	}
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
func checkHybridPolicy(proto config.ConsensusParams, pk []byte) (threshold uint64, n int, err error) {
	if !SigSchemeEnabled(proto, protocol.SigSchemeHybrid) {
		return 0, 0, ErrSigSchemeNotEnabled
	}
	if len(pk) > proto.MaxHybridBytes {
		return 0, 0, fmt.Errorf("hs policy exceeds %d logical bytes", proto.MaxHybridBytes)
	}
	return readHybridHeader(pk)
}

// HybridPlanCost quotes a signing set for an encoded policy and a
// msgLen-byte message. Each position names the intended scheme or is zero
// for an unselected member. Only a proof can establish the address bindings.
func HybridPlanCost(proto config.ConsensusParams, pk []byte, schemes []protocol.SigScheme, msgLen int) (SigCost, error) {
	threshold, n, err := checkHybridPolicy(proto, pk)
	if err != nil {
		return SigCost{}, err
	}
	if len(schemes) != n {
		return SigCost{}, fmt.Errorf("invalid hs plan count %d for %d members", len(schemes), n)
	}
	return hybridCost(proto, pk, threshold, schemes, msgLen)
}

// checkHybrid checks the selection and returns the decoded slots.
// Verification must still check canonical encoding, addresses and signatures.
func (p SaltedKeySig) checkHybrid(proto config.ConsensusParams, msgLen int) ([]SaltedKeySig, SigCost, error) {
	threshold, n, err := checkHybridPolicy(proto, p.PublicKey)
	if err != nil {
		return nil, SigCost{}, err
	}
	slots, err := readHybridProof(p.Signature, n)
	if err != nil {
		return nil, SigCost{}, err
	}
	var schemes [maxHybridMembers]protocol.SigScheme
	for i, slot := range slots {
		if slot.Blank() {
			continue
		}
		s := sigSchemes[slot.Scheme]
		if s.verifier == nil {
			return nil, SigCost{}, fmt.Errorf("hs slot %d: %w", i, ErrSigSchemeNotSupported)
		}
		if len(slot.PublicKey) != s.maxPublicKeySize() {
			return nil, SigCost{}, fmt.Errorf("hs slot %d: invalid %s public key size %d", i, slot.Scheme, len(slot.PublicKey))
		}
		if len(slot.Signature) == 0 {
			return nil, SigCost{}, fmt.Errorf("hs slot %d: %w", i, errSaltedKeySigEmpty)
		}
		maxSig := s.maxSignatureSize()
		if size := len(slot.Signature); size > maxSig || (!s.variableSigSize && size != maxSig) {
			return nil, SigCost{}, fmt.Errorf("hs slot %d: invalid %s signature size %d", i, slot.Scheme, size)
		}
		schemes[i] = slot.Scheme
	}
	cost, err := hybridCost(proto, p.PublicKey, threshold, schemes[:n], msgLen)
	if err != nil {
		return nil, SigCost{}, err
	}
	return slots, cost, nil
}

// Both callers supply one scheme per member of a checked policy.
func hybridCost(proto config.ConsensusParams, pk []byte, threshold uint64, schemes []protocol.SigScheme, msgLen int) (SigCost, error) {
	// DivCeil adds sigOpBudgetChunk-1 before dividing.
	if msgLen < 0 || msgLen > math.MaxInt-(sigOpBudgetChunk-1) {
		return SigCost{}, fmt.Errorf("invalid hs message length %d", msgLen)
	}
	cost := SigCost{Bytes: len(pk)}
	var weight uint64
	for i, tag := range schemes {
		if tag == (protocol.SigScheme{}) {
			continue
		}
		s := sigSchemes[tag]
		if s.verifier == nil {
			return SigCost{}, fmt.Errorf("hs slot %d: %w", i, ErrSigSchemeNotSupported)
		}
		if !s.enabled(proto) {
			return SigCost{}, fmt.Errorf("hs slot %d: %w", i, ErrSigSchemeNotEnabled)
		}
		leaf := s.cost(msgLen)
		if leaf.Bytes > proto.MaxHybridBytes-cost.Bytes {
			return SigCost{}, fmt.Errorf("hs slot %d exceeds %d logical bytes", i, proto.MaxHybridBytes)
		}
		if leaf.OpBudget > math.MaxInt-cost.OpBudget {
			return SigCost{}, errors.New("hs opcode budget overflow")
		}
		cost = cost.Add(leaf)
		extra := readHybridMember(pk, i).ExtraWeight
		weight = basics.AddSaturate(weight, basics.AddSaturate(extra, 1))
	}
	if weight < threshold {
		return SigCost{}, fmt.Errorf("hs weight %d below threshold %d", weight, threshold)
	}
	return cost, nil
}

func (p SaltedKeySig) verifyHybrid(proto config.ConsensusParams, message crypto.Hashable, authorizer basics.Address, batch crypto.BatchEnqueuer) error {
	// The byte cap is independent of the signed message length.
	slots, _, err := p.checkHybrid(proto, 0)
	if err != nil {
		return err
	}
	if err := checkHybridEncoding(p.Signature, slots); err != nil {
		return err
	}
	if err := p.checkAuthorizer(authorizer); err != nil {
		return err
	}

	// Bind every selected key before verifying or enqueueing any signature.
	for i, slot := range slots {
		if slot.Blank() {
			continue
		}
		member := readHybridMember(p.PublicKey, i)
		if err := slot.checkAuthorizer(member.Address); err != nil {
			return fmt.Errorf("hs slot %d: %w", i, err)
		}
	}
	for i, slot := range slots {
		if slot.Blank() {
			continue
		}
		verifier := sigSchemes[slot.Scheme].verifier
		if err := slot.verifySignature(verifier, message, batch); err != nil {
			return fmt.Errorf("hs slot %d: %w", i, err)
		}
	}
	return nil
}
