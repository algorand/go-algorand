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
	// SKMultisigVersion selects both the policy and proof encoding.
	SKMultisigVersion = 1

	skPolicyHeaderSize         = 1 + 8 // version and threshold
	skMemberSize               = 8 + len(basics.Address{})
	maxSKMultisigSignatureSize = 48 * 1024
)

// SKMultisigPolicy encodes the ms public key as a one-byte version,
// the threshold, then each member's extra weight and 32-byte address in order.
// The threshold and extra weights are big-endian uint64 values (8 bytes each).
// The address commits to the fixed-width encoding, including the version.
//
//msgp:ignore SKMultisigPolicy
type SKMultisigPolicy struct {
	Version   uint8
	Threshold uint64
	Members   []SKMultisigMember
}

// SKMultisigMember has weight one plus ExtraWeight. The address commits to
// the member's scheme, salt and public key without revealing them.
//
//msgp:ignore SKMultisigMember
type SKMultisigMember struct {
	ExtraWeight uint64
	Address     basics.Address
}

func checkSKMultisigHeader(version uint8, threshold uint64, n int) error {
	if version != SKMultisigVersion {
		return fmt.Errorf("unsupported ms policy version %d", version)
	}
	if threshold == 0 {
		return errors.New("ms threshold must be positive")
	}
	if n < 1 || n > maxMultisig {
		return fmt.Errorf("invalid ms member count %d", n)
	}
	return nil
}

// Encode returns the policy bytes for SaltedKeySig.PublicKey.
func (p SKMultisigPolicy) Encode() ([]byte, error) {
	if err := checkSKMultisigHeader(p.Version, p.Threshold, len(p.Members)); err != nil {
		return nil, err
	}
	pk := make([]byte, 1, skPolicyHeaderSize+skMemberSize*len(p.Members))
	pk[0] = p.Version
	pk = binary.BigEndian.AppendUint64(pk, p.Threshold)
	for _, m := range p.Members {
		pk = binary.BigEndian.AppendUint64(pk, m.ExtraWeight)
		pk = append(pk, m.Address[:]...)
	}
	return pk, nil
}

func readSKMultisigHeader(pk []byte) (threshold uint64, n int, err error) {
	if len(pk) < skPolicyHeaderSize || (len(pk)-skPolicyHeaderSize)%skMemberSize != 0 {
		return 0, 0, fmt.Errorf("invalid ms policy length %d", len(pk))
	}
	threshold = binary.BigEndian.Uint64(pk[1:])
	n = (len(pk) - skPolicyHeaderSize) / skMemberSize
	return threshold, n, checkSKMultisigHeader(pk[0], threshold, n)
}

// DecodeSKMultisigPolicy decodes the fixed-width public key of an ms account.
func DecodeSKMultisigPolicy(pk []byte) (SKMultisigPolicy, error) {
	threshold, n, err := readSKMultisigHeader(pk)
	if err != nil {
		return SKMultisigPolicy{}, err
	}
	p := SKMultisigPolicy{Version: pk[0], Threshold: threshold, Members: make([]SKMultisigMember, n)}
	for i := range p.Members {
		p.Members[i] = readSKMultisigMember(pk, i)
	}
	return p, nil
}

func readSKMultisigMember(pk []byte, i int) SKMultisigMember {
	slot := pk[skPolicyHeaderSize+i*skMemberSize:]
	return SKMultisigMember{
		ExtraWeight: binary.BigEndian.Uint64(slot),
		Address:     basics.Address(slot[8:]),
	}
}

// EncodeSKMultisigProof encodes one SKsig per policy member in order.
// A blank SKsig occupies its slot as an empty map, including at the end.
func EncodeSKMultisigProof(slots []SaltedKeySig) ([]byte, error) {
	if len(slots) < 1 || len(slots) > maxMultisig {
		return nil, fmt.Errorf("invalid ms proof count %d", len(slots))
	}
	keyMax, sigMax := maxSigSchemePublicKeySize(), maxSigSchemeSignatureSize()
	payload := 0
	for _, slot := range slots {
		payload += len(slot.PublicKey) + len(slot.Signature)
		if len(slot.PublicKey) > keyMax || len(slot.Signature) > sigMax || payload > maxSKMultisigSignatureSize {
			return nil, errSaltedKeySigTooLarge
		}
	}
	// Msgsize includes omitted fields, so only the encoded length decides fit.
	size := msgp.ArrayHeaderSize + payload + len(slots)*(&SaltedKeySig{}).Msgsize()
	b := appendSKMultisigProof(make([]byte, 0, size), slots)
	if len(b) > maxSKMultisigSignatureSize {
		return nil, errSaltedKeySigTooLarge
	}
	return b, nil
}

func appendSKMultisigProof(b []byte, slots []SaltedKeySig) []byte {
	b = msgp.AppendArrayHeader(b, uint32(len(slots)))
	for i := range slots {
		b = slots[i].MarshalMsg(b)
	}
	return b
}

// DecodeSKMultisigProof checks the canonical encoding of a possibly partial
// proof. It does not check the threshold, addresses or signatures.
func DecodeSKMultisigProof(sig []byte, members int) ([]SaltedKeySig, error) {
	slots, err := readSKMultisigProof(sig, members)
	if err != nil {
		return nil, err
	}
	if err := checkSKMultisigEncoding(sig, slots); err != nil {
		return nil, err
	}
	return slots, nil
}

func checkSKMultisigEncoding(sig []byte, slots []SaltedKeySig) error {
	buf := protocol.GetEncodingBuf()
	canonical := appendSKMultisigProof(buf.Bytes(), slots)
	defer protocol.PutEncodingBuf(buf.Update(canonical))
	if !bytes.Equal(sig, canonical) {
		return errors.New("noncanonical ms proof")
	}
	return nil
}

// Check the policy count before allocating. A fresh slot per member also
// keeps omitted fields from inheriting values from a previous map.
func readSKMultisigProof(sig []byte, members int) ([]SaltedKeySig, error) {
	if len(sig) > maxSKMultisigSignatureSize {
		return nil, errSaltedKeySigTooLarge
	}
	n, isNil, rest, err := msgp.ReadArrayHeaderBytes(sig)
	if err != nil {
		return nil, err
	}
	if isNil || n < 1 || n > maxMultisig || n != members {
		return nil, fmt.Errorf("invalid ms proof count %d for %d members", n, members)
	}
	if n > len(rest) {
		return nil, msgp.ErrShortBytes
	}
	slots := make([]SaltedKeySig, n)
	for i := range slots {
		rest, err = slots[i].UnmarshalMsg(rest)
		if err != nil {
			return nil, fmt.Errorf("ms slot %d: %w", i, err)
		}
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing bytes in ms proof")
	}
	return slots, nil
}

// Reject a disabled scheme or an oversized policy before decoding the proof.
func checkSKMultisigPolicy(proto config.ConsensusParams, pk []byte) (threshold uint64, n int, err error) {
	if proto.MaxSKMultisigBytes <= 0 || !proto.SigCostPricingEnabled() {
		return 0, 0, ErrSigSchemeNotEnabled
	}
	if len(pk) > proto.MaxSKMultisigBytes {
		return 0, 0, fmt.Errorf("ms policy exceeds %d logical bytes", proto.MaxSKMultisigBytes)
	}
	return readSKMultisigHeader(pk)
}

// SKMultisigPlanCost quotes a signing set for an encoded policy and a
// msgLen-byte message. Each position names the intended scheme or is zero
// for an unselected member. Only a proof can establish the address bindings.
func SKMultisigPlanCost(proto config.ConsensusParams, pk []byte, schemes []protocol.SigScheme, msgLen int) (SigCost, error) {
	threshold, n, err := checkSKMultisigPolicy(proto, pk)
	if err != nil {
		return SigCost{}, err
	}
	if len(schemes) != n {
		return SigCost{}, fmt.Errorf("invalid ms plan count %d for %d members", len(schemes), n)
	}
	return skMultisigCost(proto, pk, threshold, schemes, msgLen)
}

// checkSKMultisig checks the selection and returns the decoded slots.
// Verification must still check canonical encoding, addresses and signatures.
func (p SaltedKeySig) checkSKMultisig(proto config.ConsensusParams, msgLen int) ([]SaltedKeySig, SigCost, error) {
	threshold, n, err := checkSKMultisigPolicy(proto, p.PublicKey)
	if err != nil {
		return nil, SigCost{}, err
	}
	slots, err := readSKMultisigProof(p.Signature, n)
	if err != nil {
		return nil, SigCost{}, err
	}
	var schemes [maxMultisig]protocol.SigScheme
	for i, slot := range slots {
		if slot.Blank() {
			continue
		}
		s := sigSchemes[slot.Scheme]
		if s.verifier == nil {
			return nil, SigCost{}, fmt.Errorf("ms slot %d: %w", i, ErrSigSchemeNotSupported)
		}
		if len(slot.PublicKey) != s.maxPublicKeySize() {
			return nil, SigCost{}, fmt.Errorf("ms slot %d: invalid %s public key size %d", i, slot.Scheme, len(slot.PublicKey))
		}
		if len(slot.Signature) == 0 {
			return nil, SigCost{}, fmt.Errorf("ms slot %d: %w", i, errSaltedKeySigEmpty)
		}
		maxSig := s.maxSignatureSize()
		if size := len(slot.Signature); size > maxSig || (!s.variableSigSize && size != maxSig) {
			return nil, SigCost{}, fmt.Errorf("ms slot %d: invalid %s signature size %d", i, slot.Scheme, size)
		}
		schemes[i] = slot.Scheme
	}
	cost, err := skMultisigCost(proto, p.PublicKey, threshold, schemes[:n], msgLen)
	if err != nil {
		return nil, SigCost{}, err
	}
	return slots, cost, nil
}

// Both callers supply one scheme per member of a checked policy.
func skMultisigCost(proto config.ConsensusParams, pk []byte, threshold uint64, schemes []protocol.SigScheme, msgLen int) (SigCost, error) {
	// DivCeil adds sigOpBudgetChunk-1 before dividing.
	if msgLen < 0 || msgLen > math.MaxInt-(sigOpBudgetChunk-1) {
		return SigCost{}, fmt.Errorf("invalid ms message length %d", msgLen)
	}
	cost := SigCost{Bytes: len(pk)}
	var weight uint64
	for i, tag := range schemes {
		if tag == (protocol.SigScheme{}) {
			continue
		}
		s := sigSchemes[tag]
		if s.verifier == nil {
			return SigCost{}, fmt.Errorf("ms slot %d: %w", i, ErrSigSchemeNotSupported)
		}
		if !s.enabled(proto) {
			return SigCost{}, fmt.Errorf("ms slot %d: %w", i, ErrSigSchemeNotEnabled)
		}
		leaf := s.cost(msgLen)
		if leaf.Bytes > proto.MaxSKMultisigBytes-cost.Bytes {
			return SigCost{}, fmt.Errorf("ms slot %d exceeds %d logical bytes", i, proto.MaxSKMultisigBytes)
		}
		if leaf.OpBudget > math.MaxInt-cost.OpBudget {
			return SigCost{}, errors.New("ms opcode budget overflow")
		}
		cost = cost.Add(leaf)
		extra := readSKMultisigMember(pk, i).ExtraWeight
		weight = basics.AddSaturate(weight, basics.AddSaturate(extra, 1))
	}
	if weight < threshold {
		return SigCost{}, fmt.Errorf("ms weight %d below threshold %d", weight, threshold)
	}
	return cost, nil
}

func (p SaltedKeySig) verifySKMultisig(proto config.ConsensusParams, message crypto.Hashable, authorizer basics.Address, batch crypto.BatchEnqueuer) error {
	// The byte cap is independent of the signed message length.
	slots, _, err := p.checkSKMultisig(proto, 0)
	if err != nil {
		return err
	}
	if err := checkSKMultisigEncoding(p.Signature, slots); err != nil {
		return err
	}
	if err := p.checkAuthorizer(authorizer); err != nil {
		return err
	}

	// Bind every selected key before verifying or enqueueing any signature.
	var verifiers [maxMultisig]crypto.SigSchemeVerifier
	for i, slot := range slots {
		if slot.Blank() {
			continue
		}
		member := readSKMultisigMember(p.PublicKey, i)
		if err := slot.checkAuthorizer(member.Address); err != nil {
			return fmt.Errorf("ms slot %d: %w", i, err)
		}
		verifiers[i] = sigSchemes[slot.Scheme].verifier
	}
	for i, verifier := range verifiers[:len(slots)] {
		if verifier == nil {
			continue
		}
		if err := slots[i].verifySignature(verifier, message, batch); err != nil {
			return fmt.Errorf("ms slot %d: %w", i, err)
		}
	}
	return nil
}
