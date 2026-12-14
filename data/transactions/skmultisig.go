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

	"github.com/algorand/msgp/msgp"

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

// DecodeSKMultisigPolicy decodes the fixed-width public key of an ms account.
func DecodeSKMultisigPolicy(pk []byte) (SKMultisigPolicy, error) {
	if len(pk) < skPolicyHeaderSize || (len(pk)-skPolicyHeaderSize)%skMemberSize != 0 {
		return SKMultisigPolicy{}, fmt.Errorf("invalid ms policy length %d", len(pk))
	}
	n := (len(pk) - skPolicyHeaderSize) / skMemberSize
	p := SKMultisigPolicy{Version: pk[0], Threshold: binary.BigEndian.Uint64(pk[1:])}
	if err := checkSKMultisigHeader(p.Version, p.Threshold, n); err != nil {
		return SKMultisigPolicy{}, err
	}
	p.Members = make([]SKMultisigMember, n)
	for i := range p.Members {
		slot := pk[skPolicyHeaderSize+i*skMemberSize:]
		p.Members[i] = SKMultisigMember{
			ExtraWeight: binary.BigEndian.Uint64(slot),
			Address:     basics.Address(slot[8:]),
		}
	}
	return p, nil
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
	buf := protocol.GetEncodingBuf()
	canonical := appendSKMultisigProof(buf.Bytes(), slots)
	defer protocol.PutEncodingBuf(buf.Update(canonical))
	if !bytes.Equal(sig, canonical) {
		return nil, errors.New("noncanonical ms proof")
	}
	return slots, nil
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
