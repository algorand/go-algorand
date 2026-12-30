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
	"errors"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
)

var (
	errInvalidVersion           = errors.New("Invalid version")
	errInvalidAddress           = errors.New("Invalid address")
	errInvalidThreshold         = errors.New("Invalid threshold")
	errInvalidNumberOfSignature = errors.New("Invalid number of signatures")
	errKeyNotExist              = errors.New("Key does not exist")
	errKeysNotMatch             = errors.New("Public key lists do not match")
	errInvalidDuplicates        = errors.New("Invalid duplicates")
	errInvalidNumberOfSig       = errors.New("invalid number of signatures to add")
)

var errUnknownVersion = errors.New("unknown version")

// MultisigSubsig pairs a public key with an optional signature.
type MultisigSubsig struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	Key crypto.PublicKey `codec:"pk"` // all public keys that are possible signers for this address
	Sig crypto.Signature `codec:"s"`  // may be either empty or a signature
}

// Msgsize returns an upper bound estimate of the number of bytes occupied by the serialized message.
// It is written by hand because the generated estimate counts Key and Sig in
// full when they are empty and the encoding omits them, and MarshalMsg of
// anything that holds subsigs allocates the estimate up front.
//
//msgp:size ignore MultisigSubsig
func (z *MultisigSubsig) Msgsize() (s int) {
	s = 1
	if z.Key != (crypto.PublicKey{}) {
		s += 3 + msgp.BytesPrefixSize + len(z.Key)
	}
	if z.Sig != (crypto.Signature{}) {
		s += 2 + msgp.BytesPrefixSize + len(z.Sig)
	}
	return
}

// MultisigSig is the structure that holds multiple Subsigs
type MultisigSig struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	Version   uint8            `codec:"v,required"`
	Threshold uint8            `codec:"thr,required"`
	Subsigs   []MultisigSubsig `codec:"subsig,allocbound=maxMultisig,required"`
}

// Msgsize returns an upper bound estimate of the number of bytes occupied by the serialized message.
// It is written by hand so that each subsig is counted by MultisigSubsig.Msgsize: the generated
// estimate counts every subsig's Key and Sig in full even when they are empty and omitted, and
// MarshalMsg allocates the estimate up front.
//
//msgp:size ignore MultisigSig
func (msig *MultisigSig) Msgsize() (s int) {
	s = 1 + 2 + msgp.Uint8Size + 4 + msgp.Uint8Size + 7 + msgp.ArrayHeaderSize
	for i := range msig.Subsigs {
		s += msig.Subsigs[i].Msgsize()
	}
	return
}

// UnsignedMultisig returns a MultisigSig that holds the given keys and no signatures.
func UnsignedMultisig(version, threshold uint8, pks []crypto.PublicKey) MultisigSig {
	out := MultisigSig{Version: version, Threshold: threshold, Subsigs: make([]MultisigSubsig, len(pks))}
	for i := range pks {
		out.Subsigs[i].Key = pks[i]
	}
	return out
}

// Blank returns true iff the msig is empty. We need this instead of just
// comparing with == MultisigSig{}, because Subsigs is a slice.
func (msig MultisigSig) Blank() bool {
	if msig.Version != 0 {
		return false
	}
	if msig.Threshold != 0 {
		return false
	}
	if msig.Subsigs != nil {
		return false
	}
	return true
}

// Preimage returns the version, threshold, and list of all public keys in a (partial) multisig address
func (msig MultisigSig) Preimage() (version, threshold uint8, pks []crypto.PublicKey) {
	pks = make([]crypto.PublicKey, len(msig.Subsigs))
	for i, subsig := range msig.Subsigs {
		pks[i] = subsig.Key
	}
	return msig.Version, msig.Threshold, pks
}

// Signatures returns the actual number of signatures included in the
// multisig. That is, the number of subsigs that are not blank.
func (msig MultisigSig) Signatures() int {
	sigs := 0
	for i := range msig.Subsigs {
		if !msig.Subsigs[i].Sig.Blank() {
			sigs++
		}
	}
	return sigs
}

const maxMultisig = 255

func validateMultisigParams(version, threshold uint8, keyCount int) error {
	if version != 1 {
		return errUnknownVersion
	}
	if threshold == 0 || int(threshold) > keyCount {
		return errInvalidThreshold
	}
	return nil
}

// MultisigAddrGen derives the multisig address from the version, threshold and ordered public keys.
func MultisigAddrGen(version, threshold uint8, pk []crypto.PublicKey) (addr crypto.Digest, err error) {
	_, addr, err = unsignedMultisigWithAddress(version, threshold, pk)
	return
}

func unsignedMultisigWithAddress(version, threshold uint8, pks []crypto.PublicKey) (MultisigSig, crypto.Digest, error) {
	if err := validateMultisigParams(version, threshold, len(pks)); err != nil {
		return MultisigSig{}, crypto.Digest{}, err
	}
	msig := UnsignedMultisig(version, threshold, pks)
	return msig, crypto.HashObj(multisigAddrPreimage(msig)), nil
}

// Address returns the authorizer address for the MultisigSig.
func (msig MultisigSig) Address() (basics.Address, error) {
	if err := validateMultisigParams(msig.Version, msig.Threshold, len(msig.Subsigs)); err != nil {
		return basics.Address{}, err
	}
	return basics.Address(crypto.HashObj(multisigAddrPreimage(msig))), nil
}

// multisigAddrPreimage hashes the ordered keys without the signatures.
//
//msgp:ignore multisigAddrPreimage
type multisigAddrPreimage MultisigSig

// ToBeHashed returns the preimage for multisig address hash derivation:
// (protocol.MultisigAddress || version || threshold || PK1 || PK2 || ...).
func (msig multisigAddrPreimage) ToBeHashed() (protocol.HashID, []byte) {
	payload := make([]byte, 0, 2+len(msig.Subsigs)*len(crypto.PublicKey{}))
	payload = append(payload, msig.Version, msig.Threshold)
	for i := range msig.Subsigs {
		payload = append(payload, msig.Subsigs[i].Key[:]...)
	}
	return protocol.MultisigAddress, payload
}

// MultisigSign signs msg for every occurrence of the signing key in the multisig.
func MultisigSign(msg crypto.Hashable, addr crypto.Digest, version, threshold uint8, pk []crypto.PublicKey, sk crypto.SignatureSecrets) (sig MultisigSig, err error) {
	sig, expected, err := unsignedMultisigWithAddress(version, threshold, pk)
	if err != nil {
		return MultisigSig{}, err
	}
	if addr != expected {
		return MultisigSig{}, errInvalidAddress
	}

	err = errKeyNotExist
	for i := range sig.Subsigs {
		if sig.Subsigs[i].Key == sk.SignatureVerifier {
			sig.Subsigs[i].Sig = sk.Sign(msg)
			err = nil
		}
	}
	if err != nil {
		// A missing signing key leaves the subsig slots empty.
		clear(sig.Subsigs)
	}
	return sig, err
}

// MultisigAssemble assembles multiple MultisigSig
func MultisigAssemble(unisig []MultisigSig) (msig MultisigSig, err error) {

	if len(unisig) < 2 {
		err = errors.New("invalid number of signatures to assemble")
		return
	}

	// check if all unisig match
	for i := 1; i < len(unisig); i++ {
		if unisig[0].Threshold != unisig[i].Threshold {
			err = errInvalidThreshold
			return
		}
		if unisig[0].Version != unisig[i].Version {
			err = errInvalidVersion
			return
		}
		if len(unisig[0].Subsigs) != len(unisig[i].Subsigs) {
			err = errInvalidNumberOfSignature
			return
		}
		for j := 0; j < len(unisig[0].Subsigs); j++ {
			if unisig[0].Subsigs[j].Key != unisig[i].Subsigs[j].Key { //nolint:gosec // the subsig lengths are checked equal above, and j is bounded by that length
				err = errKeysNotMatch
				return
			}
		}
	}

	// make the assembled signature

	msig.Version = unisig[0].Version
	msig.Threshold = unisig[0].Threshold
	msig.Subsigs = make([]MultisigSubsig, len(unisig[0].Subsigs))

	for i := 0; i < len(unisig[0].Subsigs); i++ {
		msig.Subsigs[i].Key = unisig[0].Subsigs[i].Key
	}
	for i := 0; i < len(unisig); i++ {
		for j := 0; j < len(unisig[0].Subsigs); j++ {
			if !unisig[i].Subsigs[j].Sig.Blank() {
				msig.Subsigs[j].Sig = unisig[i].Subsigs[j].Sig
			}
		}
	}
	return
}

// MultisigVerify verifies an assembled MultisigSig
func MultisigVerify(msg crypto.Hashable, addr crypto.Digest, sig MultisigSig) (err error) {
	batchVerifier := crypto.MakeBatchVerifier()

	if err = MultisigBatchPrep(msg, addr, sig, batchVerifier); err != nil {
		return
	}
	err = batchVerifier.Verify()
	return
}

// MultisigBatchPrep performs checks on the assembled MultisigSig and adds to the batch.
// The signatures are only enqueued; they are checked when the underlying batch is verified.
func MultisigBatchPrep(msg crypto.Hashable, addr crypto.Digest, sig MultisigSig, batch crypto.BatchEnqueuer) error {
	// short circuit: if msig doesn't have subsigs or if Subsigs are empty
	// then terminate (the upper layer should now verify the unisig)
	if (len(sig.Subsigs) == 0 || sig.Subsigs[0] == MultisigSubsig{}) {
		return errInvalidNumberOfSignature
	}

	// check the address is correct
	addrnew, err := sig.Address()
	if err != nil {
		return err
	}
	if basics.Address(addr) != addrnew {
		return errInvalidAddress
	}

	// check that we don't have too many multisig subsigs
	if len(sig.Subsigs) > maxMultisig {
		return errInvalidNumberOfSignature
	}

	// checks the number of non-blank signatures is no less than threshold
	if sig.Signatures() < int(sig.Threshold) {
		return errInvalidNumberOfSignature
	}

	// queues individual signature verifies
	for _, subsigi := range sig.Subsigs {
		if !subsigi.Sig.Blank() {
			batch.EnqueueSignature(subsigi.Key, msg, subsigi.Sig)
		}
	}
	return nil
}

// MultisigAdd adds unisig to an existing msig
func MultisigAdd(unisig []MultisigSig, msig *MultisigSig) (err error) {
	if len(unisig) < 1 || msig == nil {
		err = errInvalidNumberOfSig
		return
	}

	// check if all unisig match
	for i := 0; i < len(unisig); i++ {
		if msig.Threshold != unisig[i].Threshold {
			err = errInvalidThreshold
			return
		}

		if msig.Version != unisig[i].Version {
			err = errInvalidVersion
			return
		}

		if len(msig.Subsigs) != len(unisig[i].Subsigs) {
			err = errKeysNotMatch
			return
		}
		for j := 0; j < len(unisig[0].Subsigs); j++ {
			if msig.Subsigs[j].Key != unisig[i].Subsigs[j].Key {
				err = errKeysNotMatch
				return
			}
		}
	}
	// update the msig
	for i := 0; i < len(unisig); i++ {
		for j := 0; j < len(msig.Subsigs); j++ {
			if !unisig[i].Subsigs[j].Sig.Blank() {
				if msig.Subsigs[j].Sig.Blank() {
					// add the signature
					msig.Subsigs[j].Sig = unisig[i].Subsigs[j].Sig
				} else if msig.Subsigs[j].Sig != unisig[i].Subsigs[j].Sig {
					// invalid duplicates
					err = errInvalidDuplicates
					return
				}
				// valid duplicates
			}
		}
	}
	return
}

// MultisigMerge merges two Multisigs msig1 and msig2 into msigt
func MultisigMerge(msig1 MultisigSig, msig2 MultisigSig) (msigt MultisigSig, err error) {

	// check if all parameters match
	if msig1.Threshold != msig2.Threshold ||
		msig1.Version != msig2.Version ||
		len(msig1.Subsigs) != len(msig2.Subsigs) {
		err = errInvalidThreshold
		return
	}
	for i := 0; i < len(msig1.Subsigs); i++ {
		if msig1.Subsigs[i].Key != msig2.Subsigs[i].Key {
			err = errKeysNotMatch
			return
		}
	}
	// update msigt
	msigt.Threshold = msig1.Threshold
	msigt.Version = msig1.Version
	msigt.Subsigs = make([]MultisigSubsig, len(msig1.Subsigs))
	for i := 0; i < len(msigt.Subsigs); i++ {
		msigt.Subsigs[i].Key = msig1.Subsigs[i].Key
		if msig1.Subsigs[i].Sig.Blank() {
			if !msig2.Subsigs[i].Sig.Blank() {
				// update signature with msig2's signature
				msigt.Subsigs[i].Sig = msig2.Subsigs[i].Sig
			}
		} else if msig2.Subsigs[i].Sig.Blank() || // msig2's sig is empty
			msig2.Subsigs[i].Sig == msig1.Subsigs[i].Sig { // valid duplicates
			// update signature with msig1's signature
			msigt.Subsigs[i].Sig = msig1.Subsigs[i].Sig
		} else {
			// invalid duplicates
			err = errInvalidDuplicates
			msigt = MultisigSig{}
			return
		}
	}
	return

}

// Equal compares two MultisigSig structs for equality
func (msig MultisigSig) Equal(other MultisigSig) bool {
	if msig.Version != other.Version {
		return false
	}

	if msig.Threshold != other.Threshold {
		return false
	}

	if len(msig.Subsigs) != len(other.Subsigs) {
		return false
	}

	for i := 0; i < len(msig.Subsigs); i++ {
		if msig.Subsigs[i] != other.Subsigs[i] {
			return false
		}
	}

	return true
}
