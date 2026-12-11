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
	"encoding/binary"
	"errors"
	"math"
	"slices"

	"github.com/algorand/go-algorand/config"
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
var errUnsupportedField = errors.New("field not supported by the multisig version")
var errSubsigLogicSig = errors.New("logic signature in a multisig subsig")
var errMultisigWeight = errors.New("signed weight below the multisig threshold")
var errMultisigTooLarge = errors.New("multisig larger than the protocol allows")

// MultisigSubsig is a pair of public key and signature, presented as a member of a Multisig signature.
// signatures may be empty
type MultisigSubsig struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	Key crypto.PublicKey `codec:"pk"` // all public keys that are possible signers for this address
	Sig crypto.Signature `codec:"s"`  // may be either empty or a signature

	// ExtraWeight and SKsig are not part of version 1, which rejects them.
	ExtraWeight uint64       `codec:"w"`
	SKsig       SaltedKeySig `codec:"sksig"`
}

// MultisigSig is the structure that holds multiple Subsigs
type MultisigSig struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	Version   uint8              `codec:"v,required"`
	Threshold uint64             `codec:"thr,required"`
	Subsigs   []MultisigSubsig   `codec:"subsig,allocbound=maxMultisig,maxtotalbytes=maxMultisigSubsigsSize(),required"`
	Salt      basics.AddressSalt `codec:"slt"` // not part of version 1, which rejects it
}

// MultisigPreimageFromPKs makes an empty MultisigSig for a given preimage. It should be renamed.
// TODO separate preimage type from sig type
func MultisigPreimageFromPKs(version uint8, threshold uint64, pks []crypto.PublicKey) MultisigSig {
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
	if msig.Salt != 0 {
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
func (msig MultisigSig) Preimage() (version uint8, threshold uint64, pks []crypto.PublicKey) {
	pks = make([]crypto.PublicKey, len(msig.Subsigs))
	for i, subsig := range msig.Subsigs {
		pks[i] = subsig.Key
	}
	return msig.Version, msig.Threshold, pks
}

// Signatures returns the actual number of signatures included in the
// multisig. That is, the number of subsigs that hold a Sig or an SKsig.
func (msig MultisigSig) Signatures() int {
	sigs := 0
	for i := range msig.Subsigs {
		if !msig.Subsigs[i].Sig.Blank() || !msig.Subsigs[i].SKsig.Blank() {
			sigs++
		}
	}
	return sigs
}

// hasFieldBeyondVersion1 reports whether msig holds a field that version 1 does not have:
// Salt, or ExtraWeight or SKsig in a subsig.
func (msig MultisigSig) hasFieldBeyondVersion1() bool {
	if msig.Salt != 0 {
		return true
	}
	for i := range msig.Subsigs {
		subsig := &msig.Subsigs[i]
		if subsig.ExtraWeight != 0 || !subsig.SKsig.Blank() {
			return true
		}
	}
	return false
}

const maxMultisig = 255

// maxMultisigSubsigsSize bounds the encoding of MultisigSig.Subsigs by what version 1 allows:
// maxMultisig subsigs that each hold a key and a signature. Without it, MultisigSigMaxSize
// would count every other subsig field maxMultisig times.
func maxMultisigSubsigsSize() int {
	// map header, "pk", key, "s", signature
	return maxMultisig * (1 + 3 + crypto.PublicKeyMaxSize() + 2 + crypto.SignatureMaxSize())
}

// Address returns the authorizer address for the MultisigSig. It returns an error for an
// unknown version, and in version 1 for a threshold or subsigs that the version does not
// allow or for a field beyond version 1. Every version above 1 has an address, even one
// that can never authorize a transaction.
func (msig MultisigSig) Address() (basics.Address, error) {
	switch msig.Version {
	case 1:
		// The version 1 address takes only the version 1 fields of msig.
		if msig.hasFieldBeyondVersion1() {
			return basics.Address{}, errUnsupportedField
		}
		return multisigV1Address(msig.Threshold, msig.Subsigs)
	case 2:
		return multisigV2Address(msig.Salt, msig.Threshold, msig.Subsigs), nil
	default:
		return basics.Address{}, errUnknownVersion
	}
}

// multisigAddrPreimage holds the bytes that a multisig address hashes after
// protocol.MultisigAddress, starting with the version.
//
//msgp:ignore multisigAddrPreimage
type multisigAddrPreimage []byte

// ToBeHashed implements crypto.Hashable
func (preimage multisigAddrPreimage) ToBeHashed() (protocol.HashID, []byte) {
	return protocol.MultisigAddress, preimage
}

// multisigV1Address returns the address of a version 1 multisig:
// Hash("MultisigAddr" || 0x01 || threshold[1] || Key_1[32] || ... || Key_n[32])
func multisigV1Address(threshold uint64, subsigs []MultisigSubsig) (basics.Address, error) {
	// The preimage holds the threshold in one byte.
	if threshold == 0 || threshold > math.MaxUint8 || len(subsigs) == 0 || threshold > uint64(len(subsigs)) {
		return basics.Address{}, errInvalidThreshold
	}

	preimage := multisigAddrPreimage{1, byte(threshold)}
	for i := range subsigs {
		preimage = append(preimage, subsigs[i].Key[:]...)
	}
	return basics.Address(crypto.HashObj(preimage)), nil
}

// multisigV2Address returns the address of a version 2 multisig:
// Hash("MultisigAddr" || 0x02 || salt[1] || threshold[8] || subsig_1[40] || ... || subsig_n[40])
// with subsig = ExtraWeight[8] || Key[32] and big-endian integers.
func multisigV2Address(salt basics.AddressSalt, threshold uint64, subsigs []MultisigSubsig) basics.Address {
	preimage := multisigAddrPreimage{2, byte(salt)}
	preimage = binary.BigEndian.AppendUint64(preimage, threshold)
	for i := range subsigs {
		preimage = binary.BigEndian.AppendUint64(preimage, subsigs[i].ExtraWeight)
		preimage = append(preimage, subsigs[i].Key[:]...)
	}
	return basics.Address(crypto.HashObj(preimage))
}

// MultisigAddrGen identifes the exact group, version,
// and devices (Public keys) that it requires to sign.
// Only version 1 is supported.
func MultisigAddrGen(version uint8, threshold uint64, pk []crypto.PublicKey) (addr crypto.Digest, err error) {
	subsigs := MultisigPreimageFromPKs(version, threshold, pk).Subsigs
	return MultisigAddrGenWithSubsigs(version, threshold, subsigs)
}

// MultisigAddrGenWithSubsigs is similar to MultisigAddrGen
// except the input is []Subsig rather than []PublicKey
func MultisigAddrGenWithSubsigs(version uint8, threshold uint64,
	subsigs []MultisigSubsig) (addr crypto.Digest, err error) {

	if version != 1 {
		err = errUnknownVersion
		return
	}

	v1addr, err := multisigV1Address(threshold, subsigs)
	return crypto.Digest(v1addr), err
}

// MultisigSign is for each device individually signs the digest
func MultisigSign(msg crypto.Hashable, addr crypto.Digest, version uint8, threshold uint64, pk []crypto.PublicKey, sk crypto.SignatureSecrets) (sig MultisigSig, err error) {
	if version != 1 {
		err = errUnknownVersion
		return
	}

	// check the address matches the keys
	addrnew, err := MultisigAddrGen(version, threshold, pk)
	if err != nil {
		return
	}

	if addr != addrnew {
		err = errInvalidAddress
		return
	}

	// setup parameters
	sig.Version = version
	sig.Threshold = threshold
	sig.Subsigs = make([]MultisigSubsig, len(pk))

	// check if sk.pk exist in the pk list
	keyexist := len(pk)
	for i := 0; i < len(pk); i++ {
		if sk.SignatureVerifier == pk[i] {
			keyexist = i
		}
	}
	if keyexist == len(pk) {
		err = errKeyNotExist
		return
	}

	// form the multisig
	for i := 0; i < len(pk); i++ {
		sig.Subsigs[i].Key = pk[i]
		if sk.SignatureVerifier == pk[i] {
			sig.Subsigs[i].Sig = sk.Sign(msg)
		}
	}
	return
}

// MultisigAssemble assembles multiple MultisigSig
func MultisigAssemble(unisig []MultisigSig) (msig MultisigSig, err error) {

	if len(unisig) < 2 {
		err = errors.New("invalid number of signatures to assemble")
		return
	}

	// The assembled multisig takes only the version 1 fields of unisig.
	if slices.ContainsFunc(unisig, MultisigSig.hasFieldBeyondVersion1) {
		err = errUnsupportedField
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

	if err = MultisigV1BatchPrep(msg, addr, sig, batchVerifier); err != nil {
		return
	}
	err = batchVerifier.Verify()
	return
}

// MultisigBatchPrep checks that msig authorizes msg for addr under proto, by the rules of
// its version.
func MultisigBatchPrep(proto config.ConsensusParams, msg crypto.Hashable, addr basics.Address, msig MultisigSig, batch crypto.BatchEnqueuer) error {
	switch msig.Version {
	case 1:
		return MultisigV1BatchPrep(msg, crypto.Digest(addr), msig, batch)
	case 2:
		return multisigV2BatchPrep(proto, msg, addr, msig, batch)
	default:
		return errUnknownVersion
	}
}

// MultisigV1BatchPrep performs checks on the assembled MultisigSig and adds to the batch.
// The signatures are only enqueued; they are checked when the underlying batch is verified.
func MultisigV1BatchPrep(msg crypto.Hashable, addr crypto.Digest, sig MultisigSig, batch crypto.BatchEnqueuer) error {
	// short circuit: if msig doesn't have subsigs or if Subsigs are empty
	// then terminate (the upper layer should now verify the unisig)
	if len(sig.Subsigs) == 0 || sig.Subsigs[0].MsgIsZero() {
		return errInvalidNumberOfSignature
	}

	if sig.Version != 1 {
		return errUnknownVersion
	}

	// check the address is correct
	addrnew, err := multisigV1Address(sig.Threshold, sig.Subsigs)
	if err != nil {
		return err
	}
	if addr != crypto.Digest(addrnew) {
		return errInvalidAddress
	}

	// Nodes that predate the fields beyond version 1 cannot decode a multisig that holds one.
	if sig.hasFieldBeyondVersion1() {
		return errUnsupportedField
	}

	// check that we don't have too many multisig subsigs
	if len(sig.Subsigs) > maxMultisig {
		return errInvalidNumberOfSignature
	}

	// checks the number of non-blank signatures is no less than threshold
	if uint64(sig.Signatures()) < sig.Threshold {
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

// multisigV2BatchPrep checks that msig, a version 2 multisig, authorizes msg for addr under
// proto. The checks run from the cheapest to the costliest. The signatures come last: those
// of a crypto.SigSchemeBatchPreparer are enqueued into batch, the others verified in place.
func multisigV2BatchPrep(proto config.ConsensusParams, msg crypto.Hashable, addr basics.Address, msig MultisigSig, batch crypto.BatchEnqueuer) error {
	if !proto.MultisigV2Enabled() || msig.Version != 2 {
		return errUnknownVersion
	}
	// A zero threshold would let a multisig without any SKsig authorize.
	if msig.Threshold == 0 {
		return errInvalidThreshold
	}
	if len(msig.Subsigs) > maxMultisig {
		return errInvalidNumberOfSignature
	}

	// Only a subsig that holds an SKsig signs and adds its weight.
	var weight uint64
	// sksigBytes is the length of the public keys and signatures of the SKsigs.
	var sksigBytes uint64
	for i := range msig.Subsigs {
		subsig := &msig.Subsigs[i]
		if !subsig.Sig.Blank() {
			return errUnsupportedField
		}
		if subsig.SKsig.Blank() {
			continue
		}
		if subsig.SKsig.IsLogicSig() {
			return errSubsigLogicSig
		}
		sksigBytes += uint64(len(subsig.SKsig.PublicKey) + len(subsig.SKsig.Signature))
		// A subsig weighs its ExtraWeight plus 1. The sums saturate at math.MaxUint64, which
		// no threshold exceeds.
		weight = basics.AddSaturate(weight, basics.AddSaturate(subsig.ExtraWeight, 1))
	}
	if weight < msig.Threshold {
		return errMultisigWeight
	}

	// The encoding of msig holds sksigBytes and more, so an msig whose sksigBytes exceed the
	// cap is rejected without being encoded.
	if sksigBytes > proto.MaxMultisigV2Size || uint64(msig.encodedLength()) > proto.MaxMultisigV2Size {
		return errMultisigTooLarge
	}

	if addr != multisigV2Address(msig.Salt, msig.Threshold, msig.Subsigs) {
		return errInvalidAddress
	}

	// Every SKsig is validated before any signature is verified, so that one that does not
	// derive the Key of its subsig is rejected without verifying the signatures before it.
	verifiers := make([]crypto.SigSchemeVerifier, len(msig.Subsigs))
	for i := range msig.Subsigs {
		subsig := &msig.Subsigs[i]
		if subsig.SKsig.Blank() {
			continue
		}
		verifier, err := subsig.SKsig.validateForVerification(proto, basics.Address(subsig.Key))
		if err != nil {
			return err
		}
		verifiers[i] = verifier
	}
	for i, verifier := range verifiers {
		if verifier == nil {
			continue
		}
		if err := msig.Subsigs[i].SKsig.batchPrep(verifier, msg, batch); err != nil {
			return err
		}
	}
	return nil
}

// encodedLength returns the length in bytes of the canonical encoding of msig.
func (msig MultisigSig) encodedLength() int {
	buf := protocol.GetEncodingBuf()
	enc := msig.MarshalMsg(buf.Bytes())
	defer protocol.PutEncodingBuf(buf.Update(enc))
	return len(enc)
}

// sigFieldLength returns the encoded length of the sig field of an SKsig with n signature
// bytes. It lets feeContribution charge an unsigned msig, as in simulation, like a signed one.
func sigFieldLength(n int) int {
	const name = 1 + len("sig")
	switch {
	case n == 0:
		// An empty Signature is not encoded.
		return 0
	case n <= math.MaxUint8:
		return name + 2 + n
	case n <= math.MaxUint16:
		return name + 3 + n
	default:
		return name + 5 + n
	}
}

// feeContribution is the fee factor that a version 2 msig adds: PerByteTxnSurcharge for each
// byte of its encoding with the signature of every SKsig at the maximum size of its scheme,
// and at least SigSchemeFeeContribution of each SKsig, so that it costs no less than one alone.
func (msig MultisigSig) feeContribution(proto config.ConsensusParams) basics.Micros {
	// A protocol without transaction size pricing ignores the LMsig of a LogicSig that has no
	// program. The MultisigV2Enabled check keeps such an LMsig from changing the fee.
	if !proto.MultisigV2Enabled() || msig.Version != 2 {
		return 0
	}
	length := msig.encodedLength()
	var floor basics.Micros
	for i := range msig.Subsigs {
		sksig := &msig.Subsigs[i].SKsig
		// A blank SKsig has the zero Scheme, which contributes zero.
		floor = max(floor, SigSchemeFeeContribution(proto, sksig.Scheme))
		// Some schemes produce signatures whose length varies by a few bytes and is unknown
		// until signing, while the fee is part of what is signed. So a signature is charged
		// at its scheme's maximum length, which is the exact length for most schemes.
		if scheme, ok := sigSchemes[sksig.Scheme]; ok {
			length += max(0, sigFieldLength(scheme.maxSignatureSize())-sigFieldLength(len(sksig.Signature)))
		}
	}
	fee, _ := proto.PerByteTxnSurcharge.MulInt(length)
	return max(fee, floor)
}

// MultisigAdd adds unisig to an existing msig
func MultisigAdd(unisig []MultisigSig, msig *MultisigSig) (err error) {
	if len(unisig) < 1 || msig == nil {
		err = errInvalidNumberOfSig
		return
	}

	// Only the version 1 fields of unisig are compared with msig and added to it.
	if msig.hasFieldBeyondVersion1() || slices.ContainsFunc(unisig, MultisigSig.hasFieldBeyondVersion1) {
		err = errUnsupportedField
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

	// msigt takes only the version 1 fields of msig1 and msig2.
	if msig1.hasFieldBeyondVersion1() || msig2.hasFieldBeyondVersion1() {
		err = errUnsupportedField
		return
	}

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

	if msig.Salt != other.Salt {
		return false
	}

	if msig.Threshold != other.Threshold {
		return false
	}

	if len(msig.Subsigs) != len(other.Subsigs) {
		return false
	}

	for i := 0; i < len(msig.Subsigs); i++ {
		if !msig.Subsigs[i].Equal(other.Subsigs[i]) {
			return false
		}
	}

	return true
}

// Equal compares two MultisigSubsig values.
func (subsig MultisigSubsig) Equal(other MultisigSubsig) bool {
	return subsig.Key == other.Key &&
		subsig.Sig == other.Sig &&
		subsig.ExtraWeight == other.ExtraWeight &&
		subsig.SKsig.Equal(other.SKsig)
}
