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

var (
	errSaltedKeySigBlank              = errors.New("salted-key signature is blank")
	errSaltedKeySigEmpty              = errors.New("salted-key signature is empty")
	errSaltedKeySigAuthorizerMismatch = errors.New("salted-key signature authorizer mismatch")
	errSaltedKeySigTooLarge           = errors.New("salted-key signature field too large for scheme")

	// errLogicSigNotEvaluated is returned when an ls-scheme SaltedKeySig reaches
	// signature verification. Reaching it means a caller took the generic salted-key
	// signature verification path for a logic signature instead of evaluating its program.
	errLogicSigNotEvaluated = errors.New("logic signature must be verified by evaluating its program, not by checking signature bytes")
)

// SaltedKeySig is a scheme-tagged transaction authorization proof. Its public key and
// signature are wire/decode-bounded by maxSigSchemePublicKeySize and
// maxSigSchemeSignatureSize (the largest sizes over all schemes in sigSchemes), which
// feed msgp allocation bounds and therefore SaltedKeySigMaxSize, SignedTxnMaxSize, and the SignedTxn wire bound.
type SaltedKeySig struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	Scheme    protocol.SigScheme `codec:"sch"`
	Salt      basics.AddressSalt `codec:"slt"`
	PublicKey []byte             `codec:"pk,allocbound=maxSigSchemePublicKeySize()"`
	Signature []byte             `codec:"sig,allocbound=maxSigSchemeSignatureSize()"`

	// A scheme whose PublicKey or Signature holds encoded structure keeps the
	// decoded form in a field named for the scheme. Only Parse sets these, and
	// nothing may modify what they point to, since copies of p share it. They
	// are nil if Parse was not called or failed, so read them through a method
	// that decodes in that case.

	// ls is what Lsig returns for an ls-scheme SaltedKeySig.
	ls *LogicSig `codec:"-"`
}

// Parse decodes the contents of a structured scheme once, for later use by
// verification and fee accounting. Call it before sharing p with another
// goroutine, and do not change PublicKey or Signature afterwards.
//
// It does not report malformed contents, because some protocols ignore them.
// The methods that read the contents return the error.
func (p *SaltedKeySig) Parse() {
	if p.IsLogicSig() && p.ls == nil {
		p.ls, _ = p.Lsig()
	}
}

// Unparsed returns a copy of p that does not retain what Parse decoded.
func (p SaltedKeySig) Unparsed() SaltedKeySig {
	p.ls = nil
	return p
}

// Blank returns true if the salted-key signature envelope is absent.
func (p SaltedKeySig) Blank() bool {
	var zeroScheme protocol.SigScheme
	var zeroSalt basics.AddressSalt

	return p.Scheme == zeroScheme &&
		p.Salt == zeroSalt &&
		len(p.PublicKey) == 0 &&
		len(p.Signature) == 0
}

// Equal compares two SaltedKeySig values.
func (p SaltedKeySig) Equal(other SaltedKeySig) bool {
	return p.Scheme == other.Scheme &&
		p.Salt == other.Salt &&
		bytes.Equal(p.PublicKey, other.PublicKey) &&
		bytes.Equal(p.Signature, other.Signature)
}

// Address returns the authorizer address for the SaltedKeySig.
func (p SaltedKeySig) Address() basics.Address {
	return basics.SaltedAddress(p.Scheme, p.Salt, p.PublicKey)
}

// IsLogicSig reports whether p authorizes by evaluating a program rather than
// by verifying signature bytes. Callers that verify a SaltedKeySig must ask this
// first: the ls scheme has no SigSchemeVerifier, so Verify and BatchPrep refuse it.
func (p SaltedKeySig) IsLogicSig() bool {
	return p.Scheme == protocol.SigSchemeLogicSig
}

// Lsig returns the logic signature an ls-scheme SaltedKeySig carries: the program
// stands in for the public key, and its encoded arguments for the signature.
// Returning a LogicSig lets a program authorizing from a SaltedKeySig be measured and
// evaluated exactly like one in SignedTxn.Lsig. Callers must not modify the
// result, which copies of p may share.
func (p SaltedKeySig) Lsig() (*LogicSig, error) {
	if p.ls != nil {
		return p.ls, nil
	}
	args, err := DecodeLogicSigArgs(p.Signature)
	if err != nil {
		return nil, err
	}
	return &LogicSig{Logic: p.PublicKey, Args: args}, nil
}

func (p SaltedKeySig) validateScheme(proto config.ConsensusParams) (sigScheme, error) {
	if p.Blank() {
		return sigScheme{}, errSaltedKeySigBlank
	}

	scheme, ok := sigSchemes[p.Scheme]
	if !ok {
		return sigScheme{}, ErrSigSchemeNotSupported
	}

	if !scheme.enabled(proto) {
		return sigScheme{}, ErrSigSchemeNotEnabled
	}

	return scheme, nil
}

// ValidateScheme validates that the SaltedKeySig carries a known scheme enabled under
// proto. It does not validate public-key-derived authorizers or signature bytes.
func (p SaltedKeySig) ValidateScheme(proto config.ConsensusParams) error {
	_, err := p.validateScheme(proto)
	return err
}

// validateEnvelope validates the stateless consensus-relevant salted-key signature
// envelope, excluding the signature bytes. It returns the scheme verifier so that
// Verify can dispatch the scheme-specific signature check without a second
// registry lookup.
func (p SaltedKeySig) validateEnvelope(proto config.ConsensusParams, authorizer basics.Address) (crypto.SigSchemeVerifier, error) {
	scheme, err := p.validateScheme(proto)
	if err != nil {
		return nil, err
	}

	// The wire bounds are the largest over all schemes, so a smaller scheme's
	// fields must be held to its own limits here.
	if pkMax := scheme.maxPublicKeySize(); len(p.PublicKey) > pkMax {
		return nil, fmt.Errorf("%w: public key size %d, max %d", errSaltedKeySigTooLarge, len(p.PublicKey), pkMax)
	}
	if sigMax := scheme.maxSignatureSize(); len(p.Signature) > sigMax {
		return nil, fmt.Errorf("%w: signature size %d, max %d", errSaltedKeySigTooLarge, len(p.Signature), sigMax)
	}

	if err := p.checkAuthorizer(authorizer); err != nil {
		return nil, err
	}

	return scheme.verifier, nil
}

func (p SaltedKeySig) checkAuthorizer(authorizer basics.Address) error {
	if derived := p.Address(); derived != authorizer {
		return fmt.Errorf("%w: derived %s, expected %s", errSaltedKeySigAuthorizerMismatch, derived, authorizer)
	}
	return nil
}

// ValidateEnvelope validates the stateless consensus-relevant salted-key signature
// envelope: the proof is not blank, the carried scheme is known and enabled
// under proto, its public key and signature fit the scheme's size limits, and
// the derived salted address matches authorizer. It does not check that the
// public key is well-formed. Call Verify to check the key and signatures.
func (p SaltedKeySig) ValidateEnvelope(proto config.ConsensusParams, authorizer basics.Address) error {
	_, err := p.validateEnvelope(proto, authorizer)
	return err
}

// Verify checks that p authorizes message for authorizer under proto.
func (p SaltedKeySig) Verify(proto config.ConsensusParams, message crypto.Hashable, authorizer basics.Address) error {
	return p.BatchPrep(proto, message, authorizer, nil)
}

// BatchPrep checks p like Verify, deferring batchable signatures to batch.
// With a nil batch it verifies every signature inline. On error the caller
// must discard any signatures enqueued for the failed group.
func (p SaltedKeySig) BatchPrep(proto config.ConsensusParams, message crypto.Hashable, authorizer basics.Address, batch crypto.BatchEnqueuer) error {
	if p.Scheme == protocol.SigSchemeHybrid {
		return p.verifyHybrid(proto, message, authorizer, batch)
	}
	verifier, err := p.validateEnvelope(proto, authorizer)
	if err != nil {
		return err
	}
	if verifier == nil {
		return errLogicSigNotEvaluated
	}
	if len(p.Signature) == 0 {
		return errSaltedKeySigEmpty
	}
	return p.verifySignature(verifier, message, batch)
}

func (p SaltedKeySig) verifySignature(verifier crypto.SigSchemeVerifier, message crypto.Hashable, batch crypto.BatchEnqueuer) error {
	if preparer, ok := verifier.(crypto.SigSchemeBatchPreparer); ok && batch != nil {
		return preparer.BatchPrep(message, p.PublicKey, p.Signature, batch)
	}
	return verifier.Verify(message, p.PublicKey, p.Signature)
}

// Batched reports whether p's scheme has a batch verifier of its own.
func (p SaltedKeySig) Batched() bool {
	_, ok := sigSchemes[p.Scheme].verifier.(crypto.SigSchemeBatchPreparer)
	return ok
}

// BatchSizeEstimate bounds the number of signatures BatchPrep can enqueue.
// Count all hs members so scheduling never needs to decode the proof.
func (p SaltedKeySig) BatchSizeEstimate() uint64 {
	if p.Scheme == protocol.SigSchemeHybrid {
		// In a canonical policy the two-entry map starts with "m".
		rest, ok := bytes.CutPrefix(p.PublicKey, []byte{0x82, 0xa1, 'm'})
		if !ok {
			return 0
		}
		n, _, _, err := msgp.ReadArrayHeaderBytes(rest)
		if err != nil || n < 1 || n > maxHybridMembers {
			return 0
		}
		return uint64(n)
	}
	if p.Batched() {
		return 1
	}
	return 0
}
