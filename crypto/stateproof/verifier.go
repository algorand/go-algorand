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

package stateproof

import (
	"errors"
	"fmt"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/data/basics"
)

// Errors for the StateProof verifier
var (
	ErrCoinNotInRange       = errors.New("coin is not within slot weight range")
	ErrNoRevealInPos        = errors.New("no reveal for position")
	ErrTreeDepthTooLarge    = errors.New("tree depth is too large")
	ErrInvalidHashType      = errors.New("state proof uses an unexpected hash algorithm")
	ErrInvalidSigCommitSize = errors.New("state proof SigCommit has an unexpected size")
)

// Verifier is used to verify a state proof. those fields represent all the verifier's trusted data
type Verifier struct {
	strengthTarget         uint64
	lnProvenWeight         uint64 // ln(provenWeight) as integer with 16 bits of precision
	participantsCommitment crypto.GenericDigest
}

// MkVerifier constructs a verifier to check the state proof. the arguments for this function
// represent all the verifier's trusted data
func MkVerifier(partcom crypto.GenericDigest, provenWeight uint64, strengthTarget uint64) (*Verifier, error) {
	lnProvenWt, err := LnIntApproximation(provenWeight)
	if err != nil {
		return nil, err
	}

	return &Verifier{
		strengthTarget:         strengthTarget,
		lnProvenWeight:         lnProvenWt,
		participantsCommitment: partcom,
	}, nil
}

// MkVerifierWithLnProvenWeight constructs a verifier to check the state proof. the arguments for this function
// represent all the verifier's trusted data. This function uses the Ln(provenWeight) approximation value
func MkVerifierWithLnProvenWeight(partcom crypto.GenericDigest, lnProvenWt uint64, strengthTarget uint64) *Verifier {
	return &Verifier{
		strengthTarget:         strengthTarget,
		lnProvenWeight:         lnProvenWt,
		participantsCommitment: partcom,
	}
}

// Verify checks if s is a valid state proof for the data on a round.
// it uses the trusted data from the Verifier struct
func (v *Verifier) Verify(round basics.Round, data MessageHash, s *StateProof) error {
	if err := verifyStateProofAlgorithms(s); err != nil {
		return err
	}

	if err := verifyStateProofTreesDepth(s); err != nil {
		return err
	}

	nr := uint64(len(s.PositionsToReveal))
	if err := verifyWeights(s.SignedWeight, v.lnProvenWeight, nr, v.strengthTarget); err != nil {
		return err
	}

	version := s.MerkleSignatureSaltVersion
	for _, reveal := range s.Reveals {
		if err := reveal.SigSlot.Sig.ValidateSaltVersion(version); err != nil {
			return err
		}
	}

	// Check the reveals against the trusted participant commitment before the
	// signature checks below. They cost a Falcon verification and several
	// Sumhash computations per reveal, and verifySignature remembers the
	// signatures that pass, so it must see only the participants' keys.
	parts := make(map[uint64]crypto.Hashable)
	for pos, r := range s.Reveals {
		parts[pos] = r.Part
	}

	// verify all the reveals proofs on the participant commitment.
	if err := merklearray.VerifyVectorCommitment(v.participantsCommitment[:], parts, &s.PartProofs); err != nil {
		return err
	}

	sigs := make(map[uint64]crypto.Hashable)

	for pos, r := range s.Reveals {
		sig, err := buildCommittableSignature(r.SigSlot)
		if err != nil {
			return err
		}

		sigs[pos] = sig

		// verify that the msg and the signature is valid under the given participant's Pk
		err = verifySignature(&r.Part.PK, uint64(round), data, &r.SigSlot.Sig)

		if err != nil {
			return fmt.Errorf("signature in reveal pos %d does not verify. error is %w", pos, err)
		}
	}

	// verify all the reveals proofs on the signature commitment.
	if err := merklearray.VerifyVectorCommitment(s.SigCommit[:], sigs, &s.SigProofs); err != nil {
		return err
	}

	choice := coinChoiceSeed{
		partCommitment: v.participantsCommitment,
		lnProvenWeight: v.lnProvenWeight,
		sigCommitment:  s.SigCommit,
		signedWeight:   s.SignedWeight,
		data:           data,
	}

	coinHash := makeCoinGenerator(&choice)
	for j := uint64(0); j < nr; j++ {
		pos := s.PositionsToReveal[j]
		reveal, exists := s.Reveals[pos]
		if !exists {
			return fmt.Errorf("%w: %d", ErrNoRevealInPos, pos)
		}

		coin := coinHash.getNextCoin()
		if !(reveal.SigSlot.L <= coin && coin < reveal.SigSlot.L+reveal.Part.Weight) {
			return fmt.Errorf("%w: for reveal pos %d and coin %d, ", ErrCoinNotInRange, pos, coin)
		}
	}

	return nil
}

// verifyStateProofAlgorithms validates the cryptographic suite parameters.
func verifyStateProofAlgorithms(s *StateProof) error {
	if s.SigProofs.HashFactory.HashType != HashType {
		return fmt.Errorf("%w: SigProofs uses %d, expected %d",
			ErrInvalidHashType, s.SigProofs.HashFactory.HashType, HashType)
	}

	if s.PartProofs.HashFactory.HashType != HashType {
		return fmt.Errorf("%w: PartProofs uses %d, expected %d",
			ErrInvalidHashType, s.PartProofs.HashFactory.HashType, HashType)
	}

	if len(s.SigCommit) != HashSize {
		return fmt.Errorf("%w: SigCommit is %d bytes, expected %d",
			ErrInvalidSigCommitSize, len(s.SigCommit), HashSize)
	}

	for pos, reveal := range s.Reveals {
		sig := reveal.SigSlot.Sig
		if sig.MsgIsZero() {
			continue
		}
		if sig.Proof.HashFactory.HashType != merklesignature.MerkleSignatureSchemeHashFunction {
			return fmt.Errorf("%w: reveal %d Merkle signature proof uses %d, expected %d",
				ErrInvalidHashType, pos, sig.Proof.HashFactory.HashType,
				merklesignature.MerkleSignatureSchemeHashFunction)
		}
	}

	return nil
}

func verifyStateProofTreesDepth(s *StateProof) error {
	if s.SigProofs.TreeDepth > MaxTreeDepth {
		return fmt.Errorf("%w. sigTree depth is %d", ErrTreeDepthTooLarge, s.SigProofs.TreeDepth)
	}

	if s.PartProofs.TreeDepth > MaxTreeDepth {
		return fmt.Errorf("%w. partTree depth is %d", ErrTreeDepthTooLarge, s.PartProofs.TreeDepth)
	}

	return nil
}
