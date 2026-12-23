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
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
)

// SignedTxn wraps a transaction and a signature.
// It exposes a Verify() method that verifies the signature and checks that the
// underlying transaction is well-formed.
// TODO: update this documentation now that there's multisig
type SignedTxn struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	Sig   crypto.Signature `codec:"sig"`
	Msig  MultisigSig      `codec:"msig"`
	Lsig  LogicSig         `codec:"lsig"`
	SKsig SaltedKeySig     `codec:"pqsig"`

	Txn      Transaction    `codec:"txn,required"`
	AuthAddr basics.Address `codec:"sgnr"`
}

// SignedTxnInBlock is how a signed transaction is encoded in a block.
type SignedTxnInBlock struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	SignedTxnWithAD

	HasGenesisID   bool `codec:"hgi"`
	HasGenesisHash bool `codec:"hgh"`
}

// SignedTxnWithAD is a (decoded) SignedTxn with associated ApplyData
type SignedTxnWithAD struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	SignedTxn
	ApplyData
}

// ID returns the Txid (i.e., hash) of the underlying transaction.
func (s SignedTxn) ID() Txid {
	return s.Txn.ID()
}

// Summary returns a one-line description of s for logs and errors: its ID,
// type, sender, validity, group, authorizer and the kinds of signature it
// carries. It prints counts and sizes in place of variable-length fields, so
// the line stays short.
func (s SignedTxn) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v %.8s from %v live %d-%d", s.ID(), s.Txn.Type, s.Txn.Sender, s.Txn.FirstValid, s.Txn.LastValid)
	if !s.Txn.Group.IsZero() {
		fmt.Fprintf(&b, " group %v", s.Txn.Group)
	}
	if !s.AuthAddr.IsZero() {
		fmt.Fprintf(&b, " auth %v", s.AuthAddr)
	}
	if !s.Sig.Blank() {
		b.WriteString(" sig")
	}
	if !s.Msig.Blank() {
		fmt.Fprintf(&b, " msig(%d)", len(s.Msig.Subsigs))
	}
	if !s.Lsig.Blank() {
		fmt.Fprintf(&b, " lsig(%d bytes", len(s.Lsig.Logic))
		if !s.Lsig.Msig.Blank() {
			fmt.Fprintf(&b, ", msig(%d)", len(s.Lsig.Msig.Subsigs))
		}
		if !s.Lsig.LMsig.Blank() {
			fmt.Fprintf(&b, ", lmsig(%d)", len(s.Lsig.LMsig.Subsigs))
		}
		b.WriteString(")")
	}
	if !s.SKsig.Blank() {
		b.WriteString(" sksig")
	}
	return b.String()
}

// maxLoggedTxnBytes is how many bytes of msgpack encoding per transaction
// LogEncoding puts in a log line.
const maxLoggedTxnBytes = 4096

// LogEncoding returns a key and value for a log field holding stxns: "stxn"
// with their base64 msgpack encoding (which goal clerk inspect and the SDKs
// can decode), or "stxnLength" with the encoding's byte length when it exceeds
// maxLoggedTxnBytes per transaction.
func LogEncoding(stxns []SignedTxn) (key string, value any) {
	buf := protocol.GetEncodingBuf()
	enc := buf.Bytes()
	for i := range stxns {
		enc = stxns[i].MarshalMsg(enc)
	}
	defer protocol.PutEncodingBuf(buf.Update(enc))
	if len(enc) > maxLoggedTxnBytes*len(stxns) {
		return "stxnLength", len(enc)
	}
	return "stxn", base64.StdEncoding.EncodeToString(enc)
}

// WithAD returns a SignedTxnWithAD with an (optional) ApplyData.
func (s SignedTxn) WithAD(ad ...ApplyData) SignedTxnWithAD {
	switch len(ad) {
	case 0:
		return SignedTxnWithAD{SignedTxn: s}
	case 1:
		return SignedTxnWithAD{SignedTxn: s, ApplyData: ad[0]}
	default:
		panic("WithAD called incorrectly")
	}
}

// ID on SignedTxnInBlock should never be called, because the ID depends
// on the block from which this transaction will be decoded.  By having
// a different return value from SignedTxn.ID(), we will catch errors at
// compile-time.
func (s SignedTxnInBlock) ID() {
}

// GetEncodedLength returns the length in bytes of the encoded transaction
func (s SignedTxn) GetEncodedLength() int {
	buf := protocol.GetEncodingBuf()
	enc := s.MarshalMsg(buf.Bytes())
	defer protocol.PutEncodingBuf(buf.Update(enc))
	return len(enc)
}

// GetEncodedLength returns the length in bytes of the encoded transaction. If
// decode is set, it also checks that the encoding decodes, returning the
// decode error if not.
func (s SignedTxnInBlock) GetEncodedLength(decode bool) (int, error) {
	buf := protocol.GetEncodingBuf()
	enc := s.MarshalMsg(buf.Bytes())
	defer protocol.PutEncodingBuf(buf.Update(enc))
	if decode {
		var decoded SignedTxnInBlock
		if err := protocol.Decode(enc, &decoded); err != nil {
			return 0, err
		}
	}
	return len(enc), nil
}

// Authorizer returns the address against which the signature/msig/lsig should be checked,
// or so the SignedTxn claims.
// This is just s.AuthAddr or, if s.AuthAddr is zero, s.Txn.Sender.
// It's provided as a convenience method.
func (s SignedTxn) Authorizer() basics.Address {
	if s.AuthAddr.IsZero() {
		return s.Txn.Sender
	}
	return s.AuthAddr
}

// HasSignature reports whether any signature category is present.
func (s SignedTxn) HasSignature() bool {
	return !s.Sig.Blank() || !s.Msig.Blank() || !s.Lsig.Blank() || !s.SKsig.Blank()
}

// WellFormed checks the signed transaction's wire limits and the underlying
// transaction. Signature verification is separate.
func (s *SignedTxn) WellFormed(spec SpecialAddresses, proto config.ConsensusParams) error {
	// Preserve the old ls decoder bound even for ignored, program-less LogicSigs.
	const legacyMaxSignatureSize = 5 + 255*5 + 16_000 // array header, argument prefixes, payload
	if max(len(s.SKsig.Signature), len(s.Lsig.SKsig.Signature)) > legacyMaxSignatureSize &&
		!SigSchemeEnabled(proto, protocol.SigSchemeHybrid) {
		return fmt.Errorf("salted-key signature exceeds %d bytes", legacyMaxSignatureSize)
	}
	return s.Txn.WellFormed(spec, proto)
}

// signatureFeeContribution dispatches the fee contribution of the signature type.
func (s SignedTxn) signatureFeeContribution(proto config.ConsensusParams) (basics.Micros, error) {
	sig := s.SKsig
	if sig.Blank() {
		sig = s.Lsig.SKsig
		if sig.Blank() {
			return 0, nil
		}
		// Before size pricing a program-less LogicSig could carry ignored
		// fields. The then-unknown hs tag contributed no surcharge.
		if sig.Scheme == protocol.SigSchemeHybrid && !s.Lsig.HasProgram() && !proto.TxnSizePricingEnabled() {
			return 0, nil
		}
	}
	if sig.Scheme != protocol.SigSchemeHybrid {
		return SigSchemeFeeContribution(proto, sig.Scheme), nil
	}
	_, cost, err := sig.checkHybrid(proto)
	if err != nil {
		return 0, err
	}
	return SigCostFeeContribution(proto, cost), nil
}

// FeeFactor is the factor by which the base transaction fee is multiplied. Some
// transactions are free, others might cost more because they use extra
// expensive features (e.g., large Note fields, large app programs, quantum
// sigs).  It is expressed as a fixed-point integer with 6 digits of
// precision. So 1e6 is a normal base fee transaction. An hs proof must
// supply a valid selection within the logical byte limit.
func (s SignedTxn) FeeFactor(proto config.ConsensusParams) (basics.Micros, error) {
	surcharge, err := s.signatureFeeContribution(proto)
	if err != nil {
		return 0, err
	}
	return basics.AddSaturate(surcharge, s.Txn.feeFactor(proto)), nil
}

// AssembleSignedTxn assembles a multisig-signed transaction from a transaction an optional sig, and an optional multisig.
// No signature checking is done -- for example, this might only be a partial multisig
// TODO: is this method used anywhere, or is it safe to remove?
func AssembleSignedTxn(txn Transaction, sig crypto.Signature, msig MultisigSig) (SignedTxn, error) {
	if sig != (crypto.Signature{}) && !msig.Blank() {
		return SignedTxn{}, errors.New("signed txn can only have one of sig or msig")
	}
	s := SignedTxn{
		Txn:  txn,
		Sig:  sig,
		Msig: msig,
	}
	return s, nil
}

// ToBeHashed implements the crypto.Hashable interface.
func (s *SignedTxnInBlock) ToBeHashed() (protocol.HashID, []byte) {
	return protocol.SignedTxnInBlock, protocol.Encode(s)
}

// Hash implements an optimized version of crypto.HashObj(s).
func (s *SignedTxnInBlock) Hash() crypto.Digest {
	buf := protocol.GetEncodingBuf()
	enc := s.MarshalMsg(append(buf.Bytes(), []byte(protocol.SignedTxnInBlock)...))
	defer protocol.PutEncodingBuf(buf.Update(enc))
	return crypto.Hash(enc)
}

// HashSHA256 implements an optimized version of crypto.HashObj(s) using SHA256 instead of the default SHA512_256.
func (s *SignedTxnInBlock) HashSHA256() crypto.Digest {
	buf := protocol.GetEncodingBuf()
	enc := s.MarshalMsg(append(buf.Bytes(), []byte(protocol.SignedTxnInBlock)...))
	defer protocol.PutEncodingBuf(buf.Update(enc))

	return sha256.Sum256(enc)
}

// WrapSignedTxnsWithAD takes an array SignedTxn and returns the same as SignedTxnWithAD
// Each txn's ApplyData is the default empty state.
func WrapSignedTxnsWithAD(txgroup []SignedTxn) []SignedTxnWithAD {
	txgroupad := make([]SignedTxnWithAD, len(txgroup))
	for i, tx := range txgroup {
		txgroupad[i].SignedTxn = tx
	}
	return txgroupad
}

// logicSigProgramFeeContribution accounts for priced LogicSig program bytes.
// This cannot live in Transaction.FeeFactor: the LogicSig is carried by
// SignedTxn, outside the committed Transaction, and the priced byte count can
// depend on the group-level LogicSig size allowance. LogicSig args have a
// separate allowance, accounted for by logicSigArgsFeeContribution.
func logicSigProgramFeeContribution(txgroup []SignedTxnWithAD, proto config.ConsensusParams) basics.Micros {
	programBytes := 0
	for i := range txgroup {
		txad := &txgroup[i]
		programBytes += len(txad.SignedTxn.Lsig.Logic)
		// An ls-scheme SaltedKeySig carries its program in place of a public key. Those
		// bytes are priced like any other program's.
		if sksig := txad.SignedTxn.SKsig; sksig.IsLogicSig() {
			programBytes += len(sksig.PublicKey)
		}
	}
	freeProgramBytes := len(txgroup) * int(proto.LogicSigMaxSize)
	surcharge, _ := proto.PerByteTxnSurcharge.MulInt(programBytes - freeProgramBytes)
	return surcharge
}

// logicSigArgsFeeContribution accounts for all LogicSig args bytes beyond the
// group allowance. Before args pricing, protocols either have no per-byte
// surcharge or require args to fit within the allowance during verification.
func logicSigArgsFeeContribution(txgroup []SignedTxnWithAD, proto config.ConsensusParams) basics.Micros {
	argsBytes := 0
	for i := range txgroup {
		txad := &txgroup[i]
		argsBytes += txad.SignedTxn.Lsig.ArgsLen()
		if sksig := txad.SignedTxn.SKsig; sksig.IsLogicSig() {
			argsBytes += encodedLogicSigArgsLen(sksig.Signature)
		}
	}

	freeArgsBytes := len(txgroup) * int(proto.LogicSigMaxSize)
	surcharge, _ := proto.PerByteTxnSurcharge.MulInt(argsBytes - freeArgsBytes)
	return surcharge
}

// SummarizeFees takes a group and returns the required fee usage and the total
// amount paid. The returned `usage` expresses how many basic transaction fees
// must be paid by the group.
func SummarizeFees(txgroup []SignedTxnWithAD, proto config.ConsensusParams) (usage basics.Micros, paid basics.MicroAlgos, err error) {
	return SummarizeFeesWithPlans(txgroup, proto, nil)
}

// HybridPlan holds the policy root and cost of an incomplete proof that
// passed CheckHybridPlan. Only simulation can use these in place of a proof.
type HybridPlan struct {
	Root basics.Address
	Cost SigCost
}

// SummarizeFeesWithPlans prices a simulated group with checked plans by group index.
func SummarizeFeesWithPlans(txgroup []SignedTxnWithAD, proto config.ConsensusParams, plans map[int]*HybridPlan) (usage basics.Micros, paid basics.MicroAlgos, err error) {
	// TODO: We want to prevent the 2A fee paid to become incentive eligible
	// from being reused for inners. Since that is expressed as a fixed fee, the
	// best way to do it might be to not count it in `paid`.  The "obvious" way
	// to do it (by adjusting the KeyReg's FeeFactor() is more difficult because
	// the 2A fee is not defined in units of MinFee().
	for i := range txgroup {
		txad := &txgroup[i]
		var factor basics.Micros
		if plan := plans[i]; plan != nil {
			factor = basics.AddSaturate(txad.Txn.feeFactor(proto), SigCostFeeContribution(proto, plan.Cost))
		} else {
			factor, err = txad.SignedTxn.FeeFactor(proto)
			if err != nil {
				return 0, basics.MicroAlgos{}, fmt.Errorf("transaction %d fee: %w", i, err)
			}
		}
		usage = basics.AddSaturate(usage, factor)
		paid = paid.AddSaturate(txad.SignedTxn.Txn.Fee)
	}
	usage = basics.AddSaturate(usage, logicSigProgramFeeContribution(txgroup, proto))
	usage = basics.AddSaturate(usage, logicSigArgsFeeContribution(txgroup, proto))
	return usage, paid, nil
}
