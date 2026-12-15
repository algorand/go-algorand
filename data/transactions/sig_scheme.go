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
	"crypto/mldsa"
	"errors"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/config/bounds"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
)

var (
	// ErrSigSchemeNotSupported is returned when a SigScheme is not supported.
	ErrSigSchemeNotSupported = errors.New("signature scheme not supported")

	// ErrSigSchemeNotEnabled is returned when a SigScheme is not enabled under the protocol.
	ErrSigSchemeNotEnabled = errors.New("signature scheme not enabled")
)

// sigScheme is everything the protocol knows about one SaltedKeySig scheme.
type sigScheme struct {
	// verifier is nil for ls (program evaluation) and ms (member verification).
	verifier crypto.SigSchemeVerifier

	// enabled reports the consensus parameter that turns the scheme on. The
	// flag itself must stay in config.ConsensusParams, which is versioned and
	// can be set from a custom consensus.json.
	enabled func(config.ConsensusParams) bool

	// fee is the additional fee factor charged for a transaction authorized
	// with the scheme, as a fixed-point multiple of the basic min fee (1e6 ==
	// one basic min fee), unless SigCostPricingEnabled; see
	// SigSchemeFeeContribution.
	fee basics.Micros

	// opBudget is the AVM opcode budget a LogicSig spends to check one of the
	// scheme's signatures. ls and ms have no signature check of their own.
	opBudget sigOpBudget

	// maxPublicKeySize and maxSignatureSize bound the scheme's bytes on the
	// wire. They are functions so that a scheme's sizes may come from
	// config/bounds, which are computed when consensus parameters are loaded.
	maxPublicKeySize func() int
	maxSignatureSize func() int

	// A crypto scheme with variableSigSize can sign with fewer
	// bytes than maxSignatureSize. Its cost still uses the maximum.
	variableSigSize bool
}

func constSize(n int) func() int { return func() int { return n } }

// sigOpBudget is the opcode budget of a signature check: base, plus perChunk for
// each sigOpBudgetChunk bytes, or part of them, of the signed message, as the
// AVM opcodes for the scheme's check charge from v14: falcon_verify,
// mldsa_verify or ed25519verify_bare, or for ECDSA sha256, ecdsa_pk_decompress
// and ecdsa_verify. The values are copies, so that repricing an opcode does not
// change fees. TestSigSchemeOpBudget in data/transactions/logic checks them
// against the opcodes' v14 costs.
type sigOpBudget struct {
	base     int
	perChunk int
}

const sigOpBudgetChunk = 64

func (b sigOpBudget) of(msgLen int) int {
	return b.base + b.perChunk*basics.DivCeil(msgLen, sigOpBudgetChunk)
}

// ed25519OpBudget is the cost of ed25519verify_bare.
var ed25519OpBudget = sigOpBudget{base: 1710, perChunk: 3}

// sigSchemes lists every SaltedKeySig scheme. To add one:
//   - add its protocol.SigScheme tag,
//   - add an entry here, with a crypto.SigSchemeVerifier (implementing
//     crypto.SigSchemeBatchPreparer if the scheme is batch-verified) for a signing scheme,
//   - give it the opBudget of the AVM opcodes for its check, and add it to
//     TestSigSchemeOpBudget in data/transactions/logic,
//   - add its config.ConsensusParams enable flag,
//   - add the signing/private-key ops in cmd/algokey,
//   - add it to basics_testing.SigSchemeTests.
var sigSchemes = map[protocol.SigScheme]sigScheme{
	protocol.SigSchemeFalcon1024: {
		verifier:         crypto.Falcon1024SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnablePQSchemeFalcon1024 },
		fee:              2e6,
		opBudget:         sigOpBudget{base: 1410, perChunk: 5},
		maxPublicKeySize: constSize(crypto.Falcon1024PublicKeySize),
		maxSignatureSize: constSize(crypto.Falcon1024MaxSignatureSize),
		variableSigSize:  true,
	},
	protocol.SigSchemeFalcon512: {
		verifier:         crypto.Falcon512SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeFalcon512 },
		fee:              1e6, // half of the Falcon-1024 contribution
		opBudget:         sigOpBudget{base: 690, perChunk: 5},
		maxPublicKeySize: constSize(crypto.Falcon512PublicKeySize),
		maxSignatureSize: constSize(crypto.Falcon512MaxSignatureSize),
		variableSigSize:  true,
	},
	// ML-DSA's fixed fees follow Falcon's: one min fee per 1608 bytes of public
	// key and maximum signature (Falcon-1024's 3216 bytes pay 2, Falcon-512's
	// 1610 pay 1), rounded to the nearest whole min fee.
	protocol.SigSchemeMLDSA44: {
		verifier:         crypto.MLDSA44SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA44 },
		fee:              2e6, // 3732 bytes
		opBudget:         sigOpBudget{base: 3700, perChunk: 5},
		maxPublicKeySize: constSize(mldsa.MLDSA44PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA44SignatureSize),
	},
	protocol.SigSchemeMLDSA65: {
		verifier:         crypto.MLDSA65SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA65 },
		fee:              3e6, // 5261 bytes
		opBudget:         sigOpBudget{base: 5850, perChunk: 5},
		maxPublicKeySize: constSize(mldsa.MLDSA65PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA65SignatureSize),
	},
	// mldsa_verify has no ML-DSA-87 config, because its signature exceeds the
	// 4096-byte AVM value limit. Its opBudget base scales MLDSA65's 5850 by the
	// ratio of their verification times, 1.59.
	protocol.SigSchemeMLDSA87: {
		verifier:         crypto.MLDSA87SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA87 },
		fee:              4e6, // 7219 bytes
		opBudget:         sigOpBudget{base: 9300, perChunk: 5},
		maxPublicKeySize: constSize(mldsa.MLDSA87PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA87SignatureSize),
	},
	// By the same rule the ECDSA schemes pay no fixed surcharge: 97 bytes of
	// public key and signature. Their verifiers hash the message with SHA-256
	// and decompress the public key, so their opBudget adds sha256,
	// ecdsa_pk_decompress and ecdsa_verify.
	protocol.SigSchemeSecp256k1: {
		verifier:         crypto.Secp256k1SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeSecp256k1 },
		fee:              0,
		opBudget:         sigOpBudget{base: 8 + 650 + 1700, perChunk: 1},
		maxPublicKeySize: constSize(crypto.ECDSAPublicKeySize),
		maxSignatureSize: constSize(crypto.ECDSASignatureSize),
	},
	protocol.SigSchemeSecp256r1: {
		verifier:         crypto.Secp256r1SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeSecp256r1 },
		fee:              0,
		opBudget:         sigOpBudget{base: 8 + 2400 + 2210, perChunk: 1},
		maxPublicKeySize: constSize(crypto.ECDSAPublicKeySize),
		maxSignatureSize: constSize(crypto.ECDSASignatureSize),
	},
	protocol.SigSchemeEd25519: {
		verifier:         crypto.Ed25519SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeEd25519 },
		fee:              0, // a single Ed25519 signature is part of the min fee
		opBudget:         ed25519OpBudget,
		maxPublicKeySize: constSize(len(crypto.PublicKey{})),
		maxSignatureSize: constSize(len(crypto.Signature{})),
	},
	protocol.SigSchemeMultisig: {
		enabled: func(proto config.ConsensusParams) bool {
			return proto.MaxSKMultisigBytes > 0 && proto.SigCostPricingEnabled()
		},
		maxPublicKeySize: constSize(skPolicyHeaderSize + maxMultisig*skMemberSize),
		maxSignatureSize: constSize(maxSKMultisigSignatureSize),
	},
	protocol.SigSchemeLogicSig: {
		enabled: func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeLogicSig },
		// No surcharge. A surcharge here would make the off-curve form cost
		// more than the on-curve SignedTxn.Lsig form it exists to replace. Its
		// program bytes are charged by logicSigProgramFeeContribution instead.
		fee: 0,
		// The public key is a program, and the signature its encoded arguments,
		// so they are bounded like LogicSig.Logic and LogicSig.Args.
		maxPublicKeySize: func() int { return bounds.MaxLogicSigMaxSize },
		maxSignatureSize: func() int {
			return msgp.ArrayHeaderSize + EvalMaxArgs*msgp.BytesPrefixSize + bounds.MaxLogicSigMaxSize
		},
	},
}

// SigSchemeSupported reports whether scheme is a known SaltedKeySig scheme, enabled or
// not.
func SigSchemeSupported(scheme protocol.SigScheme) bool {
	_, ok := sigSchemes[scheme]
	return ok
}

// SigSchemeEnabled reports whether scheme is known and enabled under proto.
func SigSchemeEnabled(proto config.ConsensusParams, scheme protocol.SigScheme) bool {
	s, ok := sigSchemes[scheme]
	return ok && s.enabled(proto)
}

// SigCost is what checking signatures takes: the bytes they add to a
// transaction and the AVM opcode budget a LogicSig spends to verify them. The
// costs of the signatures a transaction carries add up, and
// SigCostFeeContribution prices their sum.
type SigCost struct {
	Bytes        int
	OpBudget     int // Verification budget for the signed message.
	BaseOpBudget int // Verification budget for an empty message.
}

// Add returns the sum of c and o.
func (c SigCost) Add(o SigCost) SigCost {
	return SigCost{
		Bytes:        c.Bytes + o.Bytes,
		OpBudget:     c.OpBudget + o.OpBudget,
		BaseOpBudget: c.BaseOpBudget + o.BaseOpBudget,
	}
}

// Ed25519SigCost is the cost of a plain Ed25519 signature of a msgLen-byte
// message: its 64 bytes, as its public key is the authorizer's address, and the
// budget of ed25519verify_bare.
func Ed25519SigCost(msgLen int) SigCost {
	return SigCost{
		Bytes:        len(crypto.Signature{}),
		OpBudget:     ed25519OpBudget.of(msgLen),
		BaseOpBudget: ed25519OpBudget.base,
	}
}

// SigSchemeCost is the cost of one signature with scheme of a msgLen-byte
// message: the scheme's public key and maximum signature bytes, and the budget a
// LogicSig spends on the AVM opcodes for the scheme's check. The maximum
// signature size is charged, rather than the actual one, so that the fee is
// known before signing. ok is false for unknown schemes, ls and ms. Use
// SKMultisigPlanCost to price the selected members of an ms policy.
func SigSchemeCost(scheme protocol.SigScheme, msgLen int) (cost SigCost, ok bool) {
	s, ok := sigSchemes[scheme]
	if !ok || s.verifier == nil {
		return SigCost{}, false
	}
	return s.cost(msgLen), true
}

func (s sigScheme) cost(msgLen int) SigCost {
	return SigCost{
		Bytes:        s.maxPublicKeySize() + s.maxSignatureSize(),
		OpBudget:     s.opBudget.of(msgLen),
		BaseOpBudget: s.opBudget.base,
	}
}

// SigCostFeeContribution prices the summed cost of signatures on the same
// msgLen-byte message, in millionths of a basic min fee. It returns zero
// unless SigCostPricingEnabled.
//
// The min fee covers one plain Ed25519 signature. Extra bytes and extra
// verification budget are charged separately. For verification, use the
// larger excess over Ed25519 on the signed message or on an empty message.
// Apply the allowance once and round the total once so that small charges,
// such as the extra bytes of salted Ed25519, do not each round to zero.
func SigCostFeeContribution(proto config.ConsensusParams, cost SigCost, msgLen int) basics.Micros {
	if !proto.SigCostPricingEnabled() {
		return 0
	}
	return cost.feeContribution(proto, msgLen)
}

// Callers must check SigCostPricingEnabled first. PerByteTxnSurcharge can
// already be nonzero under fixed signature pricing.
func (c SigCost) feeContribution(proto config.ConsensusParams, msgLen int) basics.Micros {
	allowance := Ed25519SigCost(msgLen)
	// ECDSA hashes each chunk more cheaply than Ed25519. The excess at
	// zero bytes keeps padding the message from lowering the fee.
	extraBudget := max(0, c.OpBudget-allowance.OpBudget, c.BaseOpBudget-allowance.BaseOpBudget)
	// MulInt saturates, so an overflow charges the most it can.
	byteFee, _ := proto.PerByteTxnSurcharge.MulInt(max(0, c.Bytes-allowance.Bytes))
	budgetFee, _ := proto.PerSigOpBudgetSurcharge.MulInt(extraBudget)
	return roundToSigSchemeFeeStep(basics.AddSaturate(byteFee, budgetFee))
}

// SigSchemeFeeContribution is the additional fee factor charged for a
// transaction authorized with scheme, whose signature is of a msgLen-byte
// message, as a fixed-point multiple of the basic min fee (1e6 == one basic min
// fee). Unless SigCostPricingEnabled, it is the scheme's fixed fee, and msgLen
// is unused. An unknown scheme contributes zero, which is safe because the
// transaction will be rejected during verification. So does ls, whose program
// is priced as a LogicSig's. An ms tag alone contributes zero. FeeFactor
// prices the policy and selected members together.
func SigSchemeFeeContribution(proto config.ConsensusParams, scheme protocol.SigScheme, msgLen int) basics.Micros {
	if !proto.SigCostPricingEnabled() {
		return sigSchemes[scheme].fee
	}
	cost, ok := SigSchemeCost(scheme, msgLen)
	if !ok {
		return 0
	}
	return cost.feeContribution(proto, msgLen)
}

// sigSchemeFeeStep is the granularity of SigCostFeeContribution: 0.05 of a min
// fee. It is coarse enough that a salted Ed25519 account, whose 32-byte public
// key costs 0.0032, pays only the min fee.
const sigSchemeFeeStep basics.Micros = 50_000

// roundToSigSchemeFeeStep rounds m to the nearest multiple of sigSchemeFeeStep,
// rounding halves up.
func roundToSigSchemeFeeStep(m basics.Micros) basics.Micros {
	return basics.AddSaturate(m, sigSchemeFeeStep/2) / sigSchemeFeeStep * sigSchemeFeeStep
}

// maxSigSchemePublicKeySize and maxSigSchemeSignatureSize are the largest sizes over all
// schemes, and bound SaltedKeySig's byte fields on the wire.
func maxSigSchemePublicKeySize() int {
	n := 0
	for _, s := range sigSchemes {
		n = max(n, s.maxPublicKeySize())
	}
	return n
}

func maxSigSchemeSignatureSize() int {
	n := 0
	for _, s := range sigSchemes {
		n = max(n, s.maxSignatureSize())
	}
	return n
}
