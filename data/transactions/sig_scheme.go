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
	// verifier checks the scheme's signature bytes. It is nil for ls, which
	// authorizes by evaluating a program, so callers must ask IsLogicSig first.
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

	// opBudget is the fixed verification cost per signature for fee purposes.
	// The values were calibrated against AVM v14 costs for a 256-byte message.
	// Keep them independent of opcode pricing so AVM changes cannot change fees.
	opBudget int

	// maxPublicKeySize and maxSignatureSize bound the scheme's bytes on the
	// wire. They are functions so that a scheme's sizes may come from
	// config/bounds, which are computed when consensus parameters are loaded.
	maxPublicKeySize func() int
	maxSignatureSize func() int
}

func constSize(n int) func() int { return func() int { return n } }

// Plain and salted Ed25519 signatures have the same verification cost.
const ed25519OpBudget = 1722

// sigSchemes lists every SaltedKeySig scheme. To add one:
//   - add its protocol.SigScheme tag,
//   - add an entry here, with a crypto.SigSchemeVerifier (implementing
//     crypto.SigSchemeBatchPreparer if the scheme is batch-verified) unless, like ls,
//     it does not authorize by checking signature bytes,
//   - set its fixed verification budget and cover it in TestSigSchemeCost,
//   - add its config.ConsensusParams enable flag,
//   - add the signing/private-key ops in cmd/algokey,
//   - add it to basics_testing.SigSchemeTests.
var sigSchemes = map[protocol.SigScheme]sigScheme{
	protocol.SigSchemeFalcon1024: {
		verifier:         crypto.Falcon1024SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnablePQSchemeFalcon1024 },
		fee:              2e6,
		opBudget:         1430,
		maxPublicKeySize: constSize(crypto.Falcon1024PublicKeySize),
		maxSignatureSize: constSize(crypto.Falcon1024MaxSignatureSize),
	},
	protocol.SigSchemeFalcon512: {
		verifier:         crypto.Falcon512SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeFalcon512 },
		fee:              1e6, // half of the Falcon-1024 contribution
		opBudget:         710,
		maxPublicKeySize: constSize(crypto.Falcon512PublicKeySize),
		maxSignatureSize: constSize(crypto.Falcon512MaxSignatureSize),
	},
	// ML-DSA's fixed fees follow Falcon's: one min fee per 1608 bytes of public
	// key and maximum signature (Falcon-1024's 3216 bytes pay 2, Falcon-512's
	// 1610 pay 1), rounded to the nearest whole min fee.
	protocol.SigSchemeMLDSA44: {
		verifier:         crypto.MLDSA44SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA44 },
		fee:              2e6, // 3732 bytes
		opBudget:         3720,
		maxPublicKeySize: constSize(mldsa.MLDSA44PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA44SignatureSize),
	},
	protocol.SigSchemeMLDSA65: {
		verifier:         crypto.MLDSA65SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA65 },
		fee:              3e6, // 5261 bytes
		opBudget:         5870,
		maxPublicKeySize: constSize(mldsa.MLDSA65PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA65SignatureSize),
	},
	// ML-DSA-87's signature exceeds the AVM value limit. Estimate its
	// verification cost from ML-DSA-65's base (5850) times the measured
	// time ratio (1.59), rounded to 9300, plus 20 for hashing.
	protocol.SigSchemeMLDSA87: {
		verifier:         crypto.MLDSA87SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA87 },
		fee:              4e6, // 7219 bytes
		opBudget:         9320,
		maxPublicKeySize: constSize(mldsa.MLDSA87PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA87SignatureSize),
	},
	// ECDSA's 97 bytes incur no legacy surcharge. Its verification budget
	// includes sha256, ecdsa_pk_decompress and ecdsa_verify.
	protocol.SigSchemeSecp256k1: {
		verifier:         crypto.Secp256k1SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeSecp256k1 },
		fee:              0,
		opBudget:         2362,
		maxPublicKeySize: constSize(crypto.ECDSAPublicKeySize),
		maxSignatureSize: constSize(crypto.ECDSASignatureSize),
	},
	protocol.SigSchemeSecp256r1: {
		verifier:         crypto.Secp256r1SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeSecp256r1 },
		fee:              0,
		opBudget:         4622,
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

// SigCost is the byte count and fixed verification budget of one or more
// signatures before applying the transaction's Ed25519 allowance.
type SigCost struct {
	Bytes    int
	OpBudget int
}

// Add returns the sum of c and o.
func (c SigCost) Add(o SigCost) SigCost {
	return SigCost{Bytes: c.Bytes + o.Bytes, OpBudget: c.OpBudget + o.OpBudget}
}

// Ed25519SigCost is the allowance included in the min fee. Plain Ed25519
// needs no extra public key because the authorizer's address is the key.
func Ed25519SigCost() SigCost {
	return SigCost{Bytes: len(crypto.Signature{}), OpBudget: ed25519OpBudget}
}

// SigSchemeCost returns the cost of one signature. Count the public key and
// maximum signature size so clients know the fee before signing. An unknown
// scheme or ls, which has no signature to check, returns ok=false.
func SigSchemeCost(scheme protocol.SigScheme) (cost SigCost, ok bool) {
	s, ok := sigSchemes[scheme]
	if !ok || s.verifier == nil {
		return SigCost{}, false
	}
	return SigCost{
		Bytes:    s.maxPublicKeySize() + s.maxSignatureSize(),
		OpBudget: s.opBudget,
	}, true
}

// SigCostFeeContribution prices the summed signature costs of one transaction
// in millionths of a basic min fee. It returns zero unless SigCostPricingEnabled.
//
// Charge extra bytes and verification budget separately. Apply the Ed25519
// allowance once and round the total once so that small charges, such as the
// extra bytes of salted Ed25519, do not each round to zero.
func SigCostFeeContribution(proto config.ConsensusParams, cost SigCost) basics.Micros {
	if !proto.SigCostPricingEnabled() {
		return 0
	}
	return cost.feeContribution(proto)
}

// Callers must check SigCostPricingEnabled first. PerByteTxnSurcharge can
// already be nonzero under fixed signature pricing.
func (c SigCost) feeContribution(proto config.ConsensusParams) basics.Micros {
	allowance := Ed25519SigCost()
	// MulInt saturates, so an overflow charges the most it can.
	byteFee, _ := proto.PerByteTxnSurcharge.MulInt(max(0, c.Bytes-allowance.Bytes))
	budgetFee, _ := proto.PerSigOpBudgetSurcharge.MulInt(max(0, c.OpBudget-allowance.OpBudget))
	return roundToSigSchemeFeeStep(basics.AddSaturate(byteFee, budgetFee))
}

// SigSchemeFeeContribution returns the scheme's surcharge in millionths of a
// basic min fee. An unknown scheme contributes zero because verification will
// reject it. The ls scheme pays for its program under LogicSig pricing.
func SigSchemeFeeContribution(proto config.ConsensusParams, scheme protocol.SigScheme) basics.Micros {
	if !proto.SigCostPricingEnabled() {
		return sigSchemes[scheme].fee
	}
	cost, ok := SigSchemeCost(scheme)
	if !ok {
		return 0
	}
	return cost.feeContribution(proto)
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
