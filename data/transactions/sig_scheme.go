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
	"math"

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

// sigScheme describes how to verify and size one SaltedKeySig scheme.
type sigScheme struct {
	// verifier is nil for ls (program evaluation) and ms (member verification).
	verifier crypto.SigSchemeVerifier

	// enabled reports the consensus parameter that turns the scheme on. The
	// flag itself must stay in config.ConsensusParams, which is versioned and
	// can be set from a custom consensus.json.
	enabled func(config.ConsensusParams) bool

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

// sigSchemes lists every SaltedKeySig scheme. To add one:
//   - add its protocol.SigScheme tag,
//   - add an entry here, with a crypto.SigSchemeVerifier (implementing
//     crypto.SigSchemeBatchPreparer if the scheme is batch-verified) for a signing scheme,
//   - include its verification budget in sigOpBudgets and TestSigSchemeCost,
//   - add its config.ConsensusParams enable flag,
//   - add the signing/private-key ops in cmd/algokey,
//   - add it to basics_testing.SigSchemeTests.
var sigSchemes = map[protocol.SigScheme]sigScheme{
	protocol.SigSchemeFalcon1024: {
		verifier:         crypto.Falcon1024SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnablePQSchemeFalcon1024 },
		maxPublicKeySize: constSize(crypto.Falcon1024PublicKeySize),
		maxSignatureSize: constSize(crypto.Falcon1024MaxSignatureSize),
		variableSigSize:  true,
	},
	protocol.SigSchemeFalcon512: {
		verifier:         crypto.Falcon512SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeFalcon512 },
		maxPublicKeySize: constSize(crypto.Falcon512PublicKeySize),
		maxSignatureSize: constSize(crypto.Falcon512MaxSignatureSize),
		variableSigSize:  true,
	},
	protocol.SigSchemeMLDSA44: {
		verifier:         crypto.MLDSA44SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA44 },
		maxPublicKeySize: constSize(mldsa.MLDSA44PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA44SignatureSize),
	},
	protocol.SigSchemeMLDSA65: {
		verifier:         crypto.MLDSA65SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA65 },
		maxPublicKeySize: constSize(mldsa.MLDSA65PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA65SignatureSize),
	},
	protocol.SigSchemeMLDSA87: {
		verifier:         crypto.MLDSA87SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeMLDSA87 },
		maxPublicKeySize: constSize(mldsa.MLDSA87PublicKeySize),
		maxSignatureSize: constSize(mldsa.MLDSA87SignatureSize),
	},
	protocol.SigSchemeSecp256k1: {
		verifier:         crypto.Secp256k1SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeSecp256k1 },
		maxPublicKeySize: constSize(crypto.ECDSAPublicKeySize),
		maxSignatureSize: constSize(crypto.ECDSASignatureSize),
	},
	protocol.SigSchemeSecp256r1: {
		verifier:         crypto.Secp256r1SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeSecp256r1 },
		maxPublicKeySize: constSize(crypto.ECDSAPublicKeySize),
		maxSignatureSize: constSize(crypto.ECDSASignatureSize),
	},
	protocol.SigSchemeEd25519: {
		verifier:         crypto.Ed25519SchemeVerifier{},
		enabled:          func(proto config.ConsensusParams) bool { return proto.EnableSigSchemeEd25519 },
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
// signatures before applying the transaction's Ed25519 allowance. Both
// fields must be nonnegative.
type SigCost struct {
	Bytes    int
	OpBudget int
}

// Add sums each component independently, saturating on overflow.
func (c SigCost) Add(o SigCost) SigCost {
	add := func(a, b int) int {
		if a > math.MaxInt-b {
			return math.MaxInt
		}
		return a + b
	}
	return SigCost{Bytes: add(c.Bytes, o.Bytes), OpBudget: add(c.OpBudget, o.OpBudget)}
}

// sigOpBudgets is indexed by SigCostVersion. Add a new entry to reprice
// signatures so older protocols keep their original budgets. Version zero
// has no table because it uses a fixed surcharge.
var sigOpBudgets = [config.MaxSigCostVersion + 1]map[protocol.SigScheme]int{
	// Version 1 uses AVM v14 costs for a 256-byte message.
	1: {
		protocol.SigSchemeEd25519:    1722,
		protocol.SigSchemeFalcon1024: 1430,
		protocol.SigSchemeFalcon512:  710,
		protocol.SigSchemeMLDSA44:    3720,
		protocol.SigSchemeMLDSA65:    5870,
		// ML-DSA-87's signature exceeds the AVM value limit. Scale ML-DSA-65's
		// base (5850) by the measured time ratio (1.59), round to 9300,
		// and add 20 for hashing.
		protocol.SigSchemeMLDSA87: 9320,
		// ECDSA includes sha256, ecdsa_pk_decompress and ecdsa_verify.
		protocol.SigSchemeSecp256k1: 1922,
		protocol.SigSchemeSecp256r1: 2732,
	},
}

// SigSchemeCost returns the cost of one signature. Count the public key and
// maximum signature size so clients know the fee before signing.
//
// Version zero, unknown schemes, ls and ms return ok=false.
// Use SKMultisigPlanCost to price a selection of ms members.
// An ls account uses the LogicSig execution budget. logicSigProgramFeeContribution
// charges for program bytes above the group's allowance.
func SigSchemeCost(proto config.ConsensusParams, scheme protocol.SigScheme) (cost SigCost, ok bool) {
	budget, ok := sigOpBudgets[proto.SigCostVersion][scheme]
	if !ok {
		return SigCost{}, false
	}
	s := sigSchemes[scheme]
	return SigCost{
		Bytes:    s.maxPublicKeySize() + s.maxSignatureSize(),
		OpBudget: budget,
	}, true
}

// SigCostFeeContribution prices the summed signature costs of one transaction
// in millionths of a basic min fee. It returns zero unless SigCostPricingEnabled.
//
// Apply the Ed25519 byte and verification allowances once per transaction.
// FeeForUsage rounds the group's total fee to whole microAlgos.
func SigCostFeeContribution(proto config.ConsensusParams, cost SigCost) basics.Micros {
	if !proto.SigCostPricingEnabled() {
		return 0
	}
	return cost.feeContribution(proto)
}

// Callers must check SigCostPricingEnabled first. PerByteTxnSurcharge
// already applies to transaction fields in v42 and v43.
func (c SigCost) feeContribution(proto config.ConsensusParams) basics.Micros {
	// Plain Ed25519 uses the authorizer's address as its public key and
	// the same verification budget as salted Ed25519.
	edBudget := sigOpBudgets[proto.SigCostVersion][protocol.SigSchemeEd25519]
	// MulInt saturates, so an overflow charges the most it can.
	byteFee, _ := proto.PerByteTxnSurcharge.MulInt(max(0, c.Bytes-len(crypto.Signature{})))
	budgetFee, _ := proto.PerSigOpBudgetSurcharge.MulInt(max(0, c.OpBudget-edBudget))
	return basics.AddSaturate(byteFee, budgetFee)
}

// SigSchemeFeeContribution returns the scheme's surcharge in millionths of a
// basic min fee. An unknown scheme contributes zero because verification will
// reject it. The ls scheme pays for its program under LogicSig pricing.
// An ms tag alone contributes zero. FeeFactor prices the policy and selected members.
func SigSchemeFeeContribution(proto config.ConsensusParams, scheme protocol.SigScheme) basics.Micros {
	if !proto.SigCostPricingEnabled() {
		// Falcon-1024 was the only SaltedKeySig scheme in v42 and v43.
		if scheme == protocol.SigSchemeFalcon1024 {
			return 2e6
		}
		return 0
	}
	cost, ok := SigSchemeCost(proto, scheme)
	if !ok {
		return 0
	}
	return cost.feeContribution(proto)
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
