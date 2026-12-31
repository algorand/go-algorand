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

package simulation

import (
	"errors"
	"fmt"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/transactions/verify"
	"github.com/algorand/go-algorand/ledger/eval"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/protocol"
)

// Request packs simulation related txn-group(s), and configurations that are overlapping the ones in real transactions.
type Request struct {
	Round                 basics.Round
	TxnGroups             [][]transactions.SignedTxn
	AllowEmptySignatures  bool
	AllowMoreLogging      bool
	AllowUnnamedResources bool
	ExtraOpcodeBudget     int
	TraceConfig           ExecTraceConfig
	FixSigners            bool
}

// simulatorLedger patches the ledger interface to use a constant latest round.
type simulatorLedger struct {
	*data.Ledger
	start basics.Round
}

// Latest is part of the ledger.Ledger interface.
// We override this to use the set latest to prevent racing with the network
func (l simulatorLedger) Latest() basics.Round {
	return l.start
}

// LatestTotals is part of the ledger.Ledger interface.
func (l simulatorLedger) LatestTotals() (basics.Round, ledgercore.AccountTotals, error) {
	totals, err := l.Totals(l.start)
	return l.start, totals, err
}

// LookupLatest would implicitly use the latest round in the _underlying_
// Ledger, it would give wrong results if that ledger has moved forward. But it
// should never be called, as the REST API is the only code using this function,
// and the REST API should never have access to a simulatorLedger.
func (l simulatorLedger) LookupLatest(addr basics.Address) (basics.AccountData, basics.Round, basics.MicroAlgos, error) {
	err := errors.New("unexpected call to LookupLatest")
	return basics.AccountData{}, 0, basics.MicroAlgos{}, err
}

// StartEvaluator is part of the ledger.Ledger interface. We override this so that
// the eval.LedgerForEvaluator value passed into eval.StartEvaluator is a simulatorLedger,
// not a data.Ledger. This ensures our overridden LookupLatest method will be used.
func (l simulatorLedger) StartEvaluator(hdr bookkeeping.BlockHeader, paysetHint, maxTxnBytesPerBlock int, tracer logic.EvalTracer) (*eval.BlockEvaluator, error) {
	if tracer == nil {
		return nil, errors.New("tracer is nil")
	}
	return eval.StartEvaluator(&l, hdr,
		eval.EvaluatorOptions{
			PaysetHint:          paysetHint,
			Generate:            true,
			Validate:            true,
			MaxTxnBytesPerBlock: maxTxnBytesPerBlock,
			Tracer:              tracer,
		})
}

// SimulatorError is the base error type for all simulator errors.
type SimulatorError struct {
	err error
}

func (s SimulatorError) Error() string {
	return s.err.Error()
}

func (s SimulatorError) Unwrap() error {
	return s.err
}

// InvalidRequestError occurs when an invalid transaction group was submitted to the simulator.
type InvalidRequestError struct {
	SimulatorError
}

// EvalFailureError represents an error that occurred during evaluation.
type EvalFailureError struct {
	SimulatorError
}

// Simulator is a transaction group simulator for the block evaluator.
type Simulator struct {
	ledger       simulatorLedger
	developerAPI bool
}

// MakeSimulator creates a new simulator from a ledger.
func MakeSimulator(ledger *data.Ledger, developerAPI bool) *Simulator {
	return &Simulator{
		ledger:       simulatorLedger{ledger, 0}, // start round to be specified in Simulate method
		developerAPI: developerAPI,
	}
}

// An hs policy alone cannot identify or price the selected signers.
func isPlaceholderEnvelope(sig transactions.SaltedKeySig) bool {
	return !sig.Blank() && len(sig.Signature) == 0 &&
		!sig.IsLogicSig() && sig.Scheme != protocol.SigSchemeHybrid
}

// isPlaceholderSaltedKeySig reports whether txn carries a placeholder SaltedKeySig:
// a non-blank SaltedKeySig envelope with empty signature bytes and no other signature
// category set. There are two placeholders forms:
// - Scheme-only placeholder: Scheme set, PublicKey empty, Signature empty, for fee surcharge calculation
// - Full placeholder: Scheme, Salt, and PublicKey set, Signature empty, for authorizer address derivation
// An ls-scheme SaltedKeySig is never a placeholder. Empty Signature
// bytes there mean a program that takes no arguments, which is a complete
// authorization: the program must be evaluated and traced, not swapped for a
// proxy signature. Nothing is missing from it, either, since the address
// commits to the program and the program is what the fee is charged for.
func isPlaceholderSaltedKeySig(txn transactions.SignedTxn) bool {
	return canUseDirectSKsig(&txn) && isPlaceholderEnvelope(txn.SKsig)
}

func canUseDirectSKsig(txn *transactions.SignedTxn) bool {
	return txn.Sig.Blank() && txn.Msig.Blank() && txn.Lsig.Blank()
}

func validatePlaceholderSaltedKeySig(proto config.ConsensusParams, sksig transactions.SaltedKeySig, authorizer basics.Address, fixSigners bool) error {
	if len(sksig.PublicKey) == 0 || fixSigners {
		return sksig.ValidateScheme(proto)
	}
	return sksig.ValidateEnvelope(proto, authorizer)
}

// isPlaceholderDelegatedSaltedKeySig reports whether txn carries a placeholder SaltedKeySig
// nested in its LogicSig: a program with a non-blank nested salted-key signature envelope with
// empty signature bytes and no other signature category set on either the
// transaction or the LogicSig.
// An ls-scheme nested SaltedKeySig is never a placeholder. A salted LogicSig account
// authorizes only by evaluating its own program, so it cannot delegate to
// another program, and consensus rejects any such delegation. Treating it as a
// placeholder would let simulation succeed for a transaction that can never be
// valid.
func isPlaceholderDelegatedSaltedKeySig(txn transactions.SignedTxn) bool {
	return canUseDelegatedSKsig(&txn) && isPlaceholderEnvelope(txn.Lsig.SKsig)
}

func canUseDelegatedSKsig(txn *transactions.SignedTxn) bool {
	return txn.Sig.Blank() && txn.Msig.Blank() && txn.SKsig.Blank() &&
		txn.Lsig.HasProgram() && txn.Lsig.Sig.Blank() &&
		txn.Lsig.Msig.Blank() && txn.Lsig.LMsig.Blank()
}

// checkHybridPlan returns the policy root of an incomplete hs proof, or zero for
// complete proofs and conflicting authorizations, which are left to the group verifier.
func checkHybridPlan(proto config.ConsensusParams, txn *transactions.SignedTxn) (basics.Address, error) {
	var sig transactions.SaltedKeySig
	switch {
	case txn.SKsig.Scheme == protocol.SigSchemeHybrid && canUseDirectSKsig(txn):
		sig = txn.SKsig
	case txn.Lsig.SKsig.Scheme == protocol.SigSchemeHybrid && canUseDelegatedSKsig(txn):
		sig = txn.Lsig.SKsig
	default:
		return basics.Address{}, nil
	}

	root := sig.Address()
	var message crypto.Hashable = &txn.Txn
	kind := "signature"
	if txn.Lsig.HasProgram() {
		// FixSigners may correct AuthAddr, but the delegation commits to this root.
		message = logic.SKsigDelegatedProgram{Addr: root, Program: txn.Lsig.Logic}
		kind = "signature delegation"
	}
	planned, err := checkPlannedSlots(proto, sig, message)
	if err != nil {
		// Match the prefix that the group verifier uses for a complete proof.
		return basics.Address{}, fmt.Errorf("salted-key %s validation failed: %w", kind, err)
	}
	if !planned {
		return basics.Address{}, nil
	}
	return root, nil
}

// checkPlannedSlots reports whether an hs proof selects a member without its
// signature. It checks everything else in such a plan. A complete proof is
// left to the group verifier.
func checkPlannedSlots(proto config.ConsensusParams, sig transactions.SaltedKeySig, message crypto.Hashable) (planned bool, err error) {
	if err = sig.ValidateScheme(proto); err != nil {
		return false, err
	}
	policy, err := transactions.DecodeHybridPolicy(sig.PublicKey)
	if err != nil {
		return false, err
	}
	if len(sig.Signature) == 0 {
		return false, errors.New("empty hs proof: it must list the selected signers")
	}
	slots, err := transactions.DecodeHybridProof(sig.Signature, len(policy.Members))
	if err != nil {
		return false, err
	}
	schemes := make([]protocol.SigScheme, len(slots))
	for i, slot := range slots {
		schemes[i] = slot.Scheme
		if !slot.Blank() && len(slot.Signature) == 0 {
			planned = true
		}
	}
	if !planned {
		return false, nil
	}
	// The quote checks the weight, the size and the member schemes.
	if _, err = transactions.HybridPlanCost(proto, sig.PublicKey, schemes); err != nil {
		return false, err
	}
	for i, slot := range slots {
		if slot.Blank() {
			continue
		}
		member := policy.Members[i].Address
		if len(slot.Signature) == 0 {
			err = slot.ValidateEnvelope(proto, member)
		} else {
			err = slot.Verify(proto, message, member)
		}
		if err != nil {
			return false, fmt.Errorf("hs slot %d: %w", i, err)
		}
	}
	return true, nil
}

func txnNeedsSyntheticSignature(txn transactions.SignedTxn) bool {
	return !txn.HasSignature() || isPlaceholderSaltedKeySig(txn) || isPlaceholderDelegatedSaltedKeySig(txn)
}

// A randomly generated private key. The actual value does not matter, as long as this is a valid
// private key.
var proxySigner = crypto.PrivateKey{
	128, 128, 92, 23, 212, 119, 175, 51, 157, 2, 165,
	215, 137, 37, 82, 42, 52, 227, 54, 41, 243, 67,
	141, 76, 208, 17, 199, 17, 140, 46, 113, 0, 159,
	50, 105, 52, 77, 104, 118, 200, 104, 220, 105, 21,
	147, 162, 191, 236, 115, 201, 197, 128, 8, 91, 224,
	78, 104, 209, 2, 185, 110, 28, 42, 97,
}

// check verifies that the transaction is well-formed and has valid or missing signatures.
// An invalid transaction group error is returned if the transaction is not well-formed or there are invalid signatures.
// To make things easier, we support submitting unsigned transactions and will respond whether signatures are missing.
func (s Simulator) check(hdr bookkeeping.BlockHeader, txgroup []transactions.SignedTxnWithAD, tracer logic.EvalTracer, overrides ResultEvalOverrides, hybridRoots map[int]basics.Address) error {
	proxySignerSecrets, err := crypto.SecretKeyToSignatureSecrets(proxySigner)
	if err != nil {
		return err
	}

	// Only the verification copy may use a proxy or escrow. Evaluation and
	// fee reporting need the original proof and program arguments.
	proto := config.Consensus[hdr.CurrentProtocol]
	txnsToVerify := make([]transactions.SignedTxn, len(txgroup))
	for i, stxnad := range txgroup {
		stxn := stxnad.SignedTxn
		if stxn.Txn.Type == protocol.StateProofTx {
			return errors.New("cannot simulate StateProof transactions")
		}
		txnsToVerify[i] = stxn
		if !overrides.AllowEmptySignatures {
			continue
		}

		switch {
		case !hybridRoots[i].IsZero():
			// Leave an invalid explicit AuthAddr for the verifier to reject.
			if !overrides.FixSigners && proto.EnforceAuthAddrSenderDiff && !stxn.AuthAddr.IsZero() && stxn.AuthAddr == stxn.Txn.Sender {
				continue
			}
		case isPlaceholderSaltedKeySig(stxn):
			if validatePlaceholderSaltedKeySig(proto, stxn.SKsig, stxn.Authorizer(), overrides.FixSigners) != nil {
				continue
			}
		case isPlaceholderDelegatedSaltedKeySig(stxn):
			if validatePlaceholderSaltedKeySig(proto, stxn.Lsig.SKsig, stxn.Authorizer(), overrides.FixSigners) != nil {
				continue
			}
		case stxn.HasSignature():
			continue
		}

		if stxn.Lsig.HasProgram() {
			// Escrow authorization still executes and traces the program.
			txnsToVerify[i].Lsig.SKsig = transactions.SaltedKeySig{}
			txnsToVerify[i].AuthAddr = basics.Address(logic.HashProgram(stxn.Lsig.Logic))
			if txnsToVerify[i].AuthAddr == stxn.Txn.Sender {
				txnsToVerify[i].AuthAddr = basics.Address{}
			}
		} else {
			txnsToVerify[i] = stxn.Txn.Sign(proxySignerSecrets)
		}
	}

	// Verify the signed transactions are well-formed and have valid signatures
	_, err = verify.TxnGroupWithTracer(txnsToVerify, &hdr, nil, s.ledger, tracer)
	if err != nil {
		err = InvalidRequestError{SimulatorError{err}}
	}
	return err
}

func validateFixedSigners(proto config.ConsensusParams, txgroup []transactions.SignedTxnWithAD, hybridRoots map[int]basics.Address) (int, error) {
	for i, stxnad := range txgroup {
		stxn := stxnad.SignedTxn
		if root := hybridRoots[i]; !root.IsZero() && root != stxn.Authorizer() {
			return i, fmt.Errorf("hs authorizer mismatch: derived %s, expected %s", root, stxn.Authorizer())
		}
		if isPlaceholderSaltedKeySig(stxn) && len(stxn.SKsig.PublicKey) != 0 {
			if err := validatePlaceholderSaltedKeySig(proto, stxn.SKsig, stxn.Authorizer(), false); err != nil {
				return i, fmt.Errorf("salted-key signature validation failed: %w", err)
			}
		}
		if isPlaceholderDelegatedSaltedKeySig(stxn) && len(stxn.Lsig.SKsig.PublicKey) != 0 {
			if err := validatePlaceholderSaltedKeySig(proto, stxn.Lsig.SKsig, stxn.Authorizer(), false); err != nil {
				return i, fmt.Errorf("salted-key signature delegation validation failed: %w", err)
			}
		}
	}
	return -1, nil
}

func (s Simulator) evaluate(hdr bookkeeping.BlockHeader, group []transactions.SignedTxnWithAD, tracer logic.EvalTracer) (*ledgercore.ValidatedBlock, error) {
	// s.ledger has 'StartEvaluator' because *data.Ledger is embedded in the simulatorLedger
	// and data.Ledger embeds *ledger.Ledger
	eval, err := s.ledger.StartEvaluator(hdr, len(group), 0, tracer)
	if err != nil {
		return nil, err
	}

	err = eval.TransactionGroup(group...)
	if err != nil {
		return nil, EvalFailureError{SimulatorError{err}}
	}

	// Finally, process any pending end-of-block state changes.
	ub, err := eval.GenerateBlock(nil)
	if err != nil {
		return nil, err
	}

	// Since we skip agreement, this block is imperfect w/ respect to seed/proposer/payouts
	vb := ledgercore.MakeValidatedBlock(ub.UnfinishedBlock(), ub.UnfinishedDeltas())

	return &vb, nil
}

func (s Simulator) simulateWithTracer(hdr bookkeeping.BlockHeader, txgroup []transactions.SignedTxnWithAD, tracer logic.EvalTracer, overrides ResultEvalOverrides) (*ledgercore.ValidatedBlock, error) {
	proto := config.Consensus[hdr.CurrentProtocol]
	et, _ := tracer.(*evalTracer)
	failAt := func(i int, err error) (*ledgercore.ValidatedBlock, error) {
		if et != nil {
			et.failedAt = TxnPath{i}
		}
		return nil, EvalFailureError{SimulatorError{err}}
	}

	// The policy root of each incomplete hs proof, by group index.
	hybridRoots := make(map[int]basics.Address)
	if overrides.AllowEmptySignatures {
		for i := range txgroup {
			stxn := &txgroup[i].SignedTxn
			root, err := checkHybridPlan(proto, stxn)
			if err != nil {
				return failAt(i, err)
			}
			if root.IsZero() {
				continue
			}
			if !overrides.FixSigners && root != stxn.Authorizer() {
				return failAt(i, fmt.Errorf("hs authorizer mismatch: derived %s, expected %s", root, stxn.Authorizer()))
			}
			hybridRoots[i] = root
		}
		if et != nil {
			et.hybridRoots = hybridRoots
		}
	}

	if overrides.FixSigners {
		staticRekeys := make(map[basics.Address]basics.Address)
		for i := range txgroup {
			stxn := &txgroup[i].SignedTxn
			sender := stxn.Txn.Sender
			if !hybridRoots[i].IsZero() || txnNeedsSyntheticSignature(*stxn) {
				authAddr, ok := staticRekeys[sender]
				if !ok {
					data, _, _, err := s.ledger.LookupAccount(s.ledger.start, sender)
					if err != nil {
						return nil, err
					}
					authAddr = data.AuthAddr
				}
				stxn.AuthAddr = authAddr
				if stxn.AuthAddr == sender {
					stxn.AuthAddr = basics.Address{}
				}
			}

			// Stop processing transactions after the first application because auth addr correction will be done in AfterProgram
			if stxn.Txn.Type == protocol.ApplicationCallTx {
				break
			}

			if stxn.Txn.RekeyTo != (basics.Address{}) {
				staticRekeys[sender] = stxn.Txn.RekeyTo
			}
		}

	}

	// check that the transaction is well-formed and mark whether signatures are missing
	if err := s.check(hdr, txgroup, tracer, overrides, hybridRoots); err != nil {
		return nil, err
	}

	// check that the extra budget is not exceeding simulation extra budget limit
	if overrides.ExtraOpcodeBudget > MaxExtraOpcodeBudget {
		return nil, InvalidRequestError{
			SimulatorError{
				fmt.Errorf(
					"extra budget %d > simulation extra budget limit %d",
					overrides.ExtraOpcodeBudget, MaxExtraOpcodeBudget),
			},
		}
	}

	vb, err := s.evaluate(hdr, txgroup, tracer)
	if err != nil {
		return vb, err
	}
	// An application may have changed the authorizer of a later transaction.
	if overrides.FixSigners {
		if i, err := validateFixedSigners(proto, txgroup, hybridRoots); err != nil {
			return failAt(i, err)
		}
	}
	return vb, nil
}

// MaxTxnGroups is the number of transaction groups Simulate accepts in a request.
const MaxTxnGroups = 1

// CheckTxnGroupCount returns an InvalidRequestError unless n, the number of
// transaction groups in a request, is between 1 and MaxTxnGroups.
func CheckTxnGroupCount(n int) error {
	if n < 1 || n > MaxTxnGroups {
		return InvalidRequestError{
			SimulatorError{
				err: fmt.Errorf("expected %d transaction group, got %d", MaxTxnGroups, n),
			},
		}
	}
	return nil
}

// Simulate simulates a transaction group using the simulator. Will error if the transaction group is not well-formed.
func (s Simulator) Simulate(simulateRequest Request) (Result, error) {
	if simulateRequest.FixSigners && !simulateRequest.AllowEmptySignatures {
		return Result{}, InvalidRequestError{
			SimulatorError{
				errors.New("FixSigners requires AllowEmptySignatures to be enabled"),
			},
		}
	}

	if simulateRequest.Round != 0 {
		s.ledger.start = simulateRequest.Round
	} else {
		// Access underlying data.Ledger to get the real latest round
		s.ledger.start = s.ledger.Ledger.Latest()
	}

	if err := CheckTxnGroupCount(len(simulateRequest.TxnGroups)); err != nil {
		return Result{}, err
	}

	prevBlockHdr, err := s.ledger.BlockHdr(s.ledger.start)
	if err != nil {
		return Result{}, err
	}
	nextBlock := bookkeeping.MakeBlock(prevBlockHdr)

	group := transactions.WrapSignedTxnsWithAD(simulateRequest.TxnGroups[0])

	simulatorTracer, err := makeEvalTracer(s.ledger.start, group, simulateRequest, s.developerAPI)
	if err != nil {
		return Result{}, err
	}

	block, err := s.simulateWithTracer(nextBlock.BlockHeader, group, simulatorTracer, simulatorTracer.result.EvalOverrides)
	if err != nil {
		var verifyError *verify.TxGroupError
		switch {
		case errors.As(err, &verifyError):
			if verifyError.GroupIndex < 0 {
				// This group failed verification, but the problem can't be blamed on a single transaction.
				return Result{}, InvalidRequestError{SimulatorError{err}}
			}
			simulatorTracer.result.TxnGroups[0].FailureMessage = verifyError.Error()
			simulatorTracer.result.TxnGroups[0].FailedAt = TxnPath{verifyError.GroupIndex}
		case errors.As(err, &EvalFailureError{}):
			simulatorTracer.result.TxnGroups[0].FailureMessage = err.Error()
			simulatorTracer.result.TxnGroups[0].FailedAt = simulatorTracer.failedAt
		default:
			// error is not related to evaluation
			return Result{}, err
		}
	}

	populateFeeUsage(simulatorTracer.result, config.Consensus[nextBlock.CurrentProtocol])

	if simulatorTracer.result.TxnGroups[0].UnnamedResourcesAccessed != nil {
		// Remove private fields for easier test comparison
		simulatorTracer.result.TxnGroups[0].UnnamedResourcesAccessed.removePrivateFields()
		if !simulatorTracer.result.TxnGroups[0].UnnamedResourcesAccessed.HasResources() {
			simulatorTracer.result.TxnGroups[0].UnnamedResourcesAccessed = nil
		}
		for i := range simulatorTracer.result.TxnGroups[0].Txns {
			txnResult := &simulatorTracer.result.TxnGroups[0].Txns[i]
			txnResult.UnnamedResourcesAccessed.removePrivateFields()
			if !txnResult.UnnamedResourcesAccessed.HasResources() {
				// Clean up any unused local resource assignments
				txnResult.UnnamedResourcesAccessed = nil
			}
		}
	}

	simulatorTracer.result.Block = block

	// Update total cost by aggregating individual txn costs
	totalCost := 0
	for _, txn := range simulatorTracer.result.TxnGroups[0].Txns {
		totalCost += txn.AppBudgetConsumed
	}
	simulatorTracer.result.TxnGroups[0].AppBudgetConsumed = totalCost

	// Set the FixedSigner for each transaction that had a signer change during evaluation
	for i := range simulatorTracer.result.TxnGroups[0].Txns {
		sender := simulatorTracer.result.TxnGroups[0].Txns[i].Txn.Txn.Sender
		inputSigner := simulatorTracer.result.TxnGroups[0].Txns[i].Txn.AuthAddr
		if inputSigner.IsZero() {
			// A zero AuthAddr indicates the sender is the signer
			inputSigner = sender
		}

		actualSigner := simulatorTracer.groups[0][i].SignedTxn.AuthAddr
		if actualSigner.IsZero() {
			// A zero AuthAddr indicates the sender is the signer
			actualSigner = sender
		}

		if inputSigner != actualSigner {
			simulatorTracer.result.TxnGroups[0].Txns[i].FixedSigner = actualSigner
		}
	}

	return *simulatorTracer.result, nil
}
