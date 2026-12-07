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

package verify

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util/execpool"
	"github.com/algorand/go-algorand/util/metrics"
)

var logicGoodTotal = metrics.MakeCounter(metrics.MetricName{Name: "algod_ledger_logic_ok", Description: "Total transaction scripts executed and accepted"})
var logicRejTotal = metrics.MakeCounter(metrics.MetricName{Name: "algod_ledger_logic_rej", Description: "Total transaction scripts executed and rejected"})
var logicErrTotal = metrics.MakeCounter(metrics.MetricName{Name: "algod_ledger_logic_err", Description: "Total transaction scripts executed and errored"})
var logicCostTotal = metrics.MakeCounter(metrics.MetricName{Name: "algod_ledger_logic_cost", Description: "Total cost of transaction scripts executed"})
var msigLessOrEqual4 = metrics.MakeCounter(metrics.MetricName{Name: "algod_verify_msig_4", Description: "Total transactions with 1-4 msigs"})
var msigLessOrEqual10 = metrics.MakeCounter(metrics.MetricName{Name: "algod_verify_msig_5_10", Description: "Total transactions with 5-10 msigs"})
var msigMore10 = metrics.MakeCounter(metrics.MetricName{Name: "algod_verify_msig_11", Description: "Total transactions with 11+ msigs"})
var msigLsigLessOrEqual4 = metrics.MakeCounter(metrics.MetricName{Name: "algod_verify_msig_lsig_4", Description: "Total transaction scripts with 1-4 msigs"})
var msigLsigLessOrEqual10 = metrics.MakeCounter(metrics.MetricName{Name: "algod_verify_msig_lsig_5_10", Description: "Total transaction scripts with 5-10 msigs"})
var msigLsigMore10 = metrics.MakeCounter(metrics.MetricName{Name: "algod_verify_msig_lsig_10", Description: "Total transaction scripts with 11+ msigs"})

// The PaysetGroups is taking large set of transaction groups and attempt to verify their validity using multiple go-routines.
// When doing so, it attempts to break these into smaller "worksets" where each workset takes about 2ms of execution time in order
// to avoid context switching overhead while providing good validation cancellation responsiveness. Each one of these worksets is
// "populated" with roughly txnPerWorksetThreshold transactions. ( note that the real evaluation time is unknown, but benchmarks
// show that these are realistic numbers )
const txnPerWorksetThreshold = 32

// When the PaysetGroups is generating worksets, it enqueues up to concurrentWorksets entries to the execution pool. This serves several
// purposes :
// - if the verification task need to be aborted, there are only concurrentWorksets entries that are currently redundant on the execution pool queue.
// - that number of concurrent tasks would not get beyond the capacity of the execution pool back buffer.
// - if we were to "redundantly" execute all these during context cancellation, we would spent at most 2ms * 16 = 32ms time.
// - it allows us to linearly scan the input, and process elements only once we're going to queue them into the pool.
const concurrentWorksets = 16

// GroupContext holds values used to evaluate the LogicSigs in a group.  The
// first set are the parameters external to a transaction which could
// potentially change the result of LogicSig evaluation. Example: If the
// consensusVersion changes, a rule might change that matters. Certainly this is
// _very_ rare, but we don't want to use the result of a LogicSig evaluation
// across a protocol upgrade boundary.
//
// The second set are derived from the first set and from the transaction
// data. They are stored here only for efficiency, not for correctness, so they
// are not checked in Equal()
type GroupContext struct {
	// These fields determine whether a logicsig must be re-evaluated.
	specAddrs        transactions.SpecialAddresses
	consensusVersion protocol.ConsensusVersion

	// These fields just hold useful data that ought not be recomputed (unless the above changes)
	consensusParams config.ConsensusParams
	signedGroupTxns []transactions.SignedTxn
	evalParams      *logic.EvalParams

	// sksigLsigs holds, by group index, the LogicSig each ls-scheme SaltedKeySig
	// carries, filled in by sksigLsig. Its args sit encoded in the SaltedKeySig,
	// and decoding them includes a canonical-encoding check that re-encodes them,
	// so the group size check and evaluation share one decode rather than paying
	// twice.
	sksigLsigs []*transactions.LogicSig
}

// sksigLsig returns the LogicSig carried by the ls-scheme SaltedKeySig of the
// gith transaction, decoding it on first use.
func (g *GroupContext) sksigLsig(gi int) (transactions.LogicSig, error) {
	if g.sksigLsigs == nil {
		g.sksigLsigs = make([]*transactions.LogicSig, len(g.signedGroupTxns))
	}
	if lsig := g.sksigLsigs[gi]; lsig != nil {
		return *lsig, nil
	}
	lsig, err := g.signedGroupTxns[gi].SKsig.Lsig()
	if err != nil {
		return transactions.LogicSig{}, err
	}
	g.sksigLsigs[gi] = &lsig
	return lsig, nil
}

var errTxnSigHasNoSig = errors.New("signedtxn has no sig")
var errTxnSigNotWellFormed = errors.New("signedtxn should have only one type of signature")
var errRekeyingNotSupported = errors.New("nonempty AuthAddr but rekeying is not supported")
var errAuthAddrEqualsSender = errors.New("AuthAddr must be different from Sender")
var errUnknownSignature = errors.New("has one mystery sig. WAT?")

// TxGroupErrorReason is reason code for ErrTxGroupError
type TxGroupErrorReason int

const (
	// TxGroupErrorReasonGeneric is a generic (not tracked) reason code
	TxGroupErrorReasonGeneric TxGroupErrorReason = iota
	// TxGroupErrorReasonNotWellFormed is txn.WellFormed failure or malformed logic signature
	TxGroupErrorReasonNotWellFormed
	// TxGroupErrorReasonHasNoSig is for transaction without any signature
	TxGroupErrorReasonHasNoSig
	// TxGroupErrorReasonSigNotWellFormed defines signature format errors
	TxGroupErrorReasonSigNotWellFormed
	// TxGroupErrorReasonMsigNotWellFormed defines multisig format errors
	TxGroupErrorReasonMsigNotWellFormed
	// TxGroupErrorReasonLogicSigFailed defines logic sig validation errors
	TxGroupErrorReasonLogicSigFailed

	// TxGroupErrorReasonNumValues is number of enum values
	TxGroupErrorReasonNumValues
)

// TxGroupError is an error from txn pre-validation (well form-ness, signature format, etc).
// It can be unwrapped into underlying error, as well as has a specific failure reason code.
type TxGroupError struct {
	err error
	// GroupIndex is the index of the transaction in the group that failed. NOTE: this will be -1 if
	// the error is not specific to a single transaction.
	GroupIndex int
	Reason     TxGroupErrorReason
}

// Error returns an error message from the underlying error
func (e *TxGroupError) Error() string {
	return e.err.Error()
}

// Unwrap returns an underlying error
func (e *TxGroupError) Unwrap() error {
	return e.err
}

// RefusedTxns returns the single bad transaction from group if err identifies
// it, or the whole group if not, to log a concise error.
func RefusedTxns(group []transactions.SignedTxn, err error) []transactions.SignedTxn {
	var groupErr *TxGroupError
	if errors.As(err, &groupErr) && groupErr.GroupIndex >= 0 && groupErr.GroupIndex < len(group) {
		return group[groupErr.GroupIndex : groupErr.GroupIndex+1]
	}
	return group
}

// PrepareGroupContext prepares a GroupCtx for a given transaction group.
func PrepareGroupContext(group []transactions.SignedTxn, contextHdr *bookkeeping.BlockHeader, ledger logic.LedgerForSignature, evalTracer logic.EvalTracer) (*GroupContext, error) {
	if len(group) == 0 {
		return nil, nil
	}
	consensusParams, ok := config.Consensus[contextHdr.CurrentProtocol]
	if !ok {
		return nil, protocol.Error(contextHdr.CurrentProtocol)
	}

	ep := logic.NewSigEvalParams(group, &consensusParams, ledger)
	ep.Tracer = evalTracer
	return &GroupContext{
		specAddrs: transactions.SpecialAddresses{
			FeeSink:     contextHdr.FeeSink,
			RewardsPool: contextHdr.RewardsPool,
		},
		consensusVersion: contextHdr.CurrentProtocol,
		consensusParams:  consensusParams,
		signedGroupTxns:  group,
		evalParams:       ep,
	}, nil
}

// Equal compares two group contexts to see if they would represent the same verification context for a given transaction.
func (g *GroupContext) Equal(other *GroupContext) bool {
	return g.specAddrs == other.specAddrs &&
		g.consensusVersion == other.consensusVersion
}

// txnBatchPrep verifies a SignedTxn having no obviously inconsistent data.
// Block-assembly time checks of LogicSig and accounting rules may still block the txn.
// It is the caller responsibility to call txn.WellFormed(); the signatures are only
// enqueued, and are checked when the underlying batch is verified.
func txnBatchPrep(gi int, groupCtx *GroupContext, batch crypto.BatchEnqueuer) *TxGroupError {
	s := &groupCtx.signedGroupTxns[gi]
	if !groupCtx.consensusParams.SupportRekeying && !s.AuthAddr.IsZero() {
		return &TxGroupError{err: errRekeyingNotSupported, GroupIndex: gi, Reason: TxGroupErrorReasonGeneric}
	}

	if groupCtx.consensusParams.EnforceAuthAddrSenderDiff && !s.AuthAddr.IsZero() && s.AuthAddr == s.Txn.Sender {
		return &TxGroupError{err: errAuthAddrEqualsSender, GroupIndex: gi, Reason: TxGroupErrorReasonGeneric}
	}

	return stxnCoreChecks(gi, groupCtx, batch)
}

// TxnGroup verifies a []SignedTxn as being signed and having no obviously inconsistent data.
func TxnGroup(stxs []transactions.SignedTxn, contextHdr *bookkeeping.BlockHeader, cache VerifiedTransactionCache, ledger logic.LedgerForSignature) (groupCtx *GroupContext, err error) {
	return txnGroup(stxs, contextHdr, cache, ledger, nil)
}

// TxnGroupWithTracer verifies a []SignedTxn as being signed and having no obviously inconsistent data, while using a tracer.
func TxnGroupWithTracer(stxs []transactions.SignedTxn, contextHdr *bookkeeping.BlockHeader, cache VerifiedTransactionCache, ledger logic.LedgerForSignature, evalTracer logic.EvalTracer) (groupCtx *GroupContext, err error) {
	return txnGroup(stxs, contextHdr, cache, ledger, evalTracer)
}

func txnGroup(stxs []transactions.SignedTxn, contextHdr *bookkeeping.BlockHeader, cache VerifiedTransactionCache, ledger logic.LedgerForSignature, evalTracer logic.EvalTracer) (groupCtx *GroupContext, err error) {
	defer func() {
		if r := recover(); r != nil {
			logging.Base().Errorf("recovered from panic verifying transaction group: %v", r)
			groupCtx = nil
			err = fmt.Errorf("panic while verifying transaction group: %v", r)
		}
	}()

	batchVerifier := crypto.MakeBatchVerifier()

	if groupCtx, err = txnGroupBatchPrep(stxs, contextHdr, ledger, batchVerifier, evalTracer); err != nil {
		return nil, err
	}

	if err := batchVerifier.Verify(); err != nil {
		return nil, err
	}

	if cache != nil {
		cache.Add(groupCtx)
	}

	return
}

// txnGroupBatchPrep verifies a []SignedTxn having no obviously inconsistent data.
// The signatures are only enqueued; they are checked when the underlying batch is verified.
func txnGroupBatchPrep(stxs []transactions.SignedTxn, contextHdr *bookkeeping.BlockHeader, ledger logic.LedgerForSignature, batch crypto.BatchEnqueuer, evalTracer logic.EvalTracer) (*GroupContext, error) {
	groupCtx, err := PrepareGroupContext(stxs, contextHdr, ledger, evalTracer)
	if err != nil {
		return nil, err
	}
	for i := range stxs {
		if err := stxs[i].Txn.WellFormed(groupCtx.specAddrs, groupCtx.consensusParams); err != nil {
			return nil, fmt.Errorf("transaction %s invalid : %w", stxs[i].Summary(), &TxGroupError{err: err, GroupIndex: i, Reason: TxGroupErrorReasonNotWellFormed})
		}
	}

	if err := transactions.CheckTxnGroup(stxs, groupCtx.consensusParams.AllowGroupedHeartbeats); err != nil {
		groupIndex := -1
		var groupErr *transactions.TxGroupMalformedError
		if errors.As(err, &groupErr) {
			groupIndex = groupErr.GroupIndex
		}
		return nil, &TxGroupError{err: err, GroupIndex: groupIndex, Reason: TxGroupErrorReasonNotWellFormed}
	}

	if err := logicSigGroupSizeCheck(groupCtx); err != nil {
		return nil, err
	}

	for i := range stxs {
		prepErr := txnBatchPrep(i, groupCtx, batch)
		if prepErr != nil {
			// wrap the error with more details
			return nil, fmt.Errorf("transaction %s invalid : %w", stxs[i].Summary(), prepErr)
		}
	}

	return groupCtx, nil
}

// logicSigGroupSizeCheck checks group-level LogicSig size limits and the
// handling of content attached to program-less LogicSigs: ignored before
// LogicSig size pooling, args counted in the size pool once pooling exists, and
// any content rejected after transaction size pricing.
func logicSigGroupSizeCheck(groupCtx *GroupContext) *TxGroupError {
	stxs := groupCtx.signedGroupTxns
	lSigPooledSize := 0
	lSigArgsSize := 0
	lSigArgsNeedSizePooling := false

	rejectOrphanLSigContent := groupCtx.consensusParams.TxnSizePricingEnabled()
	poolOrphanLSigArgs := groupCtx.consensusParams.MaxAbsoluteLogicSigProgramSize > groupCtx.consensusParams.LogicSigMaxSize

	for i := range stxs {
		lsig := &stxs[i].Lsig
		countLsig := true
		if !lsig.HasProgram() {
			if !lsig.Blank() && rejectOrphanLSigContent {
				return &TxGroupError{
					err:        errors.New("LogicSig fields without LogicSig program"),
					GroupIndex: i,
					Reason:     TxGroupErrorReasonNotWellFormed,
				}
			}
			countLsig = poolOrphanLSigArgs
		}

		programLen, argsLen := 0, 0
		if countLsig {
			programLen += len(lsig.Logic)
			argsLen += lsig.ArgsLen()
		}
		// A program authorizing from an ls-scheme SaltedKeySig costs the group what one
		// in a LogicSig costs. Malformed args are rejected here rather than
		// counted, since there is no honest size to charge for them.
		if stxs[i].SKsig.IsLogicSig() {
			sksigLsig, err := groupCtx.sksigLsig(i)
			if err != nil {
				return &TxGroupError{err: err, GroupIndex: i, Reason: TxGroupErrorReasonNotWellFormed}
			}
			programLen += len(sksigLsig.Logic)
			argsLen += sksigLsig.ArgsLen()
		}

		lSigPooledSize += programLen + argsLen
		lSigArgsSize += argsLen
		if uint64(argsLen) > groupCtx.consensusParams.LogicSigMaxSize {
			lSigArgsNeedSizePooling = true
		}
	}

	lSigAvailablePool := len(stxs) * int(groupCtx.consensusParams.LogicSigMaxSize)
	// Protocols without per-byte surcharge cannot pay for LogicSig bytes above
	// group pool. Keep those protocols on the legacy total LogicSig size check.
	if !groupCtx.consensusParams.TxnSizePricingEnabled() && lSigPooledSize > lSigAvailablePool {
		errorMsg := fmt.Errorf(
			"txgroup had %d bytes of LogicSigs, more than the available pool of %d bytes",
			lSigPooledSize, lSigAvailablePool,
		)
		return &TxGroupError{err: errorMsg, GroupIndex: -1, Reason: TxGroupErrorReasonNotWellFormed}
	}
	// LogicSig args are unpriced.
	// Each LogicSig may carry up to LogicSigMaxSize without pooling.
	// Larger args are allowed only when the group's pool covers the group's total args.
	if lSigArgsNeedSizePooling && lSigArgsSize > lSigAvailablePool {
		errorMsg := fmt.Errorf(
			"txgroup had %d bytes of LogicSig args, more than the available size pool of %d bytes (per-LogicSig allowance is %d)",
			lSigArgsSize, lSigAvailablePool, groupCtx.consensusParams.LogicSigMaxSize,
		)
		return &TxGroupError{err: errorMsg, GroupIndex: -1, Reason: TxGroupErrorReasonNotWellFormed}
	}

	return nil
}

type sigOrTxnType int

const regularSig sigOrTxnType = 1
const multiSig sigOrTxnType = 2
const logicSig sigOrTxnType = 3
const stateProofTxn sigOrTxnType = 4
const saltedKeySig sigOrTxnType = 5

// checkTxnSigTypeCounts checks the number of signature types and reports an error in case of a violation
func checkTxnSigTypeCounts(s *transactions.SignedTxn, groupIndex int) (sigType sigOrTxnType, err *TxGroupError) {
	numSigCategories := 0
	if !s.Sig.Blank() {
		numSigCategories++
		sigType = regularSig
	}
	if !s.Msig.Blank() {
		numSigCategories++
		sigType = multiSig
	}
	if s.Lsig.HasProgram() {
		numSigCategories++
		sigType = logicSig
	}
	if !s.SKsig.Blank() {
		numSigCategories++
		sigType = saltedKeySig
	}
	if numSigCategories == 0 {
		// Special case: special sender address can issue special transaction
		// types (state proof txn) without any signature.  The well-formed
		// check ensures that this transaction cannot pay any fee, and
		// cannot have any other interesting fields, except for the state proof payload.
		if s.Txn.Sender == transactions.StateProofSender && s.Txn.Type == protocol.StateProofTx {
			return stateProofTxn, nil
		}
		return 0, &TxGroupError{err: errTxnSigHasNoSig, GroupIndex: groupIndex, Reason: TxGroupErrorReasonHasNoSig}
	}
	if numSigCategories > 1 {
		return 0, &TxGroupError{err: errTxnSigNotWellFormed, GroupIndex: groupIndex, Reason: TxGroupErrorReasonSigNotWellFormed}
	}
	return sigType, nil
}

// stxnCoreChecks runs signatures validity checks and enqueues signature into batchVerifier for verification.
func stxnCoreChecks(gi int, groupCtx *GroupContext, batch crypto.BatchEnqueuer) *TxGroupError {
	s := &groupCtx.signedGroupTxns[gi]

	sigType, err := checkTxnSigTypeCounts(s, gi)
	if err != nil {
		return err
	}

	if s.Txn.Type == protocol.HeartbeatTx {
		id := basics.OneTimeIDForRound(s.Txn.LastValid, s.Txn.HbKeyDilution)
		s.Txn.HbProof.BatchPrep(s.Txn.HbVoteID, id, s.Txn.HbSeed, batch)
	}

	switch sigType {
	case regularSig:
		batch.EnqueueSignature(crypto.SignatureVerifier(s.Authorizer()), s.Txn, s.Sig)
		return nil
	case multiSig:
		if err := multisigBatchPrep(groupCtx.consensusParams, s.Txn, s.Authorizer(), s.Msig, batch); err != nil {
			return &TxGroupError{err: fmt.Errorf("multisig validation failed: %w", err), GroupIndex: gi, Reason: TxGroupErrorReasonMsigNotWellFormed}
		}
		sigs := s.Msig.Signatures()
		if sigs <= 4 {
			msigLessOrEqual4.Inc(nil)
		} else if sigs <= 10 {
			msigLessOrEqual10.Inc(nil)
		} else {
			msigMore10.Inc(nil)
		}
		return nil

	case logicSig:
		if err := logicSigVerify(gi, groupCtx); err != nil {
			return &TxGroupError{err: err, GroupIndex: gi, Reason: TxGroupErrorReasonLogicSigFailed}
		}
		return nil

	case saltedKeySig:
		if s.SKsig.IsLogicSig() {
			if err := saltedKeySigLogicSigVerify(gi, groupCtx); err != nil {
				return &TxGroupError{err: err, GroupIndex: gi, Reason: TxGroupErrorReasonLogicSigFailed}
			}
			return nil
		}
		if err := s.SKsig.BatchPrep(groupCtx.consensusParams, s.Txn, s.Authorizer(), batch); err != nil {
			return &TxGroupError{err: fmt.Errorf("salted-key signature validation failed: %w", err), GroupIndex: gi, Reason: TxGroupErrorReasonSigNotWellFormed}
		}
		return nil

	case stateProofTxn:
		return nil

	default:
		return &TxGroupError{err: errUnknownSignature, GroupIndex: gi, Reason: TxGroupErrorReasonGeneric}
	}
}

// multisigBatchPrep checks that msig authorizes msg for addr. Only a version 2 msig under a
// protocol that enables version 2 takes transactions.MultisigV2BatchPrep. Under any other
// protocol every msig takes transactions.MultisigBatchPrep, which accepts version 1 alone.
func multisigBatchPrep(proto config.ConsensusParams, msg crypto.Hashable, addr basics.Address, msig transactions.MultisigSig, batch crypto.BatchEnqueuer) error {
	if proto.MultisigV2Enabled() && msig.Version == 2 {
		return transactions.MultisigV2BatchPrep(proto, msg, addr, msig, batch)
	}
	return transactions.MultisigBatchPrep(msg, crypto.Digest(addr), msig, batch)
}

// LogicSigSanityCheck checks that the signature is valid and that the program is basically well formed.
// It does not evaluate the logic. It covers both the program in a LogicSig and
// the one an ls-scheme SaltedKeySig carries.
func LogicSigSanityCheck(gi int, groupCtx *GroupContext) error {
	if groupCtx.signedGroupTxns[gi].SKsig.IsLogicSig() {
		_, err := saltedKeySigLogicSigSanityCheckPrep(gi, groupCtx)
		return err
	}

	batchVerifier := crypto.MakeBatchVerifier()

	if err := logicSigSanityCheckBatchPrep(gi, groupCtx, batchVerifier); err != nil {
		return err
	}
	return batchVerifier.Verify()
}

// sigProgramSanityCheck checks that a program which authorizes a transaction by
// being evaluated is basically well formed: present, within the per-program
// size cap, of a version this protocol runs, and statically valid. name says
// where the program came from, since it need not be a LogicSig's. Args and
// pooling checks need the whole group and are handled in txnGroupBatchPrep.
func sigProgramSanityCheck(program []byte, name string, groupCtx *GroupContext) error {
	if len(program) == 0 {
		return fmt.Errorf("%s empty", name)
	}
	if uint64(len(program)) > groupCtx.consensusParams.MaxAbsoluteLogicSigProgramSize {
		return fmt.Errorf("%s too long. max size is %d bytes", name, groupCtx.consensusParams.MaxAbsoluteLogicSigProgramSize)
	}
	version, vlen := binary.Uvarint(program)
	if vlen <= 0 {
		return fmt.Errorf("%s bad version", name)
	}
	if version > groupCtx.consensusParams.LogicSigVersion {
		return fmt.Errorf("%s version too new", name)
	}

	return logic.CheckSignature(program, groupCtx.evalParams)
}

// evalSigProgram evaluates a program that authorizes the ith transaction, and
// reports whether it approved.
func evalSigProgram(gi int, groupCtx *GroupContext, lsig transactions.LogicSig) error {
	pass, cx, err := logic.EvalSignatureProgram(lsig.Logic, lsig.Args, gi, groupCtx.evalParams)
	if err != nil {
		logicErrTotal.Inc(nil)
		return fmt.Errorf("transaction %v: %w", groupCtx.signedGroupTxns[gi].ID(), err)
	}
	if !pass {
		logicRejTotal.Inc(nil)
		return fmt.Errorf("transaction %v: rejected by logic", groupCtx.signedGroupTxns[gi].ID())
	}
	if groupCtx.consensusParams.RequireLogicSigArgAccess {
		if i, bad := cx.UnaccountedArg(); bad {
			logicRejTotal.Inc(nil)
			return fmt.Errorf("transaction %v: LogicSig arg[%d] of %d was not accessed",
				groupCtx.signedGroupTxns[gi].ID(), i, len(lsig.Args))
		}
	}
	logicGoodTotal.Inc(nil)
	logicCostTotal.AddUint64(uint64(cx.Cost()), nil)
	return nil
}

// saltedKeySigLogicSigSanityCheckPrep checks an ls-scheme SaltedKeySig as far as can be done
// without evaluating its program, and returns the logic signature it carries.
func saltedKeySigLogicSigSanityCheckPrep(gi int, groupCtx *GroupContext) (transactions.LogicSig, error) {
	if groupCtx.consensusParams.LogicSigVersion == 0 {
		return transactions.LogicSig{}, errors.New("LogicSig not enabled")
	}
	txn := &groupCtx.signedGroupTxns[gi]

	if err := txn.SKsig.ValidateEnvelope(groupCtx.consensusParams, txn.Authorizer()); err != nil {
		return transactions.LogicSig{}, err
	}

	lsig, err := groupCtx.sksigLsig(gi)
	if err != nil {
		return transactions.LogicSig{}, err
	}
	if err := sigProgramSanityCheck(lsig.Logic, "SKsig LogicSig", groupCtx); err != nil {
		return transactions.LogicSig{}, err
	}
	return lsig, nil
}

// saltedKeySigLogicSigVerify authorizes a transaction with an ls-scheme SaltedKeySig. The
// address commits to the program, so once the envelope establishes that the
// authorizer is that program's address, evaluating it is the whole
// authorization: there are no signature bytes to check.
func saltedKeySigLogicSigVerify(gi int, groupCtx *GroupContext) error {
	lsig, err := saltedKeySigLogicSigSanityCheckPrep(gi, groupCtx)
	if err != nil {
		return err
	}
	return evalSigProgram(gi, groupCtx, lsig)
}

// logicSigSanityCheckBatchPrep checks that the signature is valid and that the program is basically well formed.
// It does not evaluate the logic.
// The signatures are only enqueued; they are checked when the underlying batch is verified.
func logicSigSanityCheckBatchPrep(gi int, groupCtx *GroupContext, batch crypto.BatchEnqueuer) error {
	if groupCtx.consensusParams.LogicSigVersion == 0 {
		return errors.New("LogicSig not enabled")
	}

	txn := &groupCtx.signedGroupTxns[gi]
	lsig := txn.Lsig

	if err := sigProgramSanityCheck(lsig.Logic, "LogicSig.Logic", groupCtx); err != nil {
		return err
	}

	hasMsig := false
	hasLMsig := false
	numSigs := 0
	if !lsig.Sig.Blank() {
		numSigs++
	}
	if !lsig.Msig.Blank() {
		hasMsig = true
		numSigs++
	}
	if !lsig.LMsig.Blank() {
		hasLMsig = true
		numSigs++
	}
	if !lsig.SKsig.Blank() {
		numSigs++
	}
	if numSigs == 0 {
		// if the txn.Authorizer() == hash(Logic) then this is a (potentially) valid operation on a contract-only account
		program := logic.Program(lsig.Logic)
		lhash := crypto.HashObj(&program)
		if crypto.Digest(txn.Authorizer()) == lhash {
			return nil
		}
		return errors.New("LogicNot signed and not a Logic-only account")
	}
	if numSigs > 1 {
		return errors.New("LogicSig should have only one type of delegation signature")
	}
	if !lsig.SKsig.Blank() {
		program := logic.SKsigDelegatedProgram{Addr: txn.Authorizer(), Program: lsig.Logic}
		if err := lsig.SKsig.BatchPrep(groupCtx.consensusParams, program, txn.Authorizer(), batch); err != nil {
			return fmt.Errorf("salted-key signature delegation validation failed: %w", err)
		}
		return nil
	}

	if !hasMsig && !hasLMsig {
		program := logic.Program(lsig.Logic)
		batch.EnqueueSignature(crypto.PublicKey(txn.Authorizer()), &program, lsig.Sig)
	} else {
		var msig transactions.MultisigSig
		var err error
		if hasLMsig {
			if !groupCtx.consensusParams.LogicSigLMsig {
				return errors.New("LogicSig LMsig field not supported in this consensus version")
			}
			program := logic.MultisigProgram{Addr: crypto.Digest(txn.Authorizer()), Program: lsig.Logic}
			msig = transactions.MultisigSig(lsig.LMsig)
			err = multisigBatchPrep(groupCtx.consensusParams, program, txn.Authorizer(), msig, batch)
		} else {
			if !groupCtx.consensusParams.LogicSigMsig {
				return errors.New("LogicSig Msig field not supported in this consensus version")
			}
			program := logic.Program(lsig.Logic)
			msig = lsig.Msig
			// Msig takes version 1 alone, under every protocol.
			err = transactions.MultisigBatchPrep(program, crypto.Digest(txn.Authorizer()), msig, batch)
		}
		if err != nil {
			return fmt.Errorf("logic multisig validation failed: %w", err)
		}

		sigs := msig.Signatures()
		if sigs <= 4 {
			msigLsigLessOrEqual4.Inc(nil)
		} else if sigs <= 10 {
			msigLsigLessOrEqual10.Inc(nil)
		} else {
			msigLsigMore10.Inc(nil)
		}
	}
	return nil
}

// logicSigVerify checks that the signature is valid, executing the program.
func logicSigVerify(gi int, groupCtx *GroupContext) error {
	err := LogicSigSanityCheck(gi, groupCtx)
	if err != nil {
		return err
	}

	return evalSigProgram(gi, groupCtx, groupCtx.signedGroupTxns[gi].Lsig)
}

// PaysetGroups verifies that the payset have a good signature and that the underlying
// transactions are properly constructed.
// Note that this does not check whether a payset is valid against the ledger:
// a PaysetGroups may be well-formed, but a payset might contain an overspend.
//
// This version of verify is performing the verification over the provided execution pool.
func PaysetGroups(ctx context.Context, payset [][]transactions.SignedTxn, blkHeader bookkeeping.BlockHeader, verificationPool execpool.BacklogPool, cache VerifiedTransactionCache, ledger logic.LedgerForSignature) (err error) {
	if len(payset) == 0 {
		return nil
	}

	// prepare up to 16 concurrent worksets.
	worksets := make(chan struct{}, concurrentWorksets)
	worksDoneCh := make(chan any, concurrentWorksets)
	processing := 0

	tasksCtx, cancelTasksCtx := context.WithCancel(ctx)
	defer cancelTasksCtx()
	builder := worksetBuilder{payset: payset}
	var nextWorkset [][]transactions.SignedTxn
	for processing >= 0 {
		// see if we need to get another workset
		if len(nextWorkset) == 0 && !builder.completed() {
			nextWorkset = builder.next()
		}

		select {
		case <-tasksCtx.Done():
			return tasksCtx.Err()
		case worksets <- struct{}{}:
			if len(nextWorkset) > 0 {
				err1 := verificationPool.EnqueueBacklog(ctx, func(arg any) (ret any) {
					defer func() {
						if r := recover(); r != nil {
							logging.Base().Errorf("recovered from panic verifying transaction groups: %v", r)
							ret = ledgercore.EvalPanicError{Round: blkHeader.Round, Cause: fmt.Sprintf("verifying transaction groups: %v", r)}
						}
					}()

					var grpErr error
					// check if we've canceled the request while this was in the queue.
					if tasksCtx.Err() != nil {
						return tasksCtx.Err()
					}

					txnGroups := arg.([][]transactions.SignedTxn)
					groupCtxs := make([]*GroupContext, len(txnGroups))

					batchVerifier := crypto.MakeBatchVerifierWithHint(len(payset))
					for i, signTxnsGrp := range txnGroups {
						groupCtxs[i], grpErr = txnGroupBatchPrep(signTxnsGrp, &blkHeader, ledger, batchVerifier, nil)
						// abort only if it's a non-cache error.
						if grpErr != nil {
							return grpErr
						}
					}
					verifyErr := batchVerifier.Verify()
					if verifyErr != nil {
						return verifyErr
					}
					cache.AddPayset(groupCtxs)
					return nil
				}, nextWorkset, worksDoneCh)
				if err1 != nil {
					return err1
				}
				processing++
				nextWorkset = nil
			}
		case processingResult := <-worksDoneCh:
			processing--
			<-worksets
			// if there is nothing in the queue, the nextWorkset doesn't contain any work and the builder has no more entries, then we're done.
			if processing == 0 && builder.completed() && len(nextWorkset) == 0 {
				// we're done.
				processing = -1
			}
			if processingResult != nil {
				err = processingResult.(error)
				if err != nil {
					return err
				}
			}
		}

	}
	return err
}

// worksetBuilder is a helper struct used to construct well sized worksets for the execution pool to process
type worksetBuilder struct {
	payset [][]transactions.SignedTxn
	idx    int
}

func (w *worksetBuilder) next() (txnGroups [][]transactions.SignedTxn) {
	txnCounter := 0 // how many transaction we already included in the current workset.
	// scan starting from the current position until we filled up the workset.
	for i := w.idx; i < len(w.payset); i++ {
		if txnCounter+len(w.payset[i]) > txnPerWorksetThreshold {
			if i == w.idx {
				i++
			}
			txnGroups = w.payset[w.idx:i]
			w.idx = i
			return
		}
		if i == len(w.payset)-1 {
			txnGroups = w.payset[w.idx:]
			w.idx = len(w.payset)
			return
		}
		txnCounter += len(w.payset[i])
	}
	// we can reach here only if w.idx >= len(w.payset). This is not really a usecase, but just
	// for code-completeness, we'll return an empty array here.
	return nil
}

// test to see if we have any more worksets we can extract from our payset.
func (w *worksetBuilder) completed() bool {
	return w.idx >= len(w.payset)
}
