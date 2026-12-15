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
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
	"github.com/algorand/go-algorand/util/execpool"
)

func TestSKMultisigTransactions(t *testing.T) {
	partitiontest.PartitionTest(t)

	const version = protocol.ConsensusFuture
	proto := config.Consensus[version]
	hdr := createDummyBlockHeader(version)
	ledger := &DummyLedgerForSignature{}

	edSigner, edAddr, ed := makeSaltedKeySigFieldsForScheme(t, 1, protocol.SigSchemeEd25519)
	f1Signer, f1Addr, f1 := makeSaltedKeySigFieldsForScheme(t, 2, protocol.SigSchemeFalcon1024)
	_, ed2Addr, ed2 := makeSaltedKeySigFieldsForScheme(t, 3, protocol.SigSchemeEd25519)
	policy := transactions.SKMultisigPolicy{Version: 1, Threshold: 1, Members: make([]transactions.SKMultisigMember, 255)}
	policy.Members[0].Address = edAddr
	policy.Members[1].Address = ed2Addr
	policy.Members[254].Address = f1Addr
	pk, err := policy.Encode()
	require.NoError(t, err)
	ms := transactions.SaltedKeySig{Scheme: protocol.SigSchemeMultisig, Salt: 7, PublicKey: pk}
	root := ms.Address()
	txn := createPayTransaction(proto.MinTxnFee, 40, 60, 1, root, basics.Address{1})

	proof := func(t *testing.T, first, second, last transactions.SaltedKeySig) transactions.SaltedKeySig {
		t.Helper()
		slots := make([]transactions.SaltedKeySig, len(policy.Members))
		slots[0], slots[1], slots[254] = first, second, last
		p := ms
		sig, err := transactions.EncodeSKMultisigProof(slots)
		require.NoError(t, err)
		p.Signature = sig
		return p
	}
	ed.Signature, err = edSigner.Sign(txn)
	require.NoError(t, err)
	f1.Signature, err = f1Signer.Sign(txn)
	require.NoError(t, err)
	var blank transactions.SaltedKeySig

	t.Run("direct", func(t *testing.T) {
		cache := MakeVerifiedTransactionCache(10)
		group := []transactions.SignedTxn{{Txn: txn, SKsig: proof(t, ed, blank, blank)}}
		_, err := TxnGroup(group, &hdr, cache, ledger)
		require.NoError(t, err)
		require.Empty(t, cache.GetUnverifiedTransactionGroups([][]transactions.SignedTxn{group}, spec, version))
		old := createDummyBlockHeader(protocol.ConsensusV43)
		_, err = TxnGroup(group, &old, cache, ledger)
		require.ErrorIs(t, err, transactions.ErrSigSchemeNotEnabled)

		// Changing just the selection preserves the transaction ID.
		other := []transactions.SignedTxn{{Txn: txn, SKsig: proof(t, blank, blank, f1)}}
		require.Len(t, cache.GetUnverifiedTransactionGroups([][]transactions.SignedTxn{other}, spec, version), 1)
		for _, tc := range []struct {
			group    []transactions.SignedTxn
			enqueued int
		}{{group, 1}, {other, 0}} {
			estimate, err := UnverifiedTxnSigJob{TxnGroup: tc.group}.GetNumberOfBatchableItems()
			require.NoError(t, err)
			require.EqualValues(t, 255, estimate)
			batch := crypto.MakeBatchVerifier()
			_, err = txnGroupBatchPrep(tc.group, &hdr, ledger, batch, nil)
			require.NoError(t, err)
			require.Equal(t, tc.enqueued, batch.GetNumberOfEnqueuedSignatures())
			require.NoError(t, batch.Verify())
		}
	})

	t.Run("noncanonical proof in a canonical transaction", func(t *testing.T) {
		p := proof(t, ed, blank, blank)
		// Encode the 255 slots with an array32 header instead of array16.
		p.Signature = append([]byte{0xdd, 0, 0, 0, 255}, p.Signature[3:]...)
		stx := transactions.SignedTxn{Txn: txn, SKsig: p}
		var decoded transactions.SignedTxn
		require.NoError(t, protocol.Decode(protocol.Encode(&stx), &decoded))
		require.ErrorContains(t, verifyTxnGroup([]transactions.SignedTxn{decoded}, &hdr), "noncanonical ms proof")
	})

	t.Run("delegation", func(t *testing.T) {
		ops, err := logic.AssembleStringWithVersion("int 1", 1)
		require.NoError(t, err)
		msg := logic.SKsigDelegatedProgram{Addr: root, Program: ops.Program}
		a, b := ed, f1
		a.Signature, err = edSigner.Sign(msg)
		require.NoError(t, err)
		b.Signature, err = f1Signer.Sign(msg)
		require.NoError(t, err)
		stx := transactions.SignedTxn{Txn: txn, Lsig: transactions.LogicSig{Logic: ops.Program, SKsig: proof(t, a, blank, b)}}
		group := []transactions.SignedTxn{stx}
		estimate, err := UnverifiedTxnSigJob{TxnGroup: group}.GetNumberOfBatchableItems()
		require.NoError(t, err)
		require.Zero(t, estimate)
		cache := MakeVerifiedTransactionCache(10)
		_, err = TxnGroup(group, &hdr, cache, ledger)
		require.NoError(t, err)
		require.Empty(t, cache.GetUnverifiedTransactionGroups([][]transactions.SignedTxn{group}, spec, version))
		old := createDummyBlockHeader(protocol.ConsensusV43)
		_, err = TxnGroup(group, &old, cache, ledger)
		require.ErrorIs(t, err, transactions.ErrSigSchemeNotEnabled)

		msg.Addr = edAddr
		a.Signature, err = edSigner.Sign(msg)
		require.NoError(t, err)
		stx.Lsig.SKsig = proof(t, a, blank, b)
		bad := []transactions.SignedTxn{stx}
		require.Len(t, cache.GetUnverifiedTransactionGroups([][]transactions.SignedTxn{bad}, spec, version), 1)
		// The delegation must fail before the group batch runs.
		outer := crypto.MakeBatchVerifier()
		_, err = txnGroupBatchPrep(bad, &hdr, ledger, outer, nil)
		require.ErrorIs(t, err, crypto.ErrBatchHasFailedSigs)
		require.Zero(t, outer.GetNumberOfEnqueuedSignatures())

		// A rejecting program runs only after its delegation verifies.
		reject, err := logic.AssembleStringWithVersion("int 0", 1)
		require.NoError(t, err)
		stx.Lsig.Logic = reject.Program
		stx.Lsig.SKsig = proof(t, a, blank, blank)
		_, err = TxnGroup([]transactions.SignedTxn{stx}, &hdr, nil, ledger)
		require.ErrorIs(t, err, crypto.ErrBatchHasFailedSigs)
		a.Signature, err = edSigner.Sign(logic.SKsigDelegatedProgram{Addr: root, Program: reject.Program})
		require.NoError(t, err)
		stx.Lsig.SKsig = proof(t, a, blank, blank)
		_, err = TxnGroup([]transactions.SignedTxn{stx}, &hdr, nil, ledger)
		require.ErrorContains(t, err, "rejected by logic")
	})

	t.Run("batch rollback and attribution", func(t *testing.T) {
		badEd, badF1 := ed, f1
		badEd.Signature = bytes.Clone(ed.Signature)
		badEd.Signature[0] ^= 1
		badF1.Signature = bytes.Clone(f1.Signature)
		badF1.Signature[0] ^= 1

		// The second key carries the first key's signature.
		badSecond := ed2
		badSecond.Signature = ed.Signature
		proofs := []transactions.SaltedKeySig{
			proof(t, ed, blank, f1),
			proof(t, badEd, blank, badF1), // The inline failure must discard the staged bad Ed25519 signature.
			proof(t, ed, blank, blank),
			proof(t, badEd, blank, f1),
			proof(t, blank, blank, f1),
			proof(t, ed, badSecond, blank),
			proof(t, ed, blank, blank),
		}
		jobs := make([]execpool.InputJob, len(proofs))
		for i, p := range proofs {
			jobs[i] = &UnverifiedTxnSigJob{TxnGroup: []transactions.SignedTxn{{Txn: txn, SKsig: p}}, BacklogMessage: i}
		}
		results := make(chan *VerificationResult, len(jobs))
		processor := txnSigBatchProcessor{
			TxnGroupBatchSigVerifier: TxnGroupBatchSigVerifier{
				cache: MakeVerifiedTransactionCache(10), nbw: MakeNewBlockWatcher(hdr), ledger: ledger,
			},
			resultChan: results,
		}
		processor.ProcessBatch(jobs)
		require.Len(t, results, len(jobs))
		errs := make(map[int]error)
		for range jobs {
			result := <-results
			errs[result.BacklogMessage.(int)] = result.Err
		}
		require.Len(t, errs, len(jobs))
		require.NoError(t, errs[0])
		require.ErrorIs(t, errs[1], crypto.ErrSigInvalid)
		require.NoError(t, errs[2])
		require.ErrorIs(t, errs[3], crypto.ErrBatchHasFailedSigs)
		require.NoError(t, errs[4])
		require.ErrorIs(t, errs[5], crypto.ErrBatchHasFailedSigs)
		require.NoError(t, errs[6])
	})
}

func TestSKMultisigLegacyBounds(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for version, proto := range config.Consensus {
		if version != protocol.ConsensusFuture {
			require.Zero(t, proto.MaxSKMultisigBytes, version)
			require.False(t, transactions.SigSchemeEnabled(proto, protocol.SigSchemeMultisig), version)
		}
	}

	// v41 ignores the nested envelope without a program. The old decoder
	// still enforced the same signature limit on both carriers.
	hdr := createDummyBlockHeader(protocol.ConsensusV41)
	_, group, _, _ := generateTestObjects(1, 1, 0, 0)
	signed := group[0]
	ms := transactions.SaltedKeySig{Scheme: protocol.SigSchemeMultisig, Signature: make([]byte, 17_280)}
	signed.Lsig.SKsig = ms
	require.NoError(t, verifyTxnGroup([]transactions.SignedTxn{signed}, &hdr))

	// One more byte is refused under every protocol without ms.
	ms.Signature = append(ms.Signature, 0)
	signed.Lsig.SKsig = ms
	for _, stxn := range []transactions.SignedTxn{signed, {Txn: signed.Txn, SKsig: ms}} {
		var decoded transactions.SignedTxn
		require.NoError(t, protocol.Decode(protocol.Encode(&stxn), &decoded))
		for version := range config.Consensus {
			if version == protocol.ConsensusFuture {
				continue
			}
			hdr = createDummyBlockHeader(version)
			err := verifyTxnGroup([]transactions.SignedTxn{decoded}, &hdr)
			require.ErrorContains(t, err, "exceeds 17280 bytes", version)
			requireTxGroupErrorReason(t, err, TxGroupErrorReasonNotWellFormed)
		}
	}
}
