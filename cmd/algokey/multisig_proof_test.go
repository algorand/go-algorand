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

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/transactions/verify"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

// A and C together or B alone reach the threshold.
func multisigSigners(t *testing.T, dir string) (basics.Address, []multisigSignOptions) {
	t.Helper()
	policy := filepath.Join(dir, "treasury.policy")
	var members []string
	var signers []multisigSignOptions
	for i, scheme := range []protocol.SigScheme{protocol.SigSchemeEd25519, protocol.SigSchemeMLDSA44, protocol.SigSchemeEd25519} {
		seed := crypto.Seed{byte(i)}
		key, err := deriveSaltedSigningMaterialFromEntropy(scheme, seed)
		require.NoError(t, err)
		members = append(members, key.Public.address().String())
		slot := strconv.Itoa(i)
		opts := multisigSignOptions{policy: policy, slot: slot, outfile: filepath.Join(dir, slot+".partial")}
		if i == 2 {
			opts.mnemonic, err = mnemonicFromSeed(seed)
			require.NoError(t, err)
			opts.scheme = "ed"
		} else {
			opts.keyfile = filepath.Join(dir, slot+".key")
			require.NoError(t, writeSaltedPrivateKeyFile(opts.keyfile, key))
		}
		signers = append(signers, opts)
	}
	members[1] += ":2"
	require.NoError(t, runMultisigSaltedNew("2", members, policy, io.Discard, io.Discard))
	p, err := readMultisigPolicy(policy)
	require.NoError(t, err)
	return p.envelope.Address(), signers
}

func multisigBytes(t *testing.T, filename string) []byte {
	t.Helper()
	b, err := os.ReadFile(filename)
	require.NoError(t, err)
	return b
}

func TestMultisigProofWorkflow(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for _, kind := range []string{"direct", "rekeyed", "delegated"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			addr, signers := multisigSigners(t, dir)
			tx := saltedTestTxn(addr)
			tx.Txn.Fee.Raw = 1100
			program := kind == "delegated"
			if kind == "rekeyed" {
				tx.Txn.Sender = basics.Address{42}
			}
			input := filepath.Join(dir, "input")
			data := protocol.Encode(&tx)
			if program {
				data = []byte{6, 0x81, 1}
			}
			require.NoError(t, os.WriteFile(input, data, 0600))
			var partials []string
			for i := range signers {
				s := &signers[i]
				if program {
					s.program = input
				} else {
					s.txfile = input
					if kind == "rekeyed" {
						s.rekeyed = []string{tx.Txn.Sender.String()}
					}
				}
				require.NoError(t, runMultisigSign(*s))
				partials = append(partials, s.outfile)
			}
			require.Equal(t, data, multisigBytes(t, input))
			hdr := bookkeeping.BlockHeader{UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: multisigProtocol()}}
			check := func(filename string, complete bool) {
				t.Helper()
				signed := tx
				b := multisigBytes(t, filename)
				if program {
					require.NoError(t, protocol.Decode(b, &signed.Lsig))
				} else {
					require.NoError(t, protocol.Decode(b, &signed))
				}
				require.Equal(t, tx.ID(), signed.ID())
				require.Equal(t, addr, signed.Authorizer())
				_, err := verify.TxnGroup([]transactions.SignedTxn{signed}, &hdr, nil, logic.NoHeaderLedger{})
				if complete {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, "threshold")
				}
			}
			check(partials[0], false)
			check(partials[1], true)
			single := filepath.Join(dir, "single")
			require.NoError(t, runMultisigMerge([]string{partials[0], partials[0]}, program, single))
			require.Equal(t, multisigBytes(t, partials[0]), multisigBytes(t, single))
			ac, ca := filepath.Join(dir, "ac"), filepath.Join(dir, "ca")
			require.NoError(t, runMultisigMerge([]string{partials[0], partials[2]}, program, ac))
			require.NoError(t, runMultisigMerge([]string{partials[2], partials[0], partials[0]}, program, ca))
			check(ac, true)
			want := multisigBytes(t, ac)
			require.Equal(t, want, multisigBytes(t, ca))

			// A second signer can use the embedded policy.
			c := signers[2]
			c.policy, c.outfile = "", filepath.Join(dir, "sequential")
			if program {
				c.program, c.lsig = "", partials[0]
			} else {
				c.txfile = partials[0]
			}
			require.NoError(t, runMultisigSign(c))
			require.Equal(t, want, multisigBytes(t, c.outfile))

			all := filepath.Join(dir, "all")
			require.NoError(t, runMultisigMerge(partials, program, all))
			txfile, lsig := all, ""
			if program {
				txfile, lsig = "", all
			}
			var report bytes.Buffer
			out := filepath.Join(dir, "pruned")
			require.NoError(t, runMultisigPrune(txfile, lsig, []string{"2", "0"}, out, &report))
			require.Equal(t, want, multisigBytes(t, out))
			require.Contains(t, report.String(), "signed weight 2, 321 logical bytes")
			if program {
				require.Contains(t, report.String(), "Signature cost: 100 microAlgos")
			} else {
				require.Contains(t, report.String(), "Required fee: 1100 microAlgos")
				underpaid := filepath.Join(dir, "underpaid")
				require.ErrorContains(t, runMultisigPrune(all, "", []string{"1"}, underpaid, io.Discard), "requires")
				require.NoFileExists(t, underpaid)
			}
		})
	}
}

func TestMultisigProofRefusals(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	addr, signers := multisigSigners(t, dir)
	a := signers[0]
	a.txfile = filepath.Join(dir, "payment")
	tx := saltedTestTxn(addr)
	tx.Txn.Fee.Raw = 3000
	require.NoError(t, os.WriteFile(a.txfile, protocol.Encode(&tx), 0600))
	require.NoError(t, runMultisigSign(a))
	original := multisigBytes(t, a.outfile)
	var partial transactions.SignedTxn
	require.NoError(t, protocol.Decode(original, &partial))
	slots, err := transactions.DecodeSKMultisigProof(partial.SKsig.Signature, 3)
	require.NoError(t, err)
	require.False(t, slots[0].Blank())
	require.True(t, slots[1].Blank())
	require.True(t, slots[2].Blank())

	out := filepath.Join(dir, "refused")
	bad := a
	bad.outfile = out
	bad.policy = ""
	require.ErrorContains(t, runMultisigSign(bad), "--policy")
	bad.txfile = a.outfile
	require.ErrorContains(t, runMultisigSign(bad), "already signed")
	bad.slot = "1"
	require.ErrorContains(t, runMultisigSign(bad), "does not match")
	bad.policy = filepath.Join(dir, "other.policy")
	require.NoError(t, runMultisigSaltedNew("1", []string{addr.String()}, bad.policy, io.Discard, io.Discard))
	require.ErrorContains(t, runMultisigSign(bad), "policy")

	for _, keep := range [][]string{{"0"}, {"0", "0"}, {"1"}, {"3"}} {
		require.Error(t, runMultisigPrune(a.outfile, "", keep, out, io.Discard))
		require.NoFileExists(t, out)
	}
	other := filepath.Join(dir, "other")
	for _, tc := range []struct {
		change func(*transactions.SignedTxn)
		want   string
	}{
		{func(s *transactions.SignedTxn) { s.Txn.Fee.Raw++ }, "differs"},
		{func(s *transactions.SignedTxn) { s.AuthAddr = basics.Address{1} }, "authorizer"},
		{func(s *transactions.SignedTxn) { s.AuthAddr = addr }, "authorizer"},
		{func(s *transactions.SignedTxn) { s.Txn.Sender = basics.Address{1} }, "authorizer"},
		{func(s *transactions.SignedTxn) { s.SKsig.Salt++ }, "salt"},
		{func(s *transactions.SignedTxn) { s.Sig[0] = 1 }, "another signature"},
		{func(s *transactions.SignedTxn) { s.SKsig.Signature = []byte{0x90} }, "proof count"},
	} {
		changed := partial
		tc.change(&changed)
		require.NoError(t, os.WriteFile(other, protocol.Encode(&changed), 0600))
		require.ErrorContains(t, runMultisigMerge([]string{a.outfile, other}, false, out), tc.want)
		require.NoFileExists(t, out)
	}

	// A nonminimal outer map must not be silently rewritten when signing or merging.
	noncanonical := append([]byte{0xde, 0, original[0] & 0x0f}, original[1:]...)
	require.NoError(t, os.WriteFile(other, noncanonical, 0600))
	require.ErrorContains(t, runMultisigMerge([]string{a.outfile, other}, false, out), "noncanonical")

	// A second valid randomized ML-DSA approval for the same slot still conflicts.
	b := signers[1]
	b.txfile = a.txfile
	require.NoError(t, runMultisigSign(b))
	second := b
	second.outfile = filepath.Join(dir, "second")
	require.NoError(t, runMultisigSign(second))
	require.ErrorContains(t, runMultisigMerge([]string{b.outfile, second.outfile}, false, out), second.outfile+": conflicting approval at proof 0 slot 1")
	require.NoFileExists(t, out)
	require.ErrorIs(t, runMultisigMerge([]string{a.outfile, b.outfile}, false, a.outfile), os.ErrExist)
	require.ErrorIs(t, runMultisigPrune(b.outfile, "", []string{"1"}, a.outfile, io.Discard), os.ErrExist)
	require.ErrorIs(t, runMultisigSign(a), os.ErrExist)
	require.Equal(t, original, multisigBytes(t, a.outfile))
}

func TestMultisigProofGroup(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	addr, signers := multisigSigners(t, dir)
	proto := config.Consensus[multisigProtocol()]
	// The group holds a payment of the multisig, one of an account rekeyed to
	// it, and one that another signer has already signed.
	secrets := crypto.GenerateSignatureSecrets(crypto.Seed{9})
	rekeyed, other := basics.Address{1}, basics.Address(secrets.SignatureVerifier)
	group := txntest.Group(
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: addr, Fee: 6000},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: rekeyed, Receiver: addr},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: other, Receiver: addr},
	)
	group[2] = group[2].Txn.Sign(secrets)
	unsigned, theirs := protocol.Encode(&group[1]), protocol.Encode(&group[2])
	a, b := signers[0], signers[1]
	b.txfile = filepath.Join(dir, "group")
	require.NoError(t, os.WriteFile(b.txfile, slices.Concat(protocol.Encode(&group[0]), unsigned, theirs), 0600))

	// A sender that is not named is left to another signer.
	b.outfile = filepath.Join(dir, "unnamed")
	require.NoError(t, runMultisigSign(b))
	signed, err := readMultisigGroup(b.outfile, proto)
	require.NoError(t, err)
	require.False(t, signed[0].SKsig.Blank())
	require.Equal(t, unsigned, protocol.Encode(&signed[1].SignedTxn))
	require.Equal(t, theirs, protocol.Encode(&signed[2].SignedTxn))

	b.rekeyed = []string{rekeyed.String()}
	b.outfile = filepath.Join(dir, "named")
	require.NoError(t, runMultisigSign(b))
	// B naming the sender does not let A sign for it.
	a.txfile, a.policy = b.outfile, ""
	require.ErrorContains(t, runMultisigSign(a), "name it with --rekeyed")
	require.NoFileExists(t, a.outfile)
	a.rekeyed = b.rekeyed
	require.NoError(t, runMultisigSign(a))

	var report bytes.Buffer
	out := filepath.Join(dir, "group.pruned")
	require.NoError(t, runMultisigPrune(a.outfile, "", []string{"1"}, out, &report))
	signed, err = readMultisigGroup(out, proto)
	require.NoError(t, err)
	require.Len(t, signed, 3)
	require.Zero(t, signed[0].AuthAddr)
	require.Equal(t, addr, signed[1].AuthAddr)
	require.Equal(t, theirs, protocol.Encode(&signed[2].SignedTxn))
	var stxns []transactions.SignedTxn
	for i := range signed {
		require.Equal(t, group[i].ID(), signed[i].ID())
		stxns = append(stxns, signed[i].SignedTxn)
	}
	hdr := bookkeeping.BlockHeader{UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: multisigProtocol()}}
	_, err = verify.TxnGroup(stxns, &hdr, nil, logic.NoHeaderLedger{})
	require.NoError(t, err)

	// plan and prune price the multisig's proof on its two transactions only,
	// which is what a node requires of the signed group.
	usage, _, err := transactions.SummarizeFees(signed, proto)
	require.NoError(t, err)
	fee, _, overflow := proto.MinFee().FeeForUsage(usage, 1e6, 0)
	require.False(t, overflow)
	want := fmt.Sprintf("Required fee: %d microAlgos", fee.Raw)
	require.Contains(t, report.String(), "Proof 0: signed weight 2")
	require.Contains(t, report.String(), "Proof 1: signed weight 2")
	require.Contains(t, report.String(), want)
	var quote bytes.Buffer
	plan := multisigPlanOptions{policy: b.policy, txfile: b.txfile, rekeyed: b.rekeyed}
	require.NoError(t, runMultisigSaltedPlan(plan, []string{"1:m4"}, &quote))
	require.Contains(t, quote.String(), want)
}

func TestMultisigDelegationConflicts(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	_, signers := multisigSigners(t, dir)
	a, b := signers[0], signers[1]
	a.program = filepath.Join(dir, "compiled")
	require.NoError(t, os.WriteFile(a.program, []byte{6, 0x81, 1}, 0600))
	require.NoError(t, runMultisigSign(a))
	b.lsig = a.outfile
	require.NoError(t, runMultisigSign(b))
	var lsig transactions.LogicSig
	require.NoError(t, protocol.Decode(multisigBytes(t, b.outfile), &lsig))
	changed, out := filepath.Join(dir, "changed"), filepath.Join(dir, "out")
	for _, mutate := range []func(*transactions.LogicSig){
		func(l *transactions.LogicSig) { l.Logic = []byte{6, 0x81, 0} },
		func(l *transactions.LogicSig) { l.Args = [][]byte{{1}} },
		func(l *transactions.LogicSig) { l.Sig[0] = 1 },
	} {
		other := lsig
		mutate(&other)
		require.NoError(t, os.WriteFile(changed, protocol.Encode(&other), 0600))
		require.Error(t, runMultisigMerge([]string{b.outfile, changed}, true, out))
		require.NoFileExists(t, out)
	}
	slots, err := transactions.DecodeSKMultisigProof(lsig.SKsig.Signature, 3)
	require.NoError(t, err)
	slots[0].Signature[0] ^= 1
	lsig.SKsig.Signature, err = transactions.EncodeSKMultisigProof(slots)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(changed, protocol.Encode(&lsig), 0600))
	require.ErrorIs(t, runMultisigMerge([]string{changed, changed}, true, out), crypto.ErrSigInvalid)
	require.ErrorContains(t, runMultisigMerge([]string{b.outfile, changed}, true, out), changed+": proof 0 slot 0")
	require.ErrorIs(t, runMultisigPrune("", changed, []string{"0", "1"}, out, io.Discard), crypto.ErrSigInvalid)
	require.NoFileExists(t, out)
	// B alone is valid even when a discarded approval is corrupt.
	require.NoError(t, runMultisigPrune("", changed, []string{"1"}, out, io.Discard))
}

func TestMultisigPruneOversizedProof(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	key, err := deriveSaltedSigningMaterialFromEntropy(protocol.SigSchemeMLDSA87, crypto.Seed{1})
	require.NoError(t, err)
	a := key.Public.address().String()
	policy := filepath.Join(dir, "policy")
	require.NoError(t, runMultisigSaltedNew("1", []string{a, a, a, a}, policy, io.Discard, io.Discard))
	p, err := readMultisigPolicy(policy)
	require.NoError(t, err)
	tx := saltedTestTxn(p.envelope.Address())
	tx.Txn.Fee.Raw = 5000
	opts := multisigSignOptions{policy: policy, txfile: filepath.Join(dir, "input"), keyfile: filepath.Join(dir, "key")}
	require.NoError(t, writeSaltedPrivateKeyFile(opts.keyfile, key))
	require.NoError(t, os.WriteFile(opts.txfile, protocol.Encode(&tx), 0600))
	var files []string
	for i := range 4 {
		opts.slot = strconv.Itoa(i)
		opts.outfile = filepath.Join(dir, opts.slot)
		require.NoError(t, runMultisigSign(opts))
		files = append(files, opts.outfile)
	}
	// Four approvals fit the wire format but exceed the logical byte limit.
	all, out := filepath.Join(dir, "all"), filepath.Join(dir, "pruned")
	require.NoError(t, runMultisigMerge(files, false, all))
	require.ErrorContains(t, runMultisigPrune(all, "", []string{"0", "1", "2", "3"}, out, io.Discard), "logical bytes")
	require.NoFileExists(t, out)
	require.NoError(t, runMultisigPrune(all, "", []string{"3"}, out, io.Discard))
	require.Equal(t, multisigBytes(t, files[3]), multisigBytes(t, out))
}
