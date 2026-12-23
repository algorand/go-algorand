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
	"strconv"
	"strings"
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
func hybridSigners(t *testing.T, dir string) (basics.Address, []hybridSignOptions) {
	t.Helper()
	policy := filepath.Join(dir, "treasury.policy")
	var members []string
	var signers []hybridSignOptions
	// These keys are in increasing raw address order.
	for i, member := range []struct {
		scheme protocol.SigScheme
		seed   byte
	}{
		{protocol.SigSchemeEd25519, 1},
		{protocol.SigSchemeMLDSA44, 3},
		{protocol.SigSchemeEd25519, 0},
	} {
		seed := crypto.Seed{member.seed}
		key, err := deriveSaltedSigningMaterialFromEntropy(member.scheme, seed)
		require.NoError(t, err)
		members = append(members, key.Public.address().String())
		slot := strconv.Itoa(i)
		opts := hybridSignOptions{policy: policy, slot: slot, outfile: filepath.Join(dir, slot+".partial")}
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
	require.NoError(t, runHybridNew("2", members, policy, io.Discard, io.Discard))
	p, err := readHybridPolicy(policy)
	require.NoError(t, err)
	return p.envelope.Address(), signers
}

func hybridBytes(t *testing.T, filename string) []byte {
	t.Helper()
	b, err := os.ReadFile(filename)
	require.NoError(t, err)
	return b
}

func TestHybridSignProgramWire(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// Match TestHybridWire and TestSDKHybridWire, which use the raw Ed25519 seed.
	key, err := (ed25519Ops{}).deriveSigning(crypto.Digest{})
	require.NoError(t, err)
	dir := t.TempDir()
	opts := hybridSignOptions{
		keyfile: filepath.Join(dir, "member.key"),
		policy:  filepath.Join(dir, "member.policy"),
		program: filepath.Join(dir, "delegate.tok"),
		slot:    "0",
		outfile: filepath.Join(dir, "delegate.lsig"),
	}
	require.NoError(t, writeSaltedPrivateKeyFile(opts.keyfile, key))
	require.NoError(t, runHybridNew("1", []string{key.Public.address().String()}, opts.policy, io.Discard, io.Discard))
	require.NoError(t, os.WriteFile(opts.program, []byte{6, 0x81, 1}, 0600))
	require.NoError(t, runHybridSign(opts))
	var lsig transactions.LogicSig
	require.NoError(t, protocol.Decode(hybridBytes(t, opts.outfile), &lsig))
	require.Equal(t, []byte{6, 0x81, 1}, lsig.Logic)
	const envelope = "84a2706bc42c82a16d9181a161c4207f60189a6b1aed03c28a4f652b899ef60aa51d28a5291baf16201ee33055573e" +
		"a17401a3736368c4026873a3736967c4759183a2706bc4203b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29" +
		"a3736368c4026564a3736967c4403774cadc65fa7873c2fdea5f63e6f41329536f32ce26fcfcf60427a429d7b584" +
		"8783de2e9bbe93f41acdd1eb17382a02c0f3980dce7d61aa1851088f0b34e205a3736c7401"
	require.Equal(t, envelope, fmt.Sprintf("%x", protocol.Encode(&lsig.SKsig)))
}

func TestHybridProofWorkflow(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for _, kind := range []string{"direct", "rekeyed", "delegated"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			addr, signers := hybridSigners(t, dir)
			tx := saltedTestTxn(addr)
			tx.Txn.Fee.Raw = 1111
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
				require.NoError(t, runHybridSign(*s))
				partials = append(partials, s.outfile)
			}
			require.Equal(t, data, hybridBytes(t, input))
			hdr := bookkeeping.BlockHeader{UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: hybridProtocol()}}
			check := func(filename string, complete bool) transactions.SaltedKeySig {
				t.Helper()
				signed := tx
				b := hybridBytes(t, filename)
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
				if program {
					return signed.Lsig.SKsig
				}
				return signed.SKsig
			}
			check(partials[0], false)
			check(partials[1], true)
			single := filepath.Join(dir, "single")
			require.NoError(t, runHybridMerge([]string{partials[0], partials[0]}, program, "", single))
			require.Equal(t, hybridBytes(t, partials[0]), hybridBytes(t, single))
			ac, ca := filepath.Join(dir, "ac"), filepath.Join(dir, "ca")
			require.NoError(t, runHybridMerge([]string{partials[0], partials[2]}, program, "", ac))
			require.NoError(t, runHybridMerge([]string{partials[2], partials[0], partials[0]}, program, "", ca))
			hs := check(ac, true)
			want := hybridBytes(t, ac)
			require.Equal(t, want, hybridBytes(t, ca))
			slots, err := transactions.DecodeHybridProof(hs.Signature, 3)
			require.NoError(t, err)
			require.False(t, slots[0].Blank())
			require.True(t, slots[1].Blank())
			require.False(t, slots[2].Blank())

			// A second signer can continue from the first partial proof.
			c := signers[2]
			c.outfile = filepath.Join(dir, "sequential")
			if program {
				c.program, c.lsig = "", partials[0]
			} else {
				c.txfile = partials[0]
			}
			// The policy in the file does not stand in for the signer's own.
			unnamed := c
			unnamed.policy = ""
			require.ErrorIs(t, runHybridSign(unnamed), os.ErrNotExist)
			require.NoFileExists(t, c.outfile)
			require.NoError(t, runHybridSign(c))
			require.Equal(t, want, hybridBytes(t, c.outfile))
			f, err := readHybridFile(c.txfile, c.lsig, hybridPolicy{}, nil)
			require.NoError(t, err)
			signs := fmt.Sprintf("Transaction 0: ID %s, sender %s, hybrid address %s\n", tx.ID(), tx.Txn.Sender, addr)
			if program {
				signs = fmt.Sprintf("Program %s: hybrid address %s\n", basics.Address(logic.HashProgram(data)), addr)
			}
			require.Equal(t, signs, f.describe(f.proofs[0]))

			all := filepath.Join(dir, "all")
			require.NoError(t, runHybridMerge(partials, program, "", all))
			txfile, lsig := all, ""
			if program {
				txfile, lsig = "", all
			}
			var report bytes.Buffer
			out := filepath.Join(dir, "pruned")
			require.NoError(t, runHybridPrune(txfile, lsig, "", []string{"2", "0"}, out, &report))
			require.Equal(t, want, hybridBytes(t, out))
			require.Contains(t, report.String(), "signed weight 2, 313 logical bytes")
			if program {
				require.Contains(t, report.String(), "Signature cost: 111 microAlgos")
			} else {
				require.Contains(t, report.String(), "Required fee: 1111 microAlgos")
				require.NotContains(t, report.String(), "Fee shortfall")
				report.Reset()
				require.NoError(t, runHybridPrune(all, "", "", []string{"1"}, filepath.Join(dir, "underpaid"), &report))
				require.Contains(t, report.String(), "Specified fee: 1111 microAlgos\nFee shortfall:")
			}
		})
	}
}

func TestHybridPlannedSlots(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for _, kind := range []string{"direct", "delegated"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			addr, signers := hybridSigners(t, dir)
			a, c := signers[0], signers[2]
			program := kind == "delegated"
			input := filepath.Join(dir, "input")
			tx := saltedTestTxn(addr)
			if program {
				require.NoError(t, os.WriteFile(input, []byte{6, 0x81, 1}, 0600))
				a.program, c.program = input, input
			} else {
				require.NoError(t, os.WriteFile(input, protocol.Encode(&tx), 0600))
				a.txfile, c.txfile = input, input
			}
			require.NoError(t, runHybridSign(a))
			require.NoError(t, runHybridSign(c))
			full, out := filepath.Join(dir, "full"), filepath.Join(dir, "out")
			require.NoError(t, runHybridMerge([]string{a.outfile, c.outfile}, program, "", full))

			// Rewrite the slots of the complete proof.
			change := func(name string, edit func(slots []transactions.SaltedKeySig)) string {
				t.Helper()
				var stxn transactions.SignedTxn
				hs := &stxn.SKsig
				if program {
					hs = &stxn.Lsig.SKsig
					require.NoError(t, protocol.Decode(hybridBytes(t, full), &stxn.Lsig))
				} else {
					require.NoError(t, protocol.Decode(hybridBytes(t, full), &stxn))
				}
				slots, err := transactions.DecodeHybridProof(hs.Signature, 3)
				require.NoError(t, err)
				edit(slots)
				hs.Signature, err = transactions.EncodeHybridProof(slots)
				require.NoError(t, err)
				data := protocol.Encode(&stxn)
				if program {
					data = protocol.Encode(&stxn.Lsig)
				}
				name = filepath.Join(dir, name)
				require.NoError(t, os.WriteFile(name, data, 0600))
				return name
			}
			// A has signed and C is planned, then neither has signed.
			partial := change("partial", func(slots []transactions.SaltedKeySig) { slots[2].Signature = nil })
			unsigned := change("unsigned", func(slots []transactions.SaltedKeySig) {
				slots[0].Signature, slots[2].Signature = nil, nil
			})

			sign := func(s hybridSignOptions, input, outfile string) error {
				s.txfile, s.program, s.lsig = input, "", ""
				if program {
					s.txfile, s.lsig = "", input
				}
				s.outfile = outfile
				return runHybridSign(s)
			}
			first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
			require.NoError(t, sign(a, unsigned, first))
			require.Equal(t, hybridBytes(t, partial), hybridBytes(t, first))
			require.NoError(t, sign(c, first, second))
			require.Equal(t, hybridBytes(t, full), hybridBytes(t, second))
			require.ErrorContains(t, sign(a, partial, out), "slot 0 already signed")

			for i, tc := range []struct {
				files []string
				want  string
			}{
				{[]string{partial, c.outfile}, full},
				{[]string{c.outfile, partial}, full},
				{[]string{unsigned, a.outfile, c.outfile}, full},
				{[]string{full, unsigned}, full},
				{[]string{a.outfile, unsigned}, partial},
				{[]string{unsigned, a.outfile}, partial},
				{[]string{unsigned, unsigned}, unsigned},
			} {
				merged := filepath.Join(dir, fmt.Sprintf("merged%d", i))
				require.NoError(t, runHybridMerge(tc.files, program, "", merged))
				require.Equal(t, hybridBytes(t, tc.want), hybridBytes(t, merged), "case %d", i)
			}

			// A planned slot must still name its member's key.
			wrong := change("wrong", func(slots []transactions.SaltedKeySig) {
				slots[2].Signature = nil
				slots[2].Salt++
			})
			require.ErrorContains(t, runHybridMerge([]string{a.outfile, wrong}, program, "", out), "slot 2: salted-key signature authorizer mismatch")
			require.ErrorContains(t, sign(signers[1], wrong, out), "slot 2: salted-key signature authorizer mismatch")

			txfile, lsig := partial, ""
			if program {
				txfile, lsig = "", partial
			}
			require.ErrorContains(t, runHybridPrune(txfile, lsig, "", []string{"0", "2"}, out, io.Discard), "slot 2")
			require.ErrorContains(t, runHybridPrune(txfile, lsig, "", []string{"0"}, out, io.Discard), "threshold")
			require.NoFileExists(t, out)
		})
	}
}

func TestHybridProofRefusals(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	addr, signers := hybridSigners(t, dir)
	a := signers[0]
	a.txfile = filepath.Join(dir, "payment")
	tx := saltedTestTxn(addr)
	tx.Txn.Fee.Raw = 3000
	require.NoError(t, os.WriteFile(a.txfile, protocol.Encode(&tx), 0600))
	require.NoError(t, runHybridSign(a))
	original := hybridBytes(t, a.outfile)
	var partial transactions.SignedTxn
	require.NoError(t, protocol.Decode(original, &partial))
	slots, err := transactions.DecodeHybridProof(partial.SKsig.Signature, 3)
	require.NoError(t, err)
	require.False(t, slots[0].Blank())
	require.True(t, slots[1].Blank())
	require.True(t, slots[2].Blank())

	out := filepath.Join(dir, "refused")
	bad := a
	bad.outfile = out
	bad.txfile = a.outfile
	require.ErrorContains(t, runHybridSign(bad), "already signed")
	bad.slot = "1"
	require.ErrorContains(t, runHybridSign(bad), "does not match")
	bad.policy = filepath.Join(dir, "other.policy")
	require.NoError(t, runHybridNew("1", []string{addr.String()}, bad.policy, io.Discard, io.Discard))
	require.ErrorContains(t, runHybridSign(bad), "policy")
	require.NoFileExists(t, out)

	require.ErrorContains(t, runHybridPrune(a.txfile, "", "", []string{"0"}, out, io.Discard), "no hybrid proof")
	require.NoFileExists(t, out)
	for _, keep := range [][]string{{"0"}, {"0", "0"}, {"1"}, {"3"}} {
		require.Error(t, runHybridPrune(a.outfile, "", "", keep, out, io.Discard))
		require.NoFileExists(t, out)
	}
	other := filepath.Join(dir, "other")
	// A valid approval in the wrong slot must also stop the next signer.
	moved := partial
	moved.SKsig.Signature, err = transactions.EncodeHybridProof([]transactions.SaltedKeySig{{}, {}, slots[0]})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(other, protocol.Encode(&moved), 0600))
	next := signers[1]
	next.txfile, next.outfile = other, out
	require.ErrorContains(t, runHybridSign(next), "slot 2")
	require.ErrorContains(t, runHybridMerge([]string{a.outfile, other}, false, "", out), "slot 2")
	require.NoFileExists(t, out)

	// A partial proof must enforce the same member schemes as a complete one.
	for _, scheme := range []protocol.SigScheme{protocol.SigSchemeHybrid, protocol.SigSchemeLogicSig} {
		child := slots[0]
		child.Scheme = scheme
		moved.SKsig.Signature, err = transactions.EncodeHybridProof([]transactions.SaltedKeySig{child, {}, {}})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(other, protocol.Encode(&moved), 0600))
		require.ErrorIs(t, runHybridSign(next), transactions.ErrSigSchemeNotSupported)
		require.NoFileExists(t, out)
	}

	onCurve := onCurveSaltedPublic(t, saltedPublicMaterial{Scheme: partial.SKsig.Scheme, PublicKey: partial.SKsig.PublicKey})
	for _, tc := range []struct {
		change func(*transactions.SignedTxn)
		want   string
	}{
		{func(s *transactions.SignedTxn) { s.Txn.Fee.Raw++ }, "differs"},
		{func(s *transactions.SignedTxn) { s.AuthAddr = basics.Address{1} }, "authorizer"},
		{func(s *transactions.SignedTxn) { s.AuthAddr = addr }, "authorizer"},
		{func(s *transactions.SignedTxn) { s.Txn.Sender = basics.Address{1} }, "authorizer"},
		{func(s *transactions.SignedTxn) { s.SKsig.Salt = onCurve.Salt }, errSaltOnCurve.Error()},
		{func(s *transactions.SignedTxn) { s.Sig[0] = 1 }, "another signature"},
		{func(s *transactions.SignedTxn) { s.SKsig.Signature = []byte{0x90} }, "proof count"},
		{func(s *transactions.SignedTxn) {
			s.SKsig.Signature = append([]byte{0xdc, 0, 3}, s.SKsig.Signature[1:]...)
		}, "noncanonical hs proof"},
	} {
		changed := partial
		tc.change(&changed)
		require.NoError(t, os.WriteFile(other, protocol.Encode(&changed), 0600))
		require.ErrorContains(t, runHybridMerge([]string{a.outfile, other}, false, "", out), tc.want)
		require.NoFileExists(t, out)
	}

	// A nonminimal outer map must not be silently rewritten when signing or merging.
	noncanonical := append([]byte{0xde, 0, original[0] & 0x0f}, original[1:]...)
	require.NoError(t, os.WriteFile(other, noncanonical, 0600))
	require.ErrorContains(t, runHybridMerge([]string{a.outfile, other}, false, "", out), "noncanonical")

	// A second valid randomized ML-DSA approval for the same slot still conflicts.
	b := signers[1]
	b.txfile = a.txfile
	require.NoError(t, runHybridSign(b))
	second := b
	second.outfile = filepath.Join(dir, "second")
	require.NoError(t, runHybridSign(second))
	require.ErrorContains(t, runHybridMerge([]string{b.outfile, second.outfile}, false, "", out), second.outfile+": conflicting approval at proof 0 slot 1")
	require.NoFileExists(t, out)
	require.ErrorIs(t, runHybridMerge([]string{a.outfile, b.outfile}, false, "", a.outfile), os.ErrExist)
	require.ErrorIs(t, runHybridPrune(b.outfile, "", "", []string{"1"}, a.outfile, io.Discard), os.ErrExist)
	require.ErrorIs(t, runHybridSign(a), os.ErrExist)
	require.Equal(t, original, hybridBytes(t, a.outfile))

	// A key file can have the expected public address but a different private key.
	key, err := readSaltedSigningMaterial(a.keyfile)
	require.NoError(t, err)
	key.PrivateKey[0] ^= 1
	require.NoError(t, writeSaltedPrivateKeyFile(a.keyfile, key))
	a.outfile = out
	require.ErrorIs(t, runHybridSign(a), crypto.ErrSigInvalid)
	require.NoFileExists(t, out)
}

func TestHybridProofGroup(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	addr, signers := hybridSigners(t, dir)
	proto := config.Consensus[hybridProtocol()]
	// The group holds a payment of the hybrid account, one of an account rekeyed to
	// it, and one that another signer has already signed.
	secrets := crypto.GenerateSignatureSecrets(crypto.Seed{9})
	rekeyed, other := basics.Address{1}, basics.Address(secrets.SignatureVerifier)
	group := txntest.Group(
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: addr, Fee: 6000},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: rekeyed, Receiver: addr},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: other, Receiver: addr},
	)
	group[2] = group[2].Txn.Sign(secrets)
	writeGroup := func(filename string, txns []transactions.SignedTxn) {
		t.Helper()
		var data []byte
		for i := range txns {
			data = txns[i].MarshalMsg(data)
		}
		require.NoError(t, os.WriteFile(filename, data, 0600))
	}
	unsigned, theirs := protocol.Encode(&group[1]), protocol.Encode(&group[2])
	a, b := signers[0], signers[1]
	b.txfile = filepath.Join(dir, "group")
	writeGroup(b.txfile, group)

	// A sender that is not named is left to another signer.
	b.outfile = filepath.Join(dir, "unnamed")
	require.NoError(t, runHybridSign(b))
	signed, err := readHybridGroup(b.outfile, proto)
	require.NoError(t, err)
	require.False(t, signed[0].SKsig.Blank())
	require.Equal(t, unsigned, protocol.Encode(&signed[1].SignedTxn))
	require.Equal(t, theirs, protocol.Encode(&signed[2].SignedTxn))

	// A prefilled AuthAddr cannot opt a signer into a rekeyed spend.
	unconfirmed := b
	unconfirmed.txfile, unconfirmed.outfile = filepath.Join(dir, "prefilled"), filepath.Join(dir, "unconfirmed")
	group[1].AuthAddr = addr
	writeGroup(unconfirmed.txfile, group)
	require.ErrorContains(t, runHybridSign(unconfirmed), "--rekeyed "+rekeyed.String())
	require.NoFileExists(t, unconfirmed.outfile)

	unconfirmed.rekeyed = []string{rekeyed.String(), basics.Address{2}.String()}
	require.ErrorContains(t, runHybridSign(unconfirmed), "is not a sender in the file")
	require.NoFileExists(t, unconfirmed.outfile)

	b.rekeyed = []string{rekeyed.String()}
	b.outfile = filepath.Join(dir, "named")
	require.NoError(t, runHybridSign(b))
	// B naming the sender does not let A sign for it.
	a.txfile = b.outfile
	require.ErrorContains(t, runHybridSign(a), "--rekeyed")
	require.NoFileExists(t, a.outfile)
	a.rekeyed = b.rekeyed
	require.NoError(t, runHybridSign(a))

	var report bytes.Buffer
	out := filepath.Join(dir, "group.pruned")
	require.NoError(t, runHybridPrune(a.outfile, "", "", []string{"1"}, out, &report))
	signed, err = readHybridGroup(out, proto)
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
	hdr := bookkeeping.BlockHeader{UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: hybridProtocol()}}
	_, err = verify.TxnGroup(stxns, &hdr, nil, logic.NoHeaderLedger{})
	require.NoError(t, err)

	// plan and prune price the hybrid account's proof on its two transactions only,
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
	plan := hybridPlanOptions{policy: b.policy, txfile: b.txfile, rekeyed: b.rekeyed}
	require.NoError(t, runHybridPlan(plan, []string{"1:m4"}, &quote))
	require.Contains(t, quote.String(), want)

	// Merge must preserve the third sender's signature.
	stxns[2].Sig[0] ^= 1
	changed := filepath.Join(dir, "changed")
	writeGroup(changed, stxns)
	require.ErrorContains(t, runHybridMerge([]string{b.outfile, changed}, false, "", unconfirmed.outfile), changed+": transaction 2: ")
	require.NoFileExists(t, unconfirmed.outfile)
}

func TestHybridGroupMultipleAccounts(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	addr, signers := hybridSigners(t, dir)
	a, b, c := signers[0], signers[1], signers[2]
	// B signs the first payment under a separate one-member policy.
	key, err := readSaltedSigningMaterial(b.keyfile)
	require.NoError(t, err)
	b.policy, b.slot = filepath.Join(dir, "other.policy"), "0"
	require.NoError(t, runHybridNew("1", []string{key.Public.address().String()}, b.policy, io.Discard, io.Discard))
	other, err := readHybridPolicy(b.policy)
	require.NoError(t, err)
	group := txntest.Group(
		&txntest.Txn{Type: protocol.PaymentTx, Sender: other.envelope.Address(), Receiver: addr, Fee: 5000},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: other.envelope.Address()},
	)
	b.txfile = filepath.Join(dir, "group")
	data := append(protocol.Encode(&group[0]), protocol.Encode(&group[1])...)
	require.NoError(t, os.WriteFile(b.txfile, data, 0600))
	require.NoError(t, runHybridSign(b))
	a.txfile, c.txfile = b.outfile, b.outfile
	require.NoError(t, runHybridSign(a))
	require.NoError(t, runHybridSign(c))

	files := []string{a.outfile, c.outfile}
	merged, pruned := filepath.Join(dir, "merged"), filepath.Join(dir, "pruned")
	require.ErrorContains(t, runHybridMerge(files, false, "", merged), "--policy")
	require.NoError(t, runHybridMerge(files, false, a.policy, merged))
	keep := []string{"0", "2"}
	require.ErrorContains(t, runHybridPrune(merged, "", "", keep, pruned, io.Discard), "--policy")
	require.NoError(t, runHybridPrune(merged, "", a.policy, keep, pruned, io.Discard))
	proto := config.Consensus[hybridProtocol()]
	before, err := readHybridGroup(b.outfile, proto)
	require.NoError(t, err)
	after, err := readHybridGroup(pruned, proto)
	require.NoError(t, err)
	require.Equal(t, before[0], after[0])
	require.NoError(t, after[1].SKsig.Verify(proto, group[1].Txn, addr))
}

func TestHybridGroupWithDelegations(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	addr, signers := hybridSigners(t, dir)
	a, b, c := signers[0], signers[1], signers[2]

	// B alone can delegate the hybrid account to a program.
	b.program = filepath.Join(dir, "compiled")
	require.NoError(t, os.WriteFile(b.program, []byte{6, 0x81, 1}, 0600))
	require.NoError(t, runHybridSign(b))
	var delegation transactions.LogicSig
	require.NoError(t, protocol.Decode(hybridBytes(t, b.outfile), &delegation))

	// The hybrid account and a sender rekeyed to it each pay directly and through the program.
	rekeyed := basics.Address{42}
	group := txntest.Group(
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: rekeyed, Amount: 1, Fee: 9000},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: rekeyed, Amount: 2},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: rekeyed, Receiver: addr, Amount: 3},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: rekeyed, Receiver: addr, Amount: 4},
	)
	group[1].Lsig, group[3].Lsig = delegation, delegation
	group[3].AuthAddr = addr
	var data []byte
	for i := range group {
		data = group[i].MarshalMsg(data)
	}
	input := filepath.Join(dir, "group")
	require.NoError(t, os.WriteFile(input, data, 0600))

	var quote, report bytes.Buffer
	names := []string{rekeyed.String()}
	plan := hybridPlanOptions{policy: a.policy, txfile: input, rekeyed: names}
	require.NoError(t, runHybridPlan(plan, []string{"0:ed", "2:ed"}, &quote))
	b.program, b.outfile = "", filepath.Join(dir, "surplus")
	files := make([]string, 0, 3)
	for _, s := range []hybridSignOptions{a, b, c} {
		s.txfile, s.rekeyed = input, names
		require.NoError(t, runHybridSign(s))
		files = append(files, s.outfile)
	}
	merged, out := filepath.Join(dir, "merged"), filepath.Join(dir, "out")
	require.NoError(t, runHybridMerge(files, false, "", merged))
	require.NoError(t, runHybridPrune(merged, "", "", []string{"0", "2"}, out, &report))
	fees := report.String()[strings.Index(report.String(), "Required fee:"):]
	require.Contains(t, quote.String(), fees)

	signed, err := readHybridGroup(out, config.Consensus[hybridProtocol()])
	require.NoError(t, err)
	var stxns []transactions.SignedTxn
	for i := range signed {
		stxns = append(stxns, signed[i].SignedTxn)
	}
	require.Equal(t, group[1], stxns[1])
	require.Equal(t, group[3], stxns[3])
	hdr := bookkeeping.BlockHeader{UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: hybridProtocol()}}
	_, err = verify.TxnGroup(stxns, &hdr, nil, logic.NoHeaderLedger{})
	require.NoError(t, err)
}

func TestHybridPruneMultipleAccounts(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	addr, signers := hybridSigners(t, dir)
	// A and B can each spend from a second account alone.
	second := filepath.Join(dir, "second.policy")
	var members []string
	for _, s := range signers[:2] {
		key, err := readSaltedSigningMaterial(s.keyfile)
		require.NoError(t, err)
		members = append(members, key.Public.address().String())
	}
	require.NoError(t, runHybridNew("1", members, second, io.Discard, io.Discard))
	p, err := readHybridPolicy(second)
	require.NoError(t, err)
	// The fee covers slots 0 and 2 of the first account and slot 0 of the second.
	group := txntest.Group(
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: p.envelope.Address(), Fee: 2123},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: p.envelope.Address(), Receiver: addr},
	)
	input := filepath.Join(dir, "group")
	require.NoError(t, os.WriteFile(input, append(protocol.Encode(&group[0]), protocol.Encode(&group[1])...), 0600))
	sign := func(s hybridSignOptions, policy, txfile, outfile string) string {
		s.policy, s.txfile, s.outfile = policy, txfile, filepath.Join(dir, outfile)
		require.NoError(t, runHybridSign(s))
		return s.outfile
	}
	first := signers[0].policy
	partial := sign(signers[0], first, input, "first0")
	all := sign(signers[2], first, sign(signers[1], first, partial, "first1"), "first2")
	all = sign(signers[1], second, sign(signers[0], second, all, "second0"), "second1")

	var report bytes.Buffer
	prune := func(policy, txfile, outfile string) string {
		keep := []string{"0", "2"}
		if policy == second {
			keep = keep[:1]
		}
		report.Reset()
		outfile = filepath.Join(dir, outfile)
		require.NoError(t, runHybridPrune(txfile, "", policy, keep, outfile, &report))
		return outfile
	}
	// Each account is pruned while the other still has a surplus approval.
	var pruned [][]byte
	for i, order := range [][]string{{first, second}, {second, first}} {
		out := prune(order[0], all, fmt.Sprintf("once%d", i))
		require.Contains(t, report.String(), "Fee shortfall:")
		out = prune(order[1], out, fmt.Sprintf("twice%d", i))
		require.Contains(t, report.String(), "Required fee: 2123 microAlgos")
		require.NotContains(t, report.String(), "Fee shortfall")
		pruned = append(pruned, hybridBytes(t, out))
	}
	require.Equal(t, pruned[0], pruned[1])
	signed, err := readHybridGroup(filepath.Join(dir, "twice0"), config.Consensus[hybridProtocol()])
	require.NoError(t, err)
	hdr := bookkeeping.BlockHeader{UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: hybridProtocol()}}
	_, err = verify.TxnGroup([]transactions.SignedTxn{signed[0].SignedTxn, signed[1].SignedTxn}, &hdr, nil, logic.NoHeaderLedger{})
	require.NoError(t, err)

	// The first account is still below its threshold.
	prune(second, sign(signers[1], second, sign(signers[0], second, partial, "early0"), "early1"), "early")
	require.Contains(t, report.String(), "Required fee: unknown, transaction 0")
}

func TestHybridDelegationSalt(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	_, signers := hybridSigners(t, dir)
	a, c := signers[0], signers[2]
	a.program = filepath.Join(dir, "compiled")
	require.NoError(t, os.WriteFile(a.program, []byte{6, 0x81, 1}, 0600))
	require.NoError(t, runHybridSign(a))

	// The same members with a different off-curve salt form a different account.
	p, err := readHybridPolicy(a.policy)
	require.NoError(t, err)
	other := p.envelope
	other.Salt++
	for !other.Address().IsOffEd25519Curve() {
		other.Salt++
	}
	require.NotEqual(t, p.envelope.Address(), other.Address())
	c.policy = filepath.Join(dir, "other.policy")
	require.NoError(t, os.WriteFile(c.policy, protocol.Encode(&other), 0600))
	c.lsig = a.outfile
	require.ErrorContains(t, runHybridSign(c), "salt differs")
	require.NoFileExists(t, c.outfile)
	c.lsig, c.program = "", a.program
	require.NoError(t, runHybridSign(c))
	out := filepath.Join(dir, "out")
	require.ErrorContains(t, runHybridMerge([]string{a.outfile, c.outfile}, true, "", out), "LogicSig: message, authorizer, policy")
	require.NoFileExists(t, out)

	a.policy, a.program = c.policy, ""
	a.lsig, a.outfile = c.outfile, out
	require.NoError(t, runHybridSign(a))
	var signed transactions.LogicSig
	require.NoError(t, protocol.Decode(hybridBytes(t, out), &signed))
	require.Equal(t, other.Salt, signed.SKsig.Salt)
	message := logic.SKsigDelegatedProgram{Addr: other.Address(), Program: signed.Logic}
	require.NoError(t, signed.SKsig.Verify(config.Consensus[hybridProtocol()], message, other.Address()))
}

func TestHybridDelegationConflicts(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	_, signers := hybridSigners(t, dir)
	a, b := signers[0], signers[1]
	a.program = filepath.Join(dir, "compiled")
	require.NoError(t, os.WriteFile(a.program, []byte{6, 0x81, 1}, 0600))
	require.NoError(t, runHybridSign(a))
	b.lsig = a.outfile
	require.NoError(t, runHybridSign(b))
	var lsig transactions.LogicSig
	require.NoError(t, protocol.Decode(hybridBytes(t, b.outfile), &lsig))
	changed, out := filepath.Join(dir, "changed"), filepath.Join(dir, "out")
	for _, mutate := range []func(*transactions.LogicSig){
		func(l *transactions.LogicSig) { l.Logic = []byte{6, 0x81, 0} },
		func(l *transactions.LogicSig) { l.Args = [][]byte{{1}} },
		func(l *transactions.LogicSig) { l.Sig[0] = 1 },
	} {
		other := lsig
		mutate(&other)
		require.NoError(t, os.WriteFile(changed, protocol.Encode(&other), 0600))
		require.Error(t, runHybridMerge([]string{b.outfile, changed}, true, "", out))
		require.NoFileExists(t, out)
	}
	slots, err := transactions.DecodeHybridProof(lsig.SKsig.Signature, 3)
	require.NoError(t, err)
	slots[0].Signature[0] ^= 1
	lsig.SKsig.Signature, err = transactions.EncodeHybridProof(slots)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(changed, protocol.Encode(&lsig), 0600))
	require.ErrorIs(t, runHybridMerge([]string{changed, changed}, true, "", out), crypto.ErrSigInvalid)
	require.ErrorContains(t, runHybridMerge([]string{b.outfile, changed}, true, "", out), changed+": proof 0 slot 0")
	require.ErrorIs(t, runHybridPrune("", changed, "", []string{"0", "1"}, out, io.Discard), crypto.ErrSigInvalid)
	require.NoFileExists(t, out)
	// B alone is valid even when a discarded approval is corrupt.
	require.NoError(t, runHybridPrune("", changed, "", []string{"1"}, out, io.Discard))
}

func TestHybridPruneOversizedProof(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	var keys []saltedSigningMaterial
	var members []string
	for _, seed := range []byte{3, 2, 1, 0} {
		key, err := deriveSaltedSigningMaterialFromEntropy(protocol.SigSchemeMLDSA87, crypto.Seed{seed})
		require.NoError(t, err)
		members = append(members, key.Public.address().String())
		keys = append(keys, key)
	}
	policy := filepath.Join(dir, "policy")
	require.NoError(t, runHybridNew("1", members, policy, io.Discard, io.Discard))
	p, err := readHybridPolicy(policy)
	require.NoError(t, err)
	tx := saltedTestTxn(p.envelope.Address())
	tx.Txn.Fee.Raw = 5000
	opts := hybridSignOptions{policy: policy, txfile: filepath.Join(dir, "input"), keyfile: filepath.Join(dir, "key")}
	require.NoError(t, os.WriteFile(opts.txfile, protocol.Encode(&tx), 0600))
	var files []string
	for i, key := range keys {
		require.NoError(t, writeSaltedPrivateKeyFile(opts.keyfile, key))
		opts.slot = strconv.Itoa(i)
		opts.outfile = filepath.Join(dir, opts.slot)
		require.NoError(t, runHybridSign(opts))
		files = append(files, opts.outfile)
	}
	// Four approvals fit the wire format but exceed the logical byte limit.
	all, out := filepath.Join(dir, "all"), filepath.Join(dir, "pruned")
	require.NoError(t, runHybridMerge(files, false, "", all))
	require.ErrorContains(t, runHybridPrune(all, "", "", []string{"0", "1", "2", "3"}, out, io.Discard), "logical bytes")
	require.NoFileExists(t, out)
	require.NoError(t, runHybridPrune(all, "", "", []string{"3"}, out, io.Discard))
	require.Equal(t, hybridBytes(t, files[3]), hybridBytes(t, out))
}
