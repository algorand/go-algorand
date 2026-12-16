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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func TestHybridNewInfo(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	const a = "K7CZGXXPN6X2OXEU72FOATH333H3MR4QFSIX462VVVO7FIVTH43XHMH2G4"
	const b = "ZEJ4BLG3XWAUUZQGCEDJLYIC6D2NCWHRSX5DJMDPE54PXXR7G3PCQTARXU"
	const c = "GIWKJ6D3AE25JRHRE7HCYFDUXUFSYCSESHW2BPCOBO5DKDSP7CD5PVXHQM"
	filename := filepath.Join(t.TempDir(), "treasury.policy")
	var out, warnings bytes.Buffer
	require.NoError(t, runHybridNew("2", []string{a, b + ":2", c}, filename, &out, &warnings))
	require.Empty(t, warnings.String())
	p, err := readHybridPolicy(filename)
	require.NoError(t, err)
	require.Equal(t, basics.AddressSalt(1), p.envelope.Salt)
	require.Equal(t, "3UHEVS4LQBV6E2ZG5PW3MWY2N27VRNEQD6EOTYPVA7UQ65C3OKJXCD7LEU", p.envelope.Address().String())
	require.Empty(t, p.envelope.Signature)
	require.Equal(t, uint64(1), p.policy.Members[1].ExtraWeight)
	var info bytes.Buffer
	require.NoError(t, p.print(&info, &warnings))
	require.Equal(t, out.String(), info.String())
	require.Contains(t, info.String(), "Threshold: 2\nTotal weight: 4\nMembers: 3")
	require.Contains(t, info.String(), "0\t1\t"+a+"\n1\t2\t"+b+"\n2\t1\t"+c)

	err = runHybridNew("1", []string{a}, filename, io.Discard, io.Discard)
	require.ErrorIs(t, err, os.ErrExist)
	data, err := os.ReadFile(filename)
	require.NoError(t, err)
	require.Equal(t, protocol.Encode(&p.envelope), data)

	// A policy piped to another command must not include the report.
	out.Reset()
	require.NoError(t, runHybridNew("18446744073709551615", []string{a + ":18446744073709551615", a}, "-", &out, &warnings))
	require.Contains(t, warnings.String(), "slots 0 and 1")
	require.Contains(t, warnings.String(), "Total weight: 18446744073709551615")
	var hs transactions.SaltedKeySig
	require.NoError(t, protocol.Decode(out.Bytes(), &hs))
	require.Equal(t, protocol.Encode(&hs), out.Bytes())
}

func TestHybridNewRejectsInvalidPolicy(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	a := basics.Address{1}.String()
	filename := filepath.Join(t.TempDir(), "bad.policy")
	for _, tc := range []struct {
		threshold string
		members   []string
		want      string
	}{
		{"0", []string{a}, "threshold"},
		{"18446744073709551616", []string{a}, "threshold"},
		{"010", []string{a + ":8"}, "below threshold 10"},
		{"1", []string{"bad"}, "address"},
		{"1", []string{basics.Address{}.String()}, "zero address"},
		{"1", []string{a + ":0"}, "invalid weight"},
		{"1", []string{a + ":18446744073709551616"}, "invalid weight"},
		{"4", []string{a, a + ":2"}, "below threshold"},
		{"1", strings.Fields(strings.Repeat(a+" ", 256)), "member count"},
		{"199", strings.Fields(strings.Repeat(a+" ", 199)), "logical bytes"},
	} {
		err := runHybridNew(tc.threshold, tc.members, filename, io.Discard, io.Discard)
		require.ErrorContains(t, err, tc.want)
		require.NoFileExists(t, filename)
	}
	// The heaviest slot can meet the threshold on its own, even when last.
	members := strings.Fields(strings.Repeat(a+" ", 254))
	require.NoError(t, runHybridNew("255", append(members, a+":255"), filename, io.Discard, io.Discard))
}

func TestHybridReadPolicy(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	filename := filepath.Join(t.TempDir(), "member.policy")
	require.NoError(t, runHybridNew("1", []string{basics.Address{1}.String()}, filename, io.Discard, io.Discard))
	p, err := readHybridPolicy(filename)
	require.NoError(t, err)
	hs := p.envelope
	for _, bad := range []transactions.SaltedKeySig{
		{Scheme: protocol.SigSchemeEd25519, PublicKey: hs.PublicKey},
		{Scheme: hs.Scheme, Salt: hs.Salt, PublicKey: hs.PublicKey[:8]},
		{Scheme: hs.Scheme, Salt: hs.Salt, PublicKey: hs.PublicKey, Signature: []byte{0x91, 0x80}},
	} {
		require.NoError(t, os.WriteFile(filename, protocol.Encode(&bad), 0600))
		_, err = readHybridPolicy(filename)
		require.Error(t, err)
	}
	require.NoError(t, os.WriteFile(filename, append(protocol.Encode(&hs), 0x80), 0600))
	_, err = readHybridPolicy(filename)
	require.ErrorContains(t, err, "trailing")

	// Nodes accept any salt, so only one that puts the address on the curve is refused.
	var onCurve, offCurve int
	for salt := range 256 {
		other := hs
		other.Salt = basics.AddressSalt(salt)
		require.NoError(t, os.WriteFile(filename, protocol.Encode(&other), 0600))
		q, err := readHybridPolicy(filename)
		if other.Address().IsOffEd25519Curve() {
			require.NoError(t, err)
			require.Equal(t, other.Address(), q.envelope.Address())
			offCurve++
		} else {
			require.ErrorIs(t, err, errSaltOnCurve)
			onCurve++
		}
	}
	require.Greater(t, offCurve, 1)
	require.Positive(t, onCurve)
}

func TestHybridPlanFees(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), txfile: filepath.Join(dir, "pay.txn")}
	var members []string
	var signers []saltedSigningContext
	for i := range 3 {
		key, err := deriveSaltedSigningMaterialFromEntropy(protocol.SigSchemeEd25519, crypto.Seed{byte(i)})
		require.NoError(t, err)
		members = append(members, key.Public.address().String())
		signers = append(signers, saltedSigningContext{ops: ed25519Ops{}, signing: key})
	}
	require.NoError(t, runHybridNew("2", members, opts.policy, io.Discard, io.Discard))
	p, err := readHybridPolicy(opts.policy)
	require.NoError(t, err)
	addr := p.envelope.Address()
	proto := config.Consensus[hybridProtocol()]

	// At 5889 signed bytes, two Ed25519 approvals cross a fee step.
	overhead := len(addr) + len(protocol.PostQuantumDelegatedProgram)
	for _, programSize := range []int{0, 5888 - overhead, 5889 - overhead} {
		opts.program = ""
		group := txntest.Group(
			&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: addr, Fee: 1000},
			&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: addr, Note: make([]byte, 1500)},
		)
		data := append(protocol.Encode(&group[0]), protocol.Encode(&group[1])...)
		require.NoError(t, os.WriteFile(opts.txfile, data, 0600))
		var program []byte
		if programSize != 0 {
			program = make([]byte, programSize)
			program[0] = 6
			opts.program = filepath.Join(dir, "delegate.tok")
			require.NoError(t, os.WriteFile(opts.program, program, 0600))
		}
		var out bytes.Buffer
		require.NoError(t, runHybridPlan(opts, []string{"2:ed", "0:ed25519"}, &out))
		require.Contains(t, out.String(), "Logical bytes per proof: 320")
		require.Contains(t, out.String(), "Planned weight: 2")
		require.Contains(t, out.String(), "Fee shortfall:")
		after, err := os.ReadFile(opts.txfile)
		require.NoError(t, err)
		require.Equal(t, data, after)

		for i := range group {
			var message crypto.Hashable = group[i].Txn
			if program != nil {
				message = logic.SKsigDelegatedProgram{Addr: addr, Program: program}
			}
			slots := make([]transactions.SaltedKeySig, 3)
			for _, j := range []int{0, 2} {
				slots[j], err = signSalted(signers[j], message)
				require.NoError(t, err)
			}
			hs := p.envelope
			hs.Signature, err = transactions.EncodeHybridProof(slots)
			require.NoError(t, err)
			require.NoError(t, hs.Verify(proto, message, addr))
			if program == nil {
				group[i].SKsig = hs
			} else {
				group[i].Lsig = transactions.LogicSig{Logic: program, SKsig: hs}
			}
		}
		usage, _, err := transactions.SummarizeFees(transactions.WrapSignedTxnsWithAD(group), proto)
		require.NoError(t, err)
		fee, _, overflow := proto.MinFee().FeeForUsage(usage, 1e6, 0)
		require.False(t, overflow)
		require.Contains(t, out.String(), fmt.Sprintf("Required fee: %d microAlgos", fee.Raw))

		// Editing fees without recomputing the group ID invalidates the quote.
		first := transactions.SignedTxn{Txn: group[0].Txn}
		second := transactions.SignedTxn{Txn: group[1].Txn}
		first.Txn.Fee.Raw++
		stale := append(protocol.Encode(&first), protocol.Encode(&second)...)
		require.NoError(t, os.WriteFile(opts.txfile, stale, 0600))
		require.ErrorContains(t, runHybridPlan(opts, []string{"0:ed", "2:ed"}, io.Discard), "incomplete group")
	}
}

func TestHybridPlanSelection(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), program: filepath.Join(dir, "delegate.tok")}
	a := basics.Address{1}.String()
	members := []string{a, a + ":2", a, a}
	require.NoError(t, runHybridNew("2", members, opts.policy, io.Discard, io.Discard))
	require.NoError(t, os.WriteFile(opts.program, []byte{6, 0x81, 1}, 0600))
	var out bytes.Buffer
	require.NoError(t, runHybridPlan(opts, []string{"1:f1"}, &out))
	require.Contains(t, out.String(), "Slot 1: falcon-1024 (weight 2)")
	require.Contains(t, out.String(), "Signature cost:")
	require.NotContains(t, out.String(), "Required fee:")
	out.Reset()
	require.NoError(t, runHybridPlan(opts, []string{"0:ed", "2:ed25519"}, &out))
	require.Contains(t, out.String(), "Planned weight: 2")
	for args, want := range map[string]string{
		"0:ed":                "below threshold",
		"0:ed 1:f1":           "conflicting schemes",
		"1:ed 1:f1":           "duplicate slot",
		"4:ed":                "invalid slot",
		"-1:ed":               "invalid slot",
		"ed":                  "SLOT:SCHEME",
		"1:zz":                "not supported",
		"1:hs":                "not supported",
		"1:ls":                "not supported",
		"0:m8 1:m8 2:m8 3:m8": "logical bytes",
	} {
		out.Reset()
		require.ErrorContains(t, runHybridPlan(opts, strings.Fields(args), &out), want, args)
		require.Empty(t, out.String())
	}
	require.NoError(t, os.WriteFile(opts.program, []byte("#pragma version 6\nint 1"), 0600))
	require.ErrorContains(t, runHybridPlan(opts, []string{"1:ed"}, &out), "not compiled")
}

func TestHybridPlanRekey(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), txfile: filepath.Join(dir, "pay.txn")}
	require.NoError(t, runHybridNew("1", []string{basics.Address{1}.String()}, opts.policy, io.Discard, io.Discard))
	p, err := readHybridPolicy(opts.policy)
	require.NoError(t, err)
	stxn := saltedTestTxn(basics.Address{2})
	plan := func() error {
		require.NoError(t, os.WriteFile(opts.txfile, protocol.Encode(&stxn), 0600))
		return runHybridPlan(opts, []string{"0:ed"}, io.Discard)
	}
	require.ErrorContains(t, plan(), "no transaction authorized by hybrid address")
	opts.rekeyed = []string{"bad"}
	require.ErrorContains(t, plan(), "--rekeyed")
	opts.rekeyed = []string{basics.Address{2}.String()}
	require.NoError(t, plan())
	stxn.AuthAddr = basics.Address{3}
	require.ErrorContains(t, plan(), "authorizer")
	stxn.AuthAddr = p.envelope.Address()
	require.NoError(t, plan())
	stxn.Sig[0] = 1
	require.ErrorContains(t, plan(), "already has a signature")
	stxn = transactions.SignedTxn{}
	require.ErrorContains(t, plan(), "missing")
}
