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
	"encoding/base64"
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
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/transactions/verify"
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
	require.Equal(t, basics.AddressSalt(3), p.envelope.Salt)
	require.Equal(t, "ZEL6WXWT3SKSAVTVAPKDYYTMN6RWHF2DYCGKSHQGVSUI4UKLN4KPEKVXRU", p.envelope.Address().String())
	require.Empty(t, p.envelope.Signature)
	require.Equal(t, uint64(1), p.policy.Members[2].ExtraWeight)
	var info bytes.Buffer
	require.NoError(t, runHybridInfo(filename, &info, &warnings))
	require.Empty(t, warnings.String())
	require.Equal(t, out.String(), info.String())
	require.Contains(t, info.String(), "Threshold: 2\nTotal weight: 4\nMembers: 3")
	require.Contains(t, info.String(), "0\t1\t"+c+"\n1\t1\t"+a+"\n2\t2\t"+b)

	err = runHybridNew("1", []string{a}, filename, io.Discard, io.Discard)
	require.ErrorIs(t, err, os.ErrExist)
	data, err := os.ReadFile(filename)
	require.NoError(t, err)
	require.Equal(t, protocol.Encode(&p.envelope), data)

	out.Reset()
	require.NoError(t, runHybridNew("2", []string{b + ":2", c, a}, "-", &out, io.Discard))
	require.Equal(t, data, out.Bytes())

	// A policy piped to another command must not include the report.
	out.Reset()
	require.NoError(t, runHybridNew("18446744073709551615", []string{a + ":18446744073709551615", b}, "-", &out, &warnings))
	require.Contains(t, warnings.String(), "Total weight: 18446744073709551615")
	var hs transactions.SaltedKeySig
	require.NoError(t, protocol.Decode(out.Bytes(), &hs))
	require.Equal(t, protocol.Encode(&hs), out.Bytes())
}

func TestHybridNewRejectsInvalidPolicy(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	a := basics.Address{2}.String()
	plain := basics.Address(crypto.GenerateSignatureSecrets(crypto.Seed{1}).SignatureVerifier).String()
	filename := filepath.Join(t.TempDir(), "bad.policy")
	var members []string
	for i := 0; len(members) < 256; i++ {
		if m := (basics.Address{1, byte(i >> 8), byte(i)}); m.IsOffEd25519Curve() {
			members = append(members, m.String())
		}
	}
	for _, tc := range []struct {
		threshold string
		members   []string
		want      string
	}{
		{"0", []string{a}, "threshold"},
		{"18446744073709551616", []string{a}, "threshold"},
		{"010", []string{a + ":8"}, "below threshold 10"},
		{"1", []string{"bad"}, "address"},
		{"1", []string{basics.Address{}.String()}, "Ed25519 curve"},
		{"1", []string{a, plain}, "member 1: " + plain + " is on the Ed25519 curve"},
		{"1", []string{a + ":0"}, "invalid weight"},
		{"1", []string{a + ":18446744073709551616"}, "invalid weight"},
		{"1", []string{a, members[1], a + ":2"}, "strictly increasing"},
		{"1", members, "member count"},
		{"204", members[:204], "27142 logical bytes"},
	} {
		err := runHybridNew(tc.threshold, tc.members, filename, io.Discard, io.Discard)
		require.ErrorContains(t, err, tc.want)
		require.NoFileExists(t, filename)
	}
	// With unit weights, 203 Ed25519 approvals fit in 27,050 bytes.
	require.NoError(t, runHybridNew("203", members[:203], "-", io.Discard, io.Discard))

	// The heaviest slot can meet the threshold on its own, even when last.
	members[254] += ":255"
	require.NoError(t, runHybridNew("255", members[:255], filename, io.Discard, io.Discard))
}

func TestHybridInfoWarnsAboutImpossibleThreshold(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// A canonical policy can require more approvals than the protocol allows.
	policy := transactions.HybridPolicy{Threshold: 204, Members: make([]transactions.HybridMember, 204)}
	for i := range policy.Members {
		policy.Members[i].Address = basics.Address{1, byte(i)}
	}
	key, err := policy.Encode()
	require.NoError(t, err)
	salt, addr, err := basics.CanonicalAddressSalt(protocol.SigSchemeHybrid, key)
	require.NoError(t, err)
	hs := transactions.SaltedKeySig{Scheme: protocol.SigSchemeHybrid, Salt: salt, PublicKey: key}
	filename := filepath.Join(t.TempDir(), "imported.policy")
	require.NoError(t, os.WriteFile(filename, protocol.Encode(&hs), 0600))
	var out, warnings bytes.Buffer
	require.NoError(t, runHybridInfo(filename, &out, &warnings))
	require.Contains(t, out.String(), addr.String())
	require.Contains(t, warnings.String(), "threshold requires at least 27142 logical bytes with ed25519 signers, limit is 27050")
	require.NotContains(t, warnings.String(), "ml-dsa-87")
	require.Contains(t, warnings.String(), "slot 0 is on the Ed25519 curve")
}

func TestHybridWarnsAboutLargeSchemes(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[hybridProtocol()]
	largest, ok := transactions.SigSchemeCost(proto, protocol.SigSchemeMLDSA87)
	require.True(t, ok)
	smallest, ok := transactions.SigSchemeCost(proto, protocol.SigSchemeEd25519)
	require.True(t, ok)
	for _, s := range sigSchemeNames {
		cost, ok := transactions.SigSchemeCost(proto, s.scheme)
		require.True(t, ok, s.name)
		require.LessOrEqual(t, cost.Bytes, largest.Bytes, s.name)
		require.GreaterOrEqual(t, cost.Bytes, smallest.Bytes, s.name)
	}

	a, b, c, d := basics.Address{2}.String(), basics.Address{7}.String(), basics.Address{8}.String(), basics.Address{0xd0}.String()
	for _, tc := range []struct {
		threshold string
		members   []string
		plan      string // fewest signers that reach the threshold
		fits      bool
	}{
		{"3", []string{a, b, c, d}, "0:m8 1:m8 2:m8", true},
		{"4", []string{a, b, c, d}, "0:m8 1:m8 2:m8 3:m8", false},
		{"4", []string{a, b, c, d + ":2"}, "0:m8 1:m8 3:m8", true},
		{"5", []string{a, b, c, d + ":2"}, "0:m8 1:m8 2:m8 3:m8", false},
	} {
		dir := t.TempDir()
		opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), program: filepath.Join(dir, "delegate.tok")}
		require.NoError(t, os.WriteFile(opts.program, []byte{6, 0x81, 1}, 0600))
		var created, info bytes.Buffer
		require.NoError(t, runHybridNew(tc.threshold, tc.members, opts.policy, io.Discard, &created))
		require.NoError(t, runHybridInfo(opts.policy, io.Discard, &info))
		require.Equal(t, created.String(), info.String())

		// The warning agrees with a quote for ML-DSA-87 signers.
		err := runHybridPlan(opts, strings.Fields(tc.plan), io.Discard)
		if tc.fits {
			require.NoError(t, err)
			require.Empty(t, created.String())
		} else {
			require.ErrorContains(t, err, "logical bytes")
			require.Contains(t, created.String(), "logical bytes with ml-dsa-87 signers, limit is 27050")
		}
	}
}

func TestHybridMemberOrder(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// The address starting with "2" sorts before "A" as text.
	a, b := basics.Address{2}, basics.Address{0xd0}
	filename := filepath.Join(t.TempDir(), "sorted.policy")
	require.NoError(t, runHybridNew("2", []string{b.String() + ":2", a.String()}, filename, io.Discard, io.Discard))
	p, err := readHybridPolicy(filename)
	require.NoError(t, err)
	require.Equal(t, []transactions.HybridMember{{Address: a}, {Address: b, ExtraWeight: 1}}, p.policy.Members)

	// Reordering an imported policy would change the account.
	p.policy.Members[0], p.policy.Members[1] = p.policy.Members[1], p.policy.Members[0]
	p.envelope.PublicKey = protocol.Encode(&p.policy)
	require.NoError(t, os.WriteFile(filename, protocol.Encode(&p.envelope), 0600))
	_, err = readHybridPolicy(filename)
	require.ErrorContains(t, err, "strictly increasing")
}

func TestHybridReadPolicy(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	filename := filepath.Join(t.TempDir(), "member.policy")
	require.NoError(t, runHybridNew("1", []string{basics.Address{2}.String()}, filename, io.Discard, io.Discard))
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

	// The CLI accepts every salt that yields an off-curve address.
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

func base64ProgramArgs(args [][]byte) []string {
	encoded := make([]string, len(args))
	for i, arg := range args {
		encoded[i] = base64.StdEncoding.EncodeToString(arg)
	}
	return encoded
}

func TestHybridPlanFees(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), txfile: filepath.Join(dir, "pay.txn")}
	var members []string
	var signers []saltedSigningContext
	// These seeds give increasing raw addresses.
	for _, seed := range []byte{1, 2, 0} {
		key, err := deriveSaltedSigningMaterialFromEntropy(protocol.SigSchemeEd25519, crypto.Seed{seed})
		require.NoError(t, err)
		members = append(members, key.Public.address().String())
		signers = append(signers, saltedSigningContext{ops: ed25519Ops{}, signing: key})
	}
	require.NoError(t, runHybridNew("2", members, opts.policy, io.Discard, io.Discard))
	p, err := readHybridPolicy(opts.policy)
	require.NoError(t, err)
	addr := p.envelope.Address()
	proto := config.Consensus[hybridProtocol()]

	// Programs and arguments have separate group allowances. The signature cost stays fixed.
	for _, tc := range []struct {
		programSize uint
		argBytes    int
	}{
		{0, 0},
		{5, 0},
		{4096, 0},
		{7, 2000},
		{4096, int(proto.MaxAbsoluteLogicSigArgsSize)},
	} {
		opts.program = ""
		group := txntest.Group(
			&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: addr, Fee: 1000},
			&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: addr, Note: make([]byte, 1500)},
		)
		data := append(protocol.Encode(&group[0]), protocol.Encode(&group[1])...)
		require.NoError(t, os.WriteFile(opts.txfile, data, 0600))
		var program []byte
		programArgs := txntest.MakeLogicSigArgs(tc.argBytes)
		opts.argB64 = base64ProgramArgs(programArgs)
		if tc.programSize != 0 {
			program, err = txntest.GenerateUnsaltedArgReadingProgramOfSize(tc.programSize, uint(proto.LogicSigVersion), uint(len(programArgs)))
			require.NoError(t, err)
			opts.program = filepath.Join(dir, "delegate.tok")
			require.NoError(t, os.WriteFile(opts.program, program, 0600))
		}
		var out bytes.Buffer
		require.NoError(t, runHybridPlan(opts, []string{"2:ed", "0:ed25519"}, &out))
		require.Contains(t, out.String(), "Logical bytes per proof: 310")
		require.Contains(t, out.String(), "Signature cost: 222 microAlgos")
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
			if program == nil {
				group[i].SKsig = hs
			} else {
				group[i].Lsig = transactions.LogicSig{Logic: program, Args: programArgs, SKsig: hs}
			}
		}
		hdr := bookkeeping.BlockHeader{UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: hybridProtocol()}}
		_, err = verify.TxnGroup(group, &hdr, nil, logic.NoHeaderLedger{})
		require.NoError(t, err)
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

func TestHybridPlanProgramArgs(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{
		policy:  filepath.Join(dir, "a.policy"),
		txfile:  filepath.Join(dir, "pay.txn"),
		program: filepath.Join(dir, "delegate.tok"),
	}
	require.NoError(t, runHybridNew("1", []string{basics.Address{7}.String()}, opts.policy, io.Discard, io.Discard))
	p, err := readHybridPolicy(opts.policy)
	require.NoError(t, err)
	stxn := saltedTestTxn(p.envelope.Address())
	stxn.Txn.Fee.Raw = 1008
	require.NoError(t, os.WriteFile(opts.txfile, protocol.Encode(&stxn), 0600))
	ops, err := logic.AssembleString("#pragma version 10\narg 0\nlen")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(opts.program, ops.Program, 0600))

	encode := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	var out bytes.Buffer
	for size, fee := range map[int]int{1000: 1008, 1004: 1008, 1005: 1009, 2000: 1108} {
		out.Reset()
		opts.argB64 = []string{encode(size)}
		require.NoError(t, runHybridPlan(opts, []string{"0:ed"}, &out))
		require.Contains(t, out.String(), fmt.Sprintf("Required fee: %d microAlgos", fee), "argument bytes %d", size)
	}

	maxTotal := int(config.Consensus[hybridProtocol()].MaxAbsoluteLogicSigArgsSize)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"", "!"}, "--argb64[1]"},
		{make([]string, transactions.EvalMaxArgs+1), "too many"},
		{[]string{encode(transactions.MaxLogicSigArgSize + 1)}, "--argb64[0]"},
		{base64ProgramArgs(txntest.MakeLogicSigArgs(maxTotal + 1)), "total"},
	} {
		out.Reset()
		opts.argB64 = tc.args
		require.ErrorContains(t, runHybridPlan(opts, []string{"0:ed"}, &out), tc.want)
		require.Empty(t, out.String())
	}
	opts.argB64 = []string{encode(1)}
	withoutProgram := opts
	withoutProgram.program = ""
	require.ErrorContains(t, runHybridPlan(withoutProgram, []string{"0:ed"}, &out), "--program")
	opts.txfile = ""
	require.ErrorContains(t, runHybridPlan(opts, []string{"0:ed"}, &out), "--txfile")
}

func TestHybridPlanSelection(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), program: filepath.Join(dir, "delegate.tok")}
	members := []string{basics.Address{2}.String(), basics.Address{7}.String() + ":2", basics.Address{8}.String(), basics.Address{0xd0}.String()}
	require.NoError(t, runHybridNew("2", members, opts.policy, io.Discard, io.Discard))
	// This compiled program consists entirely of whitespace and printable ASCII.
	ops, err := logic.AssembleString("#pragma version 10\ntxn ConfigAssetTotal")
	require.NoError(t, err)
	require.Equal(t, []byte{0x0a, 0x31, 0x22}, ops.Program)
	require.NoError(t, os.WriteFile(opts.program, ops.Program, 0600))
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

func TestHybridPlanGroupRounding(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), txfile: filepath.Join(dir, "group.txn")}
	members := []string{basics.Address{2}.String(), basics.Address{7}.String() + ":2", basics.Address{8}.String()}
	require.NoError(t, runHybridNew("2", members, opts.policy, io.Discard, io.Discard))
	p, err := readHybridPolicy(opts.policy)
	require.NoError(t, err)
	addr := p.envelope.Address()
	other := basics.Address{4}
	group := txntest.Group(
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: other, Amount: 1},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: other, Amount: 2},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: other, Receiver: addr, Fee: 4149},
	)
	var data []byte
	for i := range group {
		data = group[i].MarshalMsg(data)
	}
	require.NoError(t, os.WriteFile(opts.txfile, data, 0600))
	var out bytes.Buffer
	require.NoError(t, runHybridPlan(opts, []string{"0:ed", "2:m4"}, &out))
	// Two surcharges of 574.5 microAlgos round only once. The third sender pays for the group.
	require.Contains(t, out.String(), "Logical bytes per proof: 3949")
	require.Contains(t, out.String(), "Verification budget per proof: 5442")
	require.Contains(t, out.String(), "Signature cost: 1149 microAlgos")
	require.Contains(t, out.String(), "Required fee: 4149 microAlgos")
	require.NotContains(t, out.String(), "Fee shortfall")
}

func TestHybridPlanRekey(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), txfile: filepath.Join(dir, "pay.txn")}
	require.NoError(t, runHybridNew("1", []string{basics.Address{7}.String()}, opts.policy, io.Discard, io.Discard))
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
	opts.rekeyed = []string{basics.Address{2}.String(), basics.Address{3}.String()}
	require.ErrorContains(t, plan(), "--rekeyed "+basics.Address{3}.String()+" is not a sender in the file")
	opts.rekeyed = opts.rekeyed[:1]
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

func TestHybridPlanMixedRekey(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	opts := hybridPlanOptions{policy: filepath.Join(dir, "a.policy"), txfile: filepath.Join(dir, "group.txn")}
	require.NoError(t, runHybridNew("1", []string{basics.Address{7}.String()}, opts.policy, io.Discard, io.Discard))
	p, err := readHybridPolicy(opts.policy)
	require.NoError(t, err)
	addr, other := p.envelope.Address(), basics.Address{2}
	group := txntest.Group(
		&txntest.Txn{Type: protocol.PaymentTx, Sender: addr, Receiver: other, Fee: 2008},
		&txntest.Txn{Type: protocol.PaymentTx, Sender: other, Receiver: addr},
	)
	group[1].AuthAddr = addr
	data := append(protocol.Encode(&group[0]), protocol.Encode(&group[1])...)
	require.NoError(t, os.WriteFile(opts.txfile, data, 0600))
	var out bytes.Buffer
	err = runHybridPlan(opts, []string{"0:ed"}, &out)
	require.ErrorContains(t, err, "transaction 1")
	require.ErrorContains(t, err, "--rekeyed "+other.String())
	require.Empty(t, out.String())

	opts.rekeyed = []string{other.String()}
	require.NoError(t, runHybridPlan(opts, []string{"0:ed"}, &out))
	require.Contains(t, out.String(), "Required fee: 2016 microAlgos")
	require.Contains(t, out.String(), "Fee shortfall: 8 microAlgos")
}
