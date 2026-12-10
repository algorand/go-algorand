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
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/transactions/verify"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

// saltedMultisigTestKey returns the salted address of a public key that has no private key,
// off the Ed25519 curve as the addresses of algokey salted are: enough for the tests that do
// not sign.
func saltedMultisigTestKey(i int) crypto.PublicKey {
	publicKey := crypto.Hash([]byte(fmt.Sprintf("salted multisig test member %d", i)))
	_, addr, err := basics.CanonicalAddressSalt(protocol.SigSchemeEd25519, publicKey[:])
	if err != nil {
		panic(err)
	}
	return crypto.PublicKey(addr)
}

func saltedMultisigTestSubsigs(n int) []transactions.MultisigSubsig {
	subsigs := make([]transactions.MultisigSubsig, n)
	for i := range subsigs {
		subsigs[i].Key = saltedMultisigTestKey(i)
	}
	return subsigs
}

// TestMultisigSaltedNew creates a multisig whose members are keys of every scheme, with and
// without a weight, and checks the file and the summary against the arguments.
func TestMultisigSaltedNew(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	var members []string
	var want []transactions.MultisigSubsig
	for i, n := range sigSchemeNames {
		signing, err := deriveSaltedSigningMaterialFromEntropy(n.scheme, crypto.Seed{byte(i)})
		require.NoError(t, err)
		addr := signing.Public.address()
		// The first member has no weight argument, the others weigh 1, 2, 3...
		if i == 0 {
			members = append(members, addr.String())
		} else {
			members = append(members, fmt.Sprintf("%s:%d", addr, i))
		}
		want = append(want, transactions.MultisigSubsig{Key: crypto.PublicKey(addr), ExtraWeight: uint64(max(i, 1) - 1)})
	}
	require.Len(t, members, 6)

	outfile := filepath.Join(t.TempDir(), "policy.msig")
	var out, warnings bytes.Buffer
	require.NoError(t, runMultisigSaltedNew(6, members, outfile, &out, &warnings))
	require.Empty(t, warnings.String())

	data, err := os.ReadFile(outfile)
	require.NoError(t, err)
	var msig transactions.MultisigSig
	require.NoError(t, protocol.Decode(data, &msig))
	// The file holds the encoding as a node would write it.
	require.Equal(t, protocol.Encode(&msig), data)

	require.Equal(t, uint8(2), msig.Version)
	require.Equal(t, uint64(6), msig.Threshold)
	require.Equal(t, want, msig.Subsigs)
	// With this threshold the address is a curve point for salts 0 and 1.
	require.Equal(t, basics.AddressSalt(2), msig.Salt)
	require.NoError(t, checkNewSaltedMultisig(msig))

	addr, err := msig.Address()
	require.NoError(t, err)
	require.True(t, addr.IsOffEd25519Curve())
	// Weights 1, 1, 2, 3, 4, 5.
	require.Equal(t, fmt.Sprintf("Threshold: 6\nMembers: 6\nTotal weight: 16\nAddress salt: 2\nAddress: %s\n", addr), out.String())
}

// TestNewSaltedMultisigPicksLowestOffCurveSalt compares the salt of newSaltedMultisig with a
// search over MultisigSig.Address, the formula nodes use.
func TestNewSaltedMultisigPicksLowestOffCurveSalt(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	seen := map[basics.AddressSalt]int{}
	for i := range 64 {
		subsigs := saltedMultisigTestSubsigs(3)
		subsigs[0].ExtraWeight = uint64(i)
		msig, err := newSaltedMultisig(saltedMultisigProto(), 2, subsigs)
		require.NoError(t, err)

		for salt := basics.AddressSalt(0); ; salt++ {
			candidate := msig
			candidate.Salt = salt
			addr, err := candidate.Address()
			require.NoError(t, err)
			if addr.IsOffEd25519Curve() {
				require.Equal(t, salt, msig.Salt, "multisig %d", i)
				break
			}
		}
		seen[msig.Salt]++
	}
	// About half of the addresses are curve points, so the search goes past salt 0 and 1.
	require.NotZero(t, seen[0])
	require.NotZero(t, seen[1])
	require.Greater(t, 64-seen[0]-seen[1], 0)
}

// TestNewSaltedMultisigRefusals has one multisig for each reason newSaltedMultisig refuses,
// which no salt changes.
func TestNewSaltedMultisigRefusals(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	withWeight := func(subsigs []transactions.MultisigSubsig, extraWeight uint64) []transactions.MultisigSubsig {
		subsigs[0].ExtraWeight = extraWeight
		return subsigs
	}
	withZeroKey := func(subsigs []transactions.MultisigSubsig) []transactions.MultisigSubsig {
		subsigs[1].Key = crypto.PublicKey{}
		return subsigs
	}

	for _, tc := range []struct {
		name      string
		threshold uint64
		subsigs   []transactions.MultisigSubsig
		want      string
	}{
		{"zero threshold", 0, saltedMultisigTestSubsigs(3), "threshold is zero"},
		{"threshold above the weight", 4, saltedMultisigTestSubsigs(3), "members weigh 3 together, below the threshold 4"},
		{"threshold above the weights", 7, withWeight(saltedMultisigTestSubsigs(3), 3), "members weigh 6 together, below the threshold 7"},
		{"no members", 1, nil, "members weigh 0 together, below the threshold 1"},
		{"256 members", 1, saltedMultisigTestSubsigs(256), "256 members are more than the 255 that a multisig can have"},
		{"zero address", 1, withZeroKey(saltedMultisigTestSubsigs(3)), "member 2 has the zero address"},
	} {
		_, err := newSaltedMultisig(saltedMultisigProto(), tc.threshold, tc.subsigs)
		require.EqualError(t, err, tc.want, tc.name)
	}

	// The same multisigs at the bound are accepted.
	for _, tc := range []struct {
		name      string
		threshold uint64
		subsigs   []transactions.MultisigSubsig
	}{
		{"threshold equal to the weight", 3, saltedMultisigTestSubsigs(3)},
		{"threshold equal to the weights", 6, withWeight(saltedMultisigTestSubsigs(3), 3)},
		{"255 members", 1, saltedMultisigTestSubsigs(255)},
		// The weights sum to math.MaxUint64 and no further, as in verification.
		{"largest weights", math.MaxUint64, withWeight(saltedMultisigTestSubsigs(2), math.MaxUint64)},
	} {
		msig, err := newSaltedMultisig(saltedMultisigProto(), tc.threshold, tc.subsigs)
		require.NoError(t, err, tc.name)
		require.NoError(t, checkNewSaltedMultisig(msig), tc.name)
	}
}

// TestNewSaltedMultisigSizeBound checks that newSaltedMultisig refuses a multisig that is
// larger than nodes allow whoever signs. The bound is the multisig with the smallest SKsig in
// the fewest subsigs that reach the threshold.
func TestNewSaltedMultisigSizeBound(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	require.EqualValues(t, 27050, proto.MaxMultisigV2Size)

	// The last member listed weighs 1 more than extraWeight, and the others 1.
	heavyLast := func(n int, extraWeight uint64) []transactions.MultisigSubsig {
		subsigs := saltedMultisigTestSubsigs(n)
		subsigs[n-1].ExtraWeight = extraWeight
		return subsigs
	}
	for _, tc := range []struct {
		name      string
		threshold uint64
		subsigs   []transactions.MultisigSubsig
		want      string
	}{
		{"168 of 168", 168, saltedMultisigTestSubsigs(168), ""},
		{"169 of 169", 169, saltedMultisigTestSubsigs(169), "at least 169 members, which take at least 27065 bytes"},
		{"142 of 255", 142, saltedMultisigTestSubsigs(255), ""},
		{"143 of 255", 143, saltedMultisigTestSubsigs(255), "at least 143 members, which take at least 27161 bytes"},
		{"255 of 255", 255, saltedMultisigTestSubsigs(255), "at least 255 members, which take at least 40820 bytes"},
		// The heaviest member signs first wherever it is listed: with a weight of 114 it
		// leaves 141 to the others, and with 113 it leaves 142.
		{"a member of weight 114", 255, heavyLast(255, 113), ""},
		{"a member of weight 113", 255, heavyLast(255, 112), "at least 143 members, which take at least 27159 bytes"},
	} {
		listed := slices.Clone(tc.subsigs)
		msig, err := newSaltedMultisig(proto, tc.threshold, tc.subsigs)
		if tc.want == "" {
			require.NoError(t, err, tc.name)
		} else {
			require.EqualError(t, err, "the threshold needs the signatures of "+tc.want+", and the protocol allows 27050", tc.name)
		}
		// The bound leaves the members as they were listed, without a signature.
		require.Equal(t, listed, msig.Subsigs, tc.name)
	}

	// The bound is the size of the multisig with an Ed25519 SKsig without a salt in two of
	// its three subsigs: a protocol that allows that size accepts it, and one byte less does not.
	msig, err := newSaltedMultisig(proto, 2, saltedMultisigTestSubsigs(3))
	require.NoError(t, err)
	signed := msig
	signed.Subsigs = slices.Clone(msig.Subsigs)
	for i := range 2 {
		signed.Subsigs[i].SKsig = transactions.SaltedKeySig{Scheme: protocol.SigSchemeEd25519, PublicKey: make([]byte, 32), Signature: make([]byte, 64)}
	}
	size := len(protocol.Encode(&signed))
	proto.MaxMultisigV2Size = uint64(size)
	require.NoError(t, checkSaltedMultisigFits(proto, msig))
	proto.MaxMultisigV2Size--
	require.EqualError(t, checkSaltedMultisigFits(proto, msig),
		fmt.Sprintf("the threshold needs the signatures of at least 2 members, which take at least %d bytes, and the protocol allows %d", size, size-1))

	// No scheme has an SKsig smaller than the one of Ed25519, or the bound would refuse
	// multisigs that can authorize: the public key of every other scheme is larger alone.
	smallest := ed25519Ops{}.publicKeySize() + ed25519Ops{}.maxSignatureSize()
	require.EqualValues(t, 96, smallest)
	for scheme, ops := range sigSchemeOpsByScheme {
		if scheme != protocol.SigSchemeEd25519 {
			require.Greater(t, ops.publicKeySize(), smallest, scheme)
		}
	}
}

// saltedMultisigTestOnCurve returns msig with the lowest salt that puts its address on the
// Ed25519 curve, which newSaltedMultisig never picks.
func saltedMultisigTestOnCurve(t *testing.T, msig transactions.MultisigSig) transactions.MultisigSig {
	t.Helper()
	for msig.Salt = 0; ; msig.Salt++ {
		addr, err := msig.Address()
		require.NoError(t, err)
		if !addr.IsOffEd25519Curve() {
			return msig
		}
		require.Less(t, msig.Salt, basics.AddressSalt(math.MaxUint8), "no salt puts the address on the curve")
	}
}

// TestCheckSaltedMultisig has the multisigs that newSaltedMultisig cannot produce. One that
// nodes accept, with an empty subsig or an address on the Ed25519 curve, is refused when it is
// created and not when it is read. One that nodes reject whoever signs is refused by both.
func TestCheckSaltedMultisig(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	msig, err := newSaltedMultisig(saltedMultisigProto(), 2, saltedMultisigTestSubsigs(3))
	require.NoError(t, err)
	require.NoError(t, checkNewSaltedMultisig(msig))
	require.NoError(t, checkSaltedMultisig(msig))

	onCurve := saltedMultisigTestOnCurve(t, msig)
	require.ErrorIs(t, checkNewSaltedMultisig(onCurve), errSaltOnCurve)
	require.NoError(t, checkSaltedMultisig(onCurve))

	emptySubsig := msig
	emptySubsig.Subsigs = slices.Clone(msig.Subsigs)
	emptySubsig.Subsigs[1].Key = crypto.PublicKey{}
	require.EqualError(t, checkNewSaltedMultisig(emptySubsig), "member 2 has the zero address")
	require.NoError(t, checkSaltedMultisig(emptySubsig))

	rejected := map[string]transactions.MultisigSig{}
	for _, version := range []uint8{0, 1, 3} {
		other := msig
		other.Version = version
		rejected[fmt.Sprintf("multisig version %d is not version 2", version)] = other
	}
	noThreshold, highThreshold, manySubsigs := msig, msig, msig
	noThreshold.Threshold = 0
	highThreshold.Threshold = 4
	manySubsigs.Subsigs = saltedMultisigTestSubsigs(256)
	rejected["threshold is zero"] = noThreshold
	rejected["members weigh 3 together, below the threshold 4"] = highThreshold
	rejected["256 members are more than the 255 that a multisig can have"] = manySubsigs
	for want, other := range rejected {
		require.EqualError(t, checkSaltedMultisig(other), want)
		require.EqualError(t, checkNewSaltedMultisig(other), want)
	}
}

// TestMultisigSaltedReadsWhatNodesAccept takes two multisigs that new refuses and nodes
// accept through the commands that read one: a 1-of-2 whose second subsig is empty, and a
// 2-of-2 whose address is on the Ed25519 curve. A spend is how funds leave such an address.
func TestMultisigSaltedReadsWhatNodesAccept(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	keyfiles, members := saltedMultisigTestMembers(t, dir, protocol.SigSchemeEd25519, protocol.SigSchemeMLDSA44)
	var keys []crypto.PublicKey
	for _, member := range members {
		addr, err := basics.UnmarshalChecksumAddress(member)
		require.NoError(t, err)
		keys = append(keys, crypto.PublicKey(addr))
	}

	emptySubsig := transactions.MultisigSig{Version: 2, Threshold: 1, Subsigs: []transactions.MultisigSubsig{{Key: keys[0]}, {}}}
	for {
		addr, err := emptySubsig.Address()
		require.NoError(t, err)
		if addr.IsOffEd25519Curve() {
			break
		}
		emptySubsig.Salt++
	}
	onCurve := saltedMultisigTestOnCurve(t, transactions.MultisigSig{Version: 2, Threshold: 2, Subsigs: []transactions.MultisigSubsig{{Key: keys[0]}, {Key: keys[1]}}})
	programFile, _ := saltedMultisigTestProgram(t)

	for _, tc := range []struct {
		name     string
		msig     transactions.MultisigSig
		keyfiles []string
		members  []string
		schemes  []string
		refusal  string
	}{
		{"empty subsig", emptySubsig, keyfiles[:1], members[:1], []string{"ed"}, "member 2 has the zero address"},
		{"address on the curve", onCurve, keyfiles, members, []string{"ed", "m4"}, errSaltOnCurve.Error()},
	} {
		require.ErrorContains(t, checkNewSaltedMultisig(tc.msig), tc.refusal, tc.name)
		addr, err := tc.msig.Address()
		require.NoError(t, err, tc.name)
		policy := filepath.Join(dir, tc.name+".msig")
		require.NoError(t, os.WriteFile(policy, protocol.Encode(&tc.msig), 0600))

		require.NoError(t, runMultisigSaltedPlan(policy, tc.schemes, io.Discard), tc.name)

		// sign, merge and prune, and the verdict of nodes on what prune writes.
		stxn := saltedTestTxn(addr)
		stxn.Txn.Fee.Raw = 5000
		copies := saltedMultisigTestSignCopies(t, policy, tc.keyfiles, stxn)
		txfile := filepath.Join(dir, tc.name+".msgp")
		require.NoError(t, runMultisigSaltedMerge(append(copies, copies[0]), txfile), tc.name)
		require.NoError(t, runMultisigSaltedPrune(txfile, txfile, tc.members, io.Discard), tc.name)
		stxns, err := readSignedTxns(txfile)
		require.NoError(t, err, tc.name)
		require.NoError(t, saltedMultisigTestVerify(stxns[0]), tc.name)

		// sign-program, from the policy and then into the LogicSig.
		lsigFile := filepath.Join(dir, tc.name+".lsig")
		for i, keyfile := range tc.keyfiles {
			opts := multisigSaltedSignProgramOptions{keyfile: keyfile, lsig: lsigFile, outfile: lsigFile}
			if i == 0 {
				opts = multisigSaltedSignProgramOptions{keyfile: keyfile, policy: policy, program: programFile, outfile: lsigFile}
			}
			require.NoError(t, runMultisigSaltedSignProgram(opts), tc.name)
		}
		// The member of the first signs again, which reads the LogicSig for every case.
		require.NoError(t, runMultisigSaltedSignProgram(multisigSaltedSignProgramOptions{keyfile: tc.keyfiles[0], lsig: lsigFile, outfile: lsigFile}), tc.name)
		delegated := saltedTestTxn(addr)
		delegated.Lsig = saltedMultisigTestReadLogicSig(t, lsigFile)
		require.NoError(t, saltedMultisigTestVerify(delegated), tc.name)
	}
}

func TestParseSaltedMultisigMember(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	key := saltedMultisigTestKey(0)
	addr := basics.Address(key).String()

	for member, extraWeight := range map[string]uint64{
		addr:                           0,
		addr + ":1":                    0,
		addr + ":2":                    1,
		addr + ":18446744073709551615": math.MaxUint64 - 1,
	} {
		subsig, err := parseSaltedMultisigMember(member)
		require.NoError(t, err, member)
		require.Equal(t, transactions.MultisigSubsig{Key: key, ExtraWeight: extraWeight}, subsig, member)
	}

	for member, want := range map[string]string{
		addr + ":0":                    "cannot parse weight",
		addr + ":":                     "cannot parse weight",
		addr + ":-1":                   "cannot parse weight",
		addr + ":two":                  "cannot parse weight",
		addr + ":1:1":                  "cannot parse weight",
		addr + ":18446744073709551616": "cannot parse weight",
		addr[:len(addr)-1]:             "cannot parse member address",
		"2:" + addr:                    "cannot parse member address",
		"":                             "cannot parse member address",
	} {
		_, err := parseSaltedMultisigMember(member)
		require.ErrorContains(t, err, want, member)
	}
}

// TestMultisigSaltedNewRepeatedMember checks that a member listed more than once is kept, with
// one warning that names it.
func TestMultisigSaltedNewRepeatedMember(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	a := basics.Address(saltedMultisigTestKey(0)).String()
	b := basics.Address(saltedMultisigTestKey(1)).String()
	c := basics.Address(saltedMultisigTestKey(2)).String()

	outfile := filepath.Join(t.TempDir(), "policy.msig")
	var out, warnings bytes.Buffer
	require.NoError(t, runMultisigSaltedNew(3, []string{a, b, a + ":3", c, a}, outfile, &out, &warnings))
	require.Equal(t, 1, bytes.Count(warnings.Bytes(), []byte("\n")))
	require.Contains(t, warnings.String(), "Warning: member "+a+" is listed more than once.")
	require.Contains(t, out.String(), "Members: 5\nTotal weight: 7\n")

	data, err := os.ReadFile(outfile)
	require.NoError(t, err)
	var msig transactions.MultisigSig
	require.NoError(t, protocol.Decode(data, &msig))
	require.Len(t, msig.Subsigs, 5)
}

// TestMultisigSaltedNewOnCurveMember checks that a member whose address is an Ed25519 public
// key, which no salted key can sign for, is kept with one warning that names it.
func TestMultisigSaltedNewOnCurveMember(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	account := basics.Address(crypto.GenerateSignatureSecrets(crypto.Seed{1}).SignatureVerifier)
	require.False(t, account.IsOffEd25519Curve())
	a := basics.Address(saltedMultisigTestKey(0)).String()
	b := basics.Address(saltedMultisigTestKey(1)).String()

	outfile := filepath.Join(t.TempDir(), "policy.msig")
	var out, warnings bytes.Buffer
	require.NoError(t, runMultisigSaltedNew(2, []string{a, account.String(), b}, outfile, &out, &warnings))
	require.Equal(t, 1, bytes.Count(warnings.Bytes(), []byte("\n")))
	require.Contains(t, warnings.String(), "Warning: member "+account.String()+" is on the Ed25519 curve")
	require.Contains(t, out.String(), "Members: 3\n")
	require.FileExists(t, outfile)

	// Listed twice, it gets each warning once, in the order of the listings.
	warnings.Reset()
	require.NoError(t, runMultisigSaltedNew(2, []string{account.String(), a, account.String(), account.String()}, outfile, &out, &warnings))
	lines := bytes.Split(bytes.TrimSuffix(warnings.Bytes(), []byte("\n")), []byte("\n"))
	require.Len(t, lines, 2)
	require.Contains(t, string(lines[0]), "Warning: member "+account.String()+" is on the Ed25519 curve")
	require.Contains(t, string(lines[1]), "Warning: member "+account.String()+" is listed more than once.")
}

// TestMultisigSaltedNewWritesNothingOnRefusal checks that a refused multisig leaves no file
// that could be funded.
func TestMultisigSaltedNewWritesNothingOnRefusal(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	a := basics.Address(saltedMultisigTestKey(0)).String()
	outfile := filepath.Join(t.TempDir(), "policy.msig")
	var out, warnings bytes.Buffer

	err := runMultisigSaltedNew(2, []string{a}, outfile, &out, &warnings)
	require.EqualError(t, err, "cannot create multisig: members weigh 1 together, below the threshold 2")
	require.ErrorContains(t, runMultisigSaltedNew(1, []string{a, "not-an-address"}, outfile, &out, &warnings), "cannot parse member address")

	var members []string
	for i := range 169 {
		members = append(members, basics.Address(saltedMultisigTestKey(i)).String())
	}
	require.ErrorContains(t, runMultisigSaltedNew(169, members, outfile, &out, &warnings),
		"cannot create multisig: the threshold needs the signatures of at least 169 members")

	require.NoFileExists(t, outfile)
	require.Empty(t, out.String())
	require.Empty(t, warnings.String())
}

func TestMultisigSaltedCommands(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	cmd, _, err := rootCmd.Find([]string{"multisig", "salted", "new"})
	require.NoError(t, err)
	require.Same(t, multisigSaltedNewCmd, cmd)

	require.Equal(t, "T", multisigSaltedNewCmd.Flags().Lookup("threshold").Shorthand)
	require.Equal(t, "o", multisigSaltedNewCmd.Flags().Lookup("outfile").Shorthand)

	cmd, _, err = rootCmd.Find([]string{"multisig", "salted", "sign"})
	require.NoError(t, err)
	require.Same(t, multisigSaltedSignCmd, cmd)
	for name, shorthand := range map[string]string{"keyfile": "k", "mnemonic": "m", "scheme": "S", "policy": "P", "txfile": "t", "outfile": "o"} {
		flag := multisigSaltedSignCmd.Flags().Lookup(name)
		require.Equal(t, shorthand, flag.Shorthand, name)
		require.Empty(t, flag.DefValue, name)
	}
	// A choice that the member spells out: no letter, and off unless given.
	rekeyed := multisigSaltedSignCmd.Flags().Lookup("rekeyed")
	require.Empty(t, rekeyed.Shorthand)
	require.Equal(t, "false", rekeyed.DefValue)

	cmd, _, err = rootCmd.Find([]string{"multisig", "salted", "sign-program"})
	require.NoError(t, err)
	require.Same(t, multisigSaltedSignProgramCmd, cmd)
	for name, shorthand := range map[string]string{"keyfile": "k", "mnemonic": "m", "scheme": "S", "policy": "P", "program": "p", "lsig": "L", "outfile": "o"} {
		flag := multisigSaltedSignProgramCmd.Flags().Lookup(name)
		require.Equal(t, shorthand, flag.Shorthand, name)
		require.Empty(t, flag.DefValue, name)
	}
	require.Error(t, multisigSaltedSignProgramCmd.Args(multisigSaltedSignProgramCmd, []string{"program.tok"}))

	cmd, _, err = rootCmd.Find([]string{"multisig", "salted", "merge"})
	require.NoError(t, err)
	require.Same(t, multisigSaltedMergeCmd, cmd)
	require.Equal(t, "o", multisigSaltedMergeCmd.Flags().Lookup("outfile").Shorthand)
	require.Error(t, multisigSaltedMergeCmd.Args(multisigSaltedMergeCmd, []string{"one.msgp"}))
	require.NoError(t, multisigSaltedMergeCmd.Args(multisigSaltedMergeCmd, []string{"one.msgp", "two.msgp"}))

	cmd, _, err = rootCmd.Find([]string{"multisig", "salted", "prune"})
	require.NoError(t, err)
	require.Same(t, multisigSaltedPruneCmd, cmd)
	require.Equal(t, "t", multisigSaltedPruneCmd.Flags().Lookup("txfile").Shorthand)
	require.Equal(t, "o", multisigSaltedPruneCmd.Flags().Lookup("outfile").Shorthand)
	require.Error(t, multisigSaltedPruneCmd.Args(multisigSaltedPruneCmd, nil))

	cmd, _, err = rootCmd.Find([]string{"multisig", "salted", "plan"})
	require.NoError(t, err)
	require.Same(t, multisigSaltedPlanCmd, cmd)
	require.Equal(t, "P", multisigSaltedPlanCmd.Flags().Lookup("policy").Shorthand)
	require.Error(t, multisigSaltedPlanCmd.Args(multisigSaltedPlanCmd, nil))
	require.Contains(t, multisigSaltedPlanCmd.Short, "ml-dsa-87 (m8)")

	// The bare command is still the version 1 signer.
	cmd, _, err = rootCmd.Find([]string{"multisig"})
	require.NoError(t, err)
	require.Same(t, multisigCmd, cmd)
}

// saltedMultisigTestMembers writes the key file of one member for each scheme, and returns
// the files and the member addresses in the order of schemes.
func saltedMultisigTestMembers(t *testing.T, dir string, schemes ...protocol.SigScheme) (keyfiles, members []string) {
	t.Helper()
	for i, scheme := range schemes {
		signing, err := deriveSaltedSigningMaterialFromEntropy(scheme, crypto.Seed{byte(i)})
		require.NoError(t, err)
		keyfile := filepath.Join(dir, fmt.Sprintf("member%d.sk", i))
		require.NoError(t, writeSaltedPrivateKeyFile(keyfile, signing))
		keyfiles = append(keyfiles, keyfile)
		members = append(members, signing.Public.address().String())
	}
	return keyfiles, members
}

// saltedMultisigTestPolicy creates a multisig as algokey multisig salted new does, and returns
// its file and its address.
func saltedMultisigTestPolicy(t *testing.T, threshold uint64, members ...string) (string, basics.Address) {
	t.Helper()
	policy := filepath.Join(t.TempDir(), "policy.msig")
	require.NoError(t, runMultisigSaltedNew(threshold, members, policy, io.Discard, io.Discard))
	msig, err := readSaltedMultisigPolicy(policy)
	require.NoError(t, err)
	addr, err := msig.Address()
	require.NoError(t, err)
	return policy, addr
}

func saltedMultisigTestTxnFile(t *testing.T, stxns ...transactions.SignedTxn) string {
	t.Helper()
	txfile := filepath.Join(t.TempDir(), "txns.msgp")
	require.NoError(t, writeSignedTxns(txfile, stxns))
	return txfile
}

// saltedMultisigTestVerify gives the verdict of a node that runs the future protocol on the
// signatures of stxn.
func saltedMultisigTestVerify(stxn transactions.SignedTxn) error {
	hdr := bookkeeping.BlockHeader{UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: protocol.ConsensusFuture}}
	_, err := verify.TxnGroup([]transactions.SignedTxn{stxn}, &hdr, nil, logic.NoHeaderLedger{})
	return err
}

// TestMultisigSaltedSign has one member of each scheme sign in turn, into the file that the
// member before wrote, until a node accepts the transaction.
func TestMultisigSaltedSign(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	var schemes []protocol.SigScheme
	for _, n := range sigSchemeNames {
		schemes = append(schemes, n.scheme)
	}
	dir := t.TempDir()
	keyfiles, members := saltedMultisigTestMembers(t, dir, schemes...)
	policy, addr := saltedMultisigTestPolicy(t, uint64(len(members)), members...)
	txfile := saltedMultisigTestTxnFile(t, saltedTestTxn(addr))

	var before []transactions.MultisigSubsig
	for i, keyfile := range keyfiles {
		opts := multisigSaltedSignOptions{keyfile: keyfile, txfile: txfile, outfile: txfile}
		// The first member gives the transaction its multisig. The second names the policy
		// again, which is accepted because it is the one of the transaction.
		if i < 2 {
			opts.policy = policy
		}
		require.NoError(t, runMultisigSaltedSign(opts), "member %d", i)

		stxns, err := readSignedTxns(txfile)
		require.NoError(t, err)
		require.Len(t, stxns, 1)
		stxn := stxns[0]
		require.True(t, stxn.Sig.Blank())
		require.True(t, stxn.Lsig.Blank())
		require.True(t, stxn.SKsig.Blank())
		require.True(t, stxn.AuthAddr.IsZero())

		// The member's subsig holds its SKsig, and the others are as they were.
		got, err := stxn.Msig.Address()
		require.NoError(t, err)
		require.Equal(t, addr, got)
		require.Equal(t, i+1, stxn.Msig.Signatures())
		require.Equal(t, schemes[i], stxn.Msig.Subsigs[i].SKsig.Scheme)
		require.Equal(t, members[i], stxn.Msig.Subsigs[i].SKsig.Address().String())
		for j := range before {
			if j != i {
				require.True(t, before[j].Equal(stxn.Msig.Subsigs[j]), "member %d changed subsig %d", i, j)
			}
		}
		before = stxn.Msig.Subsigs

		err = saltedMultisigTestVerify(stxn)
		if i < len(keyfiles)-1 {
			require.ErrorContains(t, err, "signed weight below the multisig threshold", "member %d", i)
			continue
		}
		require.NoError(t, err)

		changed := stxn
		changed.Txn.Note = []byte("changed")
		require.Error(t, saltedMultisigTestVerify(changed))
	}
}

// TestMultisigSaltedSignRekeyedSender signs for a sender that is not the multisig, which each
// member has to ask for with --rekeyed: the transaction names the multisig as its authorizer.
func TestMultisigSaltedSignRekeyedSender(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeFalcon512)
	policy, addr := saltedMultisigTestPolicy(t, 2, members...)
	sender := basics.Address(saltedMultisigTestKey(0))
	// The second transaction is of the multisig itself, which --rekeyed still signs for.
	txfile := saltedMultisigTestTxnFile(t, saltedTestTxn(sender), saltedTestTxn(addr))
	refusal := "cannot sign transaction 1: sender " + sender.String() + " is not multisig " + addr.String() +
		": --rekeyed signs for an account that is rekeyed to the multisig"

	unsigned, err := os.ReadFile(txfile)
	require.NoError(t, err)
	require.EqualError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfiles[0], policy: policy, txfile: txfile, outfile: txfile}), refusal)
	require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfiles[0], policy: policy, rekeyed: true, txfile: txfile, outfile: txfile}))

	// The choice of the first member is not the choice of the second.
	once, err := os.ReadFile(txfile)
	require.NoError(t, err)
	require.NotEqual(t, unsigned, once)
	require.EqualError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfiles[1], txfile: txfile, outfile: txfile}), refusal)
	unchanged, err := os.ReadFile(txfile)
	require.NoError(t, err)
	require.Equal(t, once, unchanged)
	require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfiles[1], rekeyed: true, txfile: txfile, outfile: txfile}))

	stxns, err := readSignedTxns(txfile)
	require.NoError(t, err)
	require.Len(t, stxns, 2)
	require.Equal(t, sender, stxns[0].Txn.Sender)
	require.Equal(t, addr, stxns[0].AuthAddr)
	require.Equal(t, addr, stxns[1].Txn.Sender)
	require.True(t, stxns[1].AuthAddr.IsZero())
	for i := range stxns {
		require.NoError(t, saltedMultisigTestVerify(stxns[i]), "transaction %d", i)
	}
}

// TestMultisigSaltedSignOwnAccount has a member sign a file of payments of the multisig that
// ends with a payment from the member's own account. The member's SKsig is over the
// transaction alone, so a node takes it as the authorization of that account, without the
// other members: sign refuses the file unless the member asks for such senders.
func TestMultisigSaltedSignOwnAccount(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	for _, n := range sigSchemeNames {
		dir := t.TempDir()
		keyfiles, members := saltedMultisigTestMembers(t, dir, n.scheme, protocol.SigSchemeEd25519, protocol.SigSchemeEd25519)
		policy, addr := saltedMultisigTestPolicy(t, 2, members...)
		own, err := basics.UnmarshalChecksumAddress(members[0])
		require.NoError(t, err)
		txfile := saltedMultisigTestTxnFile(t, saltedTestTxn(addr), saltedTestTxn(addr), saltedTestTxn(own))
		outfile := filepath.Join(dir, "signed.msgp")

		opts := multisigSaltedSignOptions{keyfile: keyfiles[0], policy: policy, txfile: txfile, outfile: outfile}
		require.EqualError(t, runMultisigSaltedSign(opts), "cannot sign transaction 3: sender "+members[0]+" is not multisig "+addr.String()+
			": --rekeyed signs for an account that is rekeyed to the multisig", n.name)
		require.NoFileExists(t, outfile, n.name)

		// What the refusal keeps from the file: one approval of the three that the threshold
		// needs two of, which is the whole authorization of the member's account.
		opts.rekeyed = true
		require.NoError(t, runMultisigSaltedSign(opts), n.name)
		stxns, err := readSignedTxns(outfile)
		require.NoError(t, err)
		require.ErrorContains(t, saltedMultisigTestVerify(stxns[2]), "signed weight below the multisig threshold", n.name)
		lifted := transactions.SignedTxn{Txn: stxns[2].Txn, SKsig: stxns[2].Msig.Subsigs[0].SKsig}
		require.NoError(t, saltedMultisigTestVerify(lifted), n.name)
		// The same SKsig authorizes nothing of the multisig alone.
		require.ErrorContains(t, saltedMultisigTestVerify(stxns[0]), "signed weight below the multisig threshold", n.name)
	}
}

// TestMultisigSaltedSignSeveralTxns signs a file of two transactions: each gets the policy and
// a signature of its own.
func TestMultisigSaltedSignSeveralTxns(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeEd25519)
	policy, addr := saltedMultisigTestPolicy(t, 2, members...)
	first, second := saltedTestTxn(addr), saltedTestTxn(addr)
	second.Txn.Note = []byte("second")
	txfile := saltedMultisigTestTxnFile(t, first, second)

	for _, keyfile := range keyfiles {
		require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfile, policy: policy, txfile: txfile, outfile: txfile}))
	}

	stxns, err := readSignedTxns(txfile)
	require.NoError(t, err)
	require.Len(t, stxns, 2)
	require.Equal(t, first.Txn, stxns[0].Txn)
	require.Equal(t, second.Txn, stxns[1].Txn)
	for i := range stxns {
		require.NoError(t, saltedMultisigTestVerify(stxns[i]), "transaction %d", i)
	}
	require.NotEqual(t, stxns[0].Msig.Subsigs[0].SKsig.Signature, stxns[1].Msig.Subsigs[0].SKsig.Signature)
}

// TestMultisigSaltedSignRepeatedMember checks that a member listed twice signs both subsigs,
// so that it weighs what nodes count for it.
func TestMultisigSaltedSignRepeatedMember(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeEd25519)
	policy, addr := saltedMultisigTestPolicy(t, 2, members[0], members[1], members[0])
	txfile := saltedMultisigTestTxnFile(t, saltedTestTxn(addr))

	require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfiles[0], policy: policy, txfile: txfile, outfile: txfile}))
	stxns, err := readSignedTxns(txfile)
	require.NoError(t, err)
	subsigs := stxns[0].Msig.Subsigs
	require.False(t, subsigs[0].SKsig.Blank())
	require.True(t, subsigs[1].SKsig.Blank())
	require.True(t, subsigs[0].SKsig.Equal(subsigs[2].SKsig))
	require.NoError(t, saltedMultisigTestVerify(stxns[0]))
}

// TestMultisigSaltedSignAgain checks that a member that signs again replaces its own SKsig
// and no other.
func TestMultisigSaltedSignAgain(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeMLDSA44)
	policy, addr := saltedMultisigTestPolicy(t, 2, members...)
	txfile := saltedMultisigTestTxnFile(t, saltedTestTxn(addr))
	for _, keyfile := range keyfiles {
		require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfile, policy: policy, txfile: txfile, outfile: txfile}))
	}

	// Break the first member's signature in the file.
	stxns, err := readSignedTxns(txfile)
	require.NoError(t, err)
	other := stxns[0].Msig.Subsigs[1]
	stxns[0].Msig.Subsigs[0].SKsig.Signature[0] ^= 1
	require.Error(t, saltedMultisigTestVerify(stxns[0]))
	require.NoError(t, writeSignedTxns(txfile, stxns))

	require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfiles[0], txfile: txfile, outfile: txfile}))
	stxns, err = readSignedTxns(txfile)
	require.NoError(t, err)
	require.NoError(t, saltedMultisigTestVerify(stxns[0]))
	require.True(t, other.Equal(stxns[0].Msig.Subsigs[1]))
}

func TestMultisigSaltedSignAcceptsMnemonic(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	var entropy crypto.Seed
	mnemonic, err := mnemonicFromSeed(entropy)
	require.NoError(t, err)
	signing, err := deriveSaltedSigningMaterialFromEntropy(protocol.SigSchemeFalcon1024, entropy)
	require.NoError(t, err)

	policy, addr := saltedMultisigTestPolicy(t, 1, signing.Public.address().String())
	txfile := saltedMultisigTestTxnFile(t, saltedTestTxn(addr))
	opts := multisigSaltedSignOptions{mnemonic: mnemonic, policy: policy, txfile: txfile, outfile: txfile}
	require.ErrorIs(t, runMultisigSaltedSign(opts), errSaltedSchemeRequired)

	opts.scheme = "f1"
	require.NoError(t, runMultisigSaltedSign(opts))
	stxns, err := readSignedTxns(txfile)
	require.NoError(t, err)
	require.NoError(t, saltedMultisigTestVerify(stxns[0]))
}

// TestMultisigSaltedSignRefusals has one case for each reason sign refuses a file, and checks
// that a refusal writes nothing.
func TestMultisigSaltedSignRefusals(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	ed := protocol.SigSchemeEd25519
	keyfiles, members := saltedMultisigTestMembers(t, dir, ed, ed, ed, ed)
	// The fourth key is a member of neither multisig.
	policy, addr := saltedMultisigTestPolicy(t, 2, members[:3]...)
	otherPolicy, otherAddr := saltedMultisigTestPolicy(t, 1, members[:3]...)

	unsigned := saltedTestTxn(addr)
	signedFile := saltedMultisigTestTxnFile(t, unsigned)
	require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfiles[0], policy: policy, txfile: signedFile, outfile: signedFile}))
	signed, err := readSignedTxns(signedFile)
	require.NoError(t, err)

	withSig, withSKsig, withLsig, withVersion1, withBoth := unsigned, unsigned, unsigned, unsigned, signed[0]
	withSig.Sig[0] = 1
	withSKsig.SKsig = signed[0].Msig.Subsigs[0].SKsig
	withLsig.Lsig.Logic = []byte{1}
	withVersion1.Msig = transactions.MultisigPreimageFromPKs(1, 1, []crypto.PublicKey{saltedMultisigTestKey(0)})
	withBoth.Sig[0] = 1

	// A policy file that holds a signature, one that is no multisig, and one whose members
	// do not reach its threshold.
	policyWithSKsig := filepath.Join(dir, "signed.msig")
	require.NoError(t, os.WriteFile(policyWithSKsig, protocol.Encode(&signed[0].Msig), 0600))
	withSubsigSig, err := readSaltedMultisigPolicy(policy)
	require.NoError(t, err)
	withSubsigSig.Subsigs[2].Sig[0] = 1
	policyWithSig := filepath.Join(dir, "version1signed.msig")
	require.NoError(t, os.WriteFile(policyWithSig, protocol.Encode(&withSubsigSig), 0600))
	policyGarbage := filepath.Join(dir, "garbage.msig")
	require.NoError(t, os.WriteFile(policyGarbage, []byte("garbage"), 0600))
	unreachable, err := readSaltedMultisigPolicy(policy)
	require.NoError(t, err)
	unreachable.Threshold = 4
	policyUnreachable := filepath.Join(dir, "unreachable.msig")
	require.NoError(t, os.WriteFile(policyUnreachable, protocol.Encode(&unreachable), 0600))
	// A policy file that holds another policy after the first, and one that holds a byte more.
	policyBytes, err := os.ReadFile(policy)
	require.NoError(t, err)
	otherPolicyBytes, err := os.ReadFile(otherPolicy)
	require.NoError(t, err)
	policyTwo := filepath.Join(dir, "two.msig")
	require.NoError(t, os.WriteFile(policyTwo, slices.Concat(policyBytes, otherPolicyBytes), 0600))
	policyOneMore := filepath.Join(dir, "onemore.msig")
	require.NoError(t, os.WriteFile(policyOneMore, append(policyBytes, 0), 0600))

	for _, tc := range []struct {
		name    string
		keyfile string
		policy  string
		stxns   []transactions.SignedTxn
		want    string
	}{
		{"no multisig and no policy", keyfiles[0], "", []transactions.SignedTxn{unsigned}, "cannot sign transaction 1: transaction holds no multisig, give one with --policy"},
		{"not a member", keyfiles[3], policy, []transactions.SignedTxn{unsigned}, "cannot sign transaction 1: the key has address " + members[3] + ", which is not a member of multisig " + addr.String()},
		{"not a member of the transaction's multisig", keyfiles[3], "", signed, "which is not a member of multisig " + addr.String()},
		{"another policy", keyfiles[1], otherPolicy, signed, "cannot sign transaction 1: transaction holds multisig " + addr.String() + ", not multisig " + otherAddr.String() + " of --policy"},
		{"Sig", keyfiles[0], policy, []transactions.SignedTxn{withSig}, "transaction holds a signature that is not a multisig"},
		{"Sig and no policy", keyfiles[0], "", []transactions.SignedTxn{withSig}, "transaction holds a signature that is not a multisig"},
		{"SKsig", keyfiles[0], policy, []transactions.SignedTxn{withSKsig}, "transaction holds a signature that is not a multisig"},
		{"Lsig", keyfiles[0], policy, []transactions.SignedTxn{withLsig}, "transaction holds a signature that is not a multisig"},
		{"Sig beside the multisig", keyfiles[1], "", []transactions.SignedTxn{withBoth}, "transaction holds a signature that is not a multisig"},
		{"version 1 multisig", keyfiles[0], "", []transactions.SignedTxn{withVersion1}, "multisig version 1 is not version 2"},
		{"version 1 multisig and a policy", keyfiles[0], policy, []transactions.SignedTxn{withVersion1}, "multisig version 1 is not version 2"},
		{"second transaction", keyfiles[0], policy, []transactions.SignedTxn{unsigned, withSig}, "cannot sign transaction 2: transaction holds a signature that is not a multisig"},
		{"sender that is not the multisig", keyfiles[0], policy, []transactions.SignedTxn{unsigned, saltedTestTxn(otherAddr)}, "cannot sign transaction 2: sender " + otherAddr.String() + " is not multisig " + addr.String()},
		{"policy with an SKsig", keyfiles[0], policyWithSKsig, []transactions.SignedTxn{unsigned}, "multisig of " + policyWithSKsig + " holds a signature of member 1"},
		{"policy with a Sig", keyfiles[0], policyWithSig, []transactions.SignedTxn{unsigned}, "multisig of " + policyWithSig + " holds a signature of member 3"},
		{"policy that is no multisig", keyfiles[0], policyGarbage, []transactions.SignedTxn{unsigned}, "cannot decode multisig from " + policyGarbage},
		{"policy that is no file", keyfiles[0], filepath.Join(dir, "none.msig"), []transactions.SignedTxn{unsigned}, "cannot read multisig from"},
		{"policy below its threshold", keyfiles[0], policyUnreachable, []transactions.SignedTxn{unsigned}, "multisig of " + policyUnreachable + ": members weigh 3 together, below the threshold 4"},
		{"two policies in a file", keyfiles[0], policyTwo, []transactions.SignedTxn{unsigned}, fmt.Sprintf("%s holds %d bytes after its multisig", policyTwo, len(otherPolicyBytes))},
		{"policy and a byte more", keyfiles[0], policyOneMore, []transactions.SignedTxn{unsigned}, policyOneMore + " holds 1 bytes after its multisig"},
	} {
		outfile := filepath.Join(dir, "refused.msgp")
		err := runMultisigSaltedSign(multisigSaltedSignOptions{
			keyfile: tc.keyfile,
			policy:  tc.policy,
			txfile:  saltedMultisigTestTxnFile(t, tc.stxns...),
			outfile: outfile,
		})
		require.ErrorContains(t, err, tc.want, tc.name)
		require.NoFileExists(t, outfile, tc.name)
	}
}

// saltedMultisigTestProgram writes a compiled program that approves every transaction, and
// returns its file and its bytecode.
func saltedMultisigTestProgram(t *testing.T) (string, []byte) {
	t.Helper()
	ops, err := logic.AssembleStringWithVersion("int 1", 1)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "program.tok")
	require.NoError(t, os.WriteFile(file, ops.Program, 0600))
	return file, ops.Program
}

func saltedMultisigTestLogicSigFile(t *testing.T, lsig transactions.LogicSig) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "program.lsig")
	require.NoError(t, os.WriteFile(file, protocol.Encode(&lsig), 0600))
	return file
}

func saltedMultisigTestReadLogicSig(t *testing.T, file string) transactions.LogicSig {
	t.Helper()
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	var lsig transactions.LogicSig
	require.NoError(t, protocol.Decode(data, &lsig))
	return lsig
}

// TestMultisigSaltedSignProgram has one member of each scheme sign a program in turn, for a
// multisig whose threshold needs them all: the first with the program and the policy, the
// others into the LogicSig file. Nodes accept the LogicSig once the last has signed.
func TestMultisigSaltedSignProgram(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	schemes := make([]protocol.SigScheme, len(sigSchemeNames))
	for i, n := range sigSchemeNames {
		schemes[i] = n.scheme
	}
	keyfiles, members := saltedMultisigTestMembers(t, dir, schemes...)
	policy, addr := saltedMultisigTestPolicy(t, uint64(len(members)), members...)
	programFile, program := saltedMultisigTestProgram(t)
	lsigFile := filepath.Join(dir, "program.lsig")

	stxn := saltedTestTxn(addr)
	for i, keyfile := range keyfiles {
		opts := multisigSaltedSignProgramOptions{keyfile: keyfile, lsig: lsigFile, outfile: lsigFile}
		if i == 0 {
			opts = multisigSaltedSignProgramOptions{keyfile: keyfile, policy: policy, program: programFile, outfile: lsigFile}
		}
		require.NoError(t, runMultisigSaltedSignProgram(opts), schemes[i])

		lsig := saltedMultisigTestReadLogicSig(t, lsigFile)
		require.Equal(t, program, lsig.Logic)
		require.True(t, lsig.Sig.Blank() && lsig.Msig.Blank() && lsig.SKsig.Blank())
		lsigAddr, err := lsig.LMsig.Address()
		require.NoError(t, err)
		require.Equal(t, addr, lsigAddr)
		for j, subsig := range lsig.LMsig.Subsigs {
			require.Equal(t, j <= i, !subsig.SKsig.Blank(), "member %d after member %d signed", j, i)
			require.Zero(t, subsig.Sig)
		}

		stxn.Lsig = lsig
		err = saltedMultisigTestVerify(stxn)
		if i < len(keyfiles)-1 {
			require.ErrorContains(t, err, "signed weight below the multisig threshold")
		} else {
			require.NoError(t, err)
		}
	}

	// The policy file holds no signature.
	_, err := readSaltedMultisigPolicy(policy)
	require.NoError(t, err)

	// Each member signed the program for the multisig: its SKsig delegates neither the
	// member's own account nor a transaction's authorization.
	proto := config.Consensus[protocol.ConsensusFuture]
	for i, subsig := range stxn.Lsig.LMsig.Subsigs {
		member := basics.Address(subsig.Key)
		require.NoError(t, subsig.SKsig.Verify(proto, logic.MultisigProgram{Addr: crypto.Digest(addr), Program: program}, member), schemes[i])
		require.Error(t, subsig.SKsig.Verify(proto, logic.MultisigProgram{Addr: crypto.Digest(member), Program: program}, member), schemes[i])
		require.Error(t, subsig.SKsig.Verify(proto, logic.SKsigDelegatedProgram{Addr: member, Program: program}, member), schemes[i])
		require.Error(t, subsig.SKsig.Verify(proto, logic.Program(program), member), schemes[i])
	}

	// The LogicSig authorizes an account rekeyed to the multisig, and no other program.
	rekeyed := saltedTestTxn(basics.Address{1})
	rekeyed.AuthAddr = addr
	rekeyed.Lsig = stxn.Lsig
	require.NoError(t, saltedMultisigTestVerify(rekeyed))
	other, err := logic.AssembleStringWithVersion("int 2", 1)
	require.NoError(t, err)
	otherProgram := stxn
	otherProgram.Lsig.Logic = other.Program
	require.ErrorContains(t, saltedMultisigTestVerify(otherProgram), "logic multisig validation failed")

	// A transaction pays for the multisig of its LogicSig: here four minimum fees, the
	// surcharge of ML-DSA-87, which is more than the bytes cost.
	_, needed, err := saltedMultisigTxnFee(proto, stxn)
	require.NoError(t, err)
	require.Equal(t, uint64(5000), needed.Raw)

	// A member that signs again keeps the arguments of the file and the other SKsigs.
	withArgs := stxn.Lsig
	withArgs.Args = [][]byte{{7}}
	argsFile := saltedMultisigTestLogicSigFile(t, withArgs)
	require.NoError(t, runMultisigSaltedSignProgram(multisigSaltedSignProgramOptions{keyfile: keyfiles[0], lsig: argsFile, outfile: argsFile}))
	again := saltedMultisigTestReadLogicSig(t, argsFile)
	require.Equal(t, withArgs.Args, again.Args)
	for i := range again.LMsig.Subsigs[1:] {
		require.True(t, again.LMsig.Subsigs[i+1].Equal(withArgs.LMsig.Subsigs[i+1]), schemes[i+1])
	}
	again.Args = nil
	stxn.Lsig = again
	require.NoError(t, saltedMultisigTestVerify(stxn))
}

func TestMultisigSaltedSignProgramAcceptsMnemonic(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	var entropy crypto.Seed
	mnemonic, err := mnemonicFromSeed(entropy)
	require.NoError(t, err)
	signing, err := deriveSaltedSigningMaterialFromEntropy(protocol.SigSchemeMLDSA44, entropy)
	require.NoError(t, err)

	policy, addr := saltedMultisigTestPolicy(t, 1, signing.Public.address().String())
	programFile, _ := saltedMultisigTestProgram(t)
	lsigFile := filepath.Join(t.TempDir(), "program.lsig")
	opts := multisigSaltedSignProgramOptions{mnemonic: mnemonic, policy: policy, program: programFile, outfile: lsigFile}
	require.ErrorIs(t, runMultisigSaltedSignProgram(opts), errSaltedSchemeRequired)

	opts.scheme = "m4"
	require.NoError(t, runMultisigSaltedSignProgram(opts))
	stxn := saltedTestTxn(addr)
	stxn.Lsig = saltedMultisigTestReadLogicSig(t, lsigFile)
	require.NoError(t, saltedMultisigTestVerify(stxn))
}

// TestMultisigSaltedSignProgramRefusals has one case for each reason sign-program refuses,
// and checks that a refusal writes nothing.
func TestMultisigSaltedSignProgramRefusals(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	ed := protocol.SigSchemeEd25519
	keyfiles, members := saltedMultisigTestMembers(t, dir, ed, ed, ed)
	// The third key is no member.
	policy, addr := saltedMultisigTestPolicy(t, 2, members[:2]...)
	programFile, _ := saltedMultisigTestProgram(t)
	signedFile := filepath.Join(dir, "signed.lsig")
	require.NoError(t, runMultisigSaltedSignProgram(multisigSaltedSignProgramOptions{keyfile: keyfiles[0], policy: policy, program: programFile, outfile: signedFile}))
	signed := saltedMultisigTestReadLogicSig(t, signedFile)

	withSig, withMsig, withSKsig, noProgram, noMultisig, version1, unreachable := signed, signed, signed, signed, signed, signed, signed
	withSig.Sig[0] = 1
	withMsig.Msig = transactions.MultisigPreimageFromPKs(1, 1, []crypto.PublicKey{saltedMultisigTestKey(0)})
	withSKsig.SKsig = signed.LMsig.Subsigs[0].SKsig
	noProgram.Logic = nil
	noMultisig.LMsig = transactions.MultisigSig{}
	version1.LMsig = transactions.MultisigPreimageFromPKs(1, 1, []crypto.PublicKey{saltedMultisigTestKey(0)})
	unreachable.LMsig.Threshold = math.MaxUint64
	garbage := filepath.Join(dir, "garbage.lsig")
	require.NoError(t, os.WriteFile(garbage, []byte("garbage"), 0600))
	none := filepath.Join(dir, "none")

	source := filepath.Join(dir, "program.teal")
	require.NoError(t, os.WriteFile(source, []byte("int 1"), 0600))
	empty := filepath.Join(dir, "empty.tok")
	require.NoError(t, os.WriteFile(empty, nil, 0600))
	policyWithSKsig := filepath.Join(dir, "signed.msig")
	require.NoError(t, os.WriteFile(policyWithSKsig, protocol.Encode(&signed.LMsig), 0600))
	// Files that hold the policy twice, the LogicSig twice, and the LogicSig and a byte more.
	policyBytes, err := os.ReadFile(policy)
	require.NoError(t, err)
	policyTwice := filepath.Join(dir, "twice.msig")
	require.NoError(t, os.WriteFile(policyTwice, slices.Concat(policyBytes, policyBytes), 0600))
	signedBytes := protocol.Encode(&signed)
	twice := filepath.Join(dir, "twice.lsig")
	require.NoError(t, os.WriteFile(twice, slices.Concat(signedBytes, signedBytes), 0600))
	oneMore := filepath.Join(dir, "onemore.lsig")
	require.NoError(t, os.WriteFile(oneMore, append(slices.Clone(signedBytes), 0), 0600))

	const usage = "give --program with --policy to sign first, or --lsig alone to add a signature"
	notMember := "cannot sign program: the key has address " + members[2] + ", which is not a member of multisig " + addr.String()
	otherSignature := " holds a signature that is not a multisig in LMsig"
	for _, tc := range []struct {
		name string
		opts multisigSaltedSignProgramOptions
		want string
	}{
		{"neither a program nor a LogicSig", multisigSaltedSignProgramOptions{keyfile: keyfiles[0]}, usage},
		{"program without a policy", multisigSaltedSignProgramOptions{keyfile: keyfiles[0], program: programFile}, usage},
		{"policy alone", multisigSaltedSignProgramOptions{keyfile: keyfiles[0], policy: policy}, usage},
		{"program and LogicSig", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], policy: policy, program: programFile, lsig: signedFile}, usage},
		{"LogicSig and policy", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], policy: policy, lsig: signedFile}, usage},
		{"LogicSig and program", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], program: programFile, lsig: signedFile}, usage},
		{"no key", multisigSaltedSignProgramOptions{policy: policy, program: programFile}, "must specify --keyfile or --mnemonic"},
		{"not a member, signing first", multisigSaltedSignProgramOptions{keyfile: keyfiles[2], policy: policy, program: programFile}, notMember},
		{"not a member, adding a signature", multisigSaltedSignProgramOptions{keyfile: keyfiles[2], lsig: signedFile}, notMember},
		{"TEAL source", multisigSaltedSignProgramOptions{keyfile: keyfiles[0], policy: policy, program: source}, "looks like TEAL source"},
		{"empty program", multisigSaltedSignProgramOptions{keyfile: keyfiles[0], policy: policy, program: empty}, "program is empty"},
		{"program that is no file", multisigSaltedSignProgramOptions{keyfile: keyfiles[0], policy: policy, program: none}, "cannot read program from " + none},
		{"policy with an SKsig", multisigSaltedSignProgramOptions{keyfile: keyfiles[0], policy: policyWithSKsig, program: programFile}, "multisig of " + policyWithSKsig + " holds a signature of member 1"},
		{"policy that is no file", multisigSaltedSignProgramOptions{keyfile: keyfiles[0], policy: none, program: programFile}, "cannot read multisig from " + none},
		{"LogicSig that is no file", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: none}, "cannot read LogicSig from " + none},
		{"LogicSig that is none", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: garbage}, "cannot decode LogicSig from " + garbage},
		{"LogicSig without a program", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: saltedMultisigTestLogicSigFile(t, noProgram)}, " holds no program"},
		{"LogicSig with a Sig", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: saltedMultisigTestLogicSigFile(t, withSig)}, otherSignature},
		{"LogicSig with an Msig", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: saltedMultisigTestLogicSigFile(t, withMsig)}, otherSignature},
		{"LogicSig with an SKsig", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: saltedMultisigTestLogicSigFile(t, withSKsig)}, otherSignature},
		{"LogicSig without a multisig", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: saltedMultisigTestLogicSigFile(t, noMultisig)}, " holds no multisig in LMsig"},
		{"LogicSig with a version 1 multisig", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: saltedMultisigTestLogicSigFile(t, version1)}, "multisig version 1 is not version 2"},
		{"LogicSig with a multisig below its threshold", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: saltedMultisigTestLogicSigFile(t, unreachable)}, ", below the threshold 18446744073709551615"},
		{"policy twice in a file", multisigSaltedSignProgramOptions{keyfile: keyfiles[0], policy: policyTwice, program: programFile}, fmt.Sprintf("%s holds %d bytes after its multisig", policyTwice, len(policyBytes))},
		{"LogicSig twice in a file", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: twice}, fmt.Sprintf("%s holds %d bytes after its LogicSig", twice, len(signedBytes))},
		{"LogicSig and a byte more", multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: oneMore}, oneMore + " holds 1 bytes after its LogicSig"},
	} {
		tc.opts.outfile = filepath.Join(dir, "refused.lsig")
		require.ErrorContains(t, runMultisigSaltedSignProgram(tc.opts), tc.want, tc.name)
		require.NoFileExists(t, tc.opts.outfile, tc.name)
	}

	// A refused file that is also the output keeps both of its LogicSigs.
	require.Error(t, runMultisigSaltedSignProgram(multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: twice, outfile: twice}))
	kept, err := os.ReadFile(twice)
	require.NoError(t, err)
	require.Equal(t, slices.Concat(signedBytes, signedBytes), kept)

	// The second member completes the LogicSig of the first.
	require.NoError(t, runMultisigSaltedSignProgram(multisigSaltedSignProgramOptions{keyfile: keyfiles[1], lsig: signedFile, outfile: signedFile}))
	stxn := saltedTestTxn(addr)
	stxn.Lsig = saltedMultisigTestReadLogicSig(t, signedFile)
	require.NoError(t, saltedMultisigTestVerify(stxn))
}

// saltedMultisigTestRekeyed tells whether a sender of stxns is not the multisig of policy, as a
// member that signs them has to tell sign.
func saltedMultisigTestRekeyed(t *testing.T, policy string, stxns []transactions.SignedTxn) bool {
	t.Helper()
	msig, err := readSaltedMultisigPolicy(policy)
	require.NoError(t, err)
	addr, err := msig.Address()
	require.NoError(t, err)
	return slices.ContainsFunc(stxns, func(stxn transactions.SignedTxn) bool { return stxn.Txn.Sender != addr })
}

// saltedMultisigTestSignCopies has each member sign its own copy of the unsigned stxns, and
// returns the files in the order of keyfiles.
func saltedMultisigTestSignCopies(t *testing.T, policy string, keyfiles []string, stxns ...transactions.SignedTxn) []string {
	t.Helper()
	unsigned := saltedMultisigTestTxnFile(t, stxns...)
	rekeyed := saltedMultisigTestRekeyed(t, policy, stxns)
	var copies []string
	for i, keyfile := range keyfiles {
		signed := filepath.Join(t.TempDir(), fmt.Sprintf("signed%d.msgp", i))
		require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfile, policy: policy, rekeyed: rekeyed, txfile: unsigned, outfile: signed}))
		copies = append(copies, signed)
	}
	return copies
}

// TestMultisigSaltedMerge has three members sign copies of two transactions apart, and
// merges the copies into transactions that a node accepts.
func TestMultisigSaltedMerge(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeFalcon512, protocol.SigSchemeMLDSA44)
	policy, addr := saltedMultisigTestPolicy(t, 3, members...)
	first, second := saltedTestTxn(addr), saltedTestTxn(addr)
	second.Txn.Note = []byte("second")
	copies := saltedMultisigTestSignCopies(t, policy, keyfiles, first, second)

	var signed [][]transactions.SignedTxn
	for _, signedCopy := range copies {
		stxns, err := readSignedTxns(signedCopy)
		require.NoError(t, err)
		signed = append(signed, stxns)
	}

	// Two of the three: each transaction holds the two SKsigs, and lacks weight.
	outfile := filepath.Join(t.TempDir(), "merged.msgp")
	require.NoError(t, runMultisigSaltedMerge([]string{copies[2], copies[0]}, outfile))
	merged, err := readSignedTxns(outfile)
	require.NoError(t, err)
	require.Len(t, merged, 2)
	for i := range merged {
		require.Equal(t, signed[0][i].Txn, merged[i].Txn)
		subsigs := merged[i].Msig.Subsigs
		require.True(t, subsigs[0].Equal(signed[0][i].Msig.Subsigs[0]))
		require.True(t, subsigs[1].SKsig.Blank())
		require.True(t, subsigs[2].Equal(signed[2][i].Msig.Subsigs[2]))
		require.ErrorContains(t, saltedMultisigTestVerify(merged[i]), "signed weight below the multisig threshold")
	}

	// The third into the merged file, written over it.
	require.NoError(t, runMultisigSaltedMerge([]string{outfile, copies[1]}, outfile))
	merged, err = readSignedTxns(outfile)
	require.NoError(t, err)
	for i := range merged {
		require.Equal(t, 3, merged[i].Msig.Signatures())
		require.NoError(t, saltedMultisigTestVerify(merged[i]), "transaction %d", i)
	}

	// All three at once give the same file.
	atOnce := filepath.Join(t.TempDir(), "merged.msgp")
	require.NoError(t, runMultisigSaltedMerge(copies, atOnce))
	want, err := os.ReadFile(outfile)
	require.NoError(t, err)
	got, err := os.ReadFile(atOnce)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

// TestMultisigSaltedMergeSameMember merges two files with a signature of the same member:
// the SKsig of the file named first is kept.
func TestMultisigSaltedMergeSameMember(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	// ML-DSA signatures are hedged, so the member's two SKsigs differ.
	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeMLDSA44)
	policy, addr := saltedMultisigTestPolicy(t, 1, members...)
	sender := basics.Address(saltedMultisigTestKey(0))
	copies := saltedMultisigTestSignCopies(t, policy, []string{keyfiles[0], keyfiles[0]}, saltedTestTxn(sender))

	var signed []transactions.SignedTxn
	for _, signedCopy := range copies {
		stxns, err := readSignedTxns(signedCopy)
		require.NoError(t, err)
		signed = append(signed, stxns[0])
	}
	require.False(t, signed[0].Msig.Subsigs[0].Equal(signed[1].Msig.Subsigs[0]))

	outfile := filepath.Join(t.TempDir(), "merged.msgp")
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		require.NoError(t, runMultisigSaltedMerge([]string{copies[order[0]], copies[order[1]]}, outfile))
		merged, err := readSignedTxns(outfile)
		require.NoError(t, err)
		require.True(t, merged[0].Msig.Subsigs[0].Equal(signed[order[0]].Msig.Subsigs[0]))
		// The sender is rekeyed to the multisig, and the merged transaction still says so.
		require.Equal(t, addr, merged[0].AuthAddr)
		require.NoError(t, saltedMultisigTestVerify(merged[0]))
	}
}

// TestMultisigSaltedMergeRefusals has one case for each reason merge refuses its files, and
// checks that a refusal writes nothing.
func TestMultisigSaltedMergeRefusals(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	keyfiles, members := saltedMultisigTestMembers(t, dir, protocol.SigSchemeEd25519, protocol.SigSchemeEd25519)
	policy, addr := saltedMultisigTestPolicy(t, 2, members...)
	otherPolicy, otherAddr := saltedMultisigTestPolicy(t, 1, members...)

	unsigned := saltedTestTxn(addr)
	otherTxn := saltedTestTxn(addr)
	otherTxn.Txn.Note = []byte("other")
	signedBy := func(keyfile, policy string, stxns ...transactions.SignedTxn) string {
		return saltedMultisigTestSignCopies(t, policy, []string{keyfile}, stxns...)[0]
	}
	a, b := signedBy(keyfiles[0], policy, unsigned), signedBy(keyfiles[1], policy, unsigned)

	signed, err := readSignedTxns(a)
	require.NoError(t, err)
	withSig, withVersion1 := signed[0], unsigned
	withSig.Sig[0] = 1
	withVersion1.Msig = transactions.MultisigPreimageFromPKs(1, 1, []crypto.PublicKey{saltedMultisigTestKey(0)})
	none := filepath.Join(dir, "none.msgp")

	for _, tc := range []struct {
		name    string
		txfiles []string
		want    string
	}{
		{"another transaction", []string{a, signedBy(keyfiles[1], policy, otherTxn)}, "transaction " + otherTxn.Txn.ID().String() + " is not transaction " + unsigned.Txn.ID().String()},
		{"another multisig", []string{a, signedBy(keyfiles[1], otherPolicy, unsigned)}, "multisig " + otherAddr.String() + " is not multisig " + addr.String()},
		{"more transactions", []string{a, signedBy(keyfiles[1], policy, unsigned, otherTxn)}, "holds 2 transactions and " + a + " holds 1"},
		{"fewer transactions", []string{signedBy(keyfiles[1], policy, unsigned, otherTxn), b}, b + " holds 1 transactions and"},
		{"second transaction", []string{signedBy(keyfiles[0], policy, unsigned, unsigned), signedBy(keyfiles[1], policy, unsigned, otherTxn)}, "cannot merge transaction 2 of"},
		{"no multisig in a later file", []string{a, saltedMultisigTestTxnFile(t, unsigned)}, "transaction holds no multisig"},
		{"no multisig in the first file", []string{saltedMultisigTestTxnFile(t, unsigned), b}, "transaction holds no multisig"},
		{"Sig in a later file", []string{b, saltedMultisigTestTxnFile(t, withSig)}, "transaction holds a signature that is not a multisig"},
		{"Sig in the first file", []string{saltedMultisigTestTxnFile(t, withSig), b}, "transaction holds a signature that is not a multisig"},
		{"version 1 multisig", []string{a, saltedMultisigTestTxnFile(t, withVersion1)}, "multisig version 1 is not version 2"},
		{"no first file", []string{none, a}, "cannot read transactions from " + none},
		{"no later file", []string{a, b, none}, "cannot read transactions from " + none},
	} {
		outfile := filepath.Join(dir, "refused.msgp")
		require.ErrorContains(t, runMultisigSaltedMerge(tc.txfiles, outfile), tc.want, tc.name)
		require.NoFileExists(t, outfile, tc.name)
	}
}

// saltedMultisigTestSignAll has every member sign stxns in turn, and returns the file.
func saltedMultisigTestSignAll(t *testing.T, policy string, keyfiles []string, stxns ...transactions.SignedTxn) string {
	t.Helper()
	txfile := saltedMultisigTestTxnFile(t, stxns...)
	rekeyed := saltedMultisigTestRekeyed(t, policy, stxns)
	for _, keyfile := range keyfiles {
		require.NoError(t, runMultisigSaltedSign(multisigSaltedSignOptions{keyfile: keyfile, policy: policy, rekeyed: rekeyed, txfile: txfile, outfile: txfile}))
	}
	return txfile
}

// saltedMultisigTestFee returns what a transaction needs with a multisig that the fee counts
// as size bytes, its encoded size when its signatures are all Ed25519: the minimum fee of
// 1,000 microAlgos, and 0.0001 of it for each byte of the multisig, rounded up.
func saltedMultisigTestFee(size int) uint64 {
	return 1000 + uint64(size+9)/10
}

// TestMultisigSaltedPrune takes a 2-of-3 that all three members signed, two with Ed25519 and
// one with Falcon-1024, to the two Ed25519 signatures: the transaction pays for those, and
// not for the three.
func TestMultisigSaltedPrune(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeFalcon1024, protocol.SigSchemeEd25519)
	policy, addr := saltedMultisigTestPolicy(t, 2, members...)
	stxn := saltedTestTxn(addr)
	stxn.Txn.Fee.Raw = 1038
	txfile := saltedMultisigTestSignAll(t, policy, keyfiles, stxn)
	signed, err := readSignedTxns(txfile)
	require.NoError(t, err)

	// With the three signatures the transaction needs three times the minimum fee, for the
	// Falcon-1024 signature.
	outfile := filepath.Join(t.TempDir(), "pruned.msgp")
	var report bytes.Buffer
	err = runMultisigSaltedPrune(txfile, outfile, members, &report)
	require.ErrorContains(t, err, "cannot prune transaction 1: fee of 1038 microAlgos is below the 3000 that the transaction needs with a multisig of")
	require.NoFileExists(t, outfile)
	require.Empty(t, report.String())

	require.NoError(t, runMultisigSaltedPrune(txfile, outfile, []string{members[2], members[0]}, &report))
	pruned, err := readSignedTxns(outfile)
	require.NoError(t, err)
	require.Len(t, pruned, 1)
	require.Equal(t, signed[0].Txn, pruned[0].Txn)
	subsigs := pruned[0].Msig.Subsigs
	require.True(t, subsigs[0].Equal(signed[0].Msig.Subsigs[0]))
	require.True(t, subsigs[1].SKsig.Blank())
	require.Equal(t, signed[0].Msig.Subsigs[1].Key, subsigs[1].Key)
	require.True(t, subsigs[2].Equal(signed[0].Msig.Subsigs[2]))
	require.NoError(t, saltedMultisigTestVerify(pruned[0]))

	size := len(protocol.Encode(&pruned[0].Msig))
	require.Equal(t, 380, size)
	require.Equal(t, uint64(1038), saltedMultisigTestFee(size))
	require.Equal(t, "Transaction "+stxn.Txn.ID().String()+": multisig of 380 bytes, signed weight 2 (threshold 2), fee 1038 microAlgos (needs 1038)\n", report.String())

	// One microAlgo below what the pruned transaction needs.
	stxn.Txn.Fee.Raw = 1037
	txfile = saltedMultisigTestSignAll(t, policy, []string{keyfiles[0], keyfiles[2]}, stxn)
	err = runMultisigSaltedPrune(txfile, outfile, []string{members[0], members[2]}, io.Discard)
	require.EqualError(t, err, "cannot prune transaction 1: fee of 1037 microAlgos is below the 1038 that the transaction needs with a multisig of 380 bytes")
}

// TestMultisigSaltedPruneToSizeCap takes an 8-of-9 of Falcon-1024 members that all nine
// signed, which is larger than nodes accept, to eight signatures.
func TestMultisigSaltedPruneToSizeCap(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	schemes := make([]protocol.SigScheme, 9)
	for i := range schemes {
		schemes[i] = protocol.SigSchemeFalcon1024
	}
	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), schemes...)
	policy, addr := saltedMultisigTestPolicy(t, 8, members...)
	stxn := saltedTestTxn(addr)
	stxn.Txn.Fee.Raw = 4000
	txfile := saltedMultisigTestSignAll(t, policy, keyfiles, stxn)

	proto := saltedMultisigProto()
	require.Equal(t, uint64(27050), proto.MaxMultisigV2Size)
	signed, err := readSignedTxns(txfile)
	require.NoError(t, err)
	require.Greater(t, uint64(len(protocol.Encode(&signed[0].Msig))), proto.MaxMultisigV2Size)
	require.ErrorContains(t, saltedMultisigTestVerify(signed[0]), "multisig larger than the protocol allows")

	outfile := filepath.Join(t.TempDir(), "pruned.msgp")
	err = runMultisigSaltedPrune(txfile, outfile, members, io.Discard)
	require.ErrorContains(t, err, fmt.Sprintf("cannot prune transaction 1: multisig of %d bytes (the protocol allows 27050) with signed weight 9 (threshold 8): multisig larger than the protocol allows", len(protocol.Encode(&signed[0].Msig))))
	require.NoFileExists(t, outfile)

	var report bytes.Buffer
	require.NoError(t, runMultisigSaltedPrune(txfile, outfile, members[1:], &report))
	pruned, err := readSignedTxns(outfile)
	require.NoError(t, err)
	require.Equal(t, 8, pruned[0].Msig.Signatures())
	require.True(t, pruned[0].Msig.Subsigs[0].SKsig.Blank())
	require.NoError(t, saltedMultisigTestVerify(pruned[0]))

	// The multisig costs more by the byte than the largest surcharge of its signatures, and
	// the fee counts each Falcon signature at the largest size of its scheme.
	size := len(protocol.Encode(&pruned[0].Msig))
	require.Less(t, uint64(size), proto.MaxMultisigV2Size)
	require.Greater(t, size, 24000)
	counted := size
	for _, subsig := range pruned[0].Msig.Subsigs[1:] {
		counted += crypto.Falcon1024MaxSignatureSize - len(subsig.SKsig.Signature)
	}
	require.Greater(t, counted, size)
	require.Equal(t, fmt.Sprintf("Transaction %s: multisig of %d bytes, signed weight 8 (threshold 8), fee 4000 microAlgos (needs %d)\n", stxn.Txn.ID(), size, saltedMultisigTestFee(counted)), report.String())
}

// TestMultisigSaltedPruneRefusals has one case for each reason prune refuses a file besides
// the size and the fee, and checks that a refusal writes nothing.
func TestMultisigSaltedPruneRefusals(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	keyfiles, members := saltedMultisigTestMembers(t, dir, protocol.SigSchemeEd25519, protocol.SigSchemeFalcon512, protocol.SigSchemeEd25519, protocol.SigSchemeEd25519)
	// The fourth key is no member.
	policy, addr := saltedMultisigTestPolicy(t, 2, members[:3]...)
	stxn := saltedTestTxn(addr)
	stxn.Txn.Fee.Raw = 5000
	signed, err := readSignedTxns(saltedMultisigTestSignAll(t, policy, keyfiles[:2], stxn))
	require.NoError(t, err)

	badEd25519, badFalcon, badAuthAddr, withSig := signed[0], signed[0], signed[0], signed[0]
	badEd25519.Msig.Subsigs = append([]transactions.MultisigSubsig(nil), signed[0].Msig.Subsigs...)
	badEd25519.Msig.Subsigs[0].SKsig.Signature = bytes.Clone(signed[0].Msig.Subsigs[0].SKsig.Signature)
	badEd25519.Msig.Subsigs[0].SKsig.Signature[0] ^= 1
	badFalcon.Msig.Subsigs = append([]transactions.MultisigSubsig(nil), signed[0].Msig.Subsigs...)
	badFalcon.Msig.Subsigs[1].SKsig.Signature = bytes.Clone(signed[0].Msig.Subsigs[1].SKsig.Signature)
	badFalcon.Msig.Subsigs[1].SKsig.Signature[20] ^= 1
	badAuthAddr.AuthAddr = basics.Address(saltedMultisigTestKey(0))
	withSig.Sig[0] = 1

	for _, tc := range []struct {
		name    string
		stxn    transactions.SignedTxn
		members []string
		want    string
	}{
		{"weight", signed[0], members[:1], "with signed weight 1 (threshold 2): signed weight below the multisig threshold"},
		{"member that has not signed", signed[0], []string{members[0], members[2]}, "cannot prune transaction 1: member " + members[2] + " has not signed"},
		{"no member", signed[0], []string{members[0], members[3]}, "cannot prune transaction 1: " + members[3] + " is not a member of multisig " + addr.String()},
		{"no address", signed[0], []string{members[0], "member"}, `cannot parse member address "member"`},
		{"Ed25519 signature", badEd25519, members[:2], "with signed weight 2 (threshold 2): At least one signature didn't pass verification"},
		{"Falcon signature", badFalcon, members[:2], "with signed weight 2 (threshold 2): "},
		{"AuthAddr", badAuthAddr, members[:2], "cannot prune transaction 1: sender is multisig " + addr.String() + ", and AuthAddr is not empty"},
		{"Sig beside the multisig", withSig, members[:2], "transaction holds a signature that is not a multisig"},
		{"no multisig", stxn, members[:2], "transaction holds no multisig"},
	} {
		outfile := filepath.Join(dir, "refused.msgp")
		var report bytes.Buffer
		err := runMultisigSaltedPrune(saltedMultisigTestTxnFile(t, tc.stxn), outfile, tc.members, &report)
		require.ErrorContains(t, err, tc.want, tc.name)
		require.NoFileExists(t, outfile, tc.name)
		require.Empty(t, report.String(), tc.name)
	}

	// A file is refused for its second transaction as well, and the first is not written.
	outfile := filepath.Join(dir, "refused.msgp")
	err = runMultisigSaltedPrune(saltedMultisigTestTxnFile(t, signed[0], badFalcon), outfile, members[:2], io.Discard)
	require.ErrorContains(t, err, "cannot prune transaction 2: ")
	require.NoFileExists(t, outfile)
}

// TestMultisigSaltedAuthAddr checks that merge and prune refuse a transaction for its AuthAddr
// when nodes do. AuthAddr is outside what the members sign, so a file that sign did not write
// can hold a wrong one under valid signatures.
func TestMultisigSaltedAuthAddr(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeEd25519)
	policy, addr := saltedMultisigTestPolicy(t, 2, members...)
	sender, other := basics.Address(saltedMultisigTestKey(0)), basics.Address(saltedMultisigTestKey(1))
	fromMultisig, fromRekeyed := saltedTestTxn(addr), saltedTestTxn(sender)
	fromMultisig.Txn.Fee.Raw, fromRekeyed.Txn.Fee.Raw = 5000, 5000

	ofMultisig := "sender is multisig " + addr.String() + ", and AuthAddr is not empty"
	ofRekeyed := "sender " + sender.String() + " is not multisig " + addr.String() + ", which AuthAddr does not name"
	for _, tc := range []struct {
		name     string
		stxn     transactions.SignedTxn
		authAddr basics.Address
		want     string
	}{
		{"multisig, none", fromMultisig, basics.Address{}, ""},
		{"multisig, itself", fromMultisig, addr, ofMultisig},
		{"multisig, another account", fromMultisig, other, ofMultisig},
		{"rekeyed, the multisig", fromRekeyed, addr, ""},
		{"rekeyed, none", fromRekeyed, basics.Address{}, ofRekeyed},
		{"rekeyed, itself", fromRekeyed, sender, ofRekeyed},
		{"rekeyed, another account", fromRekeyed, other, ofRekeyed},
	} {
		dir := t.TempDir()
		withAuthAddr := func(txfile string) transactions.SignedTxn {
			stxns, err := readSignedTxns(txfile)
			require.NoError(t, err, tc.name)
			stxns[0].AuthAddr = tc.authAddr
			return stxns[0]
		}

		// The verdict of nodes on the transaction that both members signed.
		signed := withAuthAddr(saltedMultisigTestSignAll(t, policy, keyfiles, tc.stxn))
		if tc.want == "" {
			require.NoError(t, saltedMultisigTestVerify(signed), tc.name)
		} else {
			require.Error(t, saltedMultisigTestVerify(signed), tc.name)
		}

		pruned := filepath.Join(dir, "pruned.msgp")
		err := runMultisigSaltedPrune(saltedMultisigTestTxnFile(t, signed), pruned, members, io.Discard)
		if tc.want == "" {
			require.NoError(t, err, tc.name)
		} else {
			require.EqualError(t, err, "cannot prune transaction 1: "+tc.want, tc.name)
			require.NoFileExists(t, pruned, tc.name)
		}

		// Each member signs a copy, and the copy of the second gets the AuthAddr: merge
		// refuses it in the file named first, whose AuthAddr it would keep, and in a later one.
		copies := saltedMultisigTestSignCopies(t, policy, keyfiles, tc.stxn)
		copies[1] = saltedMultisigTestTxnFile(t, withAuthAddr(copies[1]))
		for _, txfiles := range [][]string{{copies[0], copies[1]}, {copies[1], copies[0]}} {
			merged := filepath.Join(dir, "merged.msgp")
			err = runMultisigSaltedMerge(txfiles, merged)
			if tc.want == "" {
				require.NoError(t, err, tc.name)
				continue
			}
			require.EqualError(t, err, "cannot merge transaction 1 of "+txfiles[1]+" into the one of "+txfiles[0]+": "+tc.want, tc.name)
			require.NoFileExists(t, merged, tc.name)
		}
	}
}

// TestMultisigSaltedPruneDropsOtherSKsigs checks that an SKsig of a member that is not named
// is removed whatever it holds: the multisig is valid without it.
func TestMultisigSaltedPruneDropsOtherSKsigs(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeEd25519, protocol.SigSchemeEd25519)
	policy, addr := saltedMultisigTestPolicy(t, 2, members...)
	stxn := saltedTestTxn(addr)
	stxn.Txn.Fee.Raw = 2000
	signed, err := readSignedTxns(saltedMultisigTestSignAll(t, policy, keyfiles, stxn))
	require.NoError(t, err)
	signed[0].Msig.Subsigs[1].SKsig.Signature[0] ^= 1
	require.Error(t, saltedMultisigTestVerify(signed[0]))
	txfile := saltedMultisigTestTxnFile(t, signed[0])

	outfile := filepath.Join(t.TempDir(), "pruned.msgp")
	require.Error(t, runMultisigSaltedPrune(txfile, outfile, members, io.Discard))
	require.NoError(t, runMultisigSaltedPrune(txfile, outfile, []string{members[0], members[2]}, io.Discard))
	pruned, err := readSignedTxns(outfile)
	require.NoError(t, err)
	require.Equal(t, 2, pruned[0].Msig.Signatures())
	require.NoError(t, saltedMultisigTestVerify(pruned[0]))
}

// TestMultisigSaltedPruneRepeatedMember names once a member that the multisig lists twice:
// the threshold needs both its subsigs, which keep their SKsig, and it has the weight of both.
func TestMultisigSaltedPruneRepeatedMember(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeEd25519)
	policy, addr := saltedMultisigTestPolicy(t, 2, members[0], members[1], members[0])
	stxn := saltedTestTxn(addr)
	stxn.Txn.Fee.Raw = 2000
	txfile := saltedMultisigTestSignAll(t, policy, keyfiles, stxn)

	outfile := filepath.Join(t.TempDir(), "pruned.msgp")
	var report bytes.Buffer
	require.NoError(t, runMultisigSaltedPrune(txfile, outfile, members[:1], &report))
	require.Contains(t, report.String(), "signed weight 2 (threshold 2)")
	pruned, err := readSignedTxns(outfile)
	require.NoError(t, err)
	subsigs := pruned[0].Msig.Subsigs
	require.False(t, subsigs[0].SKsig.Blank())
	require.True(t, subsigs[1].SKsig.Blank())
	require.False(t, subsigs[2].SKsig.Blank())
	require.NoError(t, saltedMultisigTestVerify(pruned[0]))

	// With an SKsig in the first of its subsigs alone, as another tool can leave it, the
	// member has signed and weighs 1.
	signed, err := readSignedTxns(txfile)
	require.NoError(t, err)
	signed[0].Msig.Subsigs[2].SKsig = transactions.SaltedKeySig{}
	report.Reset()
	require.NoError(t, runMultisigSaltedPrune(saltedMultisigTestTxnFile(t, signed[0]), outfile, members, &report))
	require.Contains(t, report.String(), "signed weight 2 (threshold 2)")
	require.ErrorContains(t, runMultisigSaltedPrune(saltedMultisigTestTxnFile(t, signed[0]), outfile, members[:1], &report), "with signed weight 1 (threshold 2)")
}

// TestPruneRepeatedMembers has one case for each rule of pruneRepeatedMembers. A subsig is
// given by its member, its weight and whether it holds an SKsig.
func TestPruneRepeatedMembers(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	type subsig struct {
		member int
		weight uint64
		signed bool
	}
	for _, tc := range []struct {
		name      string
		threshold uint64
		subsigs   []subsig
		want      []int
	}{
		{"four listings, one needed", 1, []subsig{{0, 1, true}, {0, 1, true}, {0, 1, true}, {0, 1, true}}, []int{0}},
		{"four listings, two needed", 2, []subsig{{0, 1, true}, {0, 1, true}, {0, 1, true}, {0, 1, true}}, []int{0, 1}},
		{"the heaviest is kept", 3, []subsig{{0, 1, true}, {0, 3, true}, {0, 2, true}}, []int{1}},
		{"the two heaviest are kept", 4, []subsig{{0, 1, true}, {0, 3, true}, {0, 2, true}}, []int{1, 2}},
		{"a member listed once stays, needed or not", 1, []subsig{{0, 1, true}, {1, 1, true}, {0, 1, true}}, []int{0, 1}},
		{"a member keeps one beside a heavier member", 1, []subsig{{0, 1, true}, {0, 1, true}, {1, 5, true}}, []int{0, 2}},
		{"two members listed twice", 2, []subsig{{0, 1, true}, {1, 1, true}, {0, 1, true}, {1, 1, true}}, []int{0, 1}},
		{"below the threshold nothing is removed", 3, []subsig{{0, 1, true}, {0, 1, true}}, []int{0, 1}},
		{"a listing without an SKsig is not counted", 1, []subsig{{0, 1, false}, {0, 1, true}, {1, 1, true}}, []int{1, 2}},
		{"no SKsig at all", 1, []subsig{{0, 1, false}, {0, 1, false}}, nil},
		// The sums of nodes stop at math.MaxUint64, which the heaviest listing reaches alone:
		// a sum that wrapped around would keep the two others.
		{"largest weights", math.MaxUint64, []subsig{{0, 2, true}, {0, 2, true}, {0, math.MaxUint64, true}}, []int{2}},
	} {
		subsigs := make([]transactions.MultisigSubsig, len(tc.subsigs))
		for i, sub := range tc.subsigs {
			subsigs[i] = transactions.MultisigSubsig{Key: saltedMultisigTestKey(sub.member), ExtraWeight: sub.weight - 1}
			if sub.signed {
				subsigs[i].SKsig = transactions.SaltedKeySig{Scheme: protocol.SigSchemeEd25519, Signature: []byte{byte(i)}}
			}
		}
		before := slices.Clone(subsigs)
		pruneRepeatedMembers(tc.threshold, subsigs)

		var got []int
		for i := range subsigs {
			if !subsigs[i].SKsig.Blank() {
				// A subsig that keeps its SKsig is as it was, and so is every key and weight.
				require.True(t, before[i].Equal(subsigs[i]), tc.name)
				got = append(got, i)
			}
			require.Equal(t, before[i].Key, subsigs[i].Key, tc.name)
			require.Equal(t, before[i].ExtraWeight, subsigs[i].ExtraWeight, tc.name)
		}
		require.Equal(t, tc.want, got, tc.name)
	}
}

// TestMultisigSaltedPruneRepeatedMemberToSizeCap has a member of the largest scheme sign a
// multisig that lists it four times and needs it once. The four SKsigs that sign writes are
// more than nodes allow, and prune takes the transaction to the one that the threshold needs.
func TestMultisigSaltedPruneRepeatedMemberToSizeCap(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeMLDSA87)
	policy, addr := saltedMultisigTestPolicy(t, 1, members[0], members[0], members[0], members[0])
	stxn := saltedTestTxn(addr)
	stxn.Txn.Fee.Raw = 5000
	txfile := saltedMultisigTestSignAll(t, policy, keyfiles, stxn)

	signed, err := readSignedTxns(txfile)
	require.NoError(t, err)
	require.Equal(t, 4, signed[0].Msig.Signatures())
	require.ErrorContains(t, saltedMultisigTestVerify(signed[0]), "multisig larger than the protocol allows")

	outfile := filepath.Join(t.TempDir(), "pruned.msgp")
	var report bytes.Buffer
	require.NoError(t, runMultisigSaltedPrune(txfile, outfile, members, &report))
	pruned, err := readSignedTxns(outfile)
	require.NoError(t, err)
	require.Equal(t, 1, pruned[0].Msig.Signatures())
	require.True(t, pruned[0].Msig.Subsigs[0].SKsig.Equal(signed[0].Msig.Subsigs[0].SKsig))
	require.NoError(t, saltedMultisigTestVerify(pruned[0]))

	size := len(protocol.Encode(&pruned[0].Msig))
	require.Equal(t, fmt.Sprintf("Transaction %s: multisig of %d bytes, signed weight 1 (threshold 1), fee 5000 microAlgos (needs 5000)\n", stxn.Txn.ID(), size), report.String())

	// plan with the scheme named once, for the one listing that the threshold needs, tells
	// no less than that size and that fee.
	var planned bytes.Buffer
	require.NoError(t, runMultisigSaltedPlan(policy, []string{"ml-dsa-87"}, &planned))
	var plannedSize, plannedFee int
	_, err = fmt.Sscanf(planned.String(), "Multisig: at most %d bytes (the protocol allows 27050)\nFee: at most %d microAlgos", &plannedSize, &plannedFee)
	require.NoError(t, err)
	require.GreaterOrEqual(t, plannedSize, size)
	require.Equal(t, 5000, plannedFee)
}

// TestMultisigSaltedPruneGroupedTxn checks that a transaction of a group is not refused for
// its own fee, which another transaction of the group can pay, and that the report says so.
func TestMultisigSaltedPruneGroupedTxn(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519)
	policy, addr := saltedMultisigTestPolicy(t, 1, members...)
	alone, grouped := saltedTestTxn(addr), saltedTestTxn(addr)
	grouped.Txn.Group[0] = 1
	txfile := saltedMultisigTestSignAll(t, policy, keyfiles, grouped, alone)

	outfile := filepath.Join(t.TempDir(), "pruned.msgp")
	require.ErrorContains(t, runMultisigSaltedPrune(txfile, outfile, members, io.Discard), "cannot prune transaction 2: fee of 0 microAlgos is below the")

	txfile = saltedMultisigTestSignAll(t, policy, keyfiles, grouped)
	var report bytes.Buffer
	require.NoError(t, runMultisigSaltedPrune(txfile, outfile, members, &report))
	pruned, err := readSignedTxns(outfile)
	require.NoError(t, err)
	size := len(protocol.Encode(&pruned[0].Msig))
	require.Equal(t, fmt.Sprintf("Transaction %s: multisig of %d bytes, signed weight 1 (threshold 1), fee 0 microAlgos (needs %d, which its group pays together)\n", grouped.Txn.ID(), size, saltedMultisigTestFee(size)), report.String())
}

// TestMultisigSaltedPlan plans the signing paths of a 2-of-3 with two Ed25519 members and a
// Falcon-1024 one, and of an 8-of-9 of Falcon-1024 members.
func TestMultisigSaltedPlan(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	_, members := saltedMultisigTestMembers(t, t.TempDir(), protocol.SigSchemeEd25519, protocol.SigSchemeFalcon1024, protocol.SigSchemeEd25519)
	policy, _ := saltedMultisigTestPolicy(t, 2, members...)
	plan := func(policy string, schemes ...string) string {
		var out bytes.Buffer
		require.NoError(t, runMultisigSaltedPlan(policy, schemes, &out), schemes)
		return out.String()
	}

	// 7 bytes more than the 380 of the multisig that the two Ed25519 members sign in
	// TestMultisigSaltedPrune: the plan counts 6 bytes for the salt of each SKsig, and the
	// salts of these two members take 5 bytes together.
	require.Equal(t, "Multisig: at most 387 bytes (the protocol allows 27050)\nFee: at most 1039 microAlgos (the minimum fee and 39 for the multisig)\n", plan(policy, "ed", "ed"))

	// A Falcon-1024 signature costs two minimum fees, more than the bytes of the multisig.
	want := "Multisig: at most 3509 bytes (the protocol allows 27050)\nFee: at most 3000 microAlgos (the minimum fee and 2000 for the multisig)\n"
	require.Equal(t, want, plan(policy, "ed", "f1"))
	// A scheme goes by its name in any case or by its tag, and the order does not matter.
	require.Equal(t, want, plan(policy, "falcon-1024", "ed25519"))
	require.Equal(t, want, plan(policy, "ED25519", "Falcon-1024"))

	schemes := make([]protocol.SigScheme, 9)
	eight := make([]string, 8)
	for i := range schemes {
		schemes[i] = protocol.SigSchemeFalcon1024
	}
	for i := range eight {
		eight[i] = "f1"
	}
	_, members = saltedMultisigTestMembers(t, t.TempDir(), schemes...)
	policy, _ = saltedMultisigTestPolicy(t, 8, members...)
	// The bytes cost more than the two minimum fees of a Falcon-1024 signature.
	require.Equal(t, "Multisig: at most 26364 bytes (the protocol allows 27050)\nFee: at most 3637 microAlgos (the minimum fee and 2637 for the multisig)\n", plan(policy, eight...))

	var out bytes.Buffer
	err := runMultisigSaltedPlan(policy, append(eight, "f1"), &out)
	require.EqualError(t, err, "the multisig can take 29614 bytes with these signatures, and the protocol allows 27050")
	require.Empty(t, out.String())
}

// TestMultisigSaltedPlanBoundsSigned checks, for a member of each scheme, that the planned
// size and fee are at least those of the multisig that the member signs, and that the size
// is larger only by the salt of the SKsig where the scheme's signatures have one size.
func TestMultisigSaltedPlanBoundsSigned(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := saltedMultisigProto()
	for _, n := range sigSchemeNames {
		keyfiles, members := saltedMultisigTestMembers(t, t.TempDir(), n.scheme)
		policy, addr := saltedMultisigTestPolicy(t, 1, members...)
		signed, err := readSignedTxns(saltedMultisigTestSignAll(t, policy, keyfiles, saltedTestTxn(addr)))
		require.NoError(t, err)
		require.NoError(t, saltedMultisigTestVerify(signed[0]), n.name)
		sksig := signed[0].Msig.Subsigs[0].SKsig

		msig, err := readSaltedMultisigPolicy(policy)
		require.NoError(t, err)
		ops := sigSchemeOpsByScheme[n.scheme]
		planned := transactions.SaltedKeySig{Scheme: n.scheme, Salt: math.MaxUint8, PublicKey: make([]byte, ops.publicKeySize()), Signature: make([]byte, ops.maxSignatureSize())}
		size, fee, multisigFee, err := planSaltedMultisig(proto, msig, []transactions.SaltedKeySig{planned})
		require.NoError(t, err)
		// The plan leaves the multisig it is given without signatures.
		require.True(t, msig.Subsigs[0].SKsig.Blank())

		_, needed, err := saltedMultisigTxnFee(proto, signed[0])
		require.NoError(t, err)
		require.GreaterOrEqual(t, fee, needed.Raw, n.name)
		require.Equal(t, proto.MinFee().Raw, fee-multisigFee, n.name)

		// A transaction that needs more than the minimum fee, here for its note, needs more
		// than the planned fee: what it needs without the multisig and at most the planned
		// part of the multisig.
		withNote := signed[0]
		withNote.Txn.Note = make([]byte, proto.MaxAbsoluteTxnNoteBytes)
		_, needed, err = saltedMultisigTxnFee(proto, withNote)
		require.NoError(t, err)
		withNote.Msig = transactions.MultisigSig{}
		_, without, err := saltedMultisigTxnFee(proto, withNote)
		require.NoError(t, err)
		require.Greater(t, needed.Raw, fee, n.name)
		require.LessOrEqual(t, needed.Raw, without.Raw+multisigFee, n.name)

		// The encoding of a salt takes no byte for 0, and 5 or 6 with its name otherwise.
		saltBytes := len(protocol.Encode(&planned)) - len(protocol.Encode(&transactions.SaltedKeySig{Scheme: n.scheme, Salt: sksig.Salt, PublicKey: planned.PublicKey, Signature: planned.Signature}))
		require.Contains(t, []int{0, 1, 6}, saltBytes, n.name)
		signedSize := len(protocol.Encode(&signed[0].Msig))
		switch n.scheme {
		case protocol.SigSchemeFalcon1024, protocol.SigSchemeFalcon512:
			require.GreaterOrEqual(t, size, signedSize+saltBytes, n.name)
			require.Less(t, len(sksig.Signature), int(ops.maxSignatureSize()), n.name)
		default:
			require.Equal(t, signedSize+saltBytes, size, n.name)
			require.Len(t, sksig.Signature, int(ops.maxSignatureSize()), n.name)
		}
		require.Len(t, sksig.PublicKey, int(ops.publicKeySize()), n.name)
	}
}

// TestSigSchemeSizesAreTheProtocols checks that the sizes algokey plans with are the largest
// that nodes accept for each scheme: one byte more is refused for its size.
func TestSigSchemeSizesAreTheProtocols(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	proto := config.Consensus[protocol.ConsensusFuture]
	msg := saltedTestTxn(basics.Address{}).Txn
	require.Len(t, sigSchemeOpsByScheme, len(sigSchemeNames))
	for scheme, ops := range sigSchemeOpsByScheme {
		sksig := transactions.SaltedKeySig{Scheme: scheme, PublicKey: make([]byte, ops.publicKeySize()), Signature: make([]byte, ops.maxSignatureSize())}
		require.NotContains(t, sksig.Verify(proto, msg, sksig.Address()).Error(), "too large", "scheme %q", scheme)

		sksig.Signature = make([]byte, ops.maxSignatureSize()+1)
		require.ErrorContains(t, sksig.Verify(proto, msg, sksig.Address()),
			fmt.Sprintf("salted-key signature field too large for scheme: signature size %d, max %d", ops.maxSignatureSize()+1, ops.maxSignatureSize()), "scheme %q", scheme)

		sksig.Signature = make([]byte, ops.maxSignatureSize())
		sksig.PublicKey = make([]byte, ops.publicKeySize()+1)
		require.ErrorContains(t, sksig.Verify(proto, msg, sksig.Address()),
			fmt.Sprintf("salted-key signature field too large for scheme: public key size %d, max %d", ops.publicKeySize()+1, ops.publicKeySize()), "scheme %q", scheme)
	}
}

// TestMultisigSaltedPlanRefusals has one case for each reason plan refuses, besides the
// size.
func TestMultisigSaltedPlanRefusals(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	a := basics.Address(saltedMultisigTestKey(0)).String()
	b := basics.Address(saltedMultisigTestKey(1)).String()
	c := basics.Address(saltedMultisigTestKey(2)).String()
	// Weights 1, 3 and 1.
	policy, _ := saltedMultisigTestPolicy(t, 4, a, b+":3", c)
	none := filepath.Join(dir, "none.msig")

	var out bytes.Buffer
	for _, tc := range []struct {
		name    string
		policy  string
		schemes []string
		want    string
	}{
		{"one signature", policy, []string{"ed"}, "1 members weigh at most 3 together, below the threshold 4"},
		{"more signatures than members", policy, []string{"ed", "ed", "ed", "ed"}, "4 signatures are more than the 3 members of the multisig"},
		{"no scheme", policy, []string{"ed", "rsa"}, `signature scheme not supported: "rsa"`},
		{"unknown tag", policy, []string{"ed", "zz"}, `signature scheme not supported: "zz"`},
		{"LogicSig tag", policy, []string{"ed", "ls"}, `signature scheme not supported: "ls"`},
		{"no policy", none, []string{"ed", "ed"}, "cannot read multisig from " + none},
	} {
		require.ErrorContains(t, runMultisigSaltedPlan(tc.policy, tc.schemes, &out), tc.want, tc.name)
		require.Empty(t, out.String(), tc.name)
	}

	// Two signatures reach the threshold with the heaviest member, whatever their schemes.
	require.NoError(t, runMultisigSaltedPlan(policy, []string{"ed", "m8"}, &out))
	require.NoError(t, runMultisigSaltedPlan(policy, []string{"ed", "ed", "ed"}, &out))
}

// TestSaltedMultisigProto checks that sizes and fees come from a protocol that has version 2
// multisigs: the current one if it does, and the future one if not.
func TestSaltedMultisigProto(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	want := config.Consensus[protocol.ConsensusCurrentVersion]
	if !want.MultisigV2Enabled() {
		want = config.Consensus[protocol.ConsensusFuture]
	}
	proto := saltedMultisigProto()
	require.True(t, proto.MultisigV2Enabled())
	require.Equal(t, want.MaxMultisigV2Size, proto.MaxMultisigV2Size)
	require.Equal(t, want.PerByteTxnSurcharge, proto.PerByteTxnSurcharge)
	require.Equal(t, want.MinTxnFee, proto.MinTxnFee)
}

func TestSignedTxnFiles(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	dir := t.TempDir()
	first, second := saltedTestTxn(basics.Address{1}), saltedTestTxn(basics.Address{2})
	txfile := filepath.Join(dir, "txns.msgp")
	require.NoError(t, writeSignedTxns(txfile, []transactions.SignedTxn{first, second}))
	stxns, err := readSignedTxns(txfile)
	require.NoError(t, err)
	require.Equal(t, []transactions.SignedTxn{first, second}, stxns)

	_, err = readSignedTxns(filepath.Join(dir, "none.msgp"))
	require.ErrorContains(t, err, "cannot read transactions from")

	// A file that ends in something that is no transaction is refused whole.
	data, err := os.ReadFile(txfile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(txfile, append(data, "garbage"...), 0600))
	_, err = readSignedTxns(txfile)
	require.ErrorContains(t, err, "cannot decode transaction")

	require.NoError(t, os.WriteFile(txfile, nil, 0600))
	_, err = readSignedTxns(txfile)
	require.ErrorContains(t, err, "no transactions found in "+txfile)

	require.ErrorContains(t, writeSignedTxns(filepath.Join(dir, "none", "txns.msgp"), stxns), "cannot write signed transactions to")
}
