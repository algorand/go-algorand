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
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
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
	require.NoError(t, checkSaltedMultisig(msig))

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
		msig, err := newSaltedMultisig(2, subsigs)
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
		_, err := newSaltedMultisig(tc.threshold, tc.subsigs)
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
		{"255 members", 255, saltedMultisigTestSubsigs(255)},
		// The weights sum to math.MaxUint64 and no further, as in verification.
		{"largest weights", math.MaxUint64, withWeight(saltedMultisigTestSubsigs(2), math.MaxUint64)},
	} {
		msig, err := newSaltedMultisig(tc.threshold, tc.subsigs)
		require.NoError(t, err, tc.name)
		require.NoError(t, checkSaltedMultisig(msig), tc.name)
	}
}

// TestCheckSaltedMultisig covers what newSaltedMultisig cannot produce: another version, and
// a salt that puts the address on the Ed25519 curve.
func TestCheckSaltedMultisig(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	msig, err := newSaltedMultisig(2, saltedMultisigTestSubsigs(3))
	require.NoError(t, err)
	require.NoError(t, checkSaltedMultisig(msig))

	onCurve := msig
	for onCurve.Salt = 0; ; onCurve.Salt++ {
		addr, err := onCurve.Address()
		require.NoError(t, err)
		if !addr.IsOffEd25519Curve() {
			break
		}
		require.Less(t, onCurve.Salt, basics.AddressSalt(math.MaxUint8), "no salt puts the address on the curve")
	}
	require.ErrorIs(t, checkSaltedMultisig(onCurve), errSaltOnCurve)

	for _, version := range []uint8{0, 1, 3} {
		other := msig
		other.Version = version
		require.EqualError(t, checkSaltedMultisig(other), fmt.Sprintf("multisig version %d is not version 2", version))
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

	// The bare command is still the version 1 signer.
	cmd, _, err = rootCmd.Find([]string{"multisig"})
	require.NoError(t, err)
	require.Same(t, multisigCmd, cmd)
}
