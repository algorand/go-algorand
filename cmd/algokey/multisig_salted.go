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
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/protocol"
)

// maxSaltedMultisigMembers is the number of subsigs that nodes accept in a multisig.
const maxSaltedMultisigMembers = 255

var (
	multisigSaltedNewThreshold uint64
	multisigSaltedNewOutfile   string
)

var multisigSaltedCmd = &cobra.Command{
	Use:   "salted",
	Short: "Manage version 2 multisigs, whose members are salted-address account keys",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.HelpFunc()(cmd, args)
	},
}

var multisigSaltedNewCmd = &cobra.Command{
	Use:   "new ADDRESS[:WEIGHT]...",
	Short: "Create a version 2 multisig from the addresses and weights of its members",
	Long: `Create a version 2 multisig, which authorizes a transaction when the members that sign it
weigh at least the threshold together. A member is the address of a salted-address account key
(see algokey salted) and weighs 1 unless ADDRESS:WEIGHT gives it another weight.

The multisig is written without signatures, with the lowest salt that puts its address off the
Ed25519 curve.`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		exitOnError(runMultisigSaltedNew(multisigSaltedNewThreshold, args, multisigSaltedNewOutfile, os.Stdout, os.Stderr))
	},
}

func init() {
	multisigCmd.AddCommand(multisigSaltedCmd)
	multisigSaltedCmd.AddCommand(multisigSaltedNewCmd)

	multisigSaltedNewCmd.Flags().Uint64VarP(&multisigSaltedNewThreshold, "threshold", "T", 0, "Weight that the signing members must reach; required")
	multisigSaltedNewCmd.Flags().StringVarP(&multisigSaltedNewOutfile, "outfile", "o", "", "Multisig output filename")
	mustMarkFlagRequired(multisigSaltedNewCmd, "threshold")
	mustMarkFlagRequired(multisigSaltedNewCmd, "outfile")
}

func runMultisigSaltedNew(threshold uint64, members []string, outfile string, out, warnings io.Writer) error {
	subsigs := make([]transactions.MultisigSubsig, len(members))
	for i, member := range members {
		subsig, err := parseSaltedMultisigMember(member)
		if err != nil {
			return err
		}
		subsigs[i] = subsig
	}

	msig, err := newSaltedMultisig(threshold, subsigs)
	if err != nil {
		return fmt.Errorf("cannot create multisig: %w", err)
	}
	for _, text := range saltedMultisigWarnings(msig) {
		_, _ = fmt.Fprintln(warnings, "Warning:", text)
	}

	if err = os.WriteFile(outfile, protocol.Encode(&msig), 0600); err != nil {
		return fmt.Errorf("cannot write multisig to %s: %w", outfile, err)
	}
	return printSaltedMultisigInfo(out, msig)
}

func printSaltedMultisigInfo(w io.Writer, msig transactions.MultisigSig) error {
	addr, err := msig.Address()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "Threshold: %d\nMembers: %d\nTotal weight: %d\nAddress salt: %d\nAddress: %s\n",
		msig.Threshold, len(msig.Subsigs), saltedMultisigWeight(msig.Subsigs), msig.Salt, addr)
	return err
}

// parseSaltedMultisigMember parses ADDRESS or ADDRESS:WEIGHT into a subsig without a signature.
func parseSaltedMultisigMember(member string) (transactions.MultisigSubsig, error) {
	address, weight, weighted := strings.Cut(member, ":")
	addr, err := basics.UnmarshalChecksumAddress(address)
	if err != nil {
		return transactions.MultisigSubsig{}, fmt.Errorf("cannot parse member address %q: %w", address, err)
	}

	subsig := transactions.MultisigSubsig{Key: crypto.PublicKey(addr)}
	if weighted {
		parsed, err := strconv.ParseUint(weight, 10, 64)
		if err != nil || parsed == 0 {
			return transactions.MultisigSubsig{}, fmt.Errorf("cannot parse weight %q of member %s: want a number from 1 to %d", weight, addr, uint64(math.MaxUint64))
		}
		// A subsig weighs its ExtraWeight plus 1.
		subsig.ExtraWeight = parsed - 1
	}
	return subsig, nil
}

// newSaltedMultisig returns the version 2 multisig of threshold and subsigs, with the lowest
// Salt that puts its address off the Ed25519 curve, as basics.CanonicalAddressSalt picks the
// salt of a salted address.
func newSaltedMultisig(threshold uint64, subsigs []transactions.MultisigSubsig) (transactions.MultisigSig, error) {
	msig := transactions.MultisigSig{Version: 2, Threshold: threshold, Subsigs: subsigs}
	for salt := 0; salt <= math.MaxUint8; salt++ {
		msig.Salt = basics.AddressSalt(salt)
		// Only errSaltOnCurve depends on the salt.
		if err := checkSaltedMultisig(msig); !errors.Is(err, errSaltOnCurve) {
			return msig, err
		}
	}
	return msig, errors.New("no salt puts the address off the Ed25519 curve")
}

// checkSaltedMultisig refuses a version 2 multisig that its members can never authorize with,
// or whose address an Ed25519 key could sign for. Nodes see a multisig only when it spends,
// so they cannot keep such an address from being funded.
func checkSaltedMultisig(msig transactions.MultisigSig) error {
	if msig.Version != 2 {
		return fmt.Errorf("multisig version %d is not version 2", msig.Version)
	}
	if msig.Threshold == 0 {
		return errors.New("threshold is zero")
	}
	if len(msig.Subsigs) > maxSaltedMultisigMembers {
		return fmt.Errorf("%d members are more than the %d that a multisig can have", len(msig.Subsigs), maxSaltedMultisigMembers)
	}
	for i := range msig.Subsigs {
		// No key has the zero address, so this member could never sign.
		if msig.Subsigs[i].Key == (crypto.PublicKey{}) {
			return fmt.Errorf("member %d has the zero address", i+1)
		}
	}
	if weight := saltedMultisigWeight(msig.Subsigs); weight < msig.Threshold {
		return fmt.Errorf("members weigh %d together, below the threshold %d", weight, msig.Threshold)
	}

	addr, err := msig.Address()
	if err != nil {
		return err
	}
	if !addr.IsOffEd25519Curve() {
		return fmt.Errorf("%w: address %s", errSaltOnCurve, addr)
	}
	return nil
}

// saltedMultisigWeight returns the weight of subsigs together, summed as nodes sum the weight
// of the subsigs that sign: the sums stop at math.MaxUint64.
func saltedMultisigWeight(subsigs []transactions.MultisigSubsig) uint64 {
	var weight uint64
	for i := range subsigs {
		weight = basics.AddSaturate(weight, basics.AddSaturate(subsigs[i].ExtraWeight, 1))
	}
	return weight
}

// saltedMultisigWarnings returns what nodes accept in msig and its creator may not have meant,
// once for each member address.
func saltedMultisigWarnings(msig transactions.MultisigSig) []string {
	var warnings []string
	listings := make(map[crypto.PublicKey]int, len(msig.Subsigs))
	for i := range msig.Subsigs {
		key := msig.Subsigs[i].Key
		addr := basics.Address(key)
		listings[key]++
		switch {
		case listings[key] == 1 && !addr.IsOffEd25519Curve():
			// An Ed25519 public key is a curve point, and no key has it as its salted address.
			warnings = append(warnings, fmt.Sprintf("member %s is on the Ed25519 curve, where algokey salted puts no address. If it is the address of an Ed25519 account key and not of a salted-address account key, this member can never sign.", addr))
		case listings[key] == 2:
			warnings = append(warnings, fmt.Sprintf("member %s is listed more than once. It has the weight of all its listings, and each listing holds a signature when it signs; ADDRESS:WEIGHT gives a weight to one listing.", addr))
		}
	}
	return warnings
}
