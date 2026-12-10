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
	"cmp"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/protocol"
)

// maxSaltedMultisigMembers is the number of subsigs that nodes accept in a multisig.
const maxSaltedMultisigMembers = 255

var (
	multisigSaltedNewThreshold uint64
	multisigSaltedNewOutfile   string

	multisigSaltedSign        multisigSaltedSignOptions
	multisigSaltedSignProgram multisigSaltedSignProgramOptions

	multisigSaltedMergeOutfile string

	multisigSaltedPruneTxfile  string
	multisigSaltedPruneOutfile string

	multisigSaltedPlanPolicy string
)

type multisigSaltedSignOptions struct {
	keyfile  string
	mnemonic string
	scheme   string
	policy   string
	rekeyed  bool
	txfile   string
	outfile  string
}

type multisigSaltedSignProgramOptions struct {
	keyfile  string
	mnemonic string
	scheme   string
	policy   string
	program  string
	lsig     string
	outfile  string
}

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
Ed25519 curve. It is refused when the fewest members that reach the threshold could not sign
within the size that nodes allow a multisig, whatever their signature schemes: algokey multisig
salted plan tells the size with the schemes of the members.`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		exitOnError(runMultisigSaltedNew(multisigSaltedNewThreshold, args, multisigSaltedNewOutfile, os.Stdout, os.Stderr))
	},
}

var multisigSaltedSignCmd = &cobra.Command{
	Use:   "sign",
	Short: "Sign transactions as a member of a version 2 multisig",
	Long: `Sign the transactions of a file with the key of a member, and add the signature to the
version 2 multisig of each, beside the signatures of the members that signed before.

A transaction that no member has signed holds no multisig: --policy gives it the one that
algokey multisig salted new created.

A transaction whose sender is not the multisig is refused, unless --rekeyed says that its
sender is an account rekeyed to the multisig. A member signs the transaction and not the
multisig: for a sender that is the member's own account, or an account rekeyed to the member,
that signature authorizes the transaction without the other members.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		exitOnError(runMultisigSaltedSign(multisigSaltedSign))
	},
}

var multisigSaltedSignProgramCmd = &cobra.Command{
	Use:   "sign-program",
	Short: "Sign a LogicSig program as a member of a version 2 multisig",
	Long: `Sign a compiled LogicSig program with the key of a member of a version 2 multisig, to
delegate the multisig's authorization to the program. The members sign in turn: the first signs
the program of --program for the multisig of --policy, and each of the others adds its signature
to the LogicSig that the member before wrote, given with --lsig.

Every transaction that the LogicSig authorizes carries the multisig and pays for its bytes, so
only the members that the threshold needs should sign.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		exitOnError(runMultisigSaltedSignProgram(multisigSaltedSignProgram))
	},
}

var multisigSaltedMergeCmd = &cobra.Command{
	Use:   "merge TXFILE TXFILE...",
	Short: "Merge the signatures that members of a version 2 multisig added to copies of a file",
	Long: `Merge transaction files that members of a version 2 multisig signed apart: the output
holds each transaction once, with the signatures of all the files. The files hold the same
transactions in the same order, under the same multisig.

Where two files hold a signature of the same member, the one of the file named first is kept.`,
	Args: cobra.MinimumNArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		exitOnError(runMultisigSaltedMerge(args, multisigSaltedMergeOutfile))
	},
}

var multisigSaltedPruneCmd = &cobra.Command{
	Use:   "prune ADDRESS...",
	Short: "Keep the signatures of the named members of a version 2 multisig, and check what is left",
	Long: `Remove the signatures of the members that are not named from the version 2 multisig of
each transaction of a file. Nodes charge a fee for every byte of a multisig and reject one above
a size, so a transaction should hold the signatures of no more members than its threshold needs.

A member that the multisig lists more than once has signed each of its listings. It keeps its
signature in those that the threshold needs, the heaviest first, and in one at least.

What is left is refused if nodes would reject it, and so is a transaction outside a group whose
fee is below what its size needs. Sizes and fees are those of the current consensus protocol, or
of the future one while the current one has no version 2 multisig.`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		// The report leaves standard output to the transactions that are written there.
		report := io.Writer(os.Stdout)
		if multisigSaltedPruneOutfile == stdoutFilenameValue {
			report = os.Stderr
		}
		exitOnError(runMultisigSaltedPrune(multisigSaltedPruneTxfile, multisigSaltedPruneOutfile, args, report))
	},
}

var multisigSaltedPlanCmd = &cobra.Command{
	Use:   "plan SCHEME...",
	Short: "Tell the largest size and fee of a version 2 multisig before its members sign",
	Long: `Tell how large the version 2 multisig of a transaction can get, and the fee it then needs,
when members with keys of the named signature schemes sign it. Name the scheme of each member
that signs, and again for each further listing that the threshold needs of a member that the
multisig lists more than once:
` + saltedSchemeNames + `.

The size and the fee do not depend on which members sign. The weight does, and a multisig does
not name the schemes of its members, so plan refuses a number of signatures only when not even
the heaviest members reach the threshold with it.

The signatures of some schemes vary in size: algokey multisig salted prune tells the size and
the fee of the signed transaction. Sizes and fees are those of the current consensus protocol,
or of the future one while the current one has no version 2 multisig.`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		exitOnError(runMultisigSaltedPlan(multisigSaltedPlanPolicy, args, os.Stdout))
	},
}

func init() {
	multisigCmd.AddCommand(multisigSaltedCmd)
	multisigSaltedCmd.AddCommand(multisigSaltedNewCmd)
	multisigSaltedCmd.AddCommand(multisigSaltedSignCmd)
	multisigSaltedCmd.AddCommand(multisigSaltedSignProgramCmd)
	multisigSaltedCmd.AddCommand(multisigSaltedMergeCmd)
	multisigSaltedCmd.AddCommand(multisigSaltedPruneCmd)
	multisigSaltedCmd.AddCommand(multisigSaltedPlanCmd)

	multisigSaltedNewCmd.Flags().Uint64VarP(&multisigSaltedNewThreshold, "threshold", "T", 0, "Weight that the signing members must reach; required")
	multisigSaltedNewCmd.Flags().StringVarP(&multisigSaltedNewOutfile, "outfile", "o", "", "Multisig output filename")
	mustMarkFlagRequired(multisigSaltedNewCmd, "threshold")
	mustMarkFlagRequired(multisigSaltedNewCmd, "outfile")

	multisigSaltedSignCmd.Flags().StringVarP(&multisigSaltedSign.keyfile, "keyfile", "k", "", "Private key filename")
	multisigSaltedSignCmd.Flags().StringVarP(&multisigSaltedSign.mnemonic, "mnemonic", "m", "", schemeMnemonicUsage)
	multisigSaltedSignCmd.Flags().StringVarP(&multisigSaltedSign.scheme, "scheme", "S", "", schemeUsage+"; required with --mnemonic, not allowed with --keyfile")
	multisigSaltedSignCmd.Flags().StringVarP(&multisigSaltedSign.policy, "policy", "P", "", "Multisig input filename, for transactions that hold no multisig")
	multisigSaltedSignCmd.Flags().BoolVar(&multisigSaltedSign.rekeyed, "rekeyed", false, "Sign also for senders that are not the multisig, as accounts rekeyed to it")
	multisigSaltedSignCmd.Flags().StringVarP(&multisigSaltedSign.txfile, "txfile", "t", "", "Transaction input filename")
	multisigSaltedSignCmd.Flags().StringVarP(&multisigSaltedSign.outfile, "outfile", "o", "", "Transaction output filename")
	mustMarkFlagRequired(multisigSaltedSignCmd, "txfile")
	mustMarkFlagRequired(multisigSaltedSignCmd, "outfile")

	multisigSaltedSignProgramCmd.Flags().StringVarP(&multisigSaltedSignProgram.keyfile, "keyfile", "k", "", "Private key filename")
	multisigSaltedSignProgramCmd.Flags().StringVarP(&multisigSaltedSignProgram.mnemonic, "mnemonic", "m", "", schemeMnemonicUsage)
	multisigSaltedSignProgramCmd.Flags().StringVarP(&multisigSaltedSignProgram.scheme, "scheme", "S", "", schemeUsage+"; required with --mnemonic, not allowed with --keyfile")
	multisigSaltedSignProgramCmd.Flags().StringVarP(&multisigSaltedSignProgram.policy, "policy", "P", "", "Multisig input filename; required with --program")
	multisigSaltedSignProgramCmd.Flags().StringVarP(&multisigSaltedSignProgram.program, "program", "p", "", "Compiled LogicSig program input filename")
	multisigSaltedSignProgramCmd.Flags().StringVarP(&multisigSaltedSignProgram.lsig, "lsig", "L", "", "LogicSig input filename, to add a signature to")
	multisigSaltedSignProgramCmd.Flags().StringVarP(&multisigSaltedSignProgram.outfile, "outfile", "o", "", "LogicSig output filename")
	mustMarkFlagRequired(multisigSaltedSignProgramCmd, "outfile")

	multisigSaltedMergeCmd.Flags().StringVarP(&multisigSaltedMergeOutfile, "outfile", "o", "", "Transaction output filename")
	mustMarkFlagRequired(multisigSaltedMergeCmd, "outfile")

	multisigSaltedPruneCmd.Flags().StringVarP(&multisigSaltedPruneTxfile, "txfile", "t", "", "Transaction input filename")
	multisigSaltedPruneCmd.Flags().StringVarP(&multisigSaltedPruneOutfile, "outfile", "o", "", "Transaction output filename")
	mustMarkFlagRequired(multisigSaltedPruneCmd, "txfile")
	mustMarkFlagRequired(multisigSaltedPruneCmd, "outfile")

	multisigSaltedPlanCmd.Flags().StringVarP(&multisigSaltedPlanPolicy, "policy", "P", "", "Multisig input filename")
	mustMarkFlagRequired(multisigSaltedPlanCmd, "policy")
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

	msig, err := newSaltedMultisig(saltedMultisigProto(), threshold, subsigs)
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

func runMultisigSaltedSign(opts multisigSaltedSignOptions) error {
	hctx, err := resolveSaltedSigningContext(opts.keyfile, opts.mnemonic, opts.scheme)
	if err != nil {
		return err
	}
	// A blank policy stands for none.
	var policy transactions.MultisigSig
	if opts.policy != "" {
		if policy, err = readSaltedMultisigPolicy(opts.policy); err != nil {
			return err
		}
	}

	stxns, err := readSignedTxns(opts.txfile)
	if err != nil {
		return err
	}
	for i := range stxns {
		if err = signSaltedMultisigTxn(hctx, policy, opts.rekeyed, &stxns[i]); err != nil {
			return fmt.Errorf("cannot sign transaction %d: %w", i+1, err)
		}
	}
	return writeSignedTxns(opts.outfile, stxns)
}

// readSaltedMultisigPolicy reads a version 2 multisig without signatures, as algokey multisig
// salted new writes it.
func readSaltedMultisigPolicy(filename string) (transactions.MultisigSig, error) {
	data, err := readFile(filename)
	if err != nil {
		return transactions.MultisigSig{}, fmt.Errorf("cannot read multisig from %s: %w", filename, err)
	}
	var msig transactions.MultisigSig
	if err = protocol.Decode(data, &msig); err != nil {
		return transactions.MultisigSig{}, fmt.Errorf("cannot decode multisig from %s: %w", filename, err)
	}
	if err = checkSaltedMultisig(msig); err != nil {
		return transactions.MultisigSig{}, fmt.Errorf("multisig of %s: %w", filename, err)
	}
	// A signature is over one transaction, and a policy goes to every transaction of a file.
	for i := range msig.Subsigs {
		if !msig.Subsigs[i].Sig.Blank() || !msig.Subsigs[i].SKsig.Blank() {
			return transactions.MultisigSig{}, fmt.Errorf("multisig of %s holds a signature of member %d", filename, i+1)
		}
	}
	return msig, nil
}

// signSaltedMultisigTxn signs stxn.Txn with the key of hctx and puts the SKsig in every subsig
// of stxn.Msig that holds the address of the key. A transaction without a signature gets policy
// as its multisig first. A sender that is not the multisig is signed for only if rekeyed.
func signSaltedMultisigTxn(hctx saltedSigningContext, policy transactions.MultisigSig, rekeyed bool, stxn *transactions.SignedTxn) error {
	if !stxn.HasSignature() {
		if policy.Blank() {
			return errors.New("transaction holds no multisig, give one with --policy")
		}
		stxn.Msig = policy
	}
	addr, err := saltedMultisigAddress(*stxn)
	if err != nil {
		return err
	}
	if !policy.Blank() {
		// The address commits to every field of a multisig but the signatures.
		var policyAddr basics.Address
		if policyAddr, err = policy.Address(); err != nil {
			return err
		}
		if policyAddr != addr {
			return fmt.Errorf("transaction holds multisig %s, not multisig %s of --policy", addr, policyAddr)
		}
	}

	// The SKsig of a member is over the transaction alone, so it also authorizes, without
	// the multisig, a transaction whose sender is the member or is rekeyed to the member.
	if stxn.Txn.Sender != addr && !rekeyed {
		return fmt.Errorf("sender %s is not multisig %s: --rekeyed signs for an account that is rekeyed to the multisig", stxn.Txn.Sender, addr)
	}
	if err = signSaltedMultisig(hctx, &stxn.Msig, addr, stxn.Txn); err != nil {
		return err
	}
	// A sender that is not the multisig is an account rekeyed to it.
	stxn.AuthAddr = basics.Address{}
	if stxn.Txn.Sender != addr {
		stxn.AuthAddr = addr
	}
	return nil
}

// signSaltedMultisig signs message with the key of hctx and puts the SKsig in every subsig of
// msig that holds the address of the key. addr is the address of msig.
func signSaltedMultisig(hctx saltedSigningContext, msig *transactions.MultisigSig, addr basics.Address, message crypto.Hashable) error {
	member := crypto.PublicKey(hctx.signing.Public.address())
	if !slices.ContainsFunc(msig.Subsigs, func(subsig transactions.MultisigSubsig) bool { return subsig.Key == member }) {
		return fmt.Errorf("the key has address %s, which is not a member of multisig %s", basics.Address(member), addr)
	}
	sksig, err := signSalted(hctx, message)
	if err != nil {
		return err
	}

	// The subsigs of a policy are shared by the transactions of a file.
	subsigs := slices.Clone(msig.Subsigs)
	for i := range subsigs {
		if subsigs[i].Key == member {
			subsigs[i].SKsig = sksig
		}
	}
	msig.Subsigs = subsigs
	return nil
}

func runMultisigSaltedSignProgram(opts multisigSaltedSignProgramOptions) error {
	hctx, err := resolveSaltedSigningContext(opts.keyfile, opts.mnemonic, opts.scheme)
	if err != nil {
		return err
	}

	var lsig transactions.LogicSig
	switch {
	case opts.program != "" && opts.lsig == "" && opts.policy != "":
		if lsig.Logic, err = readCompiledProgram(opts.program); err != nil {
			return err
		}
		if lsig.LMsig, err = readSaltedMultisigPolicy(opts.policy); err != nil {
			return err
		}
	case opts.program == "" && opts.lsig != "" && opts.policy == "":
		if lsig, err = readSaltedMultisigLogicSig(opts.lsig); err != nil {
			return err
		}
	default:
		return errors.New("give --program with --policy to sign first, or --lsig alone to add a signature")
	}

	addr, err := lsig.LMsig.Address()
	if err != nil {
		return err
	}
	program := logic.MultisigProgram{Addr: crypto.Digest(addr), Program: lsig.Logic}
	if err = signSaltedMultisig(hctx, &lsig.LMsig, addr, program); err != nil {
		return fmt.Errorf("cannot sign program: %w", err)
	}
	if err = writeFile(opts.outfile, protocol.Encode(&lsig), 0600); err != nil {
		return fmt.Errorf("cannot write LogicSig to %s: %w", opts.outfile, err)
	}
	return nil
}

// readSaltedMultisigLogicSig reads a LogicSig whose program a version 2 multisig delegates
// to, in LMsig, and nothing else does.
func readSaltedMultisigLogicSig(filename string) (transactions.LogicSig, error) {
	data, err := readFile(filename)
	if err != nil {
		return transactions.LogicSig{}, fmt.Errorf("cannot read LogicSig from %s: %w", filename, err)
	}
	var lsig transactions.LogicSig
	if err = protocol.Decode(data, &lsig); err != nil {
		return transactions.LogicSig{}, fmt.Errorf("cannot decode LogicSig from %s: %w", filename, err)
	}
	if len(lsig.Logic) == 0 {
		return transactions.LogicSig{}, fmt.Errorf("LogicSig of %s holds no program", filename)
	}
	if !lsig.Sig.Blank() || !lsig.Msig.Blank() || !lsig.SKsig.Blank() {
		return transactions.LogicSig{}, fmt.Errorf("LogicSig of %s holds a signature that is not a multisig in LMsig", filename)
	}
	if lsig.LMsig.Blank() {
		return transactions.LogicSig{}, fmt.Errorf("LogicSig of %s holds no multisig in LMsig", filename)
	}
	if err = checkSaltedMultisig(lsig.LMsig); err != nil {
		return transactions.LogicSig{}, fmt.Errorf("LogicSig of %s: %w", filename, err)
	}
	return lsig, nil
}

// saltedMultisigAddress returns the address of the version 2 multisig that stxn holds as its
// only signature.
func saltedMultisigAddress(stxn transactions.SignedTxn) (basics.Address, error) {
	if !stxn.Sig.Blank() || !stxn.Lsig.Blank() || !stxn.SKsig.Blank() {
		return basics.Address{}, errors.New("transaction holds a signature that is not a multisig")
	}
	if stxn.Msig.Blank() {
		return basics.Address{}, errors.New("transaction holds no multisig")
	}
	if err := checkSaltedMultisig(stxn.Msig); err != nil {
		return basics.Address{}, err
	}
	return stxn.Msig.Address()
}

func checkSaltedMultisigAuthAddr(stxn transactions.SignedTxn, addr basics.Address) error {
	switch {
	case stxn.Txn.Sender == addr && !stxn.AuthAddr.IsZero():
		return fmt.Errorf("sender is multisig %s, and AuthAddr is not empty", addr)
	case stxn.Txn.Sender != addr && stxn.AuthAddr != addr:
		return fmt.Errorf("sender %s is not multisig %s, which AuthAddr does not name", stxn.Txn.Sender, addr)
	}
	return nil
}

func runMultisigSaltedMerge(txfiles []string, outfile string) error {
	merged, err := readSignedTxns(txfiles[0])
	if err != nil {
		return err
	}
	for _, txfile := range txfiles[1:] {
		stxns, err := readSignedTxns(txfile)
		if err != nil {
			return err
		}
		if len(stxns) != len(merged) {
			return fmt.Errorf("%s holds %d transactions and %s holds %d", txfile, len(stxns), txfiles[0], len(merged))
		}
		for i := range stxns {
			if err = mergeSaltedMultisigTxn(&merged[i], stxns[i]); err != nil {
				return fmt.Errorf("cannot merge transaction %d of %s into the one of %s: %w", i+1, txfile, txfiles[0], err)
			}
		}
	}
	return writeSignedTxns(outfile, merged)
}

// mergeSaltedMultisigTxn gives dst the SKsigs of src in the subsigs where dst has none. Both
// hold the same transaction under the same version 2 multisig.
func mergeSaltedMultisigTxn(dst *transactions.SignedTxn, src transactions.SignedTxn) error {
	dstAddr, err := saltedMultisigAddress(*dst)
	if err != nil {
		return err
	}
	srcAddr, err := saltedMultisigAddress(src)
	if err != nil {
		return err
	}
	if src.Txn.ID() != dst.Txn.ID() {
		return fmt.Errorf("transaction %s is not transaction %s", src.Txn.ID(), dst.Txn.ID())
	}
	// Multisigs with one address have the same subsigs in the same order.
	if srcAddr != dstAddr {
		return fmt.Errorf("multisig %s is not multisig %s", srcAddr, dstAddr)
	}
	// dst gives the merged transaction its AuthAddr. src is checked as well, so that the order
	// of the files does not decide what merge accepts.
	for _, stxn := range []transactions.SignedTxn{*dst, src} {
		if err = checkSaltedMultisigAuthAddr(stxn, dstAddr); err != nil {
			return err
		}
	}
	for i := range dst.Msig.Subsigs {
		if dst.Msig.Subsigs[i].SKsig.Blank() {
			dst.Msig.Subsigs[i].SKsig = src.Msig.Subsigs[i].SKsig
		}
	}
	return nil
}

func runMultisigSaltedPrune(txfile, outfile string, members []string, report io.Writer) error {
	keep := make([]crypto.PublicKey, len(members))
	for i, member := range members {
		addr, err := basics.UnmarshalChecksumAddress(member)
		if err != nil {
			return fmt.Errorf("cannot parse member address %q: %w", member, err)
		}
		keep[i] = crypto.PublicKey(addr)
	}

	stxns, err := readSignedTxns(txfile)
	if err != nil {
		return err
	}
	proto := saltedMultisigProto()
	var lines strings.Builder
	for i := range stxns {
		var line string
		if line, err = pruneSaltedMultisigTxn(proto, keep, &stxns[i]); err != nil {
			return fmt.Errorf("cannot prune transaction %d: %w", i+1, err)
		}
		lines.WriteString(line)
	}
	if err = writeSignedTxns(outfile, stxns); err != nil {
		return err
	}
	_, err = io.WriteString(report, lines.String())
	return err
}

// saltedMultisigProto returns the consensus parameters that bound and price a version 2
// multisig: those of the current protocol once it has one, and of the future protocol until
// then.
func saltedMultisigProto() config.ConsensusParams {
	if proto := config.Consensus[protocol.ConsensusCurrentVersion]; proto.MultisigV2Enabled() {
		return proto
	}
	return config.Consensus[protocol.ConsensusFuture]
}

// pruneSaltedMultisigTxn removes from stxn.Msig the SKsigs of the members that keep does not
// name and those that pruneRepeatedMembers finds, and refuses what is left if nodes would
// reject it, or if stxn alone pays less than its size needs. It returns a line that tells the
// size, the signed weight and the fee.
func pruneSaltedMultisigTxn(proto config.ConsensusParams, keep []crypto.PublicKey, stxn *transactions.SignedTxn) (string, error) {
	addr, err := saltedMultisigAddress(*stxn)
	if err != nil {
		return "", err
	}
	// transactions.MultisigV2BatchPrep below is given the authorizer and not AuthAddr.
	if err = checkSaltedMultisigAuthAddr(*stxn, addr); err != nil {
		return "", err
	}
	subsigs := stxn.Msig.Subsigs
	for _, key := range keep {
		member, signed := false, false
		for i := range subsigs {
			if subsigs[i].Key == key {
				member = true
				signed = signed || !subsigs[i].SKsig.Blank()
			}
		}
		if !member {
			return "", fmt.Errorf("%s is not a member of multisig %s", basics.Address(key), addr)
		}
		if !signed {
			return "", fmt.Errorf("member %s has not signed", basics.Address(key))
		}
	}
	for i := range subsigs {
		if !slices.Contains(keep, subsigs[i].Key) {
			subsigs[i].SKsig = transactions.SaltedKeySig{}
		}
	}
	pruneRepeatedMembers(stxn.Msig.Threshold, subsigs)
	size, weight := len(protocol.Encode(&stxn.Msig)), saltedMultisigSignedWeight(subsigs)

	// The multisig code of nodes gives the verdict, and their batch verifier the one on the
	// Ed25519 signatures that the code leaves to it.
	batch := crypto.MakeBatchVerifier()
	if err = transactions.MultisigV2BatchPrep(proto, stxn.Txn, stxn.Authorizer(), stxn.Msig, batch); err == nil {
		err = batch.Verify()
	}
	if err != nil {
		return "", fmt.Errorf("multisig of %d bytes (the protocol allows %d) with signed weight %d (threshold %d): %w",
			size, proto.MaxMultisigV2Size, weight, stxn.Msig.Threshold, err)
	}

	fee, needed, err := saltedMultisigTxnFee(proto, *stxn)
	if err != nil {
		return "", err
	}
	// The transactions of a group pay their fees together, and the file may not hold them all.
	grouped := ""
	if !stxn.Txn.Group.IsZero() {
		grouped = ", which its group pays together"
	} else if fee.LessThan(needed) {
		return "", fmt.Errorf("fee of %d microAlgos is below the %d that the transaction needs with a multisig of %d bytes", fee.Raw, needed.Raw, size)
	}
	return fmt.Sprintf("Transaction %s: multisig of %d bytes, signed weight %d (threshold %d), fee %d microAlgos (needs %d%s)\n",
		stxn.Txn.ID(), size, weight, stxn.Msig.Threshold, fee.Raw, needed.Raw, grouped), nil
}

// pruneRepeatedMembers removes the SKsigs that threshold does not need from the subsigs of a
// member that signed more than one, which sign does for a member that the multisig lists more
// than once. The lightest subsigs lose theirs first, the last listed among equals, and each
// member keeps one.
func pruneRepeatedMembers(threshold uint64, subsigs []transactions.MultisigSubsig) {
	signed := make(map[crypto.PublicKey]int)
	var lightestFirst []int
	for i := range subsigs {
		if !subsigs[i].SKsig.Blank() {
			signed[subsigs[i].Key]++
			lightestFirst = append(lightestFirst, i)
		}
	}
	slices.SortFunc(lightestFirst, func(a, b int) int {
		return cmp.Or(cmp.Compare(subsigs[a].ExtraWeight, subsigs[b].ExtraWeight), cmp.Compare(b, a))
	})
	for _, i := range lightestFirst {
		if signed[subsigs[i].Key] < 2 {
			continue
		}
		sksig := subsigs[i].SKsig
		subsigs[i].SKsig = transactions.SaltedKeySig{}
		if saltedMultisigSignedWeight(subsigs) < threshold {
			subsigs[i].SKsig = sksig
			continue
		}
		signed[subsigs[i].Key]--
	}
}

// saltedMultisigTxnFee returns the fee that stxn pays and the fee that nodes ask of it when it
// is in no group.
func saltedMultisigTxnFee(proto config.ConsensusParams, stxn transactions.SignedTxn) (fee, needed basics.MicroAlgos, err error) {
	usage, fee := transactions.SummarizeFees(transactions.WrapSignedTxnsWithAD([]transactions.SignedTxn{stxn}), proto)
	needed, _, overflow := proto.MinFee().FeeForUsage(usage, 1e6, 0)
	if overflow {
		return fee, needed, errors.New("the fee that the transaction needs overflows")
	}
	return fee, needed, nil
}

func runMultisigSaltedPlan(policy string, schemes []string, out io.Writer) error {
	msig, err := readSaltedMultisigPolicy(policy)
	if err != nil {
		return err
	}
	sksigs := make([]transactions.SaltedKeySig, len(schemes))
	for i, name := range schemes {
		var scheme protocol.SigScheme
		if scheme, err = parseSigScheme(name); err != nil {
			return err
		}
		ops, ok := sigSchemeOpsByScheme[scheme]
		if !ok {
			return fmt.Errorf("%w: %q", transactions.ErrSigSchemeNotSupported, name)
		}
		// The largest SKsig of the scheme. Its salt is not known before the member is, and
		// the largest salt has the longest encoding.
		sksigs[i] = transactions.SaltedKeySig{
			Scheme:    scheme,
			Salt:      math.MaxUint8,
			PublicKey: make([]byte, ops.publicKeySize()),
			Signature: make([]byte, ops.maxSignatureSize()),
		}
	}

	proto := saltedMultisigProto()
	size, fee, multisigFee, err := planSaltedMultisig(proto, msig, sksigs)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Multisig: at most %d bytes (the protocol allows %d)\nFee: at most %d microAlgos for a payment (%d for the multisig)\n",
		size, proto.MaxMultisigV2Size, fee, multisigFee)
	return err
}

// planSaltedMultisig returns the size of msig when its members sign with sksigs, the fee
// that a payment then needs, and the part of that fee that the multisig adds. It refuses
// sksigs that cannot authorize: too few for the threshold, or too large for proto.
func planSaltedMultisig(proto config.ConsensusParams, msig transactions.MultisigSig, sksigs []transactions.SaltedKeySig) (size int, fee, multisigFee uint64, err error) {
	if len(sksigs) > len(msig.Subsigs) {
		return 0, 0, 0, fmt.Errorf("%d signatures are more than the %d members of the multisig", len(sksigs), len(msig.Subsigs))
	}
	// Neither the size nor the fee depends on which subsigs hold the SKsigs or on the order
	// of the subsigs. The heaviest get them: no other members weigh more with as many SKsigs.
	msig.Subsigs = heaviestSubsigsFirst(msig.Subsigs)
	for i := range sksigs {
		msig.Subsigs[i].SKsig = sksigs[i]
	}
	if weight := saltedMultisigWeight(msig.Subsigs[:len(sksigs)]); weight < msig.Threshold {
		return 0, 0, 0, fmt.Errorf("%d members weigh at most %d together, below the threshold %d", len(sksigs), weight, msig.Threshold)
	}
	size = len(protocol.Encode(&msig))
	if uint64(size) > proto.MaxMultisigV2Size {
		return 0, 0, 0, fmt.Errorf("the multisig can take %d bytes with these signatures, and the protocol allows %d", size, proto.MaxMultisigV2Size)
	}

	payment := transactions.SignedTxn{Txn: transactions.Transaction{Type: protocol.PaymentTx}}
	_, without, err := saltedMultisigTxnFee(proto, payment)
	if err != nil {
		return 0, 0, 0, err
	}
	payment.Msig = msig
	_, with, err := saltedMultisigTxnFee(proto, payment)
	if err != nil {
		return 0, 0, 0, err
	}
	return size, with.Raw, with.Raw - without.Raw, nil
}

// heaviestSubsigsFirst returns a copy of subsigs in the order of their weights, heaviest first.
func heaviestSubsigsFirst(subsigs []transactions.MultisigSubsig) []transactions.MultisigSubsig {
	sorted := slices.Clone(subsigs)
	slices.SortStableFunc(sorted, func(a, b transactions.MultisigSubsig) int {
		return cmp.Compare(b.ExtraWeight, a.ExtraWeight)
	})
	return sorted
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
// salt of a salted address. It refuses one that cannot authorize within the size of proto.
func newSaltedMultisig(proto config.ConsensusParams, threshold uint64, subsigs []transactions.MultisigSubsig) (transactions.MultisigSig, error) {
	msig := transactions.MultisigSig{Version: 2, Threshold: threshold, Subsigs: subsigs}
	for salt := 0; salt <= math.MaxUint8; salt++ {
		msig.Salt = basics.AddressSalt(salt)
		// Only errSaltOnCurve depends on the salt.
		err := checkNewSaltedMultisig(msig)
		if errors.Is(err, errSaltOnCurve) {
			continue
		}
		if err == nil {
			err = checkSaltedMultisigFits(proto, msig)
		}
		return msig, err
	}
	return msig, errors.New("no salt puts the address off the Ed25519 curve")
}

// checkSaltedMultisigFits refuses a multisig that is larger than proto allows whoever signs:
// with the smallest SKsig, an Ed25519 one without a salt, in each of the fewest subsigs that
// reach the threshold. A multisig does not name the schemes of its members, which may take
// more, so one that passes can still be too large to authorize. msig has passed
// checkSaltedMultisig, so its subsigs reach the threshold.
func checkSaltedMultisigFits(proto config.ConsensusParams, msig transactions.MultisigSig) error {
	smallest := transactions.SaltedKeySig{
		Scheme:    protocol.SigSchemeEd25519,
		PublicKey: make([]byte, ed25519Ops{}.publicKeySize()),
		Signature: make([]byte, ed25519Ops{}.maxSignatureSize()),
	}
	msig.Subsigs = heaviestSubsigsFirst(msig.Subsigs)
	fewest := 0
	for saltedMultisigWeight(msig.Subsigs[:fewest]) < msig.Threshold {
		msig.Subsigs[fewest].SKsig = smallest
		fewest++
	}
	if size := len(protocol.Encode(&msig)); uint64(size) > proto.MaxMultisigV2Size {
		return fmt.Errorf("the threshold needs the signatures of at least %d members, which take at least %d bytes, and the protocol allows %d",
			fewest, size, proto.MaxMultisigV2Size)
	}
	return nil
}

// checkSaltedMultisig refuses a version 2 multisig that nodes reject whoever signs it, or
// whose members do not reach the threshold together.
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
	if weight := saltedMultisigWeight(msig.Subsigs); weight < msig.Threshold {
		return fmt.Errorf("members weigh %d together, below the threshold %d", weight, msig.Threshold)
	}
	return nil
}

func checkNewSaltedMultisig(msig transactions.MultisigSig) error {
	if err := checkSaltedMultisig(msig); err != nil {
		return err
	}
	for i := range msig.Subsigs {
		// No key has the zero address, so this member could never sign.
		if msig.Subsigs[i].Key == (crypto.PublicKey{}) {
			return fmt.Errorf("member %d has the zero address", i+1)
		}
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

// saltedMultisigSignedWeight returns the weight of the subsigs that hold an SKsig, which is
// what nodes compare with the threshold.
func saltedMultisigSignedWeight(subsigs []transactions.MultisigSubsig) uint64 {
	var weight uint64
	for i := range subsigs {
		if !subsigs[i].SKsig.Blank() {
			weight = basics.AddSaturate(weight, basics.AddSaturate(subsigs[i].ExtraWeight, 1))
		}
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
