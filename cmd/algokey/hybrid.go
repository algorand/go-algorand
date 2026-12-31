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
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/protocol"
)

var hybridCmd = &cobra.Command{
	Use:   "hybrid",
	Short: "Create and manage Hybrid Signatures",
	Args:  cobra.NoArgs,
}

func init() {
	rootCmd.AddCommand(hybridCmd)

	var threshold, outfile string
	create := &cobra.Command{
		Use:   "new ADDRESS[:WEIGHT]...",
		Short: "Create a hybrid policy with slots sorted by raw address (default weight 1)",
		Args:  cobra.MinimumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			exitOnError(runHybridNew(threshold, args, outfile, os.Stdout, os.Stderr))
		},
	}
	create.Flags().StringVarP(&threshold, "threshold", "T", "", "Minimum signed weight (decimal)")
	mustMarkFlagRequired(create, "threshold")
	hybridOutputFlag(create, &outfile)

	var infoFile string
	info := &cobra.Command{
		Use:   "info",
		Short: "Show the address, threshold and ordered members of a hybrid policy",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			exitOnError(runHybridInfo(infoFile, os.Stdout, os.Stderr))
		},
	}
	info.Flags().StringVarP(&infoFile, "policy", "P", "", "Policy input file")
	mustMarkFlagRequired(info, "policy")

	var opts hybridPlanOptions
	plan := &cobra.Command{
		Use:   "plan SLOT:SCHEME...",
		Short: "Quote the cost of a signing set for a transaction group or delegated program",
		Long: "Estimate fees using slots from 'hybrid info' and the schemes you specify.\n" +
			"Use -t for the group fee, including other signers' transactions as supplied.\n" +
			"Use -p alone for the signature cost of one delegation.\n\n" + schemeUsage,
		Example: "  algokey hybrid plan -P treasury.policy -t payment.txn 0:ed 2:m4\n" +
			"  algokey hybrid plan -P treasury.policy -p delegate.tok -t payment.txn --argb64 AQ== 0:ed 2:m4",
		Args: cobra.MinimumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			exitOnError(runHybridPlan(opts, args, os.Stdout))
		},
	}
	plan.Flags().StringVarP(&opts.policy, "policy", "P", "", "Policy input file")
	plan.Flags().StringVarP(&opts.txfile, "txfile", "t", "", "Unsigned transaction or group input file")
	plan.Flags().StringVarP(&opts.program, "program", "p", "", "Compiled LogicSig program input file")
	plan.Flags().StringSliceVar(&opts.argB64, "argb64", nil, "Base64 arguments for each planned use of the program (requires -p and -t)")
	plan.Flags().StringSliceVar(&opts.rekeyed, "rekeyed", nil, hybridRekeyedUsage)
	mustMarkFlagRequired(plan, "policy")
	plan.MarkFlagsOneRequired("txfile", "program")
	hybridCmd.AddCommand(create, info, plan)
}

// The policy file is an unsigned SKsig. Its public key commits to the
// ordered members, so a signer needs no separate address or slot list.
type hybridPolicy struct {
	envelope transactions.SaltedKeySig
	policy   transactions.HybridPolicy
}

func hybridProtocol() protocol.ConsensusVersion {
	if transactions.SigSchemeEnabled(config.Consensus[protocol.ConsensusCurrentVersion], protocol.SigSchemeHybrid) {
		return protocol.ConsensusCurrentVersion
	}
	return protocol.ConsensusFuture
}

func runHybridNew(thresholdText string, members []string, outfile string, out, warnings io.Writer) error {
	threshold, parseErr := strconv.ParseUint(thresholdText, 10, 64)
	if parseErr != nil {
		return fmt.Errorf("invalid threshold: %w", parseErr)
	}
	policy := transactions.HybridPolicy{Threshold: threshold}
	for i, arg := range members {
		address, weight, weighted := strings.Cut(arg, ":")
		addr, err := basics.UnmarshalChecksumAddress(address)
		if err != nil {
			return fmt.Errorf("member %d: %w", i, err)
		}
		// algokey refuses keys with an on-curve address, so it could not sign for this slot.
		if !addr.IsOffEd25519Curve() {
			return fmt.Errorf("member %d: %s is on the Ed25519 curve, want an off-curve salted address", i, addr)
		}
		member := transactions.HybridMember{Address: addr}
		if weighted {
			w, err := strconv.ParseUint(weight, 10, 64)
			if err != nil || w == 0 {
				return fmt.Errorf("member %d: invalid weight %q, want a positive uint64", i, weight)
			}
			member.ExtraWeight = w - 1
		}
		policy.Members = append(policy.Members, member)
	}
	slices.SortFunc(policy.Members, func(a, b transactions.HybridMember) int {
		return bytes.Compare(a.Address[:], b.Address[:])
	})
	key, err := policy.Encode()
	if err != nil {
		return err
	}
	if err = checkHybridCapacity(policy, len(key), config.Consensus[hybridProtocol()], protocol.SigSchemeEd25519); err != nil {
		return err
	}
	salt, _, err := basics.CanonicalAddressSalt(protocol.SigSchemeHybrid, key)
	if err != nil {
		return err
	}
	p := hybridPolicy{
		policy:   policy,
		envelope: transactions.SaltedKeySig{Scheme: protocol.SigSchemeHybrid, Salt: salt, PublicKey: key},
	}
	if err = writeHybridFile(outfile, protocol.Encode(&p.envelope), out); err != nil {
		return err
	}
	if outfile == stdoutFilenameValue {
		out = warnings
	}
	return p.print(out, warnings)
}

func hybridOutputFlag(cmd *cobra.Command, filename *string) {
	cmd.Flags().StringVarP(filename, "outfile", "o", "", "New output file (must not exist), or - for stdout")
	mustMarkFlagRequired(cmd, "outfile")
}

func writeHybridFile(filename string, data []byte, out io.Writer) error {
	if filename == stdoutFilenameValue {
		_, err := out.Write(data)
		return err
	}
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

func memberWeight(m transactions.HybridMember) uint64 {
	return basics.AddSaturate(m.ExtraWeight, 1)
}

// The addresses hide the schemes, so check the threshold as if every signer
// used scheme. The heaviest slots need the fewest approvals.
func checkHybridCapacity(policy transactions.HybridPolicy, keySize int, proto config.ConsensusParams, scheme protocol.SigScheme) error {
	leaf, ok := transactions.SigSchemeCost(proto, scheme)
	if !ok {
		return transactions.ErrSigSchemeNotSupported
	}
	if keySize+len(policy.Members)*leaf.Bytes <= proto.MaxHybridBytes {
		return nil
	}
	weights := make([]uint64, len(policy.Members))
	for i, m := range policy.Members {
		weights[i] = memberWeight(m)
	}
	slices.Sort(weights)
	minBytes := keySize
	var total uint64
	for i := len(weights) - 1; i >= 0; i-- {
		minBytes += leaf.Bytes
		total = basics.AddSaturate(total, weights[i])
		if total >= policy.Threshold {
			break
		}
	}
	if minBytes > proto.MaxHybridBytes {
		return fmt.Errorf("threshold requires at least %d logical bytes with %s signers, limit is %d", minBytes, formatSigScheme(scheme), proto.MaxHybridBytes)
	}
	return nil
}

func runHybridInfo(filename string, out, warnings io.Writer) error {
	p, err := readHybridPolicy(filename)
	if err != nil {
		return err
	}
	return p.print(out, warnings)
}

func readHybridPolicy(filename string) (hybridPolicy, error) {
	data, err := readFile(filename)
	if err != nil {
		return hybridPolicy{}, err
	}
	var hs transactions.SaltedKeySig
	if err = protocol.Decode(data, &hs); err != nil {
		return hybridPolicy{}, fmt.Errorf("cannot decode policy: %w", err)
	}
	if hs.Scheme != protocol.SigSchemeHybrid || len(hs.Signature) != 0 {
		return hybridPolicy{}, errors.New("expected an unsigned hybrid policy")
	}
	if !bytes.Equal(protocol.Encode(&hs), data) {
		return hybridPolicy{}, errors.New("noncanonical policy or trailing bytes")
	}
	return decodeHybridPolicy(hs)
}

func decodeHybridPolicy(hs transactions.SaltedKeySig) (hybridPolicy, error) {
	policy, err := transactions.DecodeHybridPolicy(hs.PublicKey)
	if err != nil {
		return hybridPolicy{}, err
	}
	// Preserve the supplied salt whenever it yields an off-curve address.
	if addr := hs.Address(); !addr.IsOffEd25519Curve() {
		return hybridPolicy{}, fmt.Errorf("%w: address %s", errSaltOnCurve, addr)
	}
	return hybridPolicy{envelope: hs, policy: policy}, nil
}

func (p hybridPolicy) print(out, warnings io.Writer) error {
	version := hybridProtocol()
	// Ed25519 approvals are the smallest and ML-DSA-87 approvals the largest.
	for _, scheme := range []protocol.SigScheme{protocol.SigSchemeEd25519, protocol.SigSchemeMLDSA87} {
		if err := checkHybridCapacity(p.policy, len(p.envelope.PublicKey), config.Consensus[version], scheme); err != nil {
			fmt.Fprintf(warnings, "Warning: %v (protocol %s), quote your signing set with 'hybrid plan' before funding this address\n", err, version)
			break
		}
	}
	var total uint64
	var rows strings.Builder
	for i, m := range p.policy.Members {
		weight := memberWeight(m)
		total = basics.AddSaturate(total, weight)
		fmt.Fprintf(&rows, "%d\t%d\t%s\n", i, weight, m.Address)
		if !m.Address.IsOffEd25519Curve() {
			fmt.Fprintf(warnings, "Warning: slot %d is on the Ed25519 curve, check that it is a salted address\n", i)
		}
	}
	_, err := fmt.Fprintf(out, "Address: %s\nAddress salt: %d\nScheme: %s\nThreshold: %d\nTotal weight: %d\nMembers: %d\n\nSlot\tWeight\tAddress\n%s",
		p.envelope.Address(), p.envelope.Salt, p.envelope.Scheme, p.policy.Threshold, total, len(p.policy.Members), rows.String())
	return err
}

type hybridPlanOptions struct {
	policy  string
	txfile  string
	program string
	argB64  []string
	rekeyed []string
}

func hybridSlot(index string, members int) (int, error) {
	i, err := strconv.ParseUint(index, 10, 8)
	if err != nil || int(i) >= members {
		return 0, fmt.Errorf("invalid slot %q, want 0 through %d", index, members-1)
	}
	return int(i), nil
}

func parseHybridPlan(args []string, members int) ([]protocol.SigScheme, error) {
	schemes := make([]protocol.SigScheme, members)
	for _, arg := range args {
		index, name, ok := strings.Cut(arg, ":")
		if !ok {
			return nil, fmt.Errorf("expected SLOT:SCHEME, got %q", arg)
		}
		i, err := hybridSlot(index, members)
		if err != nil {
			return nil, err
		}
		if schemes[i] != (protocol.SigScheme{}) {
			return nil, fmt.Errorf("duplicate slot %d", i)
		}
		tag, err := parseSigScheme(name)
		if err != nil {
			return nil, fmt.Errorf("slot %d: %w", i, err)
		}
		schemes[i] = tag
	}
	return schemes, nil
}

func parseHybridProgramArgs(encoded []string, proto config.ConsensusParams) (transactions.LogicSigArgs, error) {
	if len(encoded) > transactions.EvalMaxArgs {
		return nil, fmt.Errorf("too many --argb64 arguments, maximum is %d", transactions.EvalMaxArgs)
	}
	args := make(transactions.LogicSigArgs, len(encoded))
	for i, s := range encoded {
		arg, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("--argb64[%d]: %w", i, err)
		}
		if len(arg) > transactions.MaxLogicSigArgSize {
			return nil, fmt.Errorf("--argb64[%d] exceeds %d bytes", i, transactions.MaxLogicSigArgSize)
		}
		args[i] = arg
	}
	if uint64(args.Len()) > proto.MaxAbsoluteLogicSigArgsSize {
		return nil, fmt.Errorf("--argb64 total exceeds %d bytes", proto.MaxAbsoluteLogicSigArgsSize)
	}
	return args, nil
}

func runHybridPlan(opts hybridPlanOptions, args []string, out io.Writer) error {
	if len(opts.argB64) > 0 && (opts.program == "" || opts.txfile == "") {
		return errors.New("--argb64 requires --program and --txfile")
	}
	if opts.txfile == "" && opts.program == "" {
		return errors.New("supply --txfile or --program")
	}
	if len(opts.rekeyed) > 0 && opts.txfile == "" {
		return errors.New("--rekeyed requires --txfile")
	}
	p, err := readHybridPolicy(opts.policy)
	if err != nil {
		return err
	}
	schemes, err := parseHybridPlan(args, len(p.policy.Members))
	if err != nil {
		return err
	}
	version := hybridProtocol()
	proto := config.Consensus[version]
	var delegation transactions.LogicSig
	if opts.program != "" {
		delegation.Logic, err = readCompiledProgram(opts.program)
		if err != nil {
			return err
		}
		if uint64(len(delegation.Logic)) > proto.MaxAbsoluteLogicSigProgramSize {
			return fmt.Errorf("program exceeds %d bytes", proto.MaxAbsoluteLogicSigProgramSize)
		}
		delegation.Args, err = parseHybridProgramArgs(opts.argB64, proto)
		if err != nil {
			return err
		}
	}
	addr := p.envelope.Address()
	var group []transactions.SignedTxnWithAD
	var planned int
	if opts.txfile != "" {
		group, err = readHybridGroup(opts.txfile, proto)
		if err != nil {
			return err
		}
		rekeyed, rekeyedErr := parseHybridRekeyed(opts.rekeyed, group)
		if rekeyedErr != nil {
			return rekeyedErr
		}
		for i := range group {
			stxn := &group[i].SignedTxn
			if authorizedByProgram(stxn) {
				continue
			}
			selected, selectErr := hybridSigningTarget(stxn, addr, rekeyed)
			if selectErr != nil {
				return fmt.Errorf("transaction %d: %w", i, selectErr)
			}
			if !selected {
				continue
			}
			if stxn.HasSignature() {
				return fmt.Errorf("transaction %d already has a signature", i)
			}
			stxn.Lsig = delegation
			planned++
		}
		if planned == 0 {
			return errNoHybridTransaction(addr)
		}
	}

	cost, err := transactions.HybridPlanCost(proto, p.envelope.PublicKey, schemes)
	if err != nil {
		return err
	}
	// A standalone program quote covers one use of the delegation.
	surcharge, overflow := transactions.SigCostFeeContribution(proto, cost).MulInt(max(1, planned))
	if overflow {
		return errors.New("signature fee overflow")
	}
	var report strings.Builder
	fmt.Fprintf(&report, "Protocol: %s\nHybrid address: %s\nThreshold: %d\n", version, addr, p.policy.Threshold)
	var weight uint64
	for i, tag := range schemes {
		if tag != (protocol.SigScheme{}) {
			w := memberWeight(p.policy.Members[i])
			weight = basics.AddSaturate(weight, w)
			fmt.Fprintf(&report, "Slot %d: %s (weight %d)\n", i, formatSigScheme(tag), w)
		}
	}
	fmt.Fprintf(&report, "Planned weight: %d\n", weight)

	fmt.Fprintf(&report, "Logical bytes per proof: %d (limit %d)\n", cost.Bytes, proto.MaxHybridBytes)
	fmt.Fprintf(&report, "Verification budget per proof: %d\n", cost.OpBudget)
	sigFee, _, overflow := proto.MinFee().FeeForUsage(surcharge, 1e6, 0)
	if overflow {
		return errors.New("signature fee overflow")
	}
	fmt.Fprintf(&report, "Signature cost: %d microAlgos\n", sigFee.Raw)
	if len(group) > 0 {
		fmt.Fprintf(&report, "Transactions: %d\n", len(group))
		if err = reportHybridGroupFee(&report, group, proto, surcharge); err != nil {
			return err
		}
	}
	_, err = io.WriteString(out, report.String())
	return err
}

// Signed proofs are already priced by SummarizeFees. Add any planned
// signatures before rounding the group's total to microAlgos.
func reportHybridGroupFee(report io.Writer, group []transactions.SignedTxnWithAD, proto config.ConsensusParams, planned basics.Micros) error {
	// SummarizeFees does not verify proofs. It prices an incomplete one for the
	// signers present so far, which would make the required fee too low.
	for i := range group {
		stxn := &group[i].SignedTxn
		var err error
		switch {
		case stxn.SKsig.Scheme == protocol.SigSchemeHybrid:
			err = stxn.SKsig.Verify(proto, stxn.Txn, stxn.Authorizer())
		case stxn.Lsig.SKsig.Scheme == protocol.SigSchemeHybrid:
			msg := logic.SKsigDelegatedProgram{Addr: stxn.Authorizer(), Program: stxn.Lsig.Logic}
			err = stxn.Lsig.SKsig.Verify(proto, msg, stxn.Authorizer())
		}
		if err != nil {
			return fmt.Errorf("transaction %d: %w", i, err)
		}
	}
	usage, paid := transactions.SummarizeFees(group, proto)
	required, _, overflow := proto.MinFee().FeeForUsage(basics.AddSaturate(usage, planned), 1e6, 0)
	if overflow {
		return errors.New("group fee overflow")
	}
	fmt.Fprintf(report, "Required fee: %d microAlgos\nSpecified fee: %d microAlgos\n", required.Raw, paid.Raw)
	if paid.LessThan(required) {
		fmt.Fprintf(report, "Fee shortfall: %d microAlgos\n", required.SubSaturate(paid).Raw)
	}
	return nil
}

func readHybridGroup(filename string, proto config.ConsensusParams) ([]transactions.SignedTxnWithAD, error) {
	data, err := readFile(filename)
	if err != nil {
		return nil, err
	}
	dec := protocol.NewMsgpDecoderBytes(data)
	var group []transactions.SignedTxnWithAD
	for dec.Remaining() > 0 {
		if len(group) == proto.MaxTxGroupSize {
			return nil, fmt.Errorf("group exceeds %d transactions", proto.MaxTxGroupSize)
		}
		var stxn transactions.SignedTxn
		start := dec.Consumed()
		if err = dec.Decode(&stxn); err != nil {
			return nil, fmt.Errorf("cannot decode transaction %d: %w", len(group), err)
		}
		if stxn.Txn.Type == "" || stxn.Txn.Sender.IsZero() {
			return nil, fmt.Errorf("transaction %d is missing its type or sender", len(group))
		}
		if !bytes.Equal(protocol.Encode(&stxn), data[start:dec.Consumed()]) {
			return nil, fmt.Errorf("noncanonical transaction %d", len(group))
		}
		group = append(group, stxn.WithAD())
	}
	if len(group) == 0 {
		return nil, errors.New("empty transaction file")
	}
	if err = transactions.CheckPaysetGroup(group, proto.AllowGroupedHeartbeats); err != nil {
		return nil, err
	}
	return group, nil
}

const hybridRekeyedUsage = "Senders rekeyed to the hybrid account, e.g. ADDR1,ADDR2"

func parseHybridRekeyed(args []string, group []transactions.SignedTxnWithAD) ([]basics.Address, error) {
	senders := make([]basics.Address, len(args))
	for i, arg := range args {
		var err error
		if senders[i], err = basics.UnmarshalChecksumAddress(arg); err != nil {
			return nil, fmt.Errorf("--rekeyed %q: %w", arg, err)
		}
		if !slices.ContainsFunc(group, func(s transactions.SignedTxnWithAD) bool { return s.Txn.Sender == senders[i] }) {
			return nil, fmt.Errorf("--rekeyed %s is not a sender in the file", arg)
		}
	}
	return senders, nil
}

// A member approval signs the bare transaction, so it also authorizes a sender
// that is the member's own account. Senders other than the hybrid account are
// therefore named one by one, and the rest of a group is left to other signers.
func hybridSigningTarget(stxn *transactions.SignedTxn, addr basics.Address, rekeyed []basics.Address) (bool, error) {
	sender := stxn.Txn.Sender
	if sender == addr || slices.Contains(rekeyed, sender) {
		return true, checkHybridAuthorizer(stxn, addr)
	}
	if stxn.AuthAddr == addr && !stxn.HasSignature() {
		return false, fmt.Errorf("use --rekeyed %s to confirm the hybrid authorizer", sender)
	}
	return false, nil
}

// A transaction that carries a LogicSig program needs no direct approval,
// even when the hybrid account delegated to that program.
func authorizedByProgram(stxn *transactions.SignedTxn) bool {
	return stxn.Lsig.HasProgram() && stxn.SKsig.Blank()
}

func errNoHybridTransaction(addr basics.Address) error {
	return fmt.Errorf("no transaction authorized by hybrid address %s: check --policy, or name a rekeyed sender with --rekeyed", addr)
}

func checkHybridAuthorizer(stxn *transactions.SignedTxn, addr basics.Address) error {
	if !stxn.AuthAddr.IsZero() && (stxn.AuthAddr != addr || stxn.AuthAddr == stxn.Txn.Sender) {
		return fmt.Errorf("invalid authorizer %s for sender %s and hybrid address %s", stxn.AuthAddr, stxn.Txn.Sender, addr)
	}
	return nil
}
