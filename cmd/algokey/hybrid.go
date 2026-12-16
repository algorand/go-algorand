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
		Short: "Create a hybrid policy in slot order (default weight 1)",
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
			p, err := readHybridPolicy(infoFile)
			exitOnError(err)
			exitOnError(p.print(os.Stdout, os.Stderr))
		},
	}
	info.Flags().StringVarP(&infoFile, "policy", "P", "", "Policy input file")
	mustMarkFlagRequired(info, "policy")

	var opts hybridPlanOptions
	plan := &cobra.Command{
		Use:   "plan SLOT:SCHEME...",
		Short: "Quote the cost of a signing set for a transaction group or delegated program",
		Long: "Name each signing slot (zero-based) and its intended scheme. The policy alone cannot confirm the schemes.\n" +
			"Use -t for one unsigned transaction or a complete group. Transactions of other signers are priced as they are.\n" +
			"Use -p for delegation, adding -t for a full fee quote. Recheck after setting fees and group IDs.\n" + schemeUsage,
		Example: "  algokey hybrid plan -P treasury.policy -t payment.txn 0:ed 2:m4",
		Args:    cobra.MinimumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			exitOnError(runHybridPlan(opts, args, os.Stdout))
		},
	}
	plan.Flags().StringVarP(&opts.policy, "policy", "P", "", "Policy input file")
	plan.Flags().StringVarP(&opts.txfile, "txfile", "t", "", "Unsigned transaction or group input file")
	plan.Flags().StringVarP(&opts.program, "program", "p", "", "Compiled LogicSig program input file")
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
			return fmt.Errorf("slot %d: %w", i, err)
		}
		if addr.IsZero() {
			return fmt.Errorf("slot %d: zero address", i)
		}
		member := transactions.HybridMember{Address: addr}
		if weighted {
			w, err := strconv.ParseUint(weight, 10, 64)
			if err != nil || w == 0 {
				return fmt.Errorf("slot %d: invalid weight %q, want a positive uint64", i, weight)
			}
			member.ExtraWeight = w - 1
		}
		policy.Members = append(policy.Members, member)
	}
	key, err := policy.Encode()
	if err != nil {
		return err
	}
	if err = checkHybridThreshold(policy, len(key), config.Consensus[hybridProtocol()]); err != nil {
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

// The addresses hide the schemes. Even with the smallest approvals (Ed25519)
// in the heaviest slots, some thresholds cannot fit under the byte limit.
func checkHybridThreshold(policy transactions.HybridPolicy, keySize int, proto config.ConsensusParams) error {
	weights := make([]uint64, len(policy.Members))
	for i, m := range policy.Members {
		weights[i] = memberWeight(m)
	}
	slices.Sort(weights)
	ed, _ := transactions.SigSchemeCost(protocol.SigSchemeEd25519, 0)
	var total uint64
	for i := len(weights) - 1; i >= 0; i-- {
		total = basics.AddSaturate(total, weights[i])
		if total >= policy.Threshold {
			minBytes := keySize + (len(weights)-i)*ed.Bytes
			if minBytes > proto.MaxHybridBytes {
				return fmt.Errorf("threshold requires at least %d logical bytes, limit is %d", minBytes, proto.MaxHybridBytes)
			}
			return nil
		}
	}
	return fmt.Errorf("total weight %d below threshold %d", total, policy.Threshold)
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
	// A policy made elsewhere may use any salt off the Ed25519 curve, not only the lowest.
	if addr := hs.Address(); !addr.IsOffEd25519Curve() {
		return hybridPolicy{}, fmt.Errorf("%w: address %s", errSaltOnCurve, addr)
	}
	return hybridPolicy{envelope: hs, policy: policy}, nil
}

func (p hybridPolicy) print(out, warnings io.Writer) error {
	var total uint64
	seen := make(map[basics.Address]int)
	var rows strings.Builder
	for i, m := range p.policy.Members {
		weight := memberWeight(m)
		total = basics.AddSaturate(total, weight)
		fmt.Fprintf(&rows, "%d\t%d\t%s\n", i, weight, m.Address)
		if first, ok := seen[m.Address]; ok {
			fmt.Fprintf(warnings, "Warning: slots %d and %d share an address and can be signed by the same key\n", first, i)
		} else {
			seen[m.Address] = i
			if !m.Address.IsOffEd25519Curve() {
				fmt.Fprintf(warnings, "Warning: slot %d is on the Ed25519 curve, check that it is a salted address\n", i)
			}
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
	rekeyed []string
}

func hybridSlot(index string, members int) (int, error) {
	i, err := strconv.ParseUint(index, 10, 8)
	if err != nil || int(i) >= members {
		return 0, fmt.Errorf("invalid slot %q, want 0 through %d", index, members-1)
	}
	return int(i), nil
}

func parseHybridPlan(args []string, members []transactions.HybridMember) ([]protocol.SigScheme, error) {
	schemes := make([]protocol.SigScheme, len(members))
	byAddress := make(map[basics.Address]protocol.SigScheme)
	for _, arg := range args {
		index, name, ok := strings.Cut(arg, ":")
		if !ok {
			return nil, fmt.Errorf("expected SLOT:SCHEME, got %q", arg)
		}
		i, err := hybridSlot(index, len(members))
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
		addr := members[i].Address
		if prev, ok := byAddress[addr]; ok && prev != tag {
			return nil, fmt.Errorf("slot %d: conflicting schemes for address %s", i, addr)
		}
		byAddress[addr] = tag
		schemes[i] = tag
	}
	return schemes, nil
}

func runHybridPlan(opts hybridPlanOptions, args []string, out io.Writer) error {
	if opts.txfile == "" && opts.program == "" {
		return errors.New("supply --txfile or --program")
	}
	if len(opts.rekeyed) > 0 && opts.txfile == "" {
		return errors.New("--rekeyed requires --txfile")
	}
	rekeyed, err := parseHybridRekeyed(opts.rekeyed)
	if err != nil {
		return err
	}
	p, err := readHybridPolicy(opts.policy)
	if err != nil {
		return err
	}
	schemes, err := parseHybridPlan(args, p.policy.Members)
	if err != nil {
		return err
	}
	version := hybridProtocol()
	proto := config.Consensus[version]
	var program []byte
	if opts.program != "" {
		program, err = readCompiledProgram(opts.program)
		if err != nil {
			return err
		}
		if uint64(len(program)) > proto.MaxAbsoluteLogicSigProgramSize {
			return fmt.Errorf("program exceeds %d bytes", proto.MaxAbsoluteLogicSigProgramSize)
		}
	}
	addr := p.envelope.Address()
	var group, planned []transactions.SignedTxnWithAD
	if opts.txfile != "" {
		group, err = readHybridGroup(opts.txfile, proto)
		if err != nil {
			return err
		}
		for i := range group {
			if !hybridSends(group[i].Txn.Sender, addr, rekeyed) {
				continue
			}
			if group[i].HasSignature() {
				return fmt.Errorf("transaction %d already has a signature", i)
			}
			if err = checkHybridAuthorizer(&group[i].SignedTxn, addr); err != nil {
				return err
			}
			group[i].Lsig.Logic = program
			planned = append(planned, group[i])
		}
		if len(planned) == 0 {
			return errNoHybridTransaction(addr)
		}
	}

	logicalBytes, surcharge, err := p.planCost(proto, schemes, planned, program)
	if err != nil {
		return err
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

	fmt.Fprintf(&report, "Logical bytes per proof: %d (limit %d)\n", logicalBytes, proto.MaxHybridBytes)
	sigFee, _, overflow := proto.MinFee().FeeForUsage(surcharge, 1e6, 0)
	if overflow {
		return errors.New("signature fee overflow")
	}
	fmt.Fprintf(&report, "Signature cost: %d microAlgos\n", sigFee.Raw)
	if len(group) > 0 {
		required, paid, feeErr := hybridGroupFees(group, proto, surcharge)
		if feeErr != nil {
			return feeErr
		}
		fmt.Fprintf(&report, "Transactions: %d\nBase fee: %d microAlgos\nRequired fee: %d microAlgos\nSpecified fee: %d microAlgos\n",
			len(group), required.SubSaturate(sigFee).Raw, required.Raw, paid.Raw)
		if paid.LessThan(required) {
			fmt.Fprintf(&report, "Fee shortfall: %d microAlgos\n", required.SubSaturate(paid).Raw)
		}
	}
	_, err = io.WriteString(out, report.String())
	return err
}

// Signed proofs are already priced by SummarizeFees. Add any planned
// signatures before rounding the group's total to microAlgos.
func hybridGroupFees(group []transactions.SignedTxnWithAD, proto config.ConsensusParams, planned basics.Micros) (basics.MicroAlgos, basics.MicroAlgos, error) {
	usage, paid, err := transactions.SummarizeFees(group, proto)
	if err != nil {
		return basics.MicroAlgos{}, basics.MicroAlgos{}, err
	}
	required, _, overflow := proto.MinFee().FeeForUsage(basics.AddSaturate(usage, planned), 1e6, 0)
	if overflow {
		return basics.MicroAlgos{}, basics.MicroAlgos{}, errors.New("group fee overflow")
	}
	return required, paid, nil
}

// planCost returns the logical bytes per proof and the group's signature
// surcharge. Only the verification budget depends on the message length.
func (p hybridPolicy) planCost(proto config.ConsensusParams, schemes []protocol.SigScheme, group []transactions.SignedTxnWithAD, program []byte) (int, basics.Micros, error) {
	if program != nil {
		// With no transaction, quote a single use of the delegation.
		length := len(protocol.PostQuantumDelegatedProgram) + len(basics.Address{}) + len(program)
		cost, err := transactions.HybridPlanCost(proto, p.envelope.PublicKey, schemes, length)
		if err != nil {
			return 0, 0, err
		}
		perUse := transactions.SigCostFeeContribution(proto, cost, length)
		total, _ := perUse.MulInt(max(1, len(group)))
		return cost.Bytes, total, nil
	}
	var logicalBytes int
	var total basics.Micros
	for i := range group {
		length := group[i].Txn.HashRepLen()
		cost, err := transactions.HybridPlanCost(proto, p.envelope.PublicKey, schemes, length)
		if err != nil {
			return 0, 0, err
		}
		logicalBytes = cost.Bytes
		total = basics.AddSaturate(total, transactions.SigCostFeeContribution(proto, cost, length))
	}
	return logicalBytes, total, nil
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

func parseHybridRekeyed(args []string) ([]basics.Address, error) {
	senders := make([]basics.Address, len(args))
	for i, arg := range args {
		var err error
		if senders[i], err = basics.UnmarshalChecksumAddress(arg); err != nil {
			return nil, fmt.Errorf("--rekeyed %q: %w", arg, err)
		}
	}
	return senders, nil
}

// A member approval signs the bare transaction, so it also authorizes a sender
// that is the member's own account. Senders other than the hybrid account are
// therefore named one by one, and the rest of a group is left to other signers.
func hybridSends(sender, addr basics.Address, rekeyed []basics.Address) bool {
	return sender == addr || slices.Contains(rekeyed, sender)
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
