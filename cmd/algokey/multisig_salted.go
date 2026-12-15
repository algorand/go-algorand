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

var multisigSaltedCmd = &cobra.Command{
	Use:   "salted",
	Short: "Manage weighted multisigs of salted addresses",
	Args:  cobra.NoArgs,
}

func init() {
	multisigCmd.AddCommand(multisigSaltedCmd)

	var threshold, outfile string
	create := &cobra.Command{
		Use:   "new ADDRESS[:WEIGHT]...",
		Short: "Create a multisig policy in slot order (default weight 1)",
		Args:  cobra.MinimumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			exitOnError(runMultisigSaltedNew(threshold, args, outfile, os.Stdout, os.Stderr))
		},
	}
	create.Flags().StringVarP(&threshold, "threshold", "T", "", "Minimum signed weight (decimal)")
	create.Flags().StringVarP(&outfile, "outfile", "o", "", "New policy file (must not exist), or - for stdout")
	mustMarkFlagRequired(create, "threshold")
	mustMarkFlagRequired(create, "outfile")

	var infoFile string
	info := &cobra.Command{
		Use:   "info",
		Short: "Show the address, threshold and ordered members of a multisig policy",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			p, err := readMultisigPolicy(infoFile)
			exitOnError(err)
			exitOnError(p.print(os.Stdout, os.Stderr))
		},
	}
	info.Flags().StringVarP(&infoFile, "policy", "P", "", "Policy input file")
	mustMarkFlagRequired(info, "policy")

	var opts multisigPlanOptions
	plan := &cobra.Command{
		Use:   "plan SLOT:SCHEME...",
		Short: "Quote the cost of a signing set for a transaction group or delegated program",
		Long: "Name each signing slot (zero-based) and its intended scheme. The policy alone cannot confirm the schemes.\n" +
			"Use -t for one unsigned transaction or a complete group authorized by the policy.\n" +
			"Use -p for delegation, adding -t for a full fee quote. Recheck after setting fees and group IDs.\n" + schemeUsage,
		Example: "  algokey multisig salted plan -P treasury.policy -t payment.txn 0:ed 2:m4",
		Args:    cobra.MinimumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			exitOnError(runMultisigSaltedPlan(opts, args, os.Stdout))
		},
	}
	plan.Flags().StringVarP(&opts.policy, "policy", "P", "", "Policy input file")
	plan.Flags().StringVarP(&opts.txfile, "txfile", "t", "", "Unsigned transaction or group input file")
	plan.Flags().StringVarP(&opts.program, "program", "p", "", "Compiled LogicSig program input file")
	plan.Flags().BoolVar(&opts.rekeyed, "rekeyed", false, "Allow senders rekeyed to the multisig")
	mustMarkFlagRequired(plan, "policy")
	plan.MarkFlagsOneRequired("txfile", "program")
	multisigSaltedCmd.AddCommand(create, info, plan)
}

// The policy file is an unsigned SKsig. Its public key commits to the
// ordered members, so a signer needs no separate address or slot list.
type multisigPolicy struct {
	envelope transactions.SaltedKeySig
	policy   transactions.SKMultisigPolicy
}

func multisigProtocol() protocol.ConsensusVersion {
	if transactions.SigSchemeEnabled(config.Consensus[protocol.ConsensusCurrentVersion], protocol.SigSchemeMultisig) {
		return protocol.ConsensusCurrentVersion
	}
	return protocol.ConsensusFuture
}

func runMultisigSaltedNew(thresholdText string, members []string, outfile string, out, warnings io.Writer) error {
	threshold, parseErr := strconv.ParseUint(thresholdText, 10, 64)
	if parseErr != nil {
		return fmt.Errorf("invalid threshold: %w", parseErr)
	}
	policy := transactions.SKMultisigPolicy{Version: transactions.SKMultisigVersion, Threshold: threshold}
	for i, arg := range members {
		address, weight, weighted := strings.Cut(arg, ":")
		addr, err := basics.UnmarshalChecksumAddress(address)
		if err != nil {
			return fmt.Errorf("slot %d: %w", i, err)
		}
		if addr.IsZero() {
			return fmt.Errorf("slot %d: zero address", i)
		}
		member := transactions.SKMultisigMember{Address: addr}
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
	if err = checkMultisigThreshold(policy, len(key), config.Consensus[multisigProtocol()]); err != nil {
		return err
	}
	salt, _, err := basics.CanonicalAddressSalt(protocol.SigSchemeMultisig, key)
	if err != nil {
		return err
	}
	p := multisigPolicy{
		policy:   policy,
		envelope: transactions.SaltedKeySig{Scheme: protocol.SigSchemeMultisig, Salt: salt, PublicKey: key},
	}
	data := protocol.Encode(&p.envelope)
	if outfile == stdoutFilenameValue {
		if _, err = out.Write(data); err != nil {
			return err
		}
		out = warnings
	} else {
		f, openErr := os.OpenFile(outfile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if openErr != nil {
			return openErr
		}
		_, writeErr := f.Write(data)
		if err = errors.Join(writeErr, f.Close()); err != nil {
			return err
		}
	}
	return p.print(out, warnings)
}

func memberWeight(m transactions.SKMultisigMember) uint64 {
	return basics.AddSaturate(m.ExtraWeight, 1)
}

// The addresses hide the schemes. Even with the smallest approvals (Ed25519)
// in the heaviest slots, some thresholds cannot fit under the byte limit.
func checkMultisigThreshold(policy transactions.SKMultisigPolicy, keySize int, proto config.ConsensusParams) error {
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
			if minBytes > proto.MaxSKMultisigBytes {
				return fmt.Errorf("threshold requires at least %d logical bytes, limit is %d", minBytes, proto.MaxSKMultisigBytes)
			}
			return nil
		}
	}
	return fmt.Errorf("total weight %d below threshold %d", total, policy.Threshold)
}

func readMultisigPolicy(filename string) (multisigPolicy, error) {
	data, err := readFile(filename)
	if err != nil {
		return multisigPolicy{}, err
	}
	var ms transactions.SaltedKeySig
	if err = protocol.Decode(data, &ms); err != nil {
		return multisigPolicy{}, fmt.Errorf("cannot decode policy: %w", err)
	}
	if ms.Scheme != protocol.SigSchemeMultisig || len(ms.Signature) != 0 {
		return multisigPolicy{}, errors.New("expected an unsigned ms policy")
	}
	if !bytes.Equal(protocol.Encode(&ms), data) {
		return multisigPolicy{}, errors.New("noncanonical policy or trailing bytes")
	}
	policy, err := transactions.DecodeSKMultisigPolicy(ms.PublicKey)
	if err != nil {
		return multisigPolicy{}, err
	}
	salt, _, err := basics.CanonicalAddressSalt(ms.Scheme, ms.PublicKey)
	if err != nil {
		return multisigPolicy{}, err
	}
	if ms.Salt != salt {
		return multisigPolicy{}, fmt.Errorf("noncanonical policy salt %d, want %d", ms.Salt, salt)
	}
	return multisigPolicy{envelope: ms, policy: policy}, nil
}

func (p multisigPolicy) print(out, warnings io.Writer) error {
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

type multisigPlanOptions struct {
	policy  string
	txfile  string
	program string
	rekeyed bool
}

func parseMultisigPlan(args []string, members []transactions.SKMultisigMember) ([]protocol.SigScheme, error) {
	schemes := make([]protocol.SigScheme, len(members))
	byAddress := make(map[basics.Address]protocol.SigScheme)
	for _, arg := range args {
		index, name, ok := strings.Cut(arg, ":")
		if !ok {
			return nil, fmt.Errorf("expected SLOT:SCHEME, got %q", arg)
		}
		i, err := strconv.ParseUint(index, 10, 8)
		if err != nil || int(i) >= len(members) {
			return nil, fmt.Errorf("invalid slot %q, want 0 through %d", index, len(members)-1)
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

func runMultisigSaltedPlan(opts multisigPlanOptions, args []string, out io.Writer) error {
	if opts.txfile == "" && opts.program == "" {
		return errors.New("supply --txfile or --program")
	}
	if opts.rekeyed && opts.txfile == "" {
		return errors.New("--rekeyed requires --txfile")
	}
	p, err := readMultisigPolicy(opts.policy)
	if err != nil {
		return err
	}
	schemes, err := parseMultisigPlan(args, p.policy.Members)
	if err != nil {
		return err
	}
	version := multisigProtocol()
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
	var group []transactions.SignedTxnWithAD
	if opts.txfile != "" {
		group, err = readPlanGroup(opts.txfile, addr, opts.rekeyed, proto)
		if err != nil {
			return err
		}
		for i := range group {
			group[i].Lsig.Logic = program
		}
	}

	logicalBytes, surcharge, err := p.planCost(proto, schemes, group, program)
	if err != nil {
		return err
	}
	var report strings.Builder
	fmt.Fprintf(&report, "Protocol: %s\nMultisig address: %s\nThreshold: %d\n", version, addr, p.policy.Threshold)
	var weight uint64
	for i, tag := range schemes {
		if tag != (protocol.SigScheme{}) {
			w := memberWeight(p.policy.Members[i])
			weight = basics.AddSaturate(weight, w)
			fmt.Fprintf(&report, "Slot %d: %s (weight %d)\n", i, formatSigScheme(tag), w)
		}
	}
	fmt.Fprintf(&report, "Planned weight: %d\n", weight)

	fmt.Fprintf(&report, "Logical bytes per proof: %d (limit %d)\n", logicalBytes, proto.MaxSKMultisigBytes)
	sigFee, _, overflow := proto.MinFee().FeeForUsage(surcharge, 1e6, 0)
	if overflow {
		return errors.New("signature fee overflow")
	}
	fmt.Fprintf(&report, "Signature cost: %d microAlgos\n", sigFee.Raw)
	if len(group) > 0 {
		// SummarizeFees includes pooled program bytes. Add the planned
		// signatures before rounding the group's total to microAlgos.
		base, paid, summaryErr := transactions.SummarizeFees(group, proto)
		if summaryErr != nil {
			return summaryErr
		}
		required, _, overflow := proto.MinFee().FeeForUsage(basics.AddSaturate(base, surcharge), 1e6, 0)
		if overflow {
			return errors.New("group fee overflow")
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

// planCost returns the logical bytes per proof and the group's signature
// surcharge. Only the verification budget depends on the message length.
func (p multisigPolicy) planCost(proto config.ConsensusParams, schemes []protocol.SigScheme, group []transactions.SignedTxnWithAD, program []byte) (int, basics.Micros, error) {
	if program != nil {
		// With no transaction, quote a single use of the delegation.
		length := len(protocol.PostQuantumDelegatedProgram) + len(basics.Address{}) + len(program)
		cost, err := transactions.SKMultisigPlanCost(proto, p.envelope.PublicKey, schemes, length)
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
		cost, err := transactions.SKMultisigPlanCost(proto, p.envelope.PublicKey, schemes, length)
		if err != nil {
			return 0, 0, err
		}
		logicalBytes = cost.Bytes
		total = basics.AddSaturate(total, transactions.SigCostFeeContribution(proto, cost, length))
	}
	return logicalBytes, total, nil
}

func readPlanGroup(filename string, addr basics.Address, rekeyed bool, proto config.ConsensusParams) ([]transactions.SignedTxnWithAD, error) {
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
		if err = dec.Decode(&stxn); err != nil {
			return nil, fmt.Errorf("cannot decode transaction %d: %w", len(group), err)
		}
		if stxn.Txn.Type == "" || stxn.Txn.Sender.IsZero() {
			return nil, fmt.Errorf("transaction %d is missing its type or sender", len(group))
		}
		if stxn.HasSignature() {
			return nil, fmt.Errorf("transaction %d already has a signature", len(group))
		}
		if stxn.Txn.Sender != addr && !rekeyed {
			return nil, fmt.Errorf("sender %s is not multisig %s, use --rekeyed for a rekeyed account", stxn.Txn.Sender, addr)
		}
		if !stxn.AuthAddr.IsZero() && (stxn.AuthAddr != addr || stxn.AuthAddr == stxn.Txn.Sender) {
			return nil, fmt.Errorf("invalid authorizer %s for sender %s and multisig %s", stxn.AuthAddr, stxn.Txn.Sender, addr)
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
