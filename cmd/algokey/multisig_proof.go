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
	"strings"

	"github.com/spf13/cobra"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/protocol"
)

type multisigSignOptions struct {
	keyfile, mnemonic, scheme string
	policy, slot, outfile     string
	txfile, program, lsig     string
	rekeyed                   []string
}

func init() {
	var tx, delegation multisigSignOptions
	sign := &cobra.Command{
		Use:   "sign",
		Short: "Sign one slot in each transaction of the multisig in an unsigned or partially signed group",
		Args:  cobra.NoArgs,
		Run:   func(cmd *cobra.Command, args []string) { exitOnError(runMultisigSign(tx)) },
	}
	sign.Flags().StringVarP(&tx.txfile, "txfile", "t", "", "Transaction input file")
	sign.Flags().StringSliceVar(&tx.rekeyed, "rekeyed", nil, multisigRekeyedUsage)
	mustMarkFlagRequired(sign, "txfile")

	signProgram := &cobra.Command{
		Use:   "sign-program",
		Short: "Sign one slot of a delegated LogicSig",
		Args:  cobra.NoArgs,
		Run:   func(cmd *cobra.Command, args []string) { exitOnError(runMultisigSign(delegation)) },
	}
	signProgram.Flags().StringVarP(&delegation.program, "program", "p", "", "Compiled LogicSig program input file")
	signProgram.Flags().StringVarP(&delegation.lsig, "lsig", "L", "", "Partially signed LogicSig input file")
	signProgram.MarkFlagsOneRequired("program", "lsig")
	signProgram.MarkFlagsMutuallyExclusive("program", "lsig")
	signingFlags := func(cmd *cobra.Command, opts *multisigSignOptions) {
		cmd.Flags().StringVarP(&opts.keyfile, "keyfile", "k", "", "Salted private key file")
		cmd.Flags().StringVarP(&opts.mnemonic, "mnemonic", "m", "", schemeMnemonicUsage)
		cmd.Flags().StringVarP(&opts.scheme, "scheme", "S", "", schemeUsage+" (only with --mnemonic)")
		cmd.Flags().StringVarP(&opts.policy, "policy", "P", "", "Policy file, required for the first signature")
		cmd.Flags().StringVar(&opts.slot, "slot", "", "Zero-based member slot to sign")
		mustMarkFlagRequired(cmd, "slot")
		multisigOutputFlag(cmd, &opts.outfile)
	}

	signingFlags(sign, &tx)
	signingFlags(signProgram, &delegation)

	var mergeOut string
	var program bool
	merge := &cobra.Command{
		Use:   "merge FILE FILE...",
		Short: "Combine compatible approvals for the same transactions or program",
		Args:  cobra.MinimumNArgs(2),
		Run:   func(cmd *cobra.Command, args []string) { exitOnError(runMultisigMerge(args, program, mergeOut)) },
	}
	merge.Flags().BoolVar(&program, "program", false, "Merge delegated LogicSig files")
	multisigOutputFlag(merge, &mergeOut)

	var txfile, lsig, pruneOut string
	var keep []string
	prune := &cobra.Command{
		Use:   "prune",
		Short: "Keep selected approvals and verify the resulting proof",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			report := os.Stdout
			if pruneOut == stdoutFilenameValue {
				report = os.Stderr
			}
			exitOnError(runMultisigPrune(txfile, lsig, keep, pruneOut, report))
		},
	}
	prune.Flags().StringVarP(&txfile, "txfile", "t", "", "Signed transaction input file")
	prune.Flags().StringVarP(&lsig, "lsig", "L", "", "Delegated LogicSig input file")
	prune.Flags().StringSliceVar(&keep, "keep", nil, "Zero-based slots to retain, e.g. 0,2")
	prune.MarkFlagsOneRequired("txfile", "lsig")
	prune.MarkFlagsMutuallyExclusive("txfile", "lsig")
	mustMarkFlagRequired(prune, "keep")
	multisigOutputFlag(prune, &pruneOut)
	multisigSaltedCmd.AddCommand(sign, signProgram, merge, prune)
}

func multisigOutputFlag(cmd *cobra.Command, filename *string) {
	cmd.Flags().StringVarP(filename, "outfile", "o", "", "New output file (must not exist), or - for stdout")
	mustMarkFlagRequired(cmd, "outfile")
}

// A file contains a transaction group or a single delegated LogicSig.
// While combining files, only the positional proofs are detached.
type multisigFile struct {
	group  []transactions.SignedTxnWithAD
	lsig   transactions.LogicSig
	proofs []multisigProof
}

type multisigProof struct {
	envelope *transactions.SaltedKeySig
	message  crypto.Hashable
	members  []transactions.SKMultisigMember
	slots    []transactions.SaltedKeySig
	txn      int // position in the group
}

func readMultisigFile(txfile, lsig, program string, policy *multisigPolicy, rekeyed []basics.Address) (*multisigFile, error) {
	var f multisigFile
	proto := config.Consensus[multisigProtocol()]
	if txfile != "" {
		group, err := readMultisigGroup(txfile, proto)
		if err != nil {
			return nil, err
		}
		f.group = group
		// Without --policy the multisig is that of the first proof in the file.
		for i := 0; policy == nil && i < len(group); i++ {
			if ms := group[i].SKsig; ms.Scheme == protocol.SigSchemeMultisig {
				ms.Signature = nil
				var p multisigPolicy
				if p, err = decodeMultisigPolicy(ms); err != nil {
					return nil, fmt.Errorf("transaction %d: %w", i, err)
				}
				policy = &p
			}
		}
		if policy == nil {
			return nil, errors.New("first signature requires --policy")
		}
		addr := policy.envelope.Address()
		for i := range group {
			stxn := &group[i].SignedTxn
			// The multisig's transactions are those it authorizes or has signed,
			// and the unsigned ones it is to sign. Others stay as they are.
			unsigned := !stxn.HasSignature()
			mine := stxn.Authorizer() == addr || stxn.SKsig.Address() == addr
			if unsigned {
				mine = multisigSends(stxn.Txn.Sender, addr, rekeyed)
			}
			if !mine {
				continue
			}
			if !stxn.Sig.Blank() || !stxn.Msig.Blank() || !stxn.Lsig.Blank() {
				return nil, fmt.Errorf("transaction %d has another signature type", i)
			}
			if err = f.unpack(&stxn.SKsig, policy, stxn.Txn, i); err != nil {
				return nil, fmt.Errorf("transaction %d: %w", i, err)
			}
			if err = checkMultisigAuthorizer(stxn, addr); err != nil {
				return nil, err
			}
			if unsigned && stxn.Txn.Sender != addr {
				stxn.AuthAddr = addr
			}
			if stxn.Authorizer() != addr {
				return nil, fmt.Errorf("transaction %d: wrong multisig authorizer", i)
			}
		}
		if len(f.proofs) == 0 {
			return nil, errNoMultisigTransaction(addr)
		}
		return &f, nil
	}

	if program != "" {
		code, err := readCompiledProgram(program)
		if err != nil {
			return nil, err
		}
		f.lsig.Logic = code
	} else {
		data, err := readFile(lsig)
		if err != nil {
			return nil, err
		}
		if err = protocol.Decode(data, &f.lsig); err != nil {
			return nil, fmt.Errorf("cannot decode LogicSig: %w", err)
		}
		if !bytes.Equal(data, protocol.Encode(&f.lsig)) {
			return nil, errors.New("noncanonical LogicSig or trailing bytes")
		}
		if !f.lsig.Sig.Blank() || !f.lsig.Msig.Blank() || !f.lsig.LMsig.Blank() || f.lsig.SKsig.Blank() {
			return nil, errors.New("expected only a multisig SKsig delegation")
		}
	}
	if !f.lsig.HasProgram() || uint64(len(f.lsig.Logic)) > proto.MaxAbsoluteLogicSigProgramSize {
		return nil, errors.New("invalid LogicSig program length")
	}
	if err := f.unpack(&f.lsig.SKsig, policy, nil, 0); err != nil {
		return nil, err
	}
	return &f, nil
}

func (f *multisigFile) unpack(ms *transactions.SaltedKeySig, supplied *multisigPolicy, message crypto.Hashable, txn int) error {
	proof := multisigProof{envelope: ms, message: message, txn: txn}
	if ms.Blank() {
		if supplied == nil {
			return errors.New("first signature requires --policy")
		}
		*ms = supplied.envelope
		proof.members = supplied.policy.Members
		proof.slots = make([]transactions.SaltedKeySig, len(proof.members))
	} else {
		if ms.Scheme != protocol.SigSchemeMultisig {
			return errors.New("expected an ms signature")
		}
		sig := ms.Signature
		ms.Signature = nil
		if supplied != nil && !ms.Equal(supplied.envelope) {
			return errors.New("embedded policy does not match --policy")
		}
		p, err := decodeMultisigPolicy(*ms)
		if err != nil {
			return err
		}
		proof.members = p.policy.Members
		proof.slots, err = transactions.DecodeSKMultisigProof(sig, len(proof.members))
		if err != nil {
			return err
		}
	}
	if message == nil {
		proof.message = logic.SKsigDelegatedProgram{Addr: ms.Address(), Program: f.lsig.Logic}
	}
	f.proofs = append(f.proofs, proof)
	return nil
}

func (f *multisigFile) encode() []byte {
	if f.group == nil {
		return protocol.Encode(&f.lsig)
	}
	var data []byte
	for i := range f.group {
		data = f.group[i].SignedTxn.MarshalMsg(data)
	}
	return data
}

// Partial proofs can fall short of the threshold or need pruning. Check
// each approval against its own slot without requiring a spendable proof.
func (f *multisigFile) check() error {
	proto := config.Consensus[multisigProtocol()]
	for _, proof := range f.proofs {
		for i, slot := range proof.slots {
			if slot.Blank() {
				continue
			}
			if _, ok := transactions.SigSchemeCost(slot.Scheme, 0); !ok {
				return fmt.Errorf("proof %d slot %d: %w", proof.txn, i, transactions.ErrSigSchemeNotSupported)
			}
			if err := slot.Verify(proto, proof.message, proof.members[i].Address); err != nil {
				return fmt.Errorf("proof %d slot %d: %w", proof.txn, i, err)
			}
		}
	}
	return nil
}

func (f *multisigFile) write(outfile string) error {
	for _, proof := range f.proofs {
		sig, err := transactions.EncodeSKMultisigProof(proof.slots)
		if err != nil {
			return err
		}
		proof.envelope.Signature = sig
	}
	return writeMultisigFile(outfile, f.encode(), os.Stdout)
}

func runMultisigSign(opts multisigSignOptions) error {
	var supplied *multisigPolicy
	if opts.policy != "" {
		p, err := readMultisigPolicy(opts.policy)
		if err != nil {
			return err
		}
		supplied = &p
	}
	rekeyed, err := parseMultisigRekeyed(opts.rekeyed)
	if err != nil {
		return err
	}
	f, err := readMultisigFile(opts.txfile, opts.lsig, opts.program, supplied, rekeyed)
	if err != nil {
		return err
	}
	ctx, err := resolveSaltedSigningContext(opts.keyfile, opts.mnemonic, opts.scheme)
	if err != nil {
		return err
	}
	signer := ctx.signing.Public.address()
	var report strings.Builder
	for _, proof := range f.proofs {
		i, slotErr := multisigSlot(opts.slot, len(proof.slots))
		if slotErr != nil {
			return slotErr
		}
		if signer != proof.members[i].Address {
			return fmt.Errorf("key %s does not match slot %d", signer, i)
		}
		if !proof.slots[i].Blank() {
			return fmt.Errorf("slot %d already signed", i)
		}
		if f.group != nil {
			// A proof from an earlier signer does not waive this signer's sender check.
			addr, sender := proof.envelope.Address(), f.group[proof.txn].Txn.Sender
			if !multisigSends(sender, addr, rekeyed) {
				return fmt.Errorf("transaction %d: sender %s is not multisig %s, name it with --rekeyed", proof.txn, sender, addr)
			}
			fmt.Fprintf(&report, "Transaction %d: sender %s, multisig %s\n", proof.txn, sender, addr)
		}
		proof.slots[i], err = signSalted(ctx, proof.message)
		if err != nil {
			return err
		}
	}
	if err = f.check(); err != nil {
		return err
	}
	if err = f.write(opts.outfile); err != nil {
		return err
	}
	_, err = io.WriteString(os.Stderr, report.String())
	return err
}

func runMultisigMerge(files []string, program bool, outfile string) error {
	var merged *multisigFile
	var original []byte
	for _, name := range files {
		txfile, lsig := name, ""
		if program {
			txfile, lsig = "", name
		}
		f, err := readMultisigFile(txfile, lsig, "", nil, nil)
		// With the proof bytes detached this compares every other field, including
		// AuthAddr, salts, member order, unsigned LogicSig args and other signers.
		if err == nil && merged != nil && !bytes.Equal(original, f.encode()) {
			err = errors.New("message, authorizer, policy or another signature differs")
		}
		if err == nil {
			err = f.check()
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if merged == nil {
			merged, original = f, f.encode()
			continue
		}
		for i, proof := range f.proofs {
			dst := merged.proofs[i].slots
			for j, slot := range proof.slots {
				if slot.Blank() {
					continue
				}
				if !dst[j].Blank() && !dst[j].Equal(slot) {
					return fmt.Errorf("%s: conflicting approval at proof %d slot %d", name, proof.txn, j)
				}
				dst[j] = slot
			}
		}
	}
	return merged.write(outfile)
}

func runMultisigPrune(txfile, lsig string, keep []string, outfile string, report io.Writer) error {
	f, err := readMultisigFile(txfile, lsig, "", nil, nil)
	if err != nil {
		return err
	}
	proto := config.Consensus[multisigProtocol()]
	var summary strings.Builder
	for _, proof := range f.proofs {
		retained := make([]transactions.SaltedKeySig, len(proof.slots))
		schemes := make([]protocol.SigScheme, len(retained))
		var weight uint64
		for _, index := range keep {
			j, slotErr := multisigSlot(index, len(retained))
			if slotErr != nil {
				return slotErr
			}
			if !retained[j].Blank() {
				return fmt.Errorf("duplicate slot %d", j)
			}
			if proof.slots[j].Blank() {
				return fmt.Errorf("slot %d has no approval", j)
			}
			retained[j] = proof.slots[j]
			schemes[j] = retained[j].Scheme
			weight = basics.AddSaturate(weight, memberWeight(proof.members[j]))
		}
		ms := proof.envelope
		ms.Signature, err = transactions.EncodeSKMultisigProof(retained)
		if err != nil {
			return err
		}
		if err = ms.Verify(proto, proof.message, ms.Address()); err != nil {
			return fmt.Errorf("proof %d: %w", proof.txn, err)
		}
		// The message length affects the surcharge but never the byte count.
		// SummarizeFees prices transaction signatures below.
		var length int
		if f.group == nil {
			length = len(crypto.HashRep(proof.message))
		}
		cost, costErr := transactions.SKMultisigPlanCost(proto, ms.PublicKey, schemes, length)
		if costErr != nil {
			return costErr
		}
		fmt.Fprintf(&summary, "Proof %d: signed weight %d, %d logical bytes\n", proof.txn, weight, cost.Bytes)
		if f.group == nil {
			surcharge := transactions.SigCostFeeContribution(proto, cost, length)
			fee, _, overflow := proto.MinFee().FeeForUsage(surcharge, 1e6, 0)
			if overflow {
				return errors.New("signature fee overflow")
			}
			fmt.Fprintf(&summary, "Signature cost: %d microAlgos\n", fee.Raw)
		}
	}
	if f.group != nil {
		required, paid, feeErr := multisigGroupFees(f.group, proto, 0)
		if feeErr != nil {
			return feeErr
		}
		if paid.LessThan(required) {
			return fmt.Errorf("group pays %d microAlgos, requires %d", paid.Raw, required.Raw)
		}
		fmt.Fprintf(&summary, "Required fee: %d microAlgos\nSpecified fee: %d microAlgos\n", required.Raw, paid.Raw)
	}
	if err = writeMultisigFile(outfile, f.encode(), os.Stdout); err != nil {
		return err
	}
	_, err = io.WriteString(report, summary.String())
	return err
}
