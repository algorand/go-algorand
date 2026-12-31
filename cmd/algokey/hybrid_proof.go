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
	"strings"

	"github.com/spf13/cobra"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/protocol"
)

type hybridSignOptions struct {
	keyfile, mnemonic, scheme string
	policy, slot, outfile     string
	txfile, program, lsig     string
	rekeyed                   []string
}

func init() {
	var tx, delegation hybridSignOptions
	sign := &cobra.Command{
		Use:     "sign",
		Short:   "Sign one member slot on each transaction authorized by the hybrid account",
		Example: "  algokey hybrid sign -P treasury.policy -t payment.txn --slot 0 -k member.key -o member.txn",
		Args:    cobra.NoArgs,
		Run:     func(cmd *cobra.Command, args []string) { exitOnError(runHybridSign(tx)) },
	}
	sign.Flags().StringVarP(&tx.txfile, "txfile", "t", "", "Transaction input file")
	sign.Flags().StringSliceVar(&tx.rekeyed, "rekeyed", nil, hybridRekeyedUsage)
	mustMarkFlagRequired(sign, "txfile")

	signProgram := &cobra.Command{
		Use:     "sign-program",
		Short:   "Sign one slot of a delegated LogicSig",
		Example: "  algokey hybrid sign-program -P treasury.policy -p delegate.tok --slot 0 -k member.key -o member.lsig",
		Args:    cobra.NoArgs,
		Run:     func(cmd *cobra.Command, args []string) { exitOnError(runHybridSign(delegation)) },
	}
	signProgram.Flags().StringVarP(&delegation.program, "program", "p", "", "Compiled LogicSig program input file")
	signProgram.Flags().StringVarP(&delegation.lsig, "lsig", "L", "", "Partially signed LogicSig input file")
	signProgram.MarkFlagsOneRequired("program", "lsig")
	signProgram.MarkFlagsMutuallyExclusive("program", "lsig")
	signingFlags := func(cmd *cobra.Command, opts *hybridSignOptions) {
		cmd.Flags().StringVarP(&opts.keyfile, "keyfile", "k", "", "Salted private key file")
		cmd.Flags().StringVarP(&opts.mnemonic, "mnemonic", "m", "", schemeMnemonicUsage)
		cmd.Flags().StringVarP(&opts.scheme, "scheme", "S", "", schemeUsage+" (only with --mnemonic)")
		cmd.Flags().StringVarP(&opts.policy, "policy", "P", "", "Policy input file")
		cmd.Flags().StringVar(&opts.slot, "slot", "", "Member slot shown by hybrid info")
		mustMarkFlagRequired(cmd, "policy")
		mustMarkFlagRequired(cmd, "slot")
		hybridOutputFlag(cmd, &opts.outfile)
	}

	signingFlags(sign, &tx)
	signingFlags(signProgram, &delegation)

	const policyUsage = "Policy file, required for groups with multiple hybrid accounts"
	var mergeOut, mergePolicy string
	var program bool
	merge := &cobra.Command{
		Use:     "merge FILE FILE...",
		Short:   "Combine approvals for the same transactions or delegated program",
		Example: "  algokey hybrid merge slot0.txn slot1.txn slot2.txn -o merged.txn",
		Args:    cobra.MinimumNArgs(2),
		Run: func(cmd *cobra.Command, args []string) {
			exitOnError(runHybridMerge(args, program, mergePolicy, mergeOut))
		},
	}
	merge.Flags().BoolVar(&program, "program", false, "Merge delegated LogicSig files")
	merge.Flags().StringVarP(&mergePolicy, "policy", "P", "", policyUsage)
	hybridOutputFlag(merge, &mergeOut)

	var txfile, lsig, prunePolicy, pruneOut string
	var keep []string
	prune := &cobra.Command{
		Use:     "prune",
		Short:   "Keep selected approvals and verify the resulting proof",
		Example: "  algokey hybrid prune -t merged.txn --keep 0,2 -o signed.txn",
		Args:    cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			report := os.Stdout
			if pruneOut == stdoutFilenameValue {
				report = os.Stderr
			}
			exitOnError(runHybridPrune(txfile, lsig, prunePolicy, keep, pruneOut, report))
		},
	}
	prune.Flags().StringVarP(&txfile, "txfile", "t", "", "Signed transaction input file")
	prune.Flags().StringVarP(&lsig, "lsig", "L", "", "Delegated LogicSig input file")
	prune.Flags().StringVarP(&prunePolicy, "policy", "P", "", policyUsage)
	prune.Flags().StringSliceVar(&keep, "keep", nil, "Zero-based slots to retain, e.g. 0,2")
	prune.MarkFlagsOneRequired("txfile", "lsig")
	prune.MarkFlagsMutuallyExclusive("txfile", "lsig")
	mustMarkFlagRequired(prune, "keep")
	hybridOutputFlag(prune, &pruneOut)
	hybridCmd.AddCommand(sign, signProgram, merge, prune)
}

// A file holds one transaction group or one delegated LogicSig. Only the
// selected account's proof bytes are detached while comparing files.
type hybridFile struct {
	group   []transactions.SignedTxnWithAD
	lsig    transactions.LogicSig
	account hybridPolicy
	proofs  []hybridProof
}

type hybridProof struct {
	envelope *transactions.SaltedKeySig
	message  crypto.Hashable
	slots    []transactions.SaltedKeySig
	txn      int // position in the group
}

func optionalHybridPolicy(filename string) (hybridPolicy, error) {
	if filename == "" {
		return hybridPolicy{}, nil
	}
	return readHybridPolicy(filename)
}

// A nil sign means merge or prune. Neither may start a proof or set AuthAddr.
func readHybridFile(txfile, lsig string, account hybridPolicy, sign *hybridSignOptions) (*hybridFile, error) {
	f := hybridFile{account: account}
	var err error
	proto := config.Consensus[hybridProtocol()]
	switch {
	case txfile != "":
		f.group, err = readHybridGroup(txfile, proto)
	case sign != nil && sign.program != "":
		f.lsig.Logic, err = readCompiledProgram(sign.program)
	default:
		f.lsig, err = readHybridDelegation(lsig)
	}
	if err != nil {
		return nil, err
	}

	if f.account.envelope.Blank() {
		f.account, err = f.embeddedPolicy()
		if err != nil {
			return nil, err
		}
	}

	if f.group != nil {
		err = f.unpackGroup(sign)
	} else {
		if !f.lsig.HasProgram() || uint64(len(f.lsig.Logic)) > proto.MaxAbsoluteLogicSigProgramSize {
			return nil, errors.New("invalid LogicSig program length")
		}
		if uint64(f.lsig.ArgsLen()) > proto.MaxAbsoluteLogicSigArgsSize {
			return nil, errors.New("LogicSig arguments exceed the protocol limit")
		}
		message := logic.SKsigDelegatedProgram{Addr: f.account.envelope.Address(), Program: f.lsig.Logic}
		err = f.unpack(&f.lsig.SKsig, message, 0)
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// Infer a policy only when the file identifies a single hybrid account.
func (f *hybridFile) embeddedPolicy() (hybridPolicy, error) {
	hs := f.lsig.SKsig
	hs.Signature = nil
	for i := range f.group {
		candidate := f.group[i].SKsig
		if candidate.Scheme != protocol.SigSchemeHybrid {
			continue
		}
		candidate.Signature = nil
		if !hs.Blank() && !hs.Equal(candidate) {
			return hybridPolicy{}, errors.New("multiple hybrid accounts in group, select one with --policy")
		}
		hs = candidate
	}
	if hs.Blank() {
		return hybridPolicy{}, errors.New("no hybrid proof in the file")
	}
	return decodeHybridPolicy(hs)
}

func readHybridDelegation(filename string) (transactions.LogicSig, error) {
	data, err := readFile(filename)
	if err != nil {
		return transactions.LogicSig{}, err
	}
	var lsig transactions.LogicSig
	if err = protocol.Decode(data, &lsig); err != nil {
		return transactions.LogicSig{}, fmt.Errorf("cannot decode LogicSig: %w", err)
	}
	if !bytes.Equal(data, protocol.Encode(&lsig)) {
		return transactions.LogicSig{}, errors.New("noncanonical LogicSig or trailing bytes")
	}
	if !lsig.Sig.Blank() || !lsig.Msig.Blank() || !lsig.LMsig.Blank() || lsig.SKsig.Scheme != protocol.SigSchemeHybrid {
		return transactions.LogicSig{}, errors.New("expected only a hybrid delegation")
	}
	return lsig, nil
}

func (f *hybridFile) unpackGroup(sign *hybridSignOptions) error {
	var rekeyed []basics.Address
	var err error
	if sign != nil {
		rekeyed, err = parseHybridRekeyed(sign.rekeyed, f.group)
		if err != nil {
			return err
		}
	}
	addr := f.account.envelope.Address()
	for i := range f.group {
		stxn := &f.group[i].SignedTxn
		if authorizedByProgram(stxn) {
			continue
		}
		hasProof := stxn.SKsig.Scheme == protocol.SigSchemeHybrid && stxn.SKsig.Address() == addr
		if sign != nil {
			selected, selectErr := hybridSigningTarget(stxn, addr, rekeyed)
			if selectErr != nil {
				return fmt.Errorf("transaction %d: %w", i, selectErr)
			}
			if !selected {
				// Every signer must name the rekeyed sender, even on a partial proof.
				if hasProof || stxn.AuthAddr == addr {
					return fmt.Errorf("transaction %d: use --rekeyed %s", i, stxn.Txn.Sender)
				}
				continue
			}
			if !stxn.HasSignature() && stxn.Txn.Sender != addr {
				stxn.AuthAddr = addr
			}
		} else {
			if !hasProof && stxn.Authorizer() != addr {
				continue
			}
			if err = checkHybridAuthorizer(stxn, addr); err != nil {
				return fmt.Errorf("transaction %d: %w", i, err)
			}
			if !stxn.HasSignature() {
				return fmt.Errorf("transaction %d has no hybrid proof", i)
			}
		}
		if stxn.Authorizer() != addr {
			return fmt.Errorf("transaction %d: wrong hybrid authorizer", i)
		}
		if !stxn.Sig.Blank() || !stxn.Msig.Blank() || !stxn.Lsig.Blank() {
			return fmt.Errorf("transaction %d has another signature type", i)
		}
		if err = f.unpack(&stxn.SKsig, stxn.Txn, i); err != nil {
			return fmt.Errorf("transaction %d: %w", i, err)
		}
	}
	if len(f.proofs) == 0 {
		if sign == nil {
			return fmt.Errorf("no proof for hybrid address %s", addr)
		}
		return errNoHybridTransaction(addr)
	}
	return nil
}

func (f *hybridFile) unpack(hs *transactions.SaltedKeySig, message crypto.Hashable, txn int) error {
	proof := hybridProof{envelope: hs, message: message, txn: txn}
	n := len(f.account.policy.Members)
	if hs.Blank() {
		*hs = f.account.envelope
		proof.slots = make([]transactions.SaltedKeySig, n)
	} else {
		sig := hs.Signature
		hs.Signature = nil
		if !hs.Equal(f.account.envelope) {
			return errors.New("hybrid policy or salt differs")
		}
		var err error
		proof.slots, err = transactions.DecodeHybridProof(sig, n)
		if err != nil {
			return err
		}
	}
	f.proofs = append(f.proofs, proof)
	return nil
}

// encode returns one element per transaction, or a single one for a LogicSig.
func (f *hybridFile) encode() [][]byte {
	if f.group == nil {
		return [][]byte{protocol.Encode(&f.lsig)}
	}
	data := make([][]byte, len(f.group))
	for i := range f.group {
		data[i] = protocol.Encode(&f.group[i].SignedTxn)
	}
	return data
}

// describe names what a proof signs. Signers can compare the transaction ID or
// program hash with the one they expect.
func (f *hybridFile) describe(proof hybridProof) string {
	addr := proof.envelope.Address()
	if f.group == nil {
		return fmt.Sprintf("Program %s: hybrid address %s\n", basics.Address(logic.HashProgram(f.lsig.Logic)), addr)
	}
	txn := f.group[proof.txn].Txn
	return fmt.Sprintf("Transaction %d: ID %s, sender %s, hybrid address %s\n", proof.txn, txn.ID(), txn.Sender, addr)
}

// Partial proofs can fall short of the threshold or need pruning. Check
// each approval against its own slot without requiring a spendable proof.
// A planned slot names its member's key but has no signature to verify yet.
func (f *hybridFile) checkApprovals() error {
	proto := config.Consensus[hybridProtocol()]
	for _, proof := range f.proofs {
		for i, slot := range proof.slots {
			if slot.Blank() {
				continue
			}
			if _, ok := transactions.SigSchemeCost(proto, slot.Scheme); !ok {
				return fmt.Errorf("proof %d slot %d: %w", proof.txn, i, transactions.ErrSigSchemeNotSupported)
			}
			member := f.account.policy.Members[i].Address
			var err error
			if len(slot.Signature) == 0 {
				err = slot.ValidateEnvelope(proto, member)
			} else {
				err = slot.Verify(proto, proof.message, member)
			}
			if err != nil {
				return fmt.Errorf("proof %d slot %d: %w", proof.txn, i, err)
			}
		}
	}
	return nil
}

func (f *hybridFile) write(outfile string) error {
	for _, proof := range f.proofs {
		sig, err := transactions.EncodeHybridProof(proof.slots)
		if err != nil {
			return err
		}
		proof.envelope.Signature = sig
	}
	return writeHybridFile(outfile, bytes.Join(f.encode(), nil), os.Stdout)
}

func runHybridSign(opts hybridSignOptions) error {
	account, err := readHybridPolicy(opts.policy)
	if err != nil {
		return err
	}
	f, err := readHybridFile(opts.txfile, opts.lsig, account, &opts)
	if err != nil {
		return err
	}
	i, err := hybridSlot(opts.slot, len(f.account.policy.Members))
	if err != nil {
		return err
	}
	ctx, err := resolveSaltedSigningContext(opts.keyfile, opts.mnemonic, opts.scheme)
	if err != nil {
		return err
	}
	if signer := ctx.signing.Public.address(); signer != f.account.policy.Members[i].Address {
		return fmt.Errorf("key %s does not match slot %d", signer, i)
	}
	var report strings.Builder
	for _, proof := range f.proofs {
		if len(proof.slots[i].Signature) > 0 {
			return fmt.Errorf("slot %d already signed", i)
		}
		report.WriteString(f.describe(proof))
		proof.slots[i], err = signSalted(ctx, proof.message)
		if err != nil {
			return err
		}
	}
	if err = f.checkApprovals(); err != nil {
		return err
	}
	if err = f.write(opts.outfile); err != nil {
		return err
	}
	_, err = io.WriteString(os.Stderr, report.String())
	return err
}

func runHybridMerge(files []string, program bool, policy, outfile string) error {
	account, err := optionalHybridPolicy(policy)
	if err != nil {
		return err
	}
	var merged *hybridFile
	var original [][]byte
	for _, name := range files {
		txfile, lsig := name, ""
		if program {
			txfile, lsig = "", name
		}
		f, err := readHybridFile(txfile, lsig, account, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		// With the proof bytes detached this compares every other field, including
		// AuthAddr, salts, member order, unsigned LogicSig args and other signers.
		if data := f.encode(); merged != nil && !slices.EqualFunc(original, data, bytes.Equal) {
			where := "LogicSig"
			if !program {
				i := 0
				for i < min(len(original), len(data)) && bytes.Equal(original[i], data[i]) {
					i++
				}
				where = fmt.Sprintf("transaction %d", i)
			}
			return fmt.Errorf("%s: %s: message, authorizer, policy or another signature differs", name, where)
		}
		if err = f.checkApprovals(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if merged == nil {
			merged, original = f, f.encode()
			continue
		}
		for i, proof := range f.proofs {
			dst := merged.proofs[i].slots
			for j, slot := range proof.slots {
				// Without a signature a slot can only fill a blank one.
				if len(slot.Signature) == 0 && !dst[j].Blank() {
					continue
				}
				if len(dst[j].Signature) > 0 && !dst[j].Equal(slot) {
					return fmt.Errorf("%s: conflicting approval at proof %d slot %d", name, proof.txn, j)
				}
				dst[j] = slot
			}
		}
	}
	return merged.write(outfile)
}

func runHybridPrune(txfile, lsig, policy string, keep []string, outfile string, report io.Writer) error {
	account, err := optionalHybridPolicy(policy)
	if err != nil {
		return err
	}
	f, err := readHybridFile(txfile, lsig, account, nil)
	if err != nil {
		return err
	}
	proto := config.Consensus[hybridProtocol()]
	addr := f.account.envelope.Address()
	var summary strings.Builder
	for _, proof := range f.proofs {
		retained := make([]transactions.SaltedKeySig, len(proof.slots))
		schemes := make([]protocol.SigScheme, len(retained))
		var weight uint64
		for _, index := range keep {
			j, slotErr := hybridSlot(index, len(retained))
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
			weight = basics.AddSaturate(weight, memberWeight(f.account.policy.Members[j]))
		}
		hs := proof.envelope
		hs.Signature, err = transactions.EncodeHybridProof(retained)
		if err != nil {
			return err
		}
		if err = hs.Verify(proto, proof.message, addr); err != nil {
			return fmt.Errorf("proof %d: %w", proof.txn, err)
		}
		cost, costErr := transactions.HybridPlanCost(proto, hs.PublicKey, schemes)
		if costErr != nil {
			return costErr
		}
		fmt.Fprintf(&summary, "Proof %d: signed weight %d, %d logical bytes\n", proof.txn, weight, cost.Bytes)
		if f.group == nil {
			surcharge := transactions.SigCostFeeContribution(proto, cost)
			fee, _, overflow := proto.MinFee().FeeForUsage(surcharge, 1e6, 0)
			if overflow {
				return errors.New("signature fee overflow")
			}
			fmt.Fprintf(&summary, "Signature cost: %d microAlgos\n", fee.Raw)
		}
	}
	if f.group != nil {
		// Other accounts in the group may still need signatures or pruning.
		if feeErr := reportHybridGroupFee(&summary, f.group, proto, 0); feeErr != nil {
			fmt.Fprintf(&summary, "Required fee: unknown, %v\n", feeErr)
		}
	}
	if err = writeHybridFile(outfile, bytes.Join(f.encode(), nil), os.Stdout); err != nil {
		return err
	}
	_, err = io.WriteString(report, summary.String())
	return err
}
