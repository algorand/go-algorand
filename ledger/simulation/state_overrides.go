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

package simulation

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/algorand/avm-abi/apps"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/config/bounds"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/protocol"
)

// StateOverrides describes modifications to ledger state that are applied before any evaluation
// takes place. The overrides are only visible to the simulation and are never persisted.
//
// Overridden balances also change the ledger totals that the simulated block is built from, so
// they affect its rewards state and the rewards credited to every account during the simulation.
type StateOverrides struct {
	Accounts map[basics.Address]AccountOverride
	Apps     map[basics.AppIndex]AppOverride
	Assets   map[basics.AssetIndex]AssetOverride
	Blocks   map[basics.Round]BlockOverride
}

// BlockOverride describes modifications to the header of a block at or before the start round.
// Nil fields are left unchanged. Overridden headers are seen by the block opcode, and by anything
// else that reads past block headers, such as the validation of heartbeats.
//
// The start round's header is the previous header of the block being simulated, so its overrides
// also affect that block where it is derived from the previous header: global LatestTimestamp is
// TimeStamp, the simulated block's timestamp is no earlier than it, its bonus is derived from
// Bonus, and its fees are paid to FeeSink.
type BlockOverride struct {
	TimeStamp      *int64
	Seed           *committee.Seed
	Proposer       *basics.Address
	FeeSink        *basics.Address
	FeesCollected  *basics.MicroAlgos
	Bonus          *basics.MicroAlgos
	ProposerPayout *basics.MicroAlgos
}

// AccountOverride describes modifications to a single account's state. Nil fields are left unchanged.
// If the account does not exist, it is created.
type AccountOverride struct {
	// Balance, if set, replaces the account's balance. Pending rewards are forfeited, so the
	// account's balance at the start of simulation is exactly this value. It must be small
	// enough that the rewards credited in the simulated round cannot overflow it.
	//
	// Balance and the consensus participation fields below also override the account's online
	// data at the balance round used for agreement (e.g. as seen by voter_params_get) and its
	// contribution to the online stake (e.g. as seen by online_stake).
	//
	// If Status is set, the account is treated as though it has been in its overridden state
	// since the balance round, with its stake taken from its state at the start round, pending
	// rewards applied. Otherwise the account keeps the status it had at the balance round. If it
	// was online then, each overridden field replaces its value at the balance round and other
	// fields are unchanged. If it was not, it has no online data or stake.
	Balance *basics.MicroAlgos

	// AuthAddr, if set, replaces the address whose signature authorizes the account's
	// transactions. The zero address, or the account's own address, means the account is not rekeyed.
	AuthAddr *basics.Address

	// Status, VotingData fields, IncentiveEligible, LastProposed and LastHeartbeat replace the
	// account's consensus participation state. The account's balance moves between the online,
	// offline and not participating totals if its status changes. Their effect on agreement is
	// described on Balance.
	//
	// A NotParticipating account has no VotingData, as after a key registration, so overriding
	// Status to NotParticipating clears it, and the VotingData overrides of an account whose
	// resulting status is NotParticipating must be nil or zero. Overriding Status to Offline keeps
	// the VotingData that is not overridden, which makes an account that has a VoteID suspended
	// rather than deregistered.
	Status            *basics.Status
	VoteID            *crypto.OneTimeSignatureVerifier
	SelectionID       *crypto.VRFVerifier
	StateProofID      *merklesignature.Commitment
	VoteFirstValid    *basics.Round
	VoteLastValid     *basics.Round
	VoteKeyDilution   *uint64
	IncentiveEligible *bool
	LastProposed      *basics.Round
	LastHeartbeat     *basics.Round

	// Assets maps asset IDs to overrides of the account's holdings. If the account is not opted in
	// to an asset, it is opted in. The asset must exist, either on the ledger or by an
	// AssetOverride.
	Assets map[basics.AssetIndex]AssetHoldingOverride

	// Apps maps app IDs to overrides of the account's opt-in to an app. If the account is not opted
	// in to an app, it is opted in, unless the override opts it out. The app must exist, either on
	// the ledger or by an AppOverride. Local state key-values are modified by AppOverride.LocalDeltas.
	Apps map[basics.AppIndex]AppLocalStateOverride
}

// AppLocalStateOverride describes modifications to an account's opt-in to an app. Nil fields are
// left unchanged. For a new opt-in, the schema defaults to the app's LocalStateSchema, and there
// are no key-values.
type AppLocalStateOverride struct {
	// Schema, if set, replaces the local schema recorded when the account opted in, which
	// determines how much local state the account may hold, and its minimum balance.
	Schema *basics.StateSchema

	// OptOut, if true, removes the account's local state. The account must be opted in, and Schema
	// must not be set.
	OptOut bool
}

// AssetHoldingOverride describes modifications to an account's holding of an asset. Nil fields are
// left unchanged. For a new holding, they default to an amount of zero and the asset's
// DefaultFrozen.
type AssetHoldingOverride struct {
	Amount *uint64
	Frozen *bool
}

// AppOverride describes modifications to a single application's state. If the application does
// not exist, it is created. Nil fields are left unchanged.
//
// A new application's ID must not be one that could be assigned to a creatable made during
// simulation, i.e. it must be at most the current txn counter or well above it. App IDs may not
// exceed math.MaxInt64.
//
// Creating an application at the ID of a deleted one does not clear state that outlived the
// deletion: boxes that were never deleted, and the local state of accounts that never closed
// out, belong to the new application. BoxDelta and AccountOverride.Apps can remove them.
//
// Minimum balance bookkeeping (created apps, global schema, extra pages, boxes) is updated on the
// relevant accounts, but their balances are not, so an AccountOverride may be needed to keep them
// above their minimum balance.
//
// Overrides are not checked against the consensus parameters of the simulation round, so they may
// use features or exceed limits that the protocol does not allow. However, programs must be valid,
// and no larger in total than some supported protocol allows for an app with the most extra pages.
// The app does not need enough ExtraProgramPages for them.
type AppOverride struct {
	// Creator is required when creating an application. For an existing application, it must be
	// empty or match the existing creator.
	Creator basics.Address

	// ApprovalProgram and ClearStateProgram are required when creating an application.
	ApprovalProgram   []byte
	ClearStateProgram []byte
	GlobalStateSchema *basics.StateSchema
	// LocalStateSchema only applies to accounts that opt in during simulation, or by an
	// AppLocalStateOverride. Accounts that are already opted in keep the local schema, and
	// minimum balance, from when they opted in, unless an AppLocalStateOverride replaces it.
	LocalStateSchema  *basics.StateSchema
	ExtraProgramPages *uint32
	Version           *uint64

	// SizeSponsor, if set, replaces the account that holds the minimum balance for the global
	// schema and extra program pages. The zero address makes the creator hold it.
	SizeSponsor *basics.Address

	ForeignBoxReads *bool
	FamilyBoxAccess *bool

	// GlobalDelta is applied to the app's global state, in the same form as
	// transactions.EvalDelta.GlobalDelta. Keys it does not mention are left unchanged. Each deleted
	// key must exist.
	GlobalDelta basics.StateDelta

	// LocalDeltas maps addresses to deltas applied to their local state for this app, in the same
	// form as transactions.EvalDelta.LocalDeltas. Each account must be opted in after its
	// AccountOverride, if any, is applied. Each deleted key must exist.
	LocalDeltas map[basics.Address]basics.StateDelta

	// BoxDelta maps box names to their new contents with basics.SetBytesAction, which creates or
	// replaces the box, or to basics.DeleteAction, which deletes the box. The box must exist to be
	// deleted. Other existing boxes are left unchanged. Contents may not be larger than some
	// supported protocol allows.
	BoxDelta basics.StateDelta
}

// AssetOverride describes modifications to a single asset's params. If the asset does not exist,
// it is created. Nil fields are left unchanged.
//
// New asset IDs are subject to the same restrictions as new app IDs. A new asset's creator is opted
// in to it with a holding of the asset's total, which an AccountOverride may then modify.
//
// Holdings are not checked against the asset's total, and, as for apps, overrides are not checked
// against the consensus parameters of the simulation round.
type AssetOverride struct {
	// Creator is required when creating an asset. For an existing asset, it must be empty or match
	// the existing creator.
	Creator basics.Address

	Total         *uint64
	Decimals      *uint32
	DefaultFrozen *bool
	UnitName      *string
	AssetName     *string
	URL           *string
	MetadataHash  *[32]byte
	Manager       *basics.Address
	Reserve       *basics.Address
	Freeze        *basics.Address
	Clawback      *basics.Address
}

// MaxStateOverrides is the largest number of items a request may override. buildStateOverlay
// looks each of them up on the ledger before the transaction group is checked.
const MaxStateOverrides = 1024

// MaxStateOverrideKeys is the largest number of keys that the GlobalDelta and LocalDeltas of a
// request may contain in total. They are not looked up individually, so they do not count towards
// MaxStateOverrides, but each is decoded, sorted and applied. It allows MaxStateOverrides accounts
// to each have 16 keys, the most that the protocol allows in an account's local state for an app.
const MaxStateOverrideKeys = 16 * MaxStateOverrides

// count returns the number of items that buildStateOverlay looks up on the ledger: blocks,
// accounts, their holdings and local states, apps, their boxes and the accounts whose local
// state they modify, and assets.
func (overrides StateOverrides) count() int {
	n := len(overrides.Accounts) + len(overrides.Apps) + len(overrides.Assets) + len(overrides.Blocks)
	for _, acct := range overrides.Accounts {
		n += len(acct.Assets) + len(acct.Apps)
	}
	for _, app := range overrides.Apps {
		n += len(app.LocalDeltas) + len(app.BoxDelta)
	}
	return n
}

// keyCount returns the number of keys in the GlobalDelta and LocalDeltas of all apps.
func (overrides StateOverrides) keyCount() int {
	n := 0
	for _, app := range overrides.Apps {
		n += len(app.GlobalDelta)
		for _, delta := range app.LocalDeltas {
			n += len(delta)
		}
	}
	return n
}

// reservedCreatableIDs is the number of IDs above the current txn counter that cannot be used for
// new apps and assets, since they may be assigned to creatables made during simulation. It
// comfortably exceeds the number of transactions a single group can contain, including inner
// transactions.
const reservedCreatableIDs = 1000

type appOverlay struct {
	creator basics.Address
	params  basics.AppParams
}

type assetOverlay struct {
	creator basics.Address
	params  basics.AssetParams
}

type holdingKey struct {
	addr basics.Address
	aidx basics.AssetIndex
}

type localStateKey struct {
	addr basics.Address
	aidx basics.AppIndex
}

// stateOverlay holds the overridden ledger state as of the simulation's start round.
type stateOverlay struct {
	accounts map[basics.Address]ledgercore.AccountData
	apps     map[basics.AppIndex]appOverlay
	assets   map[basics.AssetIndex]assetOverlay
	holdings map[holdingKey]basics.AssetHolding
	// localStates holds overridden local states, where a nil value denotes an opted out account
	localStates map[localStateKey]*basics.AppLocalState
	// kvs holds overridden boxes, where a nil value denotes a deleted box
	kvs map[string][]byte
	// blocks holds overrides of block headers at or before the start round
	blocks map[basics.Round]BlockOverride
	// totals are the start round totals, adjusted to reflect the overridden accounts
	totals ledgercore.AccountTotals

	// balanceRound is the round whose online state agreement uses for the round being simulated
	balanceRound basics.Round
	// online holds the online data at balanceRound of accounts whose agreement state is
	// overridden. Accounts that are not online there have empty online data.
	online map[basics.Address]basics.OnlineAccountData
	// statusOnline holds the accounts whose status is explicitly overridden to Online. They are
	// added to the knock offline candidates even if the ledger would not return them.
	statusOnline map[basics.Address]bool
	// onlineAdded and onlineRemoved are the stake that the accounts in online add to and remove
	// from the online circulation at balanceRound
	onlineAdded   basics.MicroAlgos
	onlineRemoved basics.MicroAlgos
}

func compareLocalStateKeys(a, b localStateKey) int {
	if c := bytes.Compare(a.addr[:], b.addr[:]); c != 0 {
		return c
	}
	return cmp.Compare(a.aidx, b.aidx)
}

func invalidOverride(format string, args ...any) error {
	return InvalidRequestError{SimulatorError{fmt.Errorf("invalid state override: "+format, args...)}}
}

// lookupError adds context to err, returned by a ledger lookup of a round that depends on the
// request. It is an invalid request error only if the ledger does not hold data for that round.
// Other errors, such as database failures, are not the fault of the request.
func lookupError(err error, format string, args ...any) error {
	args = append(args, err)
	var noEntry ledgercore.ErrNoEntry
	var roundOffset *ledger.RoundOffsetError
	if errors.As(err, &noEntry) || errors.As(err, &roundOffset) {
		return invalidOverride(format+": %w", args...)
	}
	return fmt.Errorf(format+": %w", args...)
}

// evalError converts err, returned by eval.StartEvaluator or BlockEvaluator.GenerateBlock, into
// an invalid request error if the overrides are responsible for it. Overrides can produce state
// that these reject but that the ledger never holds, such as a rewards pool that cannot pay the
// round's rewards, totals that overflow once rewards are applied, or a Bonus that overflows the
// proposer payout. err is returned unchanged if an empty block cannot be evaluated from the
// ledger's own state either.
func (l simulatorLedger) evalError(err error) error {
	if l.overlay == nil || !l.evaluatesWithoutOverlay() {
		return err
	}
	return invalidOverride("block %d cannot be evaluated from the overridden state: %w", l.start+1, err)
}

// evaluatesWithoutOverlay reports whether an empty block l.start+1 can be evaluated from the
// ledger's state, ignoring l.overlay.
func (l simulatorLedger) evaluatesWithoutOverlay() bool {
	l.overlay = nil
	prevHdr, err := l.BlockHdr(l.start)
	if err != nil {
		return false
	}
	evaluator, err := l.StartEvaluator(bookkeeping.MakeBlock(prevHdr).BlockHeader, 0, 0, logic.NullEvalTracer{})
	if err != nil {
		return false
	}
	_, err = evaluator.GenerateBlock(nil)
	return err == nil
}

// checkPendingRewards returns an error if acct's pending rewards cannot be settled at
// rewardsLevel. basics.WithUpdatedRewards, which AccountData.WithUpdatedRewards, Money and
// OnlineAccountData call, panics in that case.
func checkPendingRewards(acct ledgercore.AccountData, addr basics.Address, rewardUnit uint64, rewardsLevel uint64) error {
	if acct.Status == basics.NotParticipating {
		return nil
	}
	var ot basics.OverflowTracker
	rewards := basics.PendingRewards(&ot, rewardUnit, acct.MicroAlgos, acct.RewardsBase, rewardsLevel)
	ot.AddA(acct.MicroAlgos, rewards)
	if ot.Overflowed {
		return fmt.Errorf("account %s balance %d with rewards base %d cannot be settled at rewards level %d",
			addr, acct.MicroAlgos.Raw, acct.RewardsBase, rewardsLevel)
	}
	return nil
}

func sortedKeys[K cmp.Ordered, V any](m map[K]V) []K {
	return slices.Sorted(maps.Keys(m))
}

func sortedAddrs[V any](m map[basics.Address]V) []basics.Address {
	return slices.SortedFunc(maps.Keys(m), func(a, b basics.Address) int {
		return bytes.Compare(a[:], b[:])
	})
}

// buildStateOverlay computes the ledger state that results from applying overrides to the state
// as of l.start. It returns nil if there are no overrides.
func (l simulatorLedger) buildStateOverlay(overrides StateOverrides, prevHdr bookkeeping.BlockHeader) (*stateOverlay, error) {
	if len(overrides.Accounts) == 0 && len(overrides.Apps) == 0 && len(overrides.Assets) == 0 && len(overrides.Blocks) == 0 {
		return nil, nil
	}
	if n := overrides.count(); n > MaxStateOverrides {
		return nil, invalidOverride("%d overridden items exceed maximum %d", n, MaxStateOverrides)
	}
	if n := overrides.keyCount(); n > MaxStateOverrideKeys {
		return nil, invalidOverride("%d global and local state keys exceed maximum %d", n, MaxStateOverrideKeys)
	}

	proto := config.Consensus[prevHdr.CurrentProtocol]
	totals, err := l.Totals(l.start)
	if err != nil {
		return nil, err
	}
	// Rewards are settled at prevHdr.RewardsLevel through totals as well as directly, so the
	// two must agree for checkPendingRewards to cover both.
	if totals.RewardsLevel != prevHdr.RewardsLevel {
		return nil, fmt.Errorf("round %d totals have rewards level %d, but its header has %d", l.start, totals.RewardsLevel, prevHdr.RewardsLevel)
	}

	o := &stateOverlay{
		accounts:     make(map[basics.Address]ledgercore.AccountData),
		apps:         make(map[basics.AppIndex]appOverlay),
		assets:       make(map[basics.AssetIndex]assetOverlay),
		holdings:     make(map[holdingKey]basics.AssetHolding),
		localStates:  make(map[localStateKey]*basics.AppLocalState),
		kvs:          make(map[string][]byte),
		blocks:       make(map[basics.Round]BlockOverride),
		online:       make(map[basics.Address]basics.OnlineAccountData),
		statusOnline: make(map[basics.Address]bool),
	}

	for _, rnd := range sortedKeys(overrides.Blocks) {
		if err = l.overlayBlock(o, rnd, overrides.Blocks[rnd], prevHdr); err != nil {
			return nil, err
		}
	}

	// original holds the unmodified data of every account in o.accounts, to adjust totals
	original := make(map[basics.Address]ledgercore.AccountData)
	getAccount := func(addr basics.Address) (ledgercore.AccountData, error) {
		if acct, ok := o.accounts[addr]; ok {
			return acct, nil
		}
		acct, _, lookupErr := l.Ledger.LookupWithoutRewards(l.start, addr)
		if lookupErr != nil {
			return ledgercore.AccountData{}, lookupErr
		}
		// Every account in o.accounts either passes this check unmodified, or has its
		// RewardsBase set to prevHdr.RewardsLevel by overlayAccountFields
		if lookupErr = checkPendingRewards(acct, addr, proto.RewardUnit, prevHdr.RewardsLevel); lookupErr != nil {
			// acct is not modified yet, so the overrides are not at fault
			return ledgercore.AccountData{}, fmt.Errorf("round %d: %w", l.start, lookupErr)
		}
		original[addr] = acct
		return acct, nil
	}

	for _, aidx := range sortedKeys(overrides.Apps) {
		if err = l.overlayApp(o, getAccount, prevHdr, aidx, overrides.Apps[aidx]); err != nil {
			return nil, err
		}
	}
	// Assets come after apps, so that new assets can check for collisions with new apps
	for _, aidx := range sortedKeys(overrides.Assets) {
		if err = l.overlayAsset(o, getAccount, prevHdr, aidx, overrides.Assets[aidx]); err != nil {
			return nil, err
		}
	}

	// agreementAddrs holds the overridden accounts whose agreement state is affected, sorted
	var agreementAddrs []basics.Address
	// Sort accounts so that errors are deterministic
	for _, addr := range sortedAddrs(overrides.Accounts) {
		override := overrides.Accounts[addr]
		var acct ledgercore.AccountData
		acct, err = getAccount(addr)
		if err != nil {
			return nil, err
		}
		if err = overlayAccountFields(&acct, addr, override, proto.RewardUnit, prevHdr.RewardsLevel); err != nil {
			return nil, err
		}
		if override.Status != nil && *override.Status == basics.Online {
			o.statusOnline[addr] = true
		}
		if override.affectsAgreement() {
			agreementAddrs = append(agreementAddrs, addr)
		}
		for _, aidx := range sortedKeys(override.Assets) {
			if acct, err = l.overlayHolding(o, acct, addr, aidx, override.Assets[aidx]); err != nil {
				return nil, err
			}
		}
		for _, aidx := range sortedKeys(override.Apps) {
			if acct, err = l.overlayLocalState(o, acct, addr, aidx, override.Apps[aidx]); err != nil {
				return nil, err
			}
		}
		o.accounts[addr] = acct
	}

	// Local deltas come after account overrides, which may opt accounts in or out
	for _, aidx := range sortedKeys(overrides.Apps) {
		local := overrides.Apps[aidx].LocalDeltas
		for _, addr := range sortedAddrs(local) {
			if err = l.overlayLocalDelta(o, addr, aidx, local[addr]); err != nil {
				return nil, err
			}
		}
	}
	// Check schemas once both the schema overrides and the local deltas have been applied, since
	// either may be what makes the local state fit
	for _, key := range slices.SortedFunc(maps.Keys(o.localStates), compareLocalStateKeys) {
		state := o.localStates[key]
		if state == nil {
			continue
		}
		if err = checkSchema(state.KeyValue, state.Schema); err != nil {
			return nil, invalidOverride("account %s app %d local state: %v", key.addr, key.aidx, err)
		}
	}

	var ot basics.OverflowTracker
	// Remove all original balances before adding replacements. Otherwise an increase
	// can overflow the totals temporarily even when the final totals fit.
	for addr := range o.accounts {
		totals.DelAccount(proto.RewardUnit, original[addr], &ot)
	}
	for _, acct := range o.accounts {
		totals.AddAccount(proto.RewardUnit, acct, &ot)
	}
	// Each status total may fit even when their combined balance does not. Check
	// the sum here, since AccountTotals.All and Participating panic on overflow.
	participating := ot.AddA(totals.Online.Money, totals.Offline.Money)
	_ = ot.AddA(participating, totals.NotParticipating.Money)
	if ot.Overflowed {
		return nil, invalidOverride("account balances overflow ledger totals")
	}
	o.totals = totals

	balanceLimit := maxOverrideBalance(prevHdr, proto)
	for _, addr := range sortedAddrs(overrides.Accounts) {
		if acct := o.accounts[addr]; acct.MicroAlgos.Raw > balanceLimit {
			return nil, invalidOverride("account %s balance %d exceeds maximum %d", addr, acct.MicroAlgos.Raw, balanceLimit)
		}
	}

	if err = l.overlayOnline(o, agreementAddrs, overrides.Accounts, proto, prevHdr); err != nil {
		return nil, err
	}

	return o, nil
}

// affectsAgreement reports whether the override modifies state that agreement uses. This does
// not depend on the account's status at l.start, since the account may have been online at the
// balance round.
func (override AccountOverride) affectsAgreement() bool {
	return override.Balance != nil || override.Status != nil || override.VoteID != nil ||
		override.SelectionID != nil || override.StateProofID != nil || override.VoteFirstValid != nil ||
		override.VoteLastValid != nil || override.VoteKeyDilution != nil || override.IncentiveEligible != nil ||
		override.LastProposed != nil || override.LastHeartbeat != nil
}

// onlineData returns the account's online data at the balance round. original is its online
// data there on the ledger, and overridden is the online data of the overridden account at the
// start round.
func (override AccountOverride) onlineData(original, overridden basics.OnlineAccountData) basics.OnlineAccountData {
	if override.Status != nil {
		return overridden
	}
	// The ledger returns empty online data for an account that is not online. Without a Status
	// override the account was not online at the balance round, whatever its status at the
	// start round.
	if original == (basics.OnlineAccountData{}) {
		return original
	}
	data := original
	if override.Balance != nil {
		data.MicroAlgosWithRewards = *override.Balance
	}
	if override.VoteID != nil {
		data.VoteID = *override.VoteID
	}
	if override.SelectionID != nil {
		data.SelectionID = *override.SelectionID
	}
	if override.StateProofID != nil {
		data.StateProofID = *override.StateProofID
	}
	if override.VoteFirstValid != nil {
		data.VoteFirstValid = *override.VoteFirstValid
	}
	if override.VoteLastValid != nil {
		data.VoteLastValid = *override.VoteLastValid
	}
	if override.VoteKeyDilution != nil {
		data.VoteKeyDilution = *override.VoteKeyDilution
	}
	if override.IncentiveEligible != nil {
		data.IncentiveEligible = *override.IncentiveEligible
	}
	if override.LastProposed != nil {
		data.LastProposed = *override.LastProposed
	}
	if override.LastHeartbeat != nil {
		data.LastHeartbeat = *override.LastHeartbeat
	}
	return data
}

// overlayOnline computes the online state used for agreement for addrs, the accounts whose
// overrides affect it. overrides holds the override of each account in addrs.
func (l simulatorLedger) overlayOnline(o *stateOverlay, addrs []basics.Address, overrides map[basics.Address]AccountOverride, proto config.ConsensusParams, prevHdr bookkeeping.BlockHeader) error {
	if len(addrs) == 0 {
		return nil
	}

	// Match the evaluator's choice of balance round for the round being simulated
	current := l.start + 1
	paramsRound := agreement.ParamsRound(current)
	paramsHdr, err := l.Ledger.BlockHdr(paramsRound)
	if err != nil {
		return lookupError(err, "cannot override online state: block %d", paramsRound)
	}
	o.balanceRound = agreement.BalanceRound(current, config.Consensus[paramsHdr.CurrentProtocol])

	balanceHdr, err := l.Ledger.BlockHdr(o.balanceRound)
	if err != nil {
		return lookupError(err, "cannot override online state: balance round %d", o.balanceRound)
	}
	// Match the ledger's exclusion of expired stake from the online circulation
	excludeExpired := config.Consensus[balanceHdr.CurrentProtocol].ExcludeExpiredCirculation && o.balanceRound != 0
	circulating := func(data basics.OnlineAccountData) basics.MicroAlgos {
		if excludeExpired && data.VoteLastValid > 0 && data.VoteLastValid < current {
			return basics.MicroAlgos{}
		}
		return data.VotingStake()
	}

	var ot basics.OverflowTracker
	for _, addr := range addrs {
		var original basics.OnlineAccountData
		original, err = l.Ledger.LookupAgreement(o.balanceRound, addr)
		if err != nil {
			return lookupError(err, "cannot override online state of account %s at balance round %d", addr, o.balanceRound)
		}
		// Rewards are applied as of the start round, since the account's rewards base may be later
		// than the balance round
		overridden := o.accounts[addr].OnlineAccountData(proto.RewardUnit, prevHdr.RewardsLevel)
		data := overrides[addr].onlineData(original, overridden)
		o.online[addr] = data
		o.onlineRemoved = ot.AddA(o.onlineRemoved, circulating(original))
		o.onlineAdded = ot.AddA(o.onlineAdded, circulating(data))
	}
	if ot.Overflowed {
		return invalidOverride("account balances overflow online circulation")
	}
	return nil
}

func (l simulatorLedger) overlayBlock(o *stateOverlay, rnd basics.Round, override BlockOverride, prevHdr bookkeeping.BlockHeader) error {
	if rnd > l.start {
		return invalidOverride("cannot override block %d: it is after the start round %d", rnd, l.start)
	}
	if _, err := l.Ledger.BlockHdr(rnd); err != nil {
		return lookupError(err, "cannot override block %d", rnd)
	}
	if override.TimeStamp != nil && *override.TimeStamp < 0 {
		return invalidOverride("block %d timestamp %d must not be negative", rnd, *override.TimeStamp)
	}
	if override.TimeStamp != nil && rnd == l.start {
		// bookkeeping.MakeBlock adds the MaxTimestampIncrement of the simulated block's protocol
		// to the start round's timestamp, which must not overflow
		_, upgradeState, err := bookkeeping.ProcessUpgradeParams(prevHdr)
		if err != nil {
			return err
		}
		maxTimestamp := int64(math.MaxInt64) - config.Consensus[upgradeState.CurrentProtocol].MaxTimestampIncrement
		if *override.TimeStamp > maxTimestamp {
			return invalidOverride("block %d timestamp %d exceeds maximum %d", rnd, *override.TimeStamp, maxTimestamp)
		}
	}
	o.blocks[rnd] = override
	return nil
}

// apply applies the override to hdr.
func (override BlockOverride) apply(hdr *bookkeeping.BlockHeader) {
	if override.TimeStamp != nil {
		hdr.TimeStamp = *override.TimeStamp
	}
	if override.Seed != nil {
		hdr.Seed = *override.Seed
	}
	if override.Proposer != nil {
		hdr.Proposer = *override.Proposer
	}
	if override.FeeSink != nil {
		hdr.FeeSink = *override.FeeSink
	}
	if override.FeesCollected != nil {
		hdr.FeesCollected = *override.FeesCollected
	}
	if override.Bonus != nil {
		hdr.Bonus = *override.Bonus
	}
	if override.ProposerPayout != nil {
		hdr.ProposerPayout = *override.ProposerPayout
	}
}

// maxLastSeen is the largest LastProposed or LastHeartbeat an override may set. The evaluator adds
// a lag of at most math.MaxUint32 to AccountData.LastSeen, and would suspend the account as absent
// if the sum wrapped around.
const maxLastSeen = basics.Round(math.MaxUint64 - math.MaxUint32)

// overlayAccountFields applies the overrides of an account's own fields, settling its rewards as of
// rewardsLevel where the overrides affect them.
func overlayAccountFields(acct *ledgercore.AccountData, addr basics.Address, override AccountOverride, rewardUnit uint64, rewardsLevel uint64) error {
	if override.Status != nil {
		switch *override.Status {
		case basics.Offline, basics.Online, basics.NotParticipating:
		default:
			return invalidOverride("account %s status %d is not valid", addr, *override.Status)
		}
		// Settle pending rewards under the old status, as the evaluator does before applying a
		// transaction. A NotParticipating account accrues no rewards, so its RewardsBase is stale
		// and is reset so that it does not gain rewards once it participates.
		*acct = acct.WithUpdatedRewards(rewardUnit, rewardsLevel)
		acct.RewardsBase = rewardsLevel
		acct.Status = *override.Status
	}
	if override.Balance != nil {
		acct.MicroAlgos = *override.Balance
		// Set the rewards base to the current rewards level so there are no pending rewards
		acct.RewardsBase = rewardsLevel
	}
	if override.AuthAddr != nil {
		acct.AuthAddr = *override.AuthAddr
		// Match apply.Rekey, which stores the zero address when an account is rekeyed to itself
		if acct.AuthAddr == addr {
			acct.AuthAddr = basics.Address{}
		}
	}
	if acct.Status == basics.NotParticipating {
		// Match apply.Keyreg. If the account kept a VoteID, the evaluator could expire it, which
		// would turn the account Offline and change the participating total.
		acct.VotingData = basics.VotingData{}
	}
	if override.VoteID != nil {
		acct.VoteID = *override.VoteID
	}
	if override.SelectionID != nil {
		acct.SelectionID = *override.SelectionID
	}
	if override.StateProofID != nil {
		acct.StateProofID = *override.StateProofID
	}
	if override.VoteFirstValid != nil {
		acct.VoteFirstValid = *override.VoteFirstValid
	}
	if override.VoteLastValid != nil {
		acct.VoteLastValid = *override.VoteLastValid
	}
	if override.VoteKeyDilution != nil {
		acct.VoteKeyDilution = *override.VoteKeyDilution
	}
	if acct.Status == basics.NotParticipating && acct.VotingData != (basics.VotingData{}) {
		return invalidOverride("account %s is NotParticipating, so it cannot have participation keys, or their validity rounds or dilution", addr)
	}
	if override.IncentiveEligible != nil {
		acct.IncentiveEligible = *override.IncentiveEligible
	}
	if override.LastProposed != nil {
		acct.LastProposed = *override.LastProposed
	}
	if override.LastHeartbeat != nil {
		acct.LastHeartbeat = *override.LastHeartbeat
	}
	if acct.LastSeen() > maxLastSeen {
		return invalidOverride("account %s last proposed round %d or last heartbeat round %d exceeds maximum %d",
			addr, acct.LastProposed, acct.LastHeartbeat, maxLastSeen)
	}
	return nil
}

func (l simulatorLedger) overlayApp(o *stateOverlay, getAccount func(basics.Address) (ledgercore.AccountData, error),
	prevHdr bookkeeping.BlockHeader, aidx basics.AppIndex, override AppOverride) error {
	if err := checkCreatableID(basics.CreatableIndex(aidx), "app"); err != nil {
		return err
	}

	creator, exists, err := l.Ledger.GetCreatorForRound(l.start, basics.CreatableIndex(aidx), basics.AppCreatable)
	if err != nil {
		return err
	}

	var params basics.AppParams
	if exists {
		if !override.Creator.IsZero() && override.Creator != creator {
			return invalidOverride("app %d exists with creator %s, which cannot be changed to %s", aidx, creator, override.Creator)
		}
		var res ledgercore.AppResource
		res, err = l.Ledger.LookupApplication(l.start, creator, aidx)
		if err != nil {
			return err
		}
		if res.AppParams == nil {
			return fmt.Errorf("app %d params not found for creator %s", aidx, creator)
		}
		// Deep copy so nothing here can modify the ledger's own data
		params = res.AppParams.Clone()
	} else {
		if err = checkNewCreatableID(basics.CreatableIndex(aidx), "app", prevHdr); err != nil {
			return err
		}
		var isAsset bool
		_, isAsset, err = l.Ledger.GetCreatorForRound(l.start, basics.CreatableIndex(aidx), basics.AssetCreatable)
		if err != nil {
			return err
		}
		if isAsset {
			return invalidOverride("cannot create app %d: an asset exists with that ID", aidx)
		}
		if override.Creator.IsZero() {
			return invalidOverride("cannot create app %d: creator is required", aidx)
		}
		if override.ApprovalProgram == nil || override.ClearStateProgram == nil {
			return invalidOverride("cannot create app %d: approval and clear state programs are required", aidx)
		}
		creator = override.Creator
	}

	// For a new app, these are zero values and so release nothing from the creator
	oldSponsor := sizeSponsor(params, creator)
	oldGlobalSchema := params.GlobalStateSchema
	oldExtraPages := params.ExtraProgramPages

	if override.ApprovalProgram != nil {
		params.ApprovalProgram = bytes.Clone(override.ApprovalProgram)
	}
	if override.ClearStateProgram != nil {
		params.ClearStateProgram = bytes.Clone(override.ClearStateProgram)
	}
	if err = checkPrograms(params, override); err != nil {
		return invalidOverride("app %d %v", aidx, err)
	}
	if override.GlobalStateSchema != nil {
		params.GlobalStateSchema = *override.GlobalStateSchema
	}
	if override.LocalStateSchema != nil {
		params.LocalStateSchema = *override.LocalStateSchema
	}
	if override.ExtraProgramPages != nil {
		// ApplicationCallTxnFields.WellSizedPrograms adds one to the extra pages as a uint32
		if *override.ExtraProgramPages == math.MaxUint32 {
			return invalidOverride("app %d extra program pages %d exceeds maximum %d", aidx, *override.ExtraProgramPages, uint32(math.MaxUint32-1))
		}
		params.ExtraProgramPages = *override.ExtraProgramPages
	}
	if override.Version != nil {
		params.Version = *override.Version
	}
	if override.SizeSponsor != nil {
		params.SizeSponsor = *override.SizeSponsor
		// Match the ledger, which stores the zero address when the creator sponsors its own app
		if params.SizeSponsor == creator {
			params.SizeSponsor = basics.Address{}
		}
	}
	if override.ForeignBoxReads != nil {
		params.ForeignBoxReads = *override.ForeignBoxReads
	}
	if override.FamilyBoxAccess != nil {
		params.FamilyBoxAccess = *override.FamilyBoxAccess
	}
	params.GlobalState, err = applyStateDelta(params.GlobalState, override.GlobalDelta)
	if err != nil {
		return invalidOverride("app %d global state: %v", aidx, err)
	}

	if err = checkSchema(params.GlobalState, params.GlobalStateSchema); err != nil {
		return invalidOverride("app %d global state: %v", aidx, err)
	}

	// Update minimum balance bookkeeping for the app and its global schema and extra pages
	var acct ledgercore.AccountData
	if !exists {
		acct, err = getAccount(creator)
		if err != nil {
			return err
		}
		acct.TotalAppParams = basics.AddSaturate(acct.TotalAppParams, 1)
		o.accounts[creator] = acct
	}
	// Release the old charge from the old sponsor before adding the new charge to the new sponsor,
	// which may be the same account
	acct, err = getAccount(oldSponsor)
	if err != nil {
		return err
	}
	acct.TotalAppSchema = acct.TotalAppSchema.SubSchema(oldGlobalSchema)
	acct.TotalExtraAppPages = basics.SubSaturate(acct.TotalExtraAppPages, oldExtraPages)
	o.accounts[oldSponsor] = acct

	newSponsor := sizeSponsor(params, creator)
	acct, err = getAccount(newSponsor)
	if err != nil {
		return err
	}
	acct.TotalAppSchema = acct.TotalAppSchema.AddSchema(params.GlobalStateSchema)
	acct.TotalExtraAppPages = basics.AddSaturate(acct.TotalExtraAppPages, params.ExtraProgramPages)
	o.accounts[newSponsor] = acct

	o.apps[aidx] = appOverlay{creator: creator, params: params}

	if len(override.BoxDelta) == 0 {
		return nil
	}
	appAddr := aidx.Address()
	appAcct, err := getAccount(appAddr)
	if err != nil {
		return err
	}
	for _, name := range sortedKeys(override.BoxDelta) {
		vd := override.BoxDelta[name]
		if len(name) == 0 {
			return invalidOverride("app %d box name must not be empty", aidx)
		}
		if err = checkValueDelta(vd); err != nil {
			return invalidOverride("app %d box %#x: %v", aidx, name, err)
		}
		if vd.Action == basics.SetUintAction {
			return invalidOverride("app %d box %#x: box values must be bytes", aidx, name)
		}
		// An execution trace with state changes copies the whole box for each write to it
		if len(vd.Bytes) > bounds.MaxBoxSize {
			return invalidOverride("app %d box %#x size %d exceeds maximum %d", aidx, name, len(vd.Bytes), bounds.MaxBoxSize)
		}
		key := apps.MakeBoxKey(uint64(aidx), name)
		existing, err := l.Ledger.LookupKv(l.start, key)
		if err != nil {
			return err
		}
		if existing != nil {
			appAcct.TotalBoxes = basics.SubSaturate(appAcct.TotalBoxes, 1)
			appAcct.TotalBoxBytes = basics.SubSaturate(appAcct.TotalBoxBytes, uint64(len(name)+len(existing)))
		} else if vd.Action == basics.DeleteAction {
			return invalidOverride("cannot delete app %d box %#x: box does not exist", aidx, name)
		}
		if vd.Action == basics.DeleteAction {
			o.kvs[key] = nil
			continue
		}
		appAcct.TotalBoxes = basics.AddSaturate(appAcct.TotalBoxes, 1)
		appAcct.TotalBoxBytes = basics.AddSaturate(appAcct.TotalBoxBytes, uint64(len(name)+len(vd.Bytes)))
		// A nil value denotes a missing box, so zero-length boxes must be non-nil
		o.kvs[key] = append([]byte{}, vd.Bytes...)
	}
	o.accounts[appAddr] = appAcct

	return nil
}

// checkPrograms returns an error if params, whose programs have been overridden by override, has
// programs that the ledger could not hold under any protocol. The AVM relies on both checks to
// limit its memory use: EvalContext.parsedConsts holds the constants of every constant block that
// a program executes, which are proportional to the program's size only if no two of its
// instructions overlap. logic.CheckContract ensures the latter.
func checkPrograms(params basics.AppParams, override AppOverride) error {
	if override.ApprovalProgram == nil && override.ClearStateProgram == nil {
		return nil
	}
	// MaxAvailableAppProgramLen is derived from MaxAppProgramLen, but it is also the largest total that
	// any protocol allows. MaxAppTotalProgramLen is larger than MaxAppProgramLen only in v24 to v27,
	// where neither exceeds the value that both have from v28 on.
	if n := len(params.ApprovalProgram) + len(params.ClearStateProgram); n > bounds.MaxAvailableAppProgramLen {
		return fmt.Errorf("programs total %d bytes, which exceeds maximum %d", n, bounds.MaxAvailableAppProgramLen)
	}

	// ConsensusFuture supports every program version, unlike the simulation round's protocol
	proto := config.Consensus[protocol.ConsensusFuture]
	ep := logic.NewAppEvalParams([]transactions.SignedTxnWithAD{{
		SignedTxn: transactions.SignedTxn{Txn: transactions.Transaction{Type: protocol.ApplicationCallTx}},
	}}, &proto, nil)
	// The static cost limit for old program versions depends on the group that created the app
	*ep.PooledApplicationBudget = math.MaxInt
	if override.ApprovalProgram != nil {
		if err := logic.CheckContract(override.ApprovalProgram, 0, ep); err != nil {
			return fmt.Errorf("approval program: %w", err)
		}
	}
	if override.ClearStateProgram != nil {
		if err := logic.CheckContract(override.ClearStateProgram, 0, ep); err != nil {
			return fmt.Errorf("clear state program: %w", err)
		}
	}
	return nil
}

func checkCreatableID(cidx basics.CreatableIndex, kind string) error {
	if cidx == 0 {
		return invalidOverride("%s ID must be non-zero", kind)
	}
	// The ledger's database stores IDs as signed 64-bit integers, so larger IDs cannot be looked up
	if uint64(cidx) > math.MaxInt64 {
		return invalidOverride("%s ID %d exceeds maximum %d", kind, cidx, int64(math.MaxInt64))
	}
	return nil
}

// maxOverrideBalance returns the largest balance an account override may set, leaving room for
// the rewards credited during the simulated round.
//
// The evaluator credits pending rewards with basics.WithUpdatedRewards, which panics on overflow,
// so a balance that cannot absorb a round of rewards would fail the simulation with an internal
// error, by way of recoverPanic. According to RewardsState.NextRewardsState, a round credits an
// account at most RewardsRate+RewardsResidue microalgos: the residue is carried in the previous
// header, and a recalculated rate is the reward pool divided by RewardsRateRefreshInterval.
func maxOverrideBalance(prevHdr bookkeeping.BlockHeader, proto config.ConsensusParams) uint64 {
	var maxRewards uint64
	if proto.RewardsRateRefreshInterval != 0 {
		maxRewards = math.MaxUint64 / proto.RewardsRateRefreshInterval
	}
	maxRewards = max(maxRewards, prevHdr.RewardsRate)
	return math.MaxUint64 - basics.AddSaturate(maxRewards, prevHdr.RewardsResidue)
}

func checkNewCreatableID(cidx basics.CreatableIndex, kind string, prevHdr bookkeeping.BlockHeader) error {
	// Creatables made during simulation are assigned IDs just above the current txn counter, so
	// new ones must stay clear of that range to avoid colliding with them.
	if uint64(cidx) > prevHdr.TxnCounter && uint64(cidx) <= basics.AddSaturate(prevHdr.TxnCounter, reservedCreatableIDs) {
		return invalidOverride("cannot create %s %d: new %s IDs must not be in the range (%d, %d], which may be assigned during simulation",
			kind, cidx, kind, prevHdr.TxnCounter, basics.AddSaturate(prevHdr.TxnCounter, reservedCreatableIDs))
	}
	return nil
}

func (l simulatorLedger) overlayAsset(o *stateOverlay, getAccount func(basics.Address) (ledgercore.AccountData, error),
	prevHdr bookkeeping.BlockHeader, aidx basics.AssetIndex, override AssetOverride) error {
	if err := checkCreatableID(basics.CreatableIndex(aidx), "asset"); err != nil {
		return err
	}

	creator, exists, err := l.Ledger.GetCreatorForRound(l.start, basics.CreatableIndex(aidx), basics.AssetCreatable)
	if err != nil {
		return err
	}

	var params basics.AssetParams
	if exists {
		if !override.Creator.IsZero() && override.Creator != creator {
			return invalidOverride("asset %d exists with creator %s, which cannot be changed to %s", aidx, creator, override.Creator)
		}
		var res ledgercore.AssetResource
		res, err = l.Ledger.LookupAsset(l.start, creator, aidx)
		if err != nil {
			return err
		}
		if res.AssetParams == nil {
			return fmt.Errorf("asset %d params not found for creator %s", aidx, creator)
		}
		params = *res.AssetParams
	} else {
		if err = checkNewCreatableID(basics.CreatableIndex(aidx), "asset", prevHdr); err != nil {
			return err
		}
		var isApp bool
		_, isApp, err = l.Ledger.GetCreatorForRound(l.start, basics.CreatableIndex(aidx), basics.AppCreatable)
		if err != nil {
			return err
		}
		if _, ok := o.apps[basics.AppIndex(aidx)]; isApp || ok {
			return invalidOverride("cannot create asset %d: an app exists with that ID", aidx)
		}
		if override.Creator.IsZero() {
			return invalidOverride("cannot create asset %d: creator is required", aidx)
		}
		creator = override.Creator
	}

	if override.Total != nil {
		params.Total = *override.Total
	}
	if override.Decimals != nil {
		params.Decimals = *override.Decimals
	}
	if override.DefaultFrozen != nil {
		params.DefaultFrozen = *override.DefaultFrozen
	}
	if override.UnitName != nil {
		params.UnitName = *override.UnitName
	}
	if override.AssetName != nil {
		params.AssetName = *override.AssetName
	}
	if override.URL != nil {
		params.URL = *override.URL
	}
	if override.MetadataHash != nil {
		params.MetadataHash = *override.MetadataHash
	}
	if override.Manager != nil {
		params.Manager = *override.Manager
	}
	if override.Reserve != nil {
		params.Reserve = *override.Reserve
	}
	if override.Freeze != nil {
		params.Freeze = *override.Freeze
	}
	if override.Clawback != nil {
		params.Clawback = *override.Clawback
	}

	o.assets[aidx] = assetOverlay{creator: creator, params: params}

	if exists {
		return nil
	}
	// As when an asset is created, the creator holds the entire supply
	acct, err := getAccount(creator)
	if err != nil {
		return err
	}
	acct.TotalAssetParams = basics.AddSaturate(acct.TotalAssetParams, 1)
	// Asset creation leaves the creator's holding unfrozen, even if opt-ins are
	// frozen by default. A subsequent account override may still change it.
	frozen := false
	acct, err = l.overlayHolding(o, acct, creator, aidx, AssetHoldingOverride{Amount: &params.Total, Frozen: &frozen})
	if err != nil {
		return err
	}
	o.accounts[creator] = acct
	return nil
}

// overlayHolding applies a holding override to the account addr, whose current data is acct, and
// returns the updated account data. The asset must already be in o.assets, or on the ledger.
func (l simulatorLedger) overlayHolding(o *stateOverlay, acct ledgercore.AccountData, addr basics.Address,
	aidx basics.AssetIndex, override AssetHoldingOverride) (ledgercore.AccountData, error) {
	if err := checkCreatableID(basics.CreatableIndex(aidx), "asset"); err != nil {
		return ledgercore.AccountData{}, err
	}
	key := holdingKey{addr: addr, aidx: aidx}
	holding, ok := o.holdings[key]
	if !ok {
		res, err := l.Ledger.LookupAsset(l.start, addr, aidx)
		if err != nil {
			return ledgercore.AccountData{}, err
		}
		if res.AssetHolding != nil {
			holding = *res.AssetHolding
		} else {
			// Opt the account in, which requires the asset to exist
			var params basics.AssetParams
			if asset, exists := o.assets[aidx]; exists {
				params = asset.params
			} else {
				creator, exists, err := l.Ledger.GetCreatorForRound(l.start, basics.CreatableIndex(aidx), basics.AssetCreatable)
				if err != nil {
					return ledgercore.AccountData{}, err
				}
				if !exists {
					return ledgercore.AccountData{}, invalidOverride("cannot opt %s in to asset %d: asset does not exist", addr, aidx)
				}
				res, err = l.Ledger.LookupAsset(l.start, creator, aidx)
				if err != nil {
					return ledgercore.AccountData{}, err
				}
				if res.AssetParams == nil {
					return ledgercore.AccountData{}, fmt.Errorf("asset %d params not found for creator %s", aidx, creator)
				}
				params = *res.AssetParams
			}
			holding = basics.AssetHolding{Frozen: params.DefaultFrozen}
			acct.TotalAssets = basics.AddSaturate(acct.TotalAssets, 1)
		}
	}
	if override.Amount != nil {
		holding.Amount = *override.Amount
	}
	if override.Frozen != nil {
		holding.Frozen = *override.Frozen
	}
	o.holdings[key] = holding
	return acct, nil
}

// overlayLocalState applies a local state override to the account addr, whose current data is
// acct, and returns the updated account data. The app must already be in o.apps, or on the ledger.
func (l simulatorLedger) overlayLocalState(o *stateOverlay, acct ledgercore.AccountData, addr basics.Address,
	aidx basics.AppIndex, override AppLocalStateOverride) (ledgercore.AccountData, error) {
	if err := checkCreatableID(basics.CreatableIndex(aidx), "app"); err != nil {
		return ledgercore.AccountData{}, err
	}
	res, err := l.Ledger.LookupApplication(l.start, addr, aidx)
	if err != nil {
		return ledgercore.AccountData{}, err
	}
	state := res.AppLocalState

	if override.OptOut {
		if override.Schema != nil {
			return ledgercore.AccountData{}, invalidOverride("account %s app %d local state cannot be both modified and opted out", addr, aidx)
		}
		if state == nil {
			return ledgercore.AccountData{}, invalidOverride("cannot opt %s out of app %d: account is not opted in", addr, aidx)
		}
		acct.TotalAppLocalStates = basics.SubSaturate(acct.TotalAppLocalStates, 1)
		acct.TotalAppSchema = acct.TotalAppSchema.SubSchema(state.Schema)
		o.localStates[localStateKey{addr: addr, aidx: aidx}] = nil
		return acct, nil
	}

	var newState basics.AppLocalState
	if state != nil {
		newState = *state
		// Release the old schema, as it may be replaced
		acct.TotalAppSchema = acct.TotalAppSchema.SubSchema(state.Schema)
	} else {
		// Opt the account in, which requires the app to exist
		app, exists := o.apps[aidx]
		if !exists {
			var creator basics.Address
			var ok bool
			creator, ok, err = l.Ledger.GetCreatorForRound(l.start, basics.CreatableIndex(aidx), basics.AppCreatable)
			if err != nil {
				return ledgercore.AccountData{}, err
			}
			if !ok {
				return ledgercore.AccountData{}, invalidOverride("cannot opt %s in to app %d: app does not exist", addr, aidx)
			}
			res, err = l.Ledger.LookupApplication(l.start, creator, aidx)
			if err != nil {
				return ledgercore.AccountData{}, err
			}
			if res.AppParams == nil {
				return ledgercore.AccountData{}, fmt.Errorf("app %d params not found for creator %s", aidx, creator)
			}
			app.params = *res.AppParams
		}
		newState.Schema = app.params.LocalStateSchema
		acct.TotalAppLocalStates = basics.AddSaturate(acct.TotalAppLocalStates, 1)
	}

	if override.Schema != nil {
		newState.Schema = *override.Schema
	}
	// newState.KeyValue may share the ledger's data, so it must not be modified in place
	acct.TotalAppSchema = acct.TotalAppSchema.AddSchema(newState.Schema)
	o.localStates[localStateKey{addr: addr, aidx: aidx}] = &newState
	return acct, nil
}

// sizeSponsor returns the account that holds the minimum balance for an app's global schema and
// extra program pages.
func sizeSponsor(params basics.AppParams, creator basics.Address) basics.Address {
	if params.SizeSponsor.IsZero() {
		return creator
	}
	return params.SizeSponsor
}

// overlayLocalDelta applies delta to the local state of addr for app aidx, which must be opted in
// after account overrides are applied.
func (l simulatorLedger) overlayLocalDelta(o *stateOverlay, addr basics.Address, aidx basics.AppIndex, delta basics.StateDelta) error {
	key := localStateKey{addr: addr, aidx: aidx}
	state, ok := o.localStates[key]
	if !ok {
		res, err := l.Ledger.LookupApplication(l.start, addr, aidx)
		if err != nil {
			return err
		}
		state = res.AppLocalState
	}
	if state == nil {
		return invalidOverride("cannot apply app %d local state delta to %s: account is not opted in", aidx, addr)
	}
	newState := *state
	var err error
	newState.KeyValue, err = applyStateDelta(newState.KeyValue, delta)
	if err != nil {
		return invalidOverride("account %s app %d local state: %v", addr, aidx, err)
	}
	o.localStates[key] = &newState
	return nil
}

// checkSchema checks that kv fits in schema.
func checkSchema(kv basics.TealKeyValue, schema basics.StateSchema) error {
	used, err := kv.ToStateSchema()
	if err != nil {
		return err
	}
	if !schema.Allows(used) {
		return fmt.Errorf("%v exceeds schema %v", used, schema)
	}
	return nil
}

// checkValueDelta checks that vd has a valid action, and no value for a field its action does not
// use.
func checkValueDelta(vd basics.ValueDelta) error {
	switch vd.Action {
	case basics.SetBytesAction:
		if vd.Uint != 0 {
			return fmt.Errorf("set bytes action must not have a uint")
		}
	case basics.SetUintAction:
		if len(vd.Bytes) != 0 {
			return fmt.Errorf("set uint action must not have bytes")
		}
	case basics.DeleteAction:
		if vd.Uint != 0 || len(vd.Bytes) != 0 {
			return fmt.Errorf("delete action must not have a value")
		}
	default:
		return fmt.Errorf("invalid action %d", vd.Action)
	}
	return nil
}

// applyStateDelta returns kv with delta applied. kv is not modified.
func applyStateDelta(kv basics.TealKeyValue, delta basics.StateDelta) (basics.TealKeyValue, error) {
	kv = kv.Clone()
	for _, key := range sortedKeys(delta) {
		vd := delta[key]
		if err := checkValueDelta(vd); err != nil {
			return nil, fmt.Errorf("key %#x: %v", key, err)
		}
		if vd.Action == basics.DeleteAction {
			if _, ok := kv[key]; !ok {
				return nil, fmt.Errorf("cannot delete key %#x: key does not exist", key)
			}
			delete(kv, key)
			continue
		}
		if kv == nil {
			kv = make(basics.TealKeyValue)
		}
		kv[key], _ = vd.ToTealValue()
	}
	return kv, nil
}

// BlockHdr is part of the ledger.Ledger interface.
// We override this to apply any block header overrides.
func (l simulatorLedger) BlockHdr(rnd basics.Round) (bookkeeping.BlockHeader, error) {
	hdr, err := l.Ledger.BlockHdr(rnd)
	if err != nil || l.overlay == nil {
		return hdr, err
	}
	if override, ok := l.overlay.blocks[rnd]; ok {
		override.apply(&hdr)
	}
	return hdr, nil
}

// LookupWithoutRewards is part of the ledger.Ledger interface.
// We override this to apply any account overrides.
func (l simulatorLedger) LookupWithoutRewards(rnd basics.Round, addr basics.Address) (ledgercore.AccountData, basics.Round, error) {
	if l.overlay != nil && rnd == l.start {
		if acct, ok := l.overlay.accounts[addr]; ok {
			return acct, rnd, nil
		}
	}
	return l.Ledger.LookupWithoutRewards(rnd, addr)
}

// LookupAgreement is part of the ledger.Ledger interface.
// We override this to apply any account overrides that affect agreement.
func (l simulatorLedger) LookupAgreement(rnd basics.Round, addr basics.Address) (basics.OnlineAccountData, error) {
	if l.overlay != nil && rnd == l.overlay.balanceRound {
		if data, ok := l.overlay.online[addr]; ok {
			return data, nil
		}
	}
	return l.Ledger.LookupAgreement(rnd, addr)
}

// OnlineCirculation is part of the ledger.Ledger interface.
// We override this to apply any account overrides that affect agreement.
func (l simulatorLedger) OnlineCirculation(rnd basics.Round, voteRnd basics.Round) (basics.MicroAlgos, error) {
	total, err := l.Ledger.OnlineCirculation(rnd, voteRnd)
	if err != nil || l.overlay == nil || rnd != l.overlay.balanceRound || voteRnd != l.start+1 {
		return total, err
	}
	// The original stake was approximated per account, so saturate rather than fail if it
	// slightly exceeds the total
	total.Raw = basics.SubSaturate(total.Raw, l.overlay.onlineRemoved.Raw)
	// Remove the original stake before adding its replacement, so an intermediate
	// sum cannot overflow when the final circulation fits.
	var ot basics.OverflowTracker
	total = ot.AddA(total, l.overlay.onlineAdded)
	if ot.Overflowed {
		return basics.MicroAlgos{}, invalidOverride("online circulation overflows")
	}
	return total, nil
}

// GetKnockOfflineCandidates is part of the ledger.Ledger interface.
// We override this so that candidates use their overridden online data at rnd, accounts whose
// status is overridden to Online are considered for suspension, and accounts overridden to not be
// online, or to have no stake, are not. Other overridden accounts remain candidates only if the
// ledger returns them.
func (l simulatorLedger) GetKnockOfflineCandidates(rnd basics.Round, proto config.ConsensusParams) (map[basics.Address]basics.OnlineAccountData, error) {
	candidates, err := l.Ledger.GetKnockOfflineCandidates(rnd, proto)
	// Without state proofs, candidates are not considered at all. Otherwise a nil result only
	// means the ledger has no cached voters, and accounts overridden online are still added.
	if err != nil || proto.StateProofInterval == 0 || l.overlay == nil || rnd != l.start || len(l.overlay.online) == 0 {
		return candidates, err
	}
	// Copy, so the ledger's result is not modified
	candidates = maps.Clone(candidates)
	if candidates == nil {
		candidates = make(map[basics.Address]basics.OnlineAccountData)
	}
	for addr := range l.overlay.online {
		// l.overlay.online holds data at the balance round, so derive the data at rnd from the
		// overridden account. It is empty if the account is not online.
		data := l.overlay.accounts[addr].OnlineAccountData(proto.RewardUnit, l.overlay.totals.RewardsLevel)
		// Match the ledger, which skips accounts with no stake
		if data.MicroAlgosWithRewards.IsZero() {
			delete(candidates, addr)
			continue
		}
		if _, ok := candidates[addr]; ok || l.overlay.statusOnline[addr] {
			candidates[addr] = data
		}
	}
	return candidates, nil
}

// LookupApplication is part of the ledger.Ledger interface.
// We override this to apply any app and local state overrides.
func (l simulatorLedger) LookupApplication(rnd basics.Round, addr basics.Address, aidx basics.AppIndex) (ledgercore.AppResource, error) {
	res, err := l.Ledger.LookupApplication(rnd, addr, aidx)
	if err != nil || l.overlay == nil || rnd != l.start {
		return res, err
	}
	if app, ok := l.overlay.apps[aidx]; ok && app.creator == addr {
		params := app.params
		params.GlobalState = params.GlobalState.Clone()
		res.AppParams = &params
	}
	if state, ok := l.overlay.localStates[localStateKey{addr: addr, aidx: aidx}]; ok {
		if state == nil {
			// The account was opted out
			res.AppLocalState = nil
		} else {
			local := *state
			local.KeyValue = local.KeyValue.Clone()
			res.AppLocalState = &local
		}
	}
	return res, nil
}

// LookupAsset is part of the ledger.Ledger interface.
// We override this to apply any asset and holding overrides.
func (l simulatorLedger) LookupAsset(rnd basics.Round, addr basics.Address, aidx basics.AssetIndex) (ledgercore.AssetResource, error) {
	res, err := l.Ledger.LookupAsset(rnd, addr, aidx)
	if err != nil || l.overlay == nil || rnd != l.start {
		return res, err
	}
	if asset, ok := l.overlay.assets[aidx]; ok && asset.creator == addr {
		params := asset.params
		res.AssetParams = &params
	}
	if holding, ok := l.overlay.holdings[holdingKey{addr: addr, aidx: aidx}]; ok {
		res.AssetHolding = &holding
	}
	return res, nil
}

// GetCreatorForRound is part of the ledger.Ledger interface.
// We override this to apply any app and asset overrides.
func (l simulatorLedger) GetCreatorForRound(rnd basics.Round, cidx basics.CreatableIndex, ctype basics.CreatableType) (basics.Address, bool, error) {
	if l.overlay != nil && rnd == l.start {
		switch ctype {
		case basics.AppCreatable:
			if app, ok := l.overlay.apps[basics.AppIndex(cidx)]; ok {
				return app.creator, true, nil
			}
		case basics.AssetCreatable:
			if asset, ok := l.overlay.assets[basics.AssetIndex(cidx)]; ok {
				return asset.creator, true, nil
			}
		}
	}
	return l.Ledger.GetCreatorForRound(rnd, cidx, ctype)
}

// LookupKv is part of the ledger.Ledger interface.
// We override this to apply any box overrides.
func (l simulatorLedger) LookupKv(rnd basics.Round, key string) ([]byte, error) {
	if l.overlay != nil && rnd == l.start {
		if value, ok := l.overlay.kvs[key]; ok {
			if value == nil {
				// The box was deleted
				return nil, nil
			}
			return append([]byte{}, value...), nil
		}
	}
	return l.Ledger.LookupKv(rnd, key)
}
