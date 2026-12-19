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

package eval

import (
	"fmt"

	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/ledger/ledgercore"
)

// authorizingMark returns the Mark that governs how acct may be authorized:
// its own Mark if it is not rekeyed, otherwise its AuthMark. An AuthMark that
// is still unknown falls back to the AuthAddr account's own Mark, which
// protects an account rekeyed to a marked address that has not yet authorized
// for it.
func (cb *roundCowState) authorizingMark(acct ledgercore.AccountData) (basics.Mark, error) {
	if acct.AuthAddr.IsZero() {
		return acct.Mark, nil
	}
	if !acct.AuthMark.IsZero() {
		return acct.AuthMark, nil
	}
	authorizer, err := cb.lookup(acct.AuthAddr)
	if err != nil {
		return basics.Mark{}, err
	}
	return authorizer.Mark, nil
}

// checkMark refuses an Ed25519 authorization (used) of sender, whose account
// is acct, if sender's authorizer is marked as a kind of address that no
// honest holder has an Ed25519 key for.
func (cb *roundCowState) checkMark(sender basics.Address, acct ledgercore.AccountData, used basics.Mark) error {
	if used != basics.MarkEd25519 {
		return nil
	}
	governing, err := cb.authorizingMark(acct)
	if err != nil {
		return err
	}
	if governing.IsHashedAddress() {
		return fmt.Errorf("%v may not be authorized by an Ed25519 signature: its authorizer is marked %q",
			sender, governing.String())
	}
	return nil
}

// recordMark records used as the Mark of sender's current authorizer: in Mark
// if sender is not rekeyed, otherwise in AuthMark. It runs before the
// transaction is applied, so that an app called by the transaction sees its
// sender's Mark, and so that Rekey has not yet changed the authorizer. See
// basics.Mark.Updated for when a recorded Mark changes.
func (cb *roundCowState) recordMark(sender basics.Address, used basics.Mark) error {
	if used.IsZero() {
		return nil
	}
	acct, err := cb.lookup(sender)
	if err != nil {
		return err
	}
	target := &acct.Mark
	if !acct.AuthAddr.IsZero() {
		target = &acct.AuthMark
	}
	updated := target.Updated(used)
	if updated == *target {
		return nil
	}
	*target = updated
	return cb.putAccount(sender, acct)
}

// clearMarksOfEmptyAccounts removes the marks from any modified account that
// is otherwise empty, so that it is deleted like any other empty account.
// recordMark marks a sender before its transaction is applied, so a sender
// with no balance (a zero-fee sender in a fee-pooled group) can end the
// transaction with only marks, and checkMinBalance would refuse it.
func (cb *roundCowState) clearMarksOfEmptyAccounts() {
	accts := cb.mods.Accts.Accts
	for i := range accts {
		data := &accts[i].AccountData
		if data.Mark.IsZero() && data.AuthMark.IsZero() {
			continue
		}
		unmarked := *data
		unmarked.Mark = basics.Mark{}
		unmarked.AuthMark = basics.Mark{}
		if unmarked.IsZero() {
			*data = unmarked
		}
	}
}
