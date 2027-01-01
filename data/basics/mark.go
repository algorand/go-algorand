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

package basics

import (
	"bytes"

	"github.com/algorand/go-algorand/protocol"
)

// Mark records the kind of authorization an address has used: a kind letter,
// followed by the SigScheme for a salted-key Mark or two zero bytes otherwise.
// It is a fixed-size array so that msgp encodes it as three bytes, with no
// allocation bound, and omits it when zero. The zero Mark means no
// authorization has been recorded.
type Mark [3]byte

// The Marks for each kind of authorization except salted keys, whose Marks come
// from SaltedMark. Go has no array constants, so these are variables; they must
// not be modified.
var (
	// MarkEd25519 is a plain Ed25519 signature, or a LogicSig delegated by one.
	MarkEd25519 = Mark{'e'}
	// MarkMsig is a multisig, or a LogicSig delegated by one.
	MarkMsig = Mark{'m'}
	// MarkLsig is a LogicSig contract account: a program with no delegating
	// signature.
	MarkLsig = Mark{'l'}
	// MarkApp is an inner transaction issued by an app.
	MarkApp = Mark{'a'}
)

const saltedKind = 's'

// SaltedMark returns the Mark for a SaltedKeySig of scheme, or a LogicSig
// delegated by one.
func SaltedMark(scheme protocol.SigScheme) Mark {
	return Mark{saltedKind, scheme[0], scheme[1]}
}

// IsSalted reports whether m records a SaltedKeySig.
func (m Mark) IsSalted() bool {
	return m[0] == saltedKind
}

// SigScheme returns the SigScheme recorded in a salted-key Mark, or the zero
// SigScheme.
func (m Mark) SigScheme() protocol.SigScheme {
	return protocol.SigScheme{m[1], m[2]}
}

// IsZero reports whether no authorization has been recorded.
func (m Mark) IsZero() bool {
	return m == Mark{}
}

// IsHashedAddress reports whether the Mark shows that the address is a hash
// (of a LogicSig program, multisig, app, or salted key, including salted
// Ed25519 "sed") rather than an Ed25519 public key. Such a hash can lie on the
// Edwards25519 curve, so a quantum adversary could compute a private key for it,
// though no honest holder has one. An unsalted Ed25519 signature must therefore
// never authorize such an address.
func (m Mark) IsHashedAddress() bool {
	return m == MarkMsig || m == MarkLsig || m == MarkApp || m.IsSalted()
}

// Updated returns the Mark to keep for an address marked m that has just been
// authorized as used shows. An unmarked address takes used. MarkEd25519 is
// replaced by a hashed-address Mark, because authorizing as a hashed address
// proves the address is a hash, so the earlier Ed25519 signature must have been
// forged. Otherwise m is kept, so a hashed-address Mark is never replaced.
func (m Mark) Updated(used Mark) Mark {
	if m.IsZero() || (m == MarkEd25519 && used.IsHashedAddress()) {
		return used
	}
	return m
}

// String returns the Mark's ASCII with trailing zero bytes dropped, such as "e"
// or "sm4", or "" for an unrecorded Mark.
func (m Mark) String() string {
	return string(bytes.TrimRight(m[:], "\x00"))
}
