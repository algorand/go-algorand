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
	"crypto/mldsa"
	"fmt"
	"strings"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/protocol"
)

const (
	sigSchemeFalcon1024Name = "falcon-1024"
	sigSchemeFalcon512Name  = "falcon-512"
	sigSchemeEd25519Name    = "ed25519"
	sigSchemeMLDSA44Name    = "ml-dsa-44"
	sigSchemeMLDSA65Name    = "ml-dsa-65"
	sigSchemeMLDSA87Name    = "ml-dsa-87"
	sigSchemeSecp256k1Name  = "secp256k1"
	sigSchemeSecp256r1Name  = "secp256r1"
)

// sigSchemeNames are the long names algokey accepts and prints for schemes
// that have them. Other schemes go by their two-character tag.
var sigSchemeNames = []struct {
	scheme protocol.SigScheme
	name   string
}{
	{protocol.SigSchemeFalcon1024, sigSchemeFalcon1024Name},
	{protocol.SigSchemeFalcon512, sigSchemeFalcon512Name},
	{protocol.SigSchemeEd25519, sigSchemeEd25519Name},
	{protocol.SigSchemeMLDSA44, sigSchemeMLDSA44Name},
	{protocol.SigSchemeMLDSA65, sigSchemeMLDSA65Name},
	{protocol.SigSchemeMLDSA87, sigSchemeMLDSA87Name},
	{protocol.SigSchemeSecp256k1, sigSchemeSecp256k1Name},
	{protocol.SigSchemeSecp256r1, sigSchemeSecp256r1Name},
}

// sigSchemeOps holds the signing-side, private-key operations for one signature
// scheme. The consensus-relevant scheme behavior (verification, enablement,
// fees, sizes) lives in the scheme table in data/transactions.
type sigSchemeOps interface {
	deriveSigning(seed crypto.Digest) (saltedSigningMaterial, error)
	sign(privateKey []byte, message crypto.Hashable) ([]byte, error)
	publicKeySize() uint64
	privateKeySize() uint64
}

var sigSchemeOpsByScheme = map[protocol.SigScheme]sigSchemeOps{
	protocol.SigSchemeFalcon1024: falcon1024Ops{},
	protocol.SigSchemeFalcon512:  falcon512Ops{},
	protocol.SigSchemeEd25519:    ed25519Ops{},
	protocol.SigSchemeMLDSA44:    mldsaOps{protocol.SigSchemeMLDSA44, mldsa.MLDSA44()},
	protocol.SigSchemeMLDSA65:    mldsaOps{protocol.SigSchemeMLDSA65, mldsa.MLDSA65()},
	protocol.SigSchemeMLDSA87:    mldsaOps{protocol.SigSchemeMLDSA87, mldsa.MLDSA87()},
	protocol.SigSchemeSecp256k1:  ecdsaOps{protocol.SigSchemeSecp256k1, crypto.Secp256k1PublicKey, crypto.SignSecp256k1},
	protocol.SigSchemeSecp256r1:  ecdsaOps{protocol.SigSchemeSecp256r1, crypto.Secp256r1PublicKey, crypto.SignSecp256r1},
}

type falcon1024Ops struct{}
type falcon512Ops struct{}
type ed25519Ops struct{}

func parseSigScheme(value string) (protocol.SigScheme, error) {
	value = strings.TrimSpace(value)
	for _, n := range sigSchemeNames {
		if strings.EqualFold(value, n.name) {
			return n.scheme, nil
		}
	}

	var scheme protocol.SigScheme
	if len(value) != len(scheme) {
		return protocol.SigScheme{}, fmt.Errorf("%w: %q", transactions.ErrSigSchemeNotSupported, value)
	}
	copy(scheme[:], value)
	return scheme, nil
}

func formatSigScheme(scheme protocol.SigScheme) string {
	for _, n := range sigSchemeNames {
		if scheme == n.scheme {
			return n.name
		}
	}
	return scheme.String()
}

func generateSaltedSigningMaterial(scheme protocol.SigScheme, rng crypto.RNG) (crypto.Seed, saltedSigningMaterial, error) {
	var entropy crypto.Seed
	rng.RandBytes(entropy[:])

	signing, err := deriveSaltedSigningMaterialFromEntropy(scheme, entropy)
	return entropy, signing, err
}

func deriveSaltedSigningMaterialFromEntropy(scheme protocol.SigScheme, entropy crypto.Seed) (saltedSigningMaterial, error) {
	ops, ok := sigSchemeOpsByScheme[scheme]
	if !ok {
		return saltedSigningMaterial{}, fmt.Errorf("%w: %q", transactions.ErrSigSchemeNotSupported, scheme)
	}

	seed := deriveSigSchemeKeySeed(scheme, entropy)
	return ops.deriveSigning(seed)
}

// deriveSigSchemeKeySeed maps mnemonic-sized entropy to a scheme-specific keygen
// seed: SHA512_256(PQK || scheme[2] || entropy[32]).
func deriveSigSchemeKeySeed(scheme protocol.SigScheme, entropy crypto.Seed) crypto.Digest {
	input := make([]byte, 0, len(protocol.PostQuantumKey)+len(scheme)+len(entropy))
	input = append(input, string(protocol.PostQuantumKey)...)
	input = append(input, scheme[:]...)
	input = append(input, entropy[:]...)

	return crypto.Hash(input)
}

func (falcon1024Ops) deriveSigning(seed crypto.Digest) (saltedSigningMaterial, error) {
	signer, err := crypto.GenerateFalcon1024Signer(crypto.FalconSeed(seed))
	if err != nil {
		return saltedSigningMaterial{}, err
	}

	publicKey := signer.PublicKey[:]
	privateKey := signer.PrivateKey[:]
	salt, _, err := basics.CanonicalAddressSalt(protocol.SigSchemeFalcon1024, publicKey)
	if err != nil {
		return saltedSigningMaterial{}, err
	}

	return saltedSigningMaterial{
		Public: saltedPublicMaterial{
			Scheme:    protocol.SigSchemeFalcon1024,
			Salt:      salt,
			PublicKey: publicKey,
		},
		PrivateKey: privateKey,
	}, nil
}

func (falcon1024Ops) publicKeySize() uint64 { return crypto.Falcon1024PublicKeySize }

func (falcon1024Ops) privateKeySize() uint64 { return crypto.Falcon1024PrivateKeySize }

func (falcon1024Ops) sign(privateKey []byte, message crypto.Hashable) ([]byte, error) {
	var sk crypto.Falcon1024PrivateKey
	if len(privateKey) != len(sk) {
		return nil, fmt.Errorf("%w: got private key size %d, want %d", errSaltedKeyMalformed, len(privateKey), len(sk))
	}
	copy(sk[:], privateKey)

	signer := crypto.Falcon1024Signer{PrivateKey: sk}
	return signer.Sign(message)
}

func (falcon512Ops) deriveSigning(seed crypto.Digest) (saltedSigningMaterial, error) {
	signer, err := crypto.GenerateFalcon512Signer(crypto.FalconSeed(seed))
	if err != nil {
		return saltedSigningMaterial{}, err
	}

	publicKey := signer.PublicKey[:]
	privateKey := signer.PrivateKey[:]
	salt, _, err := basics.CanonicalAddressSalt(protocol.SigSchemeFalcon512, publicKey)
	if err != nil {
		return saltedSigningMaterial{}, err
	}

	return saltedSigningMaterial{
		Public: saltedPublicMaterial{
			Scheme:    protocol.SigSchemeFalcon512,
			Salt:      salt,
			PublicKey: publicKey,
		},
		PrivateKey: privateKey,
	}, nil
}

func (falcon512Ops) publicKeySize() uint64 { return crypto.Falcon512PublicKeySize }

func (falcon512Ops) privateKeySize() uint64 { return crypto.Falcon512PrivateKeySize }

func (falcon512Ops) sign(privateKey []byte, message crypto.Hashable) ([]byte, error) {
	var sk crypto.Falcon512PrivateKey
	if len(privateKey) != len(sk) {
		return nil, fmt.Errorf("%w: got private key size %d, want %d", errSaltedKeyMalformed, len(privateKey), len(sk))
	}
	copy(sk[:], privateKey)

	signer := crypto.Falcon512Signer{PrivateKey: sk}
	return signer.Sign(message)
}

func (ed25519Ops) deriveSigning(seed crypto.Digest) (saltedSigningMaterial, error) {
	signer := crypto.GenerateSignatureSecrets(crypto.Seed(seed))
	publicKey := signer.SignatureVerifier[:]
	privateKey := signer.SK[:]
	salt, _, err := basics.CanonicalAddressSalt(protocol.SigSchemeEd25519, publicKey)
	if err != nil {
		return saltedSigningMaterial{}, err
	}

	return saltedSigningMaterial{
		Public: saltedPublicMaterial{
			Scheme:    protocol.SigSchemeEd25519,
			Salt:      salt,
			PublicKey: publicKey,
		},
		PrivateKey: privateKey,
	}, nil
}

func (ed25519Ops) publicKeySize() uint64 { return uint64(len(crypto.PublicKey{})) }

func (ed25519Ops) privateKeySize() uint64 { return uint64(len(crypto.PrivateKey{})) }

func (ed25519Ops) sign(privateKey []byte, message crypto.Hashable) ([]byte, error) {
	if len(privateKey) != len(crypto.PrivateKey{}) {
		return nil, fmt.Errorf("%w: got private key size %d, want %d", errSaltedKeyMalformed, len(privateKey), len(crypto.PrivateKey{}))
	}

	// Derive the key pair from the seed: signing with a corrupted copy of the
	// public key, which privateKey also holds, can leak the private key.
	var seed crypto.Seed
	copy(seed[:], privateKey)
	sig := crypto.GenerateSignatureSecrets(seed).Sign(message)
	return sig[:], nil
}

// mldsaOps signs with ML-DSA. The private key is the 32-byte FIPS 204 key
// generation seed, from which mldsa.NewPrivateKey expands the full key.
type mldsaOps struct {
	scheme protocol.SigScheme
	params mldsa.Parameters
}

func (o mldsaOps) deriveSigning(seed crypto.Digest) (saltedSigningMaterial, error) {
	sk, err := mldsa.NewPrivateKey(o.params, seed[:])
	if err != nil {
		return saltedSigningMaterial{}, err
	}
	publicKey := sk.PublicKey().Bytes()
	salt, _, err := basics.CanonicalAddressSalt(o.scheme, publicKey)
	if err != nil {
		return saltedSigningMaterial{}, err
	}

	return saltedSigningMaterial{
		Public: saltedPublicMaterial{
			Scheme:    o.scheme,
			Salt:      salt,
			PublicKey: publicKey,
		},
		PrivateKey: sk.Bytes(),
	}, nil
}

func (o mldsaOps) publicKeySize() uint64 { return uint64(o.params.PublicKeySize()) }

func (mldsaOps) privateKeySize() uint64 { return mldsa.PrivateKeySize }

// sign makes a hedged signature, FIPS 204's default: crypto/mldsa mixes fresh
// randomness into each one, so signing the same message twice gives two
// different valid signatures.
func (o mldsaOps) sign(privateKey []byte, message crypto.Hashable) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(o.params, privateKey)
	if err != nil {
		return nil, err
	}
	return sk.Sign(nil, crypto.HashRep(message), nil)
}

// ecdsaOps signs with ECDSA on secp256k1 or secp256r1. The private key is the
// keygen seed, read as the curve's scalar. About one seed in 2^32 is not a
// secp256r1 scalar: deriveSigning then fails, and another mnemonic is needed.
type ecdsaOps struct {
	scheme    protocol.SigScheme
	publicKey func(privateKey []byte) ([]byte, error)
	signer    func(privateKey []byte, message crypto.Hashable) ([]byte, error)
}

func (o ecdsaOps) deriveSigning(seed crypto.Digest) (saltedSigningMaterial, error) {
	publicKey, err := o.publicKey(seed[:])
	if err != nil {
		return saltedSigningMaterial{}, fmt.Errorf("keygen seed is not a %s private key, use another mnemonic: %w", formatSigScheme(o.scheme), err)
	}
	salt, _, err := basics.CanonicalAddressSalt(o.scheme, publicKey)
	if err != nil {
		return saltedSigningMaterial{}, err
	}

	return saltedSigningMaterial{
		Public: saltedPublicMaterial{
			Scheme:    o.scheme,
			Salt:      salt,
			PublicKey: publicKey,
		},
		PrivateKey: seed[:],
	}, nil
}

func (ecdsaOps) publicKeySize() uint64 { return crypto.ECDSAPublicKeySize }

func (ecdsaOps) privateKeySize() uint64 { return crypto.ECDSAPrivateKeySize }

func (o ecdsaOps) sign(privateKey []byte, message crypto.Hashable) ([]byte, error) {
	return o.signer(privateKey, message)
}
