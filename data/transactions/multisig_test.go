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

package transactions

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	basics_testing "github.com/algorand/go-algorand/data/basics/testing"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/test/partitiontest"
)

type multisigTestMessage string

func (msg multisigTestMessage) ToBeHashed() (protocol.HashID, []byte) {
	return protocol.TestHashable, []byte(msg)
}

func MultisigSigPrint(sig MultisigSig) {

	fmt.Println("version", sig.Version)
	fmt.Println("threshold", sig.Threshold)
	fmt.Println("number of keys", len(sig.Subsigs))
	for i := 0; i < len(sig.Subsigs); i++ {
		fmt.Println("the ", i, "th key/sig pair")
		fmt.Println(sig.Subsigs[i].Key)
		fmt.Println(sig.Subsigs[i].Sig)
	}
}

// test cases for address generation
// detect invalid threshold and versions
func TestMultisigAddr(t *testing.T) {
	partitiontest.PartitionTest(t)
	var s crypto.Seed
	var secrets []*crypto.SignatureSecrets
	var pks []crypto.PublicKey
	var err error

	version := uint8(1)
	threshold := uint64(3)

	secrets = make([]*crypto.SignatureSecrets, 4)

	for i := 0; i < 4; i++ {
		crypto.RandBytes(s[:])
		secrets[i] = crypto.GenerateSignatureSecrets(s)
	}

	pks = make([]crypto.PublicKey, 2)
	pks[0] = secrets[0].SignatureVerifier
	pks[1] = secrets[1].SignatureVerifier

	// test if invalid threshold can be detected
	// #keys= 2 < threshold = 3
	_, err = MultisigAddrGen(version, threshold, pks)
	require.ErrorIs(t, err, errInvalidThreshold, "MultisigAddr: unable to detect invalid threshold (keys == %d, threshold == %d)", len(pks), threshold)
	// #keys = 3 == threshold = 3
	pks = append(pks, secrets[2].SignatureVerifier)
	_, err = MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "MultisigAddr: unexpected failure generating message digest with %d keys and a threshold of %d", len(pks), threshold)
	// #keys = 4 > threshold = 3
	pks = append(pks, secrets[3].SignatureVerifier)
	_, err = MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "MultisigAddr: unexpected failure generating message digest with %d keys and a threshold of %d", len(pks), threshold)
}

// repeatedKey returns the key whose 32 bytes are all b.
func repeatedKey(b byte) (pk crypto.PublicKey) {
	for i := range pk {
		pk[i] = b
	}
	return pk
}

// TestMultisigAddrGenVectors compares the version 1 derivations with addresses computed
// outside this repository: the 2-of-3 account of the go-algorand-sdk tests, and a
// 255-of-255 account computed by Python's hashlib (sha512_256) over "MultisigAddr", 0x01,
// the threshold byte and the keys.
func TestMultisigAddrGenVectors(t *testing.T) {
	partitiontest.PartitionTest(t)

	var sdkKeys, allKeys []crypto.PublicKey
	for _, s := range []string{
		"DN7MBMCL5JQ3PFUQS7TMX5AH4EEKOBJVDUF4TCV6WERATKFLQF4MQUPZTA",
		"BFRTECKTOOE7A5LHCF3TTEOH2A7BW46IYT2SX5VP6ANKEXHZYJY77SJTVM",
		"47YPQTIGQEO7T4Y4RWDYWEKV6RTR2UNBQXBABEEGM72ESWDQNCQ52OPASU",
	} {
		addr, err := basics.UnmarshalChecksumAddress(s)
		require.NoError(t, err)
		sdkKeys = append(sdkKeys, crypto.PublicKey(addr))
	}
	for b := 1; b <= maxMultisig; b++ {
		allKeys = append(allKeys, repeatedKey(byte(b)))
	}

	for _, tc := range []struct {
		threshold uint64
		keys      []crypto.PublicKey
		addr      string
	}{
		{2, sdkKeys, "RWJLJCMQAFZ2ATP2INM2GZTKNL6OULCCUBO5TQPXH3V2KR4AG7U5UA5JNM"},
		{maxMultisig, allKeys, "TZHTUKXPRJ4UE4DKM53GKBGTVB3JK7MTGOAQQ4SPRXGAWOIUGDQD7L42QA"},
	} {
		addr, err := MultisigAddrGen(1, tc.threshold, tc.keys)
		require.NoError(t, err)
		require.Equal(t, tc.addr, basics.Address(addr).String())

		subsigs := make([]MultisigSubsig, len(tc.keys))
		for i, key := range tc.keys {
			subsigs[i].Key = key
		}
		addr, err = MultisigAddrGenWithSubsigs(1, tc.threshold, subsigs)
		require.NoError(t, err)
		require.Equal(t, tc.addr, basics.Address(addr).String())

		address, err := MultisigSig{Version: 1, Threshold: tc.threshold, Subsigs: subsigs}.Address()
		require.NoError(t, err)
		require.Equal(t, tc.addr, address.String())
	}
}

// TestMultisigAddressErrors checks that MultisigSig.Address, MultisigAddrGen and
// MultisigAddrGenWithSubsigs reject the same versions and thresholds.
func TestMultisigAddressErrors(t *testing.T) {
	partitiontest.PartitionTest(t)

	keys := []crypto.PublicKey{repeatedKey(1), repeatedKey(2), repeatedKey(3)}
	for _, tc := range []struct {
		version   uint8
		threshold uint64
		keys      []crypto.PublicKey
		err       error
	}{
		{0, 2, keys, errUnknownVersion},
		{3, 2, keys, errUnknownVersion},
		{1, 0, keys, errInvalidThreshold},
		{1, 4, keys, errInvalidThreshold},
		{1, 256, keys, errInvalidThreshold},
		{1, 1, nil, errInvalidThreshold},
	} {
		msig := MultisigPreimageFromPKs(tc.version, tc.threshold, tc.keys)
		_, err := msig.Address()
		require.ErrorIs(t, err, tc.err, "version %d, threshold %d, %d keys", tc.version, tc.threshold, len(tc.keys))
		_, err = MultisigAddrGen(tc.version, tc.threshold, tc.keys)
		require.ErrorIs(t, err, tc.err, "version %d, threshold %d, %d keys", tc.version, tc.threshold, len(tc.keys))
		_, err = MultisigAddrGenWithSubsigs(tc.version, tc.threshold, msig.Subsigs)
		require.ErrorIs(t, err, tc.err, "version %d, threshold %d, %d keys", tc.version, tc.threshold, len(tc.keys))
	}

	// A version 1 multisig has an address until it holds a field beyond version 1.
	for name, change := range map[string]func(*MultisigSig){
		"salt":         func(m *MultisigSig) { m.Salt = 1 },
		"extra weight": func(m *MultisigSig) { m.Subsigs[1].ExtraWeight = 1 },
		"sksig":        func(m *MultisigSig) { m.Subsigs[1].SKsig.Salt = 1 },
	} {
		msig := MultisigPreimageFromPKs(1, 2, keys)
		_, err := msig.Address()
		require.NoError(t, err, name)
		change(&msig)
		_, err = msig.Address()
		require.ErrorIs(t, err, errUnsupportedField, name)
	}
}

// MultisigVerify knows version 1 only: a valid multisig no longer verifies once its version
// is another one, for the same address, threshold, keys and signatures.
func TestMultisigVerifyUnknownVersion(t *testing.T) {
	partitiontest.PartitionTest(t)

	msg := multisigTestMessage("test: txid 1000")
	addr, msig := oneOfN(t, 3, msg)
	require.NoError(t, MultisigVerify(msg, addr, msig))

	for _, version := range []uint8{0, 2, 3, math.MaxUint8} {
		msig.Version = version
		require.ErrorIs(t, MultisigVerify(msg, addr, msig), errUnknownVersion, "version %d", version)
	}
}

// TestMultisigV2AddressVectors compares version 2 addresses with ones computed by Python's
// hashlib (sha512_256) over "MultisigAddr", 0x02, the salt, the threshold and each subsig's
// extra weight and key, with integers in 8 bytes, big-endian.
func TestMultisigV2AddressVectors(t *testing.T) {
	partitiontest.PartitionTest(t)

	for _, tc := range []struct {
		name string
		msig MultisigSig
		addr string
	}{
		{"one subsig", MultisigSig{Version: 2, Threshold: 1, Subsigs: []MultisigSubsig{
			{Key: repeatedKey(1)},
		}}, "TCJU27YCW7I7KDLYZCVGOEDTHTJBJ353LE3ZEZ73Q4TPD7WF7CHMQMKMQA"},
		{"four subsigs", MultisigSig{Version: 2, Salt: 7, Threshold: 3, Subsigs: []MultisigSubsig{
			{Key: repeatedKey(1)},
			{Key: repeatedKey(2)},
			{Key: repeatedKey(3), ExtraWeight: 1},
			{Key: repeatedKey(4)},
		}}, "J7RHRF3QTYMNBMWPS2UBRWXJNLQ7RKSWZTJ2MYLOO7TQIP552TPPJTJIBM"},
		// the widest values, and integers whose bytes show their order
		{"boundaries", MultisigSig{Version: 2, Salt: 255, Threshold: 0x0102030405060708, Subsigs: []MultisigSubsig{
			{Key: repeatedKey(0xff), ExtraWeight: math.MaxUint64},
			{Key: repeatedKey(0x80), ExtraWeight: 0x1112131415161718},
		}}, "GOQPKHDIUV7S5236UKZEIIMRMVRR2PMQ3N53HKJ667ORRP4OVHGL4HI33Q"},
	} {
		addr, err := tc.msig.Address()
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.addr, addr.String(), tc.name)
	}
}

// The address of a version 2 multisig depends on its salt, its threshold and the extra
// weight, key and position of every subsig, and on nothing else in the subsigs.
func TestMultisigV2AddressInputs(t *testing.T) {
	partitiontest.PartitionTest(t)

	msig := MultisigSig{Version: 2, Salt: 7, Threshold: 3, Subsigs: []MultisigSubsig{
		{Key: repeatedKey(1)},
		{Key: repeatedKey(2), ExtraWeight: 1},
		{Key: repeatedKey(3)},
	}}
	// address returns the address of msig after change.
	address := func(change func(*MultisigSig)) basics.Address {
		changed := msig
		changed.Subsigs = slices.Clone(msig.Subsigs)
		change(&changed)
		addr, err := changed.Address()
		require.NoError(t, err)
		return addr
	}
	addr := address(func(*MultisigSig) {})

	// each change gives an address of its own
	seen := map[basics.Address]string{addr: "unchanged"}
	differs := func(name string, change func(*MultisigSig)) {
		changed := address(change)
		require.NotContains(t, seen, changed, name)
		seen[changed] = name
	}
	differs("salt", func(m *MultisigSig) { m.Salt++ })
	differs("threshold", func(m *MultisigSig) { m.Threshold++ })
	differs("without the last subsig", func(m *MultisigSig) { m.Subsigs = m.Subsigs[:2] })
	differs("subsigs in another order", func(m *MultisigSig) { slices.Reverse(m.Subsigs) })
	for name, change := range map[string]func(*MultisigSubsig){
		"extra weight": func(s *MultisigSubsig) { s.ExtraWeight++ },
		"key":          func(s *MultisigSubsig) { s.Key[31]++ },
	} {
		for i := range msig.Subsigs {
			differs(fmt.Sprintf("%s of subsig %d", name, i), func(m *MultisigSig) { change(&m.Subsigs[i]) })
		}
	}

	// signatures are not part of the address
	require.Equal(t, addr, address(func(m *MultisigSig) {
		m.Subsigs[0].Sig[0] = 1
		m.Subsigs[1].SKsig = SaltedKeySig{Scheme: protocol.SigSchemeFalcon512, Salt: 1, PublicKey: []byte{2}, Signature: []byte{3}}
	}))
}

// Every version 2 multisig has an address, also one that could never authorize a
// transaction: the derivation only hashes the fields and holds no rule.
func TestMultisigV2AddressHasNoRules(t *testing.T) {
	partitiontest.PartitionTest(t)

	// subsigs returns n subsigs with keys that are nonzero and distinct.
	subsigs := func(n int) []MultisigSubsig {
		out := make([]MultisigSubsig, n)
		for i := range out {
			out[i].Key = crypto.PublicKey{byte(i), byte(i >> 8), 1}
		}
		return out
	}
	zeroKey := subsigs(3)
	zeroKey[1].Key = crypto.PublicKey{}
	sameKey := subsigs(3)
	sameKey[2].Key = sameKey[0].Key

	seen := make(map[basics.Address]string)
	for _, tc := range []struct {
		name      string
		threshold uint64
		subsigs   []MultisigSubsig
	}{
		{"threshold the subsigs reach", 2, subsigs(3)},
		{"zero threshold", 0, subsigs(3)},
		{"threshold above the total weight", 4, subsigs(3)},
		{"no subsigs", 1, nil},
		{"as many subsigs as a multisig holds", 1, subsigs(maxMultisig)},
		{"one subsig more than a multisig holds", 1, subsigs(maxMultisig + 1)},
		{"zero key", 2, zeroKey},
		{"same key twice", 2, sameKey},
	} {
		addr, err := MultisigSig{Version: 2, Threshold: tc.threshold, Subsigs: tc.subsigs}.Address()
		require.NoError(t, err, tc.name)
		// Each one has an address of its own.
		require.NotContains(t, seen, addr, "%s and %s", tc.name, seen[addr])
		seen[addr] = tc.name
	}
}

// MultisigV1BatchPrep verifies version 1 only. A version 2 multisig with a valid signature in
// Sig does not verify, even for its version 2 address: nodes that predate version 2 reject it
// as an unknown version.
func TestMultisigV2NotVerifiedAsVersion1(t *testing.T) {
	partitiontest.PartitionTest(t)

	msg := multisigTestMessage("test: txid 1000")
	v1addr, msig := oneOfN(t, 3, msg)
	require.NoError(t, MultisigVerify(msg, v1addr, msig))

	msig.Version = 2
	addr, err := msig.Address()
	require.NoError(t, err)
	require.NotEqual(t, v1addr, crypto.Digest(addr))
	require.ErrorIs(t, MultisigVerify(msg, crypto.Digest(addr), msig), errUnknownVersion)

	// MultisigAddrGen and MultisigAddrGenWithSubsigs give no version 2 address.
	_, _, pks := msig.Preimage()
	_, err = MultisigAddrGen(2, msig.Threshold, pks)
	require.ErrorIs(t, err, errUnknownVersion)
	_, err = MultisigAddrGenWithSubsigs(2, msig.Threshold, msig.Subsigs)
	require.ErrorIs(t, err, errUnknownVersion)
}

// multisigV2Subsig returns the subsig that lists acct in a version 2 multisig, without an
// SKsig. Its Key is the salted address of acct.
func multisigV2Subsig(acct basics_testing.SaltedKeySigTestAccount, extraWeight uint64) MultisigSubsig {
	return MultisigSubsig{Key: crypto.PublicKey(acct.Address), ExtraWeight: extraWeight}
}

// multisigV2SKsig returns the SKsig of acct over msg.
func multisigV2SKsig(t testing.TB, acct basics_testing.SaltedKeySigTestAccount, msg crypto.Hashable) SaltedKeySig {
	t.Helper()
	signature, err := acct.Signer.Sign(msg)
	require.NoError(t, err)
	return SaltedKeySig{Scheme: acct.Scheme, Salt: acct.Salt, PublicKey: acct.PublicKey, Signature: signature}
}

// multisigV2Verify runs multisigV2BatchPrep and then verifies the batch. The address is the
// one msig derives, so that a test which changes msig fails for that change alone.
func multisigV2Verify(proto config.ConsensusParams, msg crypto.Hashable, msig MultisigSig) error {
	batch := crypto.MakeBatchVerifier()
	addr := multisigV2Address(msig.Salt, msig.Threshold, msig.Subsigs)
	if err := multisigV2BatchPrep(proto, msg, addr, msig, batch); err != nil {
		return err
	}
	return batch.Verify()
}

// The SKsig of every scheme authorizes a version 2 multisig: alone in a 1-of-1, and together
// in one multisig that needs them all.
func TestMultisigV2BatchPrep(t *testing.T) {
	partitiontest.PartitionTest(t)

	proto := config.Consensus[protocol.ConsensusFuture]
	msg := multisigTestMessage("test: txid 1000")
	otherMsg := multisigTestMessage("test: txid 1001")

	all := MultisigSig{Version: 2, Salt: 3, Threshold: uint64(len(basics_testing.SigSchemeTests))}
	batched := 0
	for i, scheme := range basics_testing.SigSchemeTests {
		acct := basics_testing.MakeSaltedKeySigTestAccount(t, byte(i), scheme.Scheme)
		subsig := multisigV2Subsig(acct, 0)
		subsig.SKsig = multisigV2SKsig(t, acct, msg)
		all.Subsigs = append(all.Subsigs, subsig)
		if subsig.SKsig.Batched() {
			batched++
		}

		t.Run(scheme.Name, func(t *testing.T) {
			msig := MultisigSig{Version: 2, Threshold: 1, Subsigs: []MultisigSubsig{subsig}}
			require.NoError(t, multisigV2Verify(proto, msg, msig))

			// The signature is over msg. That of a batched scheme fails with the batch.
			invalid := crypto.ErrSigInvalid
			if subsig.SKsig.Batched() {
				invalid = crypto.ErrBatchHasFailedSigs
			}
			require.ErrorIs(t, multisigV2Verify(proto, otherMsg, msig), invalid)
		})
	}
	require.NoError(t, multisigV2Verify(proto, msg, all))

	// The multisig that a node decodes from the canonical encoding verifies as well.
	var decoded MultisigSig
	require.NoError(t, protocol.Decode(protocol.Encode(&all), &decoded))
	require.True(t, all.Equal(decoded))
	require.NoError(t, multisigV2Verify(proto, msg, decoded))

	// The signatures of batched schemes wait in the batch; the others are verified in place.
	addr, err := all.Address()
	require.NoError(t, err)
	batch := crypto.MakeBatchVerifier()
	require.NoError(t, multisigV2BatchPrep(proto, msg, addr, all, batch))
	require.NotZero(t, batched)
	require.Equal(t, batched, batch.GetNumberOfEnqueuedSignatures())
	require.NoError(t, batch.Verify())

	// MultisigV1BatchPrep stays version 1 only.
	require.ErrorIs(t, MultisigVerify(msg, crypto.Digest(addr), all), errUnknownVersion)
}

// MultisigBatchPrep verifies a multisig by the rules of its version: version 1 under every
// protocol, version 2 under those that enable it, and no other version.
func TestMultisigBatchPrepVersions(t *testing.T) {
	partitiontest.PartitionTest(t)

	msg := multisigTestMessage("test: txid 1000")
	verify := func(proto config.ConsensusParams, addr basics.Address, msig MultisigSig) error {
		batch := crypto.MakeBatchVerifier()
		if err := MultisigBatchPrep(proto, msg, addr, msig, batch); err != nil {
			return err
		}
		return batch.Verify()
	}

	v1addr, v1 := oneOfN(t, 3, msg)
	acct := basics_testing.MakeSaltedKeySigTestAccount(t, 1, protocol.SigSchemeEd25519)
	subsig := multisigV2Subsig(acct, 0)
	subsig.SKsig = multisigV2SKsig(t, acct, msg)
	v2 := MultisigSig{Version: 2, Threshold: 1, Subsigs: []MultisigSubsig{subsig}}
	v2addr, err := v2.Address()
	require.NoError(t, err)

	future := config.Consensus[protocol.ConsensusFuture]
	require.True(t, future.MultisigV2Enabled())
	for version, proto := range config.Consensus {
		require.NoError(t, verify(proto, basics.Address(v1addr), v1), version)
		if proto.MultisigV2Enabled() {
			require.NoError(t, verify(proto, v2addr, v2), version)
		} else {
			require.ErrorIs(t, verify(proto, v2addr, v2), errUnknownVersion, version)
		}
	}

	for _, version := range []uint8{0, 3, math.MaxUint8} {
		v1.Version, v2.Version = version, version
		require.ErrorIs(t, verify(future, basics.Address(v1addr), v1), errUnknownVersion, "version %d", version)
		require.ErrorIs(t, verify(future, v2addr, v2), errUnknownVersion, "version %d", version)
	}
}

// The subsigs that hold an SKsig must weigh at least the threshold. A subsig weighs its
// ExtraWeight plus 1.
func TestMultisigV2Weights(t *testing.T) {
	partitiontest.PartitionTest(t)

	proto := config.Consensus[protocol.ConsensusFuture]
	msg := multisigTestMessage("test: txid 1000")

	schemes := []protocol.SigScheme{
		protocol.SigSchemeEd25519, protocol.SigSchemeFalcon512, protocol.SigSchemeFalcon1024, protocol.SigSchemeMLDSA44,
	}
	accts := make([]basics_testing.SaltedKeySigTestAccount, len(schemes))
	sksigs := make([]SaltedKeySig, len(schemes))
	for i, scheme := range schemes {
		accts[i] = basics_testing.MakeSaltedKeySigTestAccount(t, byte(i), scheme)
		sksigs[i] = multisigV2SKsig(t, accts[i], msg)
	}
	// multisig returns a multisig with one subsig per extra weight, of which those listed
	// in signers hold an SKsig.
	multisig := func(threshold uint64, extraWeights []uint64, signers ...int) MultisigSig {
		msig := MultisigSig{Version: 2, Threshold: threshold}
		for i, extraWeight := range extraWeights {
			msig.Subsigs = append(msig.Subsigs, multisigV2Subsig(accts[i], extraWeight))
		}
		for _, i := range signers {
			msig.Subsigs[i].SKsig = sksigs[i]
		}
		return msig
	}

	// a threshold of 3 over the weights 1, 1, 2 and 1
	extraWeights := []uint64{0, 0, 1, 0}
	for _, signers := range [][]int{{0, 2}, {1, 2}, {2, 3}, {0, 1, 3}, {0, 1, 2, 3}} {
		require.NoError(t, multisigV2Verify(proto, msg, multisig(3, extraWeights, signers...)), "signers %v", signers)
	}
	for _, signers := range [][]int{{}, {2}, {0, 1}, {1, 3}} {
		err := multisigV2Verify(proto, msg, multisig(3, extraWeights, signers...))
		require.ErrorIs(t, err, errMultisigWeight, "signers %v", signers)
	}

	// The weights are summed without wrapping around math.MaxUint64.
	const maxUint64 = math.MaxUint64
	for _, tc := range []struct {
		name         string
		threshold    uint64
		extraWeights []uint64
		signers      []int
		valid        bool
	}{
		{"a weight of 2^64 reaches the largest threshold", maxUint64, []uint64{maxUint64}, []int{0}, true},
		{"a weight of 2^64-1 reaches it", maxUint64, []uint64{maxUint64 - 1}, []int{0}, true},
		{"a weight of 2^64-2 does not", maxUint64, []uint64{maxUint64 - 2}, []int{0}, false},
		{"weights of 2^64-2 and 1 reach it", maxUint64, []uint64{maxUint64 - 2, 0}, []int{0, 1}, true},
		{"two weights of 2^64 reach it", maxUint64, []uint64{maxUint64, maxUint64}, []int{0, 1}, true},
		{"two weights of 2^64-1 reach it", maxUint64, []uint64{maxUint64 - 1, maxUint64 - 1}, []int{0, 1}, true},
		{"a subsig without an SKsig adds no weight", 2, []uint64{maxUint64, 0}, []int{1}, false},
	} {
		err := multisigV2Verify(proto, msg, multisig(tc.threshold, tc.extraWeights, tc.signers...))
		if tc.valid {
			require.NoError(t, err, tc.name)
		} else {
			require.ErrorIs(t, err, errMultisigWeight, tc.name)
		}
	}
}

// Each rule of version 2 rejects a multisig that is valid but for that rule.
func TestMultisigV2Rejects(t *testing.T) {
	partitiontest.PartitionTest(t)

	future := config.Consensus[protocol.ConsensusFuture]
	msg := multisigTestMessage("test: txid 1000")
	otherMsg := multisigTestMessage("test: txid 1001")
	ed := basics_testing.MakeSaltedKeySigTestAccount(t, 1, protocol.SigSchemeEd25519)
	falcon := basics_testing.MakeSaltedKeySigTestAccount(t, 2, protocol.SigSchemeFalcon512)
	unsigned := basics_testing.MakeSaltedKeySigTestAccount(t, 3, protocol.SigSchemeEd25519)
	stranger := basics_testing.MakeSaltedKeySigTestAccount(t, 4, protocol.SigSchemeEd25519)

	// valid is a 2-of-3 whose first two subsigs sign.
	valid := MultisigSig{Version: 2, Threshold: 2, Subsigs: []MultisigSubsig{
		multisigV2Subsig(ed, 0), multisigV2Subsig(falcon, 0), multisigV2Subsig(unsigned, 0),
	}}
	valid.Subsigs[0].SKsig = multisigV2SKsig(t, ed, msg)
	valid.Subsigs[1].SKsig = multisigV2SKsig(t, falcon, msg)
	require.NoError(t, multisigV2Verify(future, msg, valid))

	// A subsig that holds a logic signature, with the program as its public key.
	program := []byte{0x0e, 0x81, 0x01} // #pragma version 14; pushint 1
	lsig := SaltedKeySig{Scheme: protocol.SigSchemeLogicSig, PublicKey: program}
	lsigSubsig := MultisigSubsig{Key: crypto.PublicKey(lsig.Address()), SKsig: lsig}
	require.NoError(t, lsig.ValidateEnvelope(future, lsig.Address()))

	for _, tc := range []struct {
		name   string
		change func(*MultisigSig)
		err    error
	}{
		{"version 0", func(m *MultisigSig) { m.Version = 0 }, errUnknownVersion},
		{"version 1", func(m *MultisigSig) { m.Version = 1 }, errUnknownVersion},
		{"version 3", func(m *MultisigSig) { m.Version = 3 }, errUnknownVersion},
		{"zero threshold", func(m *MultisigSig) { m.Threshold = 0 }, errInvalidThreshold},
		{"one subsig more than a multisig holds", func(m *MultisigSig) {
			m.Subsigs = append(m.Subsigs, make([]MultisigSubsig, maxMultisig+1-len(m.Subsigs))...)
		}, errInvalidNumberOfSignature},
		{"Sig in a subsig that signs", func(m *MultisigSig) { m.Subsigs[0].Sig[0] = 1 }, errUnsupportedField},
		{"Sig in a subsig that does not sign", func(m *MultisigSig) { m.Subsigs[2].Sig[0] = 1 }, errUnsupportedField},
		{"logic signature", func(m *MultisigSig) { m.Subsigs[2] = lsigSubsig }, errSubsigLogicSig},
		{"threshold above the weight that signs", func(m *MultisigSig) { m.Threshold = 3 }, errMultisigWeight},
		{"one SKsig missing", func(m *MultisigSig) { m.Subsigs[1].SKsig = SaltedKeySig{} }, errMultisigWeight},
		{"SKsig of a key that is not the subsig's", func(m *MultisigSig) {
			m.Subsigs[0].SKsig = multisigV2SKsig(t, stranger, msg)
		}, errSaltedKeySigAuthorizerMismatch},
		{"SKsig with another salt", func(m *MultisigSig) { m.Subsigs[0].SKsig.Salt++ }, errSaltedKeySigAuthorizerMismatch},
		{"SKsig with another scheme", func(m *MultisigSig) {
			m.Subsigs[0].SKsig.Scheme = protocol.SigSchemeFalcon512
		}, errSaltedKeySigAuthorizerMismatch},
		{"unknown scheme", func(m *MultisigSig) {
			m.Subsigs[0].SKsig.Scheme = protocol.SigScheme{'x', '1'}
		}, ErrSigSchemeNotSupported},
		{"SKsig without a signature", func(m *MultisigSig) { m.Subsigs[0].SKsig.Signature = nil }, errSaltedKeySigEmpty},
		{"public key too large for its scheme", func(m *MultisigSig) {
			m.Subsigs[0].SKsig.PublicKey = make([]byte, len(ed.PublicKey)+1)
		}, errSaltedKeySigTooLarge},
		{"signature over another message, verified in place", func(m *MultisigSig) {
			m.Subsigs[1].SKsig = multisigV2SKsig(t, falcon, otherMsg)
		}, crypto.ErrSigInvalid},
		{"signature over another message, batched", func(m *MultisigSig) {
			m.Subsigs[0].SKsig = multisigV2SKsig(t, ed, otherMsg)
		}, crypto.ErrBatchHasFailedSigs},
	} {
		msig := valid
		msig.Subsigs = slices.Clone(valid.Subsigs)
		tc.change(&msig)
		require.ErrorIs(t, multisigV2Verify(future, msg, msig), tc.err, tc.name)
	}

	// As many subsigs as a multisig holds are valid.
	full := valid
	full.Subsigs = append(slices.Clone(valid.Subsigs), make([]MultisigSubsig, maxMultisig-len(valid.Subsigs))...)
	require.NoError(t, multisigV2Verify(future, msg, full))

	// The address is the one the multisig derives, not that of the same multisig with another salt.
	addr, err := valid.Address()
	require.NoError(t, err)
	require.NoError(t, multisigV2BatchPrep(future, msg, addr, valid, crypto.MakeBatchVerifier()))
	salted := valid
	salted.Salt++
	saltedAddr, err := salted.Address()
	require.NoError(t, err)
	require.ErrorIs(t, multisigV2BatchPrep(future, msg, saltedAddr, valid, crypto.MakeBatchVerifier()), errInvalidAddress)

	// The canonical encoding is at most MaxMultisigV2Size.
	size := uint64(len(protocol.Encode(&valid)))
	require.EqualValues(t, size, valid.encodedLength())
	proto := future
	proto.MaxMultisigV2Size = size
	require.NoError(t, multisigV2Verify(proto, msg, valid))
	proto.MaxMultisigV2Size = size - 1
	require.ErrorIs(t, multisigV2Verify(proto, msg, valid), errMultisigTooLarge)

	// The public keys and signatures of the SKsigs alone exceed a cap one byte below their
	// total length. With the cap at that length, the rest of the encoding exceeds it.
	sksigBytes := 0
	for i := range valid.Subsigs {
		sksigBytes += len(valid.Subsigs[i].SKsig.PublicKey) + len(valid.Subsigs[i].SKsig.Signature)
	}
	for _, maxSize := range []int{sksigBytes - 1, sksigBytes} {
		proto.MaxMultisigV2Size = uint64(maxSize)
		require.ErrorIs(t, multisigV2Verify(proto, msg, valid), errMultisigTooLarge, maxSize)
	}

	// The scheme of an SKsig is enabled.
	proto = future
	proto.EnableSigSchemeFalcon512 = false
	require.ErrorIs(t, multisigV2Verify(proto, msg, valid), ErrSigSchemeNotEnabled)

	// A protocol without a MaxMultisigV2Size has no version 2.
	for version, proto := range config.Consensus {
		if !proto.MultisigV2Enabled() {
			require.ErrorIs(t, multisigV2Verify(proto, msg, valid), errUnknownVersion, version)
		}
	}
}

// MultisigSigMaxSize bounds what Subsigs encode to by what version 1 allows, and the decoder
// does not enforce that bound. MaxMultisigV2Size is what keeps a valid version 2 multisig
// within it, so that SignedTxnMaxSize bounds every valid transaction.
func TestMultisigV2SizeCapWithinMaxSize(t *testing.T) {
	partitiontest.PartitionTest(t)

	for version, proto := range config.Consensus {
		require.LessOrEqual(t, proto.MaxMultisigV2Size, uint64(MultisigSigMaxSize()), version)
	}
}

// A subsig without an SKsig is not checked: whatever it holds, the multisig is valid when
// the subsigs that sign reach the threshold.
func TestMultisigV2SubsigsWithoutSKsig(t *testing.T) {
	partitiontest.PartitionTest(t)

	proto := config.Consensus[protocol.ConsensusFuture]
	msg := multisigTestMessage("test: txid 1000")
	ed := basics_testing.MakeSaltedKeySigTestAccount(t, 1, protocol.SigSchemeEd25519)
	falcon := basics_testing.MakeSaltedKeySigTestAccount(t, 2, protocol.SigSchemeFalcon512)
	// signed returns the subsig of acct with its SKsig over msg.
	signed := func(acct basics_testing.SaltedKeySigTestAccount, extraWeight uint64) MultisigSubsig {
		subsig := multisigV2Subsig(acct, extraWeight)
		subsig.SKsig = multisigV2SKsig(t, acct, msg)
		return subsig
	}

	signers := []MultisigSubsig{signed(ed, 0), signed(falcon, 0)}
	for name, subsig := range map[string]MultisigSubsig{
		"empty":                      {},
		"key alone":                  {Key: repeatedKey(1)},
		"extra weight alone":         {ExtraWeight: 1},
		"largest extra weight":       {Key: repeatedKey(1), ExtraWeight: math.MaxUint64},
		"key of a subsig that signs": multisigV2Subsig(ed, 0),
	} {
		// in every position, the first included
		for i := range len(signers) + 1 {
			msig := MultisigSig{Version: 2, Threshold: 2, Subsigs: slices.Insert(slices.Clone(signers), i, subsig)}
			require.NoError(t, multisigV2Verify(proto, msg, msig), "%s in position %d", name, i)
		}
	}

	// A key listed twice signs for both subsigs and has the weight of both.
	twice := MultisigSig{Version: 2, Threshold: 3, Subsigs: []MultisigSubsig{signed(ed, 0), signed(ed, 1)}}
	require.NoError(t, multisigV2Verify(proto, msg, twice))
	twice.Subsigs[0].SKsig = SaltedKeySig{}
	require.ErrorIs(t, multisigV2Verify(proto, msg, twice), errMultisigWeight)

	// No rule refuses a threshold above the weight of all subsigs. Such a multisig lacks
	// weight even when every subsig signs.
	unreachable := MultisigSig{Version: 2, Threshold: 3, Subsigs: signers}
	require.ErrorIs(t, multisigV2Verify(proto, msg, unreachable), errMultisigWeight)
}

// Signatures counts the subsigs that hold a Sig or an SKsig, whatever the version. Version 1
// does not verify an SKsig: a multisig that reaches its threshold with one is rejected for
// the field.
func TestMultisigSignatures(t *testing.T) {
	partitiontest.PartitionTest(t)

	msg := multisigTestMessage("test: txid 1000")
	ed := basics_testing.MakeSaltedKeySigTestAccount(t, 1, protocol.SigSchemeEd25519)

	// One key of a 2-of-3 version 1 multisig signs.
	var s crypto.Seed
	crypto.RandBytes(s[:])
	secrets := crypto.GenerateSignatureSecrets(s)
	pks := []crypto.PublicKey{secrets.SignatureVerifier, {1}, {2}}
	addr, err := MultisigAddrGen(1, 2, pks)
	require.NoError(t, err)
	msig, err := MultisigSign(msg, addr, 1, 2, pks, *secrets)
	require.NoError(t, err)
	require.Equal(t, 1, msig.Signatures())
	require.ErrorIs(t, MultisigVerify(msg, addr, msig), errInvalidNumberOfSignature)

	// With an SKsig in another subsig it holds as many signatures as its threshold.
	msig.Subsigs[1].SKsig = multisigV2SKsig(t, ed, msg)
	require.Equal(t, 2, msig.Signatures())
	require.ErrorIs(t, MultisigVerify(msg, addr, msig), errUnsupportedField)
	msig.Version = 2
	require.Equal(t, 2, msig.Signatures())

	// A subsig that holds both counts once.
	msig.Subsigs[1].Sig = msig.Subsigs[0].Sig
	require.Equal(t, 2, msig.Signatures())
}

// The checks run from the cheapest to the costliest. Of two faults, multisigV2BatchPrep
// returns the error of the one that takes less work to find, with no signature enqueued.
func TestMultisigV2ChecksCheapestFirst(t *testing.T) {
	partitiontest.PartitionTest(t)

	future := config.Consensus[protocol.ConsensusFuture]
	smallCap := future
	smallCap.MaxMultisigV2Size = 1
	msg := multisigTestMessage("test: txid 1000")
	otherMsg := multisigTestMessage("test: txid 1001")
	falcon := basics_testing.MakeSaltedKeySigTestAccount(t, 1, protocol.SigSchemeFalcon512)
	ed := basics_testing.MakeSaltedKeySigTestAccount(t, 2, protocol.SigSchemeEd25519)
	last := basics_testing.MakeSaltedKeySigTestAccount(t, 3, protocol.SigSchemeFalcon512)
	stranger := basics_testing.MakeSaltedKeySigTestAccount(t, 4, protocol.SigSchemeFalcon512)

	// valid is a 3-of-3: a signature verified in place, a batched one, and one in place.
	valid := MultisigSig{Version: 2, Threshold: 3, Subsigs: []MultisigSubsig{
		multisigV2Subsig(falcon, 0), multisigV2Subsig(ed, 0), multisigV2Subsig(last, 0),
	}}
	for i, acct := range []basics_testing.SaltedKeySigTestAccount{falcon, ed, last} {
		valid.Subsigs[i].SKsig = multisigV2SKsig(t, acct, msg)
	}
	require.NoError(t, multisigV2Verify(future, msg, valid))
	require.ErrorIs(t, multisigV2Verify(smallCap, msg, valid), errMultisigTooLarge)

	for _, tc := range []struct {
		name      string
		proto     config.ConsensusParams
		wrongAddr bool
		change    func(*MultisigSig)
		err       error
	}{
		{"zero threshold before the address", future, true, func(m *MultisigSig) { m.Threshold = 0 }, errInvalidThreshold},
		{"weight before the size", smallCap, false, func(m *MultisigSig) { m.Subsigs[1].SKsig = SaltedKeySig{} }, errMultisigWeight},
		{"size before the address", smallCap, true, func(*MultisigSig) {}, errMultisigTooLarge},
		{"address before the SKsigs", future, true, func(m *MultisigSig) {
			m.Subsigs[2].SKsig = multisigV2SKsig(t, stranger, msg)
		}, errInvalidAddress},
		{"every SKsig before the first signature", future, false, func(m *MultisigSig) {
			m.Subsigs[0].SKsig = multisigV2SKsig(t, falcon, otherMsg)
			m.Subsigs[2].SKsig = multisigV2SKsig(t, stranger, msg)
		}, errSaltedKeySigAuthorizerMismatch},
	} {
		msig := valid
		msig.Subsigs = slices.Clone(valid.Subsigs)
		tc.change(&msig)
		addr := multisigV2Address(msig.Salt, msig.Threshold, msig.Subsigs)
		if tc.wrongAddr {
			addr[0] ^= 1
		}
		batch := crypto.MakeBatchVerifier()
		require.ErrorIs(t, multisigV2BatchPrep(tc.proto, msg, addr, msig, batch), tc.err, tc.name)
		require.Zero(t, batch.GetNumberOfEnqueuedSignatures(), tc.name)
	}
}

// BenchmarkMultisigBatchPrep measures the multisigs that cost the most to verify: for each
// scheme, the version 2 multisig with as many signers as fit MaxMultisigV2Size, and for
// comparison the version 1 multisig with the most signatures. Each version 2 multisig is
// also rejected at the steps that multisigV2BatchPrep takes before the signatures: the
// weights, the encoding, the address hash and the validation of the SKsigs. The oversized
// multisig is the largest that decodes, which the lengths of its SKsigs reject.
func BenchmarkMultisigBatchPrep(b *testing.B) {
	proto := config.Consensus[protocol.ConsensusFuture]
	msg := multisigTestMessage("test: txid 1000")

	// run measures multisigV2BatchPrep, and the batch of a multisig that it does not reject.
	// A multisig rejected at one of those steps has enqueued nothing, so its batch is used
	// again.
	run := func(name string, proto config.ConsensusParams, addr basics.Address, msig MultisigSig, want error) {
		b.Run(name, func(b *testing.B) {
			batch := crypto.MakeBatchVerifier()
			for b.Loop() {
				err := multisigV2BatchPrep(proto, msg, addr, msig, batch)
				if err == nil {
					err = batch.Verify()
					batch = crypto.MakeBatchVerifier()
				}
				if !errors.Is(err, want) {
					b.Fatalf("got %v, want %v", err, want)
				}
			}
			b.ReportMetric(float64(msig.encodedLength()), "bytes")
		})
	}

	for _, scheme := range basics_testing.SigSchemeTests {
		// Signers are added for as long as the multisig fits.
		msig := MultisigSig{Version: 2}
		for i := range maxMultisig {
			acct := basics_testing.MakeSaltedKeySigTestAccount(b, byte(i), scheme.Scheme)
			subsig := multisigV2Subsig(acct, 0)
			subsig.SKsig = multisigV2SKsig(b, acct, msg)
			larger := MultisigSig{Version: 2, Threshold: msig.Threshold + 1, Subsigs: append(msig.Subsigs, subsig)}
			if uint64(larger.encodedLength()) > proto.MaxMultisigV2Size {
				break
			}
			msig = larger
		}
		addr := multisigV2Address(msig.Salt, msig.Threshold, msig.Subsigs)
		name := fmt.Sprintf("v2/%s/%d-of-%d/", scheme.Name, msig.Threshold, len(msig.Subsigs))
		run(name+"valid", proto, addr, msig, nil)

		// The threshold is one above the weight that signs.
		short := msig
		short.Threshold++
		run(name+"weight", proto, addr, short, errMultisigWeight)

		// The cap is one byte under the multisig.
		lowCap := proto
		lowCap.MaxMultisigV2Size = uint64(msig.encodedLength()) - 1
		run(name+"size", lowCap, addr, msig, errMultisigTooLarge)

		run(name+"address", proto, basics.Address{}, msig, errInvalidAddress)

		// The Key of the last subsig is not the one its SKsig derives. The SKsigs before it are
		// validated first, and no signature is verified.
		unbound := msig
		unbound.Subsigs = slices.Clone(msig.Subsigs)
		unbound.Subsigs[len(unbound.Subsigs)-1].Key[0] ^= 1
		unboundAddr := multisigV2Address(unbound.Salt, unbound.Threshold, unbound.Subsigs)
		run(name+"last-sksig", proto, unboundAddr, unbound, errSaltedKeySigAuthorizerMismatch)
	}

	// Every subsig holds an SKsig whose public key and signature have the largest length of
	// any scheme.
	oversized := MultisigSig{Version: 2, Threshold: 1, Subsigs: make([]MultisigSubsig, maxMultisig)}
	for i := range oversized.Subsigs {
		oversized.Subsigs[i].SKsig = SaltedKeySig{
			Scheme:    protocol.SigSchemeEd25519,
			PublicKey: make([]byte, maxSigSchemePublicKeySize()),
			Signature: make([]byte, maxSigSchemeSignatureSize()),
		}
	}
	run("v2/oversized", proto, basics.Address{}, oversized, errMultisigTooLarge)

	v1 := MultisigSig{Version: 1, Threshold: maxMultisig}
	for i := range maxMultisig {
		secrets := crypto.GenerateSignatureSecrets(crypto.Seed{byte(i)})
		v1.Subsigs = append(v1.Subsigs, MultisigSubsig{Key: secrets.SignatureVerifier, Sig: secrets.Sign(msg)})
	}
	addr, err := v1.Address()
	require.NoError(b, err)
	b.Run(fmt.Sprintf("v1/ed25519/%d-of-%d/valid", v1.Threshold, len(v1.Subsigs)), func(b *testing.B) {
		for b.Loop() {
			if err := MultisigVerify(msg, crypto.Digest(addr), v1); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(v1.encodedLength()), "bytes")
	})
}

// A threshold must fit the one byte it has in the address preimage, so that 258
// cannot stand for 2, its low byte.
func TestMultisigThresholdAboveOneByte(t *testing.T) {
	partitiontest.PartitionTest(t)

	// With 258 keys, only its size rules out a threshold of 258.
	pks := make([]crypto.PublicKey, 258)
	for i := range pks {
		crypto.RandBytes(pks[i][:])
	}
	subsigs := MultisigPreimageFromPKs(1, 2, pks).Subsigs
	for _, threshold := range []uint64{256, 258, 1 << 63, math.MaxUint64} {
		_, err := MultisigAddrGen(1, threshold, pks)
		require.ErrorIs(t, err, errInvalidThreshold, "threshold %d", threshold)
		_, err = MultisigAddrGenWithSubsigs(1, threshold, subsigs)
		require.ErrorIs(t, err, errInvalidThreshold, "threshold %d", threshold)
	}

	// A signed 2-of-3 stops verifying once its threshold is 258.
	msg := multisigTestMessage("test: txid 1000")
	secrets := make([]*crypto.SignatureSecrets, 3)
	pks = make([]crypto.PublicKey, len(secrets))
	for i := range secrets {
		var s crypto.Seed
		crypto.RandBytes(s[:])
		secrets[i] = crypto.GenerateSignatureSecrets(s)
		pks[i] = secrets[i].SignatureVerifier
	}
	addr, err := MultisigAddrGen(1, 2, pks)
	require.NoError(t, err)
	sigs := make([]MultisigSig, 2)
	for i := range sigs {
		sigs[i], err = MultisigSign(msg, addr, 1, 2, pks, *secrets[i])
		require.NoError(t, err)
	}
	msig, err := MultisigAssemble(sigs)
	require.NoError(t, err)
	require.NoError(t, MultisigVerify(msg, addr, msig))

	msig.Threshold = 258
	require.ErrorIs(t, MultisigVerify(msg, addr, msig), errInvalidThreshold)
}

// A threshold up to 255 has the encoding a uint8 field gives it, which is what
// nodes that decode the field as a uint8 accept. A larger one decodes, and is
// left for verification to reject.
func TestMultisigThresholdEncoding(t *testing.T) {
	partitiontest.PartitionTest(t)

	// {"subsig": [{}], "thr": 200, "v": 1}
	encoded := []byte{0x83, 0xa6, 's', 'u', 'b', 's', 'i', 'g', 0x91, 0x80, 0xa3, 't', 'h', 'r', 0xcc, 200, 0xa1, 'v', 1}
	msig := MultisigSig{Version: 1, Threshold: 200, Subsigs: make([]MultisigSubsig, 1)}
	require.Equal(t, encoded, protocol.Encode(&msig))

	// {"subsig": [{}], "thr": 256, "v": 1}
	encoded = []byte{0x83, 0xa6, 's', 'u', 'b', 's', 'i', 'g', 0x91, 0x80, 0xa3, 't', 'h', 'r', 0xcd, 1, 0, 0xa1, 'v', 1}
	var decoded MultisigSig
	require.NoError(t, protocol.Decode(encoded, &decoded))
	require.EqualValues(t, 256, decoded.Threshold)
}

// The go-codec decoders, which read kmd's JSON requests, also take a struct from an array of
// its fields in declaration order. A multisig given as [v, thr, subsig], with each subsig as
// [pk, s], decodes as long as those stay the first fields of MultisigSig and MultisigSubsig.
func TestMultisigDecodesFromArray(t *testing.T) {
	partitiontest.PartitionTest(t)

	subsig := MultisigSubsig{Key: crypto.PublicKey{1}, Sig: crypto.Signature{2}}
	msig := MultisigSig{Version: 1, Threshold: 2, Subsigs: []MultisigSubsig{subsig}}
	fields := []any{msig.Version, msig.Threshold, []any{[]any{subsig.Key, subsig.Sig}}}

	var fromJSON, fromMsgpack MultisigSig
	require.NoError(t, protocol.DecodeJSON(protocol.EncodeJSON(fields), &fromJSON))
	require.Equal(t, msig, fromJSON)
	require.NoError(t, protocol.DecodeReflect(protocol.EncodeReflect(fields), &fromMsgpack))
	require.Equal(t, msig, fromMsgpack)
}

// oneOfN returns the address of a new 1-of-n multisig and its signature of msg by the
// first key.
func oneOfN(t *testing.T, n int, msg crypto.Hashable) (crypto.Digest, MultisigSig) {
	t.Helper()
	var s crypto.Seed
	crypto.RandBytes(s[:])
	secrets := crypto.GenerateSignatureSecrets(s)
	pks := make([]crypto.PublicKey, n)
	pks[0] = secrets.SignatureVerifier
	for i := 1; i < n; i++ {
		crypto.RandBytes(pks[i][:])
	}
	addr, err := MultisigAddrGen(1, 1, pks)
	require.NoError(t, err)
	msig, err := MultisigSign(msg, addr, 1, 1, pks, *secrets)
	require.NoError(t, err)
	return addr, msig
}

// TestMultisigFieldCount fails when MultisigSig or MultisigSubsig gains a field, as a
// reminder that Blank, Equal and hasFieldBeyondVersion1 name fields
// one by one. A field missing from Blank or Equal lets the verified transaction cache
// take a multisig that sets it for one that does not. Add the field to them, and to
// TestMultisigOlderNodesCannotDecode in the verify package, then change the counts.
func TestMultisigFieldCount(t *testing.T) {
	partitiontest.PartitionTest(t)

	require.Equal(t, 5, reflect.TypeFor[MultisigSig]().NumField())
	require.Equal(t, 5, reflect.TypeFor[MultisigSubsig]().NumField())
}

// Version 1 has no salt: a multisig with one does not verify, is not blank, and is not
// equal to the same multisig without it.
func TestMultisigSalt(t *testing.T) {
	partitiontest.PartitionTest(t)

	msg := multisigTestMessage("test: txid 1000")
	addr, msig := oneOfN(t, 1, msg)
	require.NoError(t, MultisigVerify(msg, addr, msig))

	salted := msig
	salted.Salt = 1
	require.ErrorIs(t, MultisigVerify(msg, addr, salted), errUnsupportedField)
	require.False(t, salted.Equal(msig))
	require.False(t, MultisigSig{Salt: 1}.Blank())
}

// TestMultisigSubsigFields changes one field of one subsig, signed or not: Equal sees the
// change, and the multisig no longer verifies. Version 1 has only the key and the
// signature, and fails on the other fields as unsupported.
func TestMultisigSubsigFields(t *testing.T) {
	partitiontest.PartitionTest(t)

	msg := multisigTestMessage("test: txid 1000")
	addr, msig := oneOfN(t, 2, msg)
	require.NoError(t, MultisigVerify(msg, addr, msig))

	for name, tc := range map[string]struct {
		change func(*MultisigSubsig)
		err    error
	}{
		"key":          {func(s *MultisigSubsig) { s.Key[0]++ }, errInvalidAddress},
		"signature":    {func(s *MultisigSubsig) { s.Sig[0]++ }, crypto.ErrBatchHasFailedSigs},
		"extra weight": {func(s *MultisigSubsig) { s.ExtraWeight = 1 }, errUnsupportedField},
		"sksig":        {func(s *MultisigSubsig) { s.SKsig.Salt = 1 }, errUnsupportedField},
	} {
		for i := range msig.Subsigs {
			changed := msig
			changed.Subsigs = slices.Clone(msig.Subsigs)
			tc.change(&changed.Subsigs[i])
			require.False(t, changed.Equal(msig), "%s in subsig %d", name, i)
			require.ErrorIs(t, MultisigVerify(msg, addr, changed), tc.err, "%s in subsig %d", name, i)
		}
	}
}

// MultisigAssemble, MultisigAdd and MultisigMerge build their result from the version 1
// fields. Given a multisig that holds any other field, they fail instead of dropping it.
func TestMultisigHelpersRefuseOtherFields(t *testing.T) {
	partitiontest.PartitionTest(t)

	msg := multisigTestMessage("test: txid 1000")
	secrets := make([]*crypto.SignatureSecrets, 2)
	pks := make([]crypto.PublicKey, len(secrets))
	for i := range secrets {
		var s crypto.Seed
		crypto.RandBytes(s[:])
		secrets[i] = crypto.GenerateSignatureSecrets(s)
		pks[i] = secrets[i].SignatureVerifier
	}
	addr, err := MultisigAddrGen(1, 2, pks)
	require.NoError(t, err)
	// one signature each, by the first key and by the second
	sigs := make([]MultisigSig, len(secrets))
	for i := range sigs {
		sigs[i], err = MultisigSign(msg, addr, 1, 2, pks, *secrets[i])
		require.NoError(t, err)
	}
	// combine runs the three helpers on a pair and returns their errors
	combine := func(pair []MultisigSig) []error {
		_, assembleErr := MultisigAssemble(pair)
		_, mergeErr := MultisigMerge(pair[0], pair[1])
		added := pair[0]
		added.Subsigs = slices.Clone(pair[0].Subsigs)
		return []error{assembleErr, mergeErr, MultisigAdd(pair[1:], &added)}
	}
	for _, err := range combine(sigs) {
		require.NoError(t, err)
	}

	for name, change := range map[string]func(*MultisigSig){
		"salt":         func(m *MultisigSig) { m.Salt = 1 },
		"extra weight": func(m *MultisigSig) { m.Subsigs[1].ExtraWeight = 1 },
		"sksig":        func(m *MultisigSig) { m.Subsigs[1].SKsig.Salt = 1 },
	} {
		// the field in the first of the pair, then in the second
		for i := range sigs {
			pair := slices.Clone(sigs)
			pair[i].Subsigs = slices.Clone(sigs[i].Subsigs)
			change(&pair[i])
			for _, err := range combine(pair) {
				require.ErrorIs(t, err, errUnsupportedField, "%s in multisig %d", name, i)
			}
		}
	}
}

// A multisig whose first subsig is the zero value does not verify, although the same keys
// in the other order do: MultisigV1BatchPrep rejects it before looking at the other subsigs.
func TestMultisigEmptyFirstSubsig(t *testing.T) {
	partitiontest.PartitionTest(t)

	var s crypto.Seed
	crypto.RandBytes(s[:])
	secrets := crypto.GenerateSignatureSecrets(s)
	msg := multisigTestMessage("test: txid 1000")
	verify := func(pks ...crypto.PublicKey) error {
		addr, err := MultisigAddrGen(1, 1, pks)
		require.NoError(t, err)
		msig, err := MultisigSign(msg, addr, 1, 1, pks, *secrets)
		require.NoError(t, err)
		return MultisigVerify(msg, addr, msig)
	}
	require.NoError(t, verify(secrets.SignatureVerifier, crypto.PublicKey{}))
	require.ErrorIs(t, verify(crypto.PublicKey{}, secrets.SignatureVerifier), errInvalidNumberOfSignature)
}

// this test generates a set of 4 public keys for a threshold of 3
// signs with 3 keys to get 3 signatures
// assembles 3 signatures, verify the msig
func TestMultisig(t *testing.T) {
	partitiontest.PartitionTest(t)
	var msig MultisigSig
	var sigs []MultisigSig

	var s crypto.Seed
	var secrets []*crypto.SignatureSecrets
	var pks []crypto.PublicKey

	var err error
	var addr crypto.Digest

	version := uint8(1)
	threshold := uint64(3)
	txid := multisigTestMessage("test: txid 1000")

	secrets = make([]*crypto.SignatureSecrets, 5)
	for i := 0; i < 5; i++ {
		crypto.RandBytes(s[:])
		secrets[i] = crypto.GenerateSignatureSecrets(s)
	}

	// addr  = hash (... |pk0|pk1|pk2|pk3), pk4 is not included
	pks = make([]crypto.PublicKey, 4)
	pks[0] = secrets[0].SignatureVerifier
	pks[1] = secrets[1].SignatureVerifier
	pks[2] = secrets[2].SignatureVerifier
	pks[3] = secrets[3].SignatureVerifier
	addr, err = MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "Multisig: unexpected failure generating message digest")

	// now testing signing functions
	// check if invalid version can be detected
	_, err = MultisigSign(txid, addr, version+1, threshold, pks, *secrets[0])
	require.ErrorIs(t, err, errUnknownVersion, "should be able to detect invalid version number")
	//	check if invalid secret key can be detected
	_, err = MultisigSign(txid, addr, version, threshold, pks, *secrets[4])
	require.ErrorIs(t, err, errKeyNotExist, "should be able to detect invalid secret key used")

	// test assembling
	// test1: assemble a single signature -- should return failure
	sigs = make([]MultisigSig, 1)
	sigs[0], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[3])
	require.NoError(t, err, "Multisig: unexpected failure in multisig signing")
	_, err = MultisigAssemble(sigs)
	require.ErrorContains(t, err, `invalid number of signatures to assemble`, "should be able to detect insufficient signatures for assembling")

	// test2: assemble 3 signatures
	// signing three signatures with pk0, pk1 and pk2
	sigs = make([]MultisigSig, 3)
	sigs[0], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[0])
	require.NoError(t, err, "Multisig: unexpected failure in generating sig from pk 0")
	sigs[1], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[1])
	require.NoError(t, err, "Multisig: unexpected failure in generating sig from pk 1")
	sigs[2], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[2])
	require.NoError(t, err, "Multisig: unexpected failure in generating sig from pk 2")
	msig, err = MultisigAssemble(sigs)
	require.NoError(t, err, "Multisig: unexpected failure when assembling multisig")
	err = MultisigVerify(txid, addr, msig)
	require.NoError(t, err, "Multisig: unexpected verification failure with err")

	//test3: use the batch verification
	br := crypto.MakeBatchVerifier()
	err = MultisigV1BatchPrep(txid, addr, msig, br)
	require.NoError(t, err, "Multisig: unexpected verification failure with err")
	res := br.Verify()
	require.NoError(t, res, "Multisig: batch verification failed")
}

// test multisig merge functions
// 1. assembles 2 signatures, adds a 3rd one to form msig1
// 2. verifies msig1
// 3. assembles 4th and 5th to get msig2
// 4. merge msig1 and msig2
// 5. verify the merged one
func TestMultisigAddAndMerge(t *testing.T) {
	partitiontest.PartitionTest(t)
	var msig1 MultisigSig
	var msig2 MultisigSig
	var sigs []MultisigSig

	var s crypto.Seed
	var secrets []*crypto.SignatureSecrets
	var pks []crypto.PublicKey

	var err error
	var addr crypto.Digest

	version := uint8(1)
	threshold := uint64(3)
	txid := multisigTestMessage("test: txid 1000")

	secrets = make([]*crypto.SignatureSecrets, 5)

	crypto.RandBytes(s[:])

	pks = make([]crypto.PublicKey, 5)
	for i := 0; i < 5; i++ {
		secrets[i] = crypto.GenerateSignatureSecrets(s)
		pks[i] = secrets[i].SignatureVerifier
	}

	// addr = hash (... |pk0|pk1|pk2|pk3|pk4)
	addr, err = MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "Multisig: unexpected failure generating message digest")

	// msig1 = {sig0,sig1}
	sigs = make([]MultisigSig, 2)
	sigs[0], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[0])
	require.NoError(t, err, "Multisig: unexpected failure signing with pk 0")
	sigs[1], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[1])
	require.NoError(t, err, "Multisig: unexpected failure signing with pk 1")
	msig1, err = MultisigAssemble(sigs)
	require.NoError(t, err, "Multisig: unexpected failure assembling message from signatures 0 and 1")
	// add sig3 to msig and then verify
	sigs = make([]MultisigSig, 1)
	sigs[0], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[2])
	require.NoError(t, err, "Multisig: unexpected failure signing with pk 2")
	err = MultisigAdd(sigs, &msig1)
	require.NoError(t, err, "Multisig: unexpected err adding pk 2 signature to that of pk 0 and 1")
	err = MultisigVerify(txid, addr, msig1)
	require.NoError(t, err, "Multisig: unexpected verification failure with err")

	// msig2 = {sig3, sig4}
	sigs = make([]MultisigSig, 2)
	sigs[0], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[3])
	require.NoError(t, err, "Multisig: unexpected failure signing with pk 3")
	sigs[1], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[4])
	require.NoError(t, err, "Multisig: unexpected failure signing with pk 4")
	msig2, err = MultisigAssemble(sigs)
	require.NoError(t, err, "Multisig: unexpected failure assembling message from signatures 3 and 4")
	// merge two msigs and then verify
	msigt, err := MultisigMerge(msig1, msig2)
	require.NoError(t, err, "Multisig: unexpected failure merging multisig messages {0, 1, 2} and {3, 4}")
	err = MultisigVerify(txid, addr, msigt)
	require.NoError(t, err, "Multisig: unexpected verification failure with err")

	// create a valid duplicate on purpose
	// msig1 = {sig0, sig1, sig2}
	// msig2 = {sig2, sig3, sig4}
	// then verify the merged signature
	sigs = make([]MultisigSig, 1)
	sigs[0], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[2])
	require.NoError(t, err, "Multisig: unexpected failure signing with pk 2")
	err = MultisigAdd(sigs, &msig2)
	require.NoError(t, err, "Multisig: unexpected failure adding pk 2 signature to that of pk 3 and 4")
	msigt, err = MultisigMerge(msig1, msig2)
	require.NoError(t, err, "Multisig: unexpected failure merging multisig messages {0, 1, 2} and {2, 3, 4}")
	err = MultisigVerify(txid, addr, msigt)
	require.NoError(t, err, "Multisig: unexpected verification failure with err")

	return
}

func TestEmptyMultisig(t *testing.T) {
	partitiontest.PartitionTest(t)
	var s crypto.Seed
	var secrets *crypto.SignatureSecrets
	var pks []crypto.PublicKey

	txid := multisigTestMessage("test: txid 1000")
	version := uint8(1)
	threshold := uint64(1)
	crypto.RandBytes(s[:])
	secrets = crypto.GenerateSignatureSecrets(s)
	pks = make([]crypto.PublicKey, 1)
	pks[0] = secrets.SignatureVerifier

	addr, err := MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "Multisig: unexpected failure generating message digest")
	emptyMutliSig := MultisigSig{Version: version, Threshold: threshold, Subsigs: make([]MultisigSubsig, 0)}
	err = MultisigVerify(txid, addr, emptyMutliSig)
	require.ErrorIs(t, err, errInvalidNumberOfSignature)
	br := crypto.MakeBatchVerifier()
	err = MultisigV1BatchPrep(txid, addr, emptyMutliSig, br)
	require.ErrorIs(t, err, errInvalidNumberOfSignature)
}

func TestIncorrectAddrresInMultisig(t *testing.T) {
	partitiontest.PartitionTest(t)
	var s crypto.Seed
	var secrets *crypto.SignatureSecrets
	var pks []crypto.PublicKey

	txid := multisigTestMessage("test: txid 1000")
	version := uint8(1)
	threshold := uint64(1)
	crypto.RandBytes(s[:])
	secrets = crypto.GenerateSignatureSecrets(s)
	pks = make([]crypto.PublicKey, 1)
	pks[0] = secrets.SignatureVerifier

	addr, err := MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "Multisig: unexpected failure generating message digest")
	MutliSig, err := MultisigSign(txid, addr, version, threshold, pks, *secrets)
	require.NoError(t, err, "Multisig: could not create mutlisig")
	addr[0] = addr[0] + 1
	err = MultisigVerify(txid, addr, MutliSig)
	require.ErrorIs(t, err, errInvalidAddress)
	br := crypto.MakeBatchVerifier()
	err = MultisigV1BatchPrep(txid, addr, MutliSig, br)
	require.ErrorIs(t, err, errInvalidAddress)

}

func TestMoreThanMaxSigsInMultisig(t *testing.T) {
	partitiontest.PartitionTest(t)
	var s crypto.Seed
	var secrets []*crypto.SignatureSecrets
	var pks []crypto.PublicKey
	multiSigLen := maxMultisig + 1
	txid := multisigTestMessage("test: txid 1000")
	version := uint8(1)
	threshold := uint64(1)
	pks = make([]crypto.PublicKey, multiSigLen)
	secrets = make([]*crypto.SignatureSecrets, multiSigLen)
	for i := 0; i < multiSigLen; i++ {
		crypto.RandBytes(s[:])
		secrets[i] = crypto.GenerateSignatureSecrets(s)
		pks[i] = secrets[i].SignatureVerifier
	}

	addr, err := MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "Multisig: unexpected failure generating message digest")

	sigs := make([]MultisigSig, multiSigLen)

	for i := 0; i < len(sigs); i++ {
		sigs[i], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[i])
		require.NoError(t, err, "Multisig: unexpected failure in generating sig from pk %v", i)
	}

	msig, err := MultisigAssemble(sigs)
	require.NoError(t, err, "Multisig: error assemble multisig")
	err = MultisigVerify(txid, addr, msig)
	require.ErrorIs(t, err, errInvalidNumberOfSignature)
	br := crypto.MakeBatchVerifier()
	err = MultisigV1BatchPrep(txid, addr, msig, br)
	require.ErrorIs(t, err, errInvalidNumberOfSignature)
}

func TestOneSignatureIsEmpty(t *testing.T) {
	partitiontest.PartitionTest(t)
	var s crypto.Seed
	var secrets []*crypto.SignatureSecrets
	var pks []crypto.PublicKey
	multiSigLen := 6
	txid := multisigTestMessage("test: txid 1000")
	version := uint8(1)
	threshold := uint64(multiSigLen)
	pks = make([]crypto.PublicKey, multiSigLen)
	secrets = make([]*crypto.SignatureSecrets, multiSigLen)
	for i := 0; i < multiSigLen; i++ {
		crypto.RandBytes(s[:])
		secrets[i] = crypto.GenerateSignatureSecrets(s)
		pks[i] = secrets[i].SignatureVerifier
	}

	addr, err := MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "Multisig: unexpected failure generating message digest")

	sigs := make([]MultisigSig, multiSigLen)

	for i := 0; i < multiSigLen; i++ {
		sigs[i], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[i])
		require.NoError(t, err, "Multisig: unexpected failure in generating sig from pk %v", i)
	}

	msig, err := MultisigAssemble(sigs)
	require.NoError(t, err, "Multisig: error assemble multisig")
	msig.Subsigs[0].Sig = crypto.Signature{}
	err = MultisigVerify(txid, addr, msig)
	require.ErrorIs(t, err, errInvalidNumberOfSignature)
	br := crypto.MakeBatchVerifier()
	err = MultisigV1BatchPrep(txid, addr, msig, br)
	require.ErrorIs(t, err, errInvalidNumberOfSignature)
}

// in this test we want to test what happen if one of the signatures are not valid.
// we create case where are enoguht valid signatures (that pass the thrashold). but since one is false. everything fails.
func TestOneSignatureIsInvalid(t *testing.T) {
	partitiontest.PartitionTest(t)
	var s crypto.Seed
	var userkeypair []*crypto.SignatureSecrets
	var pks []crypto.PublicKey
	multiSigLen := 6
	txid := multisigTestMessage("test: txid 1000")
	version := uint8(1)
	threshold := uint64(3)
	pks = make([]crypto.PublicKey, multiSigLen)
	userkeypair = make([]*crypto.SignatureSecrets, multiSigLen)
	for i := 0; i < multiSigLen; i++ {
		crypto.RandBytes(s[:])
		userkeypair[i] = crypto.GenerateSignatureSecrets(s)
		pks[i] = userkeypair[i].SignatureVerifier
	}

	addr, err := MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "Multisig: unexpected failure generating message digest")

	sigs := make([]MultisigSig, multiSigLen)

	for i := 0; i < multiSigLen; i++ {
		sigs[i], err = MultisigSign(txid, addr, version, threshold, pks, *userkeypair[i])
		require.NoError(t, err, "Multisig: unexpected failure in generating sig from pk %v", i)
	}

	sigs[1].Subsigs[1].Sig[5] = sigs[1].Subsigs[1].Sig[5] + 1
	msig, err := MultisigAssemble(sigs)
	require.NoError(t, err, "Multisig: error assemble multisig")
	err = MultisigVerify(txid, addr, msig)
	require.ErrorIs(t, err, crypto.ErrBatchHasFailedSigs)
	br := crypto.MakeBatchVerifier()
	err = MultisigV1BatchPrep(txid, addr, msig, br)
	require.NoError(t, err)
	res := br.Verify()
	require.ErrorIs(t, res, crypto.ErrBatchHasFailedSigs)

}

func TestMultisigLessThanTrashold(t *testing.T) {
	partitiontest.PartitionTest(t)
	var msig MultisigSig
	var sigs []MultisigSig

	var s crypto.Seed
	var secrets []*crypto.SignatureSecrets
	var pks []crypto.PublicKey

	var err error
	var addr crypto.Digest

	version := uint8(1)
	threshold := uint64(3)
	txid := multisigTestMessage("test: txid 1000")

	secrets = make([]*crypto.SignatureSecrets, 4)
	for i := 0; i < 4; i++ {
		crypto.RandBytes(s[:])
		secrets[i] = crypto.GenerateSignatureSecrets(s)
	}

	// addr  = hash (... |pk0|pk1|pk2|pk3)
	pks = make([]crypto.PublicKey, 4)
	pks[0] = secrets[0].SignatureVerifier
	pks[1] = secrets[1].SignatureVerifier
	pks[2] = secrets[2].SignatureVerifier
	pks[3] = secrets[3].SignatureVerifier
	addr, err = MultisigAddrGen(version, threshold, pks)
	require.NoError(t, err, "Multisig: unexpected failure generating message digest")

	sigs = make([]MultisigSig, 3)
	sigs[0], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[0])
	require.NoError(t, err, "Multisig: unexpected failure in multisig signing")
	sigs[1], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[1])
	require.NoError(t, err, "Multisig: unexpected failure in multisig signing")
	sigs[2], err = MultisigSign(txid, addr, version, threshold, pks, *secrets[2])
	require.NoError(t, err, "Multisig: unexpected failure in multisig signing")

	msig, err = MultisigAssemble(sigs)
	require.NoError(t, err, "should be able to detect insufficient signatures for assembling")
	msig.Subsigs[1].Sig = crypto.BlankSignature
	err = MultisigVerify(txid, addr, msig)
	require.ErrorIs(t, err, errInvalidNumberOfSignature)

	msig, err = MultisigAssemble(sigs)
	require.NoError(t, err, "should be able to detect insufficient signatures for assembling")
	msig.Subsigs = msig.Subsigs[:len(msig.Subsigs)-1]
	err = MultisigVerify(txid, addr, msig)
	require.ErrorIs(t, err, errInvalidAddress)

}
