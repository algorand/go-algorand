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

package pingpong

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/daemon/algod/api/server/v2/generated/model"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/test/partitiontest"
)

func makeKeyFromSeed(i uint64) *crypto.SignatureSecrets {
	var seed crypto.Seed
	binary.LittleEndian.PutUint64(seed[:], i)
	s := crypto.GenerateSignatureSecrets(seed)
	return s
}

func TestDeterministicAccounts(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	initCfg := PpConfig{
		NumPartAccounts:        20,
		DeterministicKeys:      true,
		GeneratedAccountsCount: 100,
	}

	// created expected set of keys in a similar way as netgoal generate --deterministic
	expectedPubKeys := make(map[crypto.PublicKey]*crypto.SignatureSecrets)
	for i := 0; i < int(initCfg.GeneratedAccountsCount); i++ {
		key := makeKeyFromSeed(uint64(i))
		expectedPubKeys[key.SignatureVerifier] = key
	}
	assert.Len(t, expectedPubKeys, int(initCfg.GeneratedAccountsCount))

	// call pingpong acct generator and assert its separately-generated secrets are equal
	accountSecrets := deterministicAccounts(initCfg)
	cnt := 0
	for secret := range accountSecrets {
		t.Log("Got address", basics.Address(secret.SignatureVerifier))
		assert.Contains(t, expectedPubKeys, secret.SignatureVerifier)
		assert.Equal(t, *expectedPubKeys[secret.SignatureVerifier], *secret)
		cnt++
	}
	assert.Equal(t, int(initCfg.NumPartAccounts), cnt)
}

// TestIntegrateAccountInfoHoldings checks that a refresh replaces recorded
// holdings with the ledger's, including holdings the ledger doesn't show.
func TestIntegrateAccountInfoHoldings(t *testing.T) {
	partitiontest.PartitionTest(t)
	t.Parallel()

	pps := &WorkerState{cinfo: CreatablesInfo{OptIns: make(map[any][]string)}}
	// Asset 1 was credited by a transfer that never committed, so the account
	// isn't opted in to it in the ledger; asset 2 is held.
	ppa := &pingPongAccount{holdings: map[basics.AssetIndex]uint64{1: 9500, 2: 50}}
	assets := []model.AssetHolding{{AssetID: 2, Amount: 7}}
	pps.integrateAccountInfo("A", ppa, model.Account{Amount: 1000, Assets: &assets})

	require.Equal(t, map[basics.AssetIndex]uint64{1: 0, 2: 7}, ppa.holdings)
	require.Equal(t, uint64(1000), ppa.getBalance())
	require.Equal(t, []string{"A"}, pps.cinfo.OptIns[basics.AssetIndex(2)])
}
