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

// The ignore tag keeps go-algorand/config and the SDK's config out of this
// module's go.mod. xrt.go runs this file alongside main.go and typeAnalyzer.go
// only when comparing config.ConsensusParams with the SDK's, after go-getting
// both packages' dependencies.

//go:build ignore

package main

import (
	"reflect"

	sdkprotocol "github.com/algorand/go-algorand-sdk/v2/protocol"
	sdkconfig "github.com/algorand/go-algorand-sdk/v2/protocol/config"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/protocol"
)

func init() {
	xUnreleased = unreleasedFields(reflect.ValueOf(config.Consensus), string(protocol.ConsensusFuture))
	yUnreleased = unreleasedFields(reflect.ValueOf(sdkconfig.Consensus), string(sdkprotocol.ConsensusFuture))
}

// unreleasedFields returns the ConsensusParams fields that only vFuture sets in
// consensus, a map from version to ConsensusParams. Such a field need not exist
// in the other repo yet; it becomes required when a numbered version sets it,
// normally when vFuture is promoted. Only top-level fields are considered: a
// new field inside an existing struct such as Payouts is still required.
func unreleasedFields(consensus reflect.Value, future string) map[string]bool {
	unreleased := make(map[string]bool)
	t := consensus.Type().Elem()
	for i := range t.NumField() {
		released := false
		for iter := consensus.MapRange(); iter.Next(); {
			if iter.Key().String() != future && !iter.Value().Field(i).IsZero() {
				released = true
				break
			}
		}
		if !released {
			unreleased[t.Field(i).Name] = true
		}
	}
	return unreleased
}
