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

// codecnames renames, in the kmd spec, the properties of a partial multisig to
// the names kmd decodes. go-swagger names a property after the json tag of its
// field, or after the Go field when there is none, while protocol.NewJSONDecoder
// accepts only the name in the codec tag.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/algorand/go-algorand/data/transactions"
)

// member is one name and value of a JSON object. A slice of members keeps the
// order of the input, which a map would lose.
type member struct {
	name  string
	value json.RawMessage
}

func decodeObject(raw json.RawMessage) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("not a JSON object: %v", err)
	}
	var members []member
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		m := member{name: tok.(string)}
		if err = dec.Decode(&m.value); err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	return members, nil
}

func encodeObject(members []member) json.RawMessage {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			buf.WriteByte(',')
		}
		name, _ := json.Marshal(m.name)
		buf.Write(name)
		buf.WriteByte(':')
		buf.Write(m.value)
	}
	buf.WriteByte('}')
	return buf.Bytes()
}

// edit replaces the value at path inside the object raw with fn of that value.
func edit(raw json.RawMessage, path []string, fn func(json.RawMessage) (json.RawMessage, error)) (json.RawMessage, error) {
	if len(path) == 0 {
		return fn(raw)
	}
	members, err := decodeObject(raw)
	if err != nil {
		return nil, err
	}
	for i, m := range members {
		if m.name == path[0] {
			members[i].value, err = edit(m.value, path[1:], fn)
			return encodeObject(members), err
		}
	}
	return nil, fmt.Errorf("the spec has no %q", path[0])
}

// structs appends to found t and the struct types that the exported fields of t reach.
func structs(t reflect.Type, found []reflect.Type) []reflect.Type {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return structs(t.Elem(), found)
	case reflect.Struct:
		if slices.Contains(found, t) {
			return found
		}
		found = append(found, t)
		for i := range t.NumField() {
			if t.Field(i).IsExported() {
				found = structs(t.Field(i).Type, found)
			}
		}
	}
	return found
}

// rename gives each property that go-swagger named after a field of t the name
// in the codec tag of that field. It adds the x-go-name extension and restores
// the order by name, as go-swagger does for a property named after a json tag.
func rename(t reflect.Type, raw json.RawMessage) (json.RawMessage, error) {
	properties, err := decodeObject(raw)
	if err != nil {
		return nil, err
	}
	for i, p := range properties {
		field, _ := t.FieldByName(p.name)
		name, _, _ := strings.Cut(field.Tag.Get("codec"), ",")
		if name == "" {
			continue
		}
		properties[i].name = name
		schema, err := decodeObject(p.value)
		if err != nil {
			return nil, err
		}
		// go-swagger gives no x-go-name to a property that is a reference.
		if !slices.ContainsFunc(schema, func(m member) bool { return m.name == "$ref" }) {
			goName, _ := json.Marshal(p.name)
			properties[i].value = encodeObject(append(schema, member{"x-go-name", goName}))
		}
	}
	slices.SortFunc(properties, func(a, b member) int { return strings.Compare(a.name, b.name) })
	return encodeObject(properties), nil
}

// run renames, in the spec at path, the properties of root and of the struct
// types that root reaches.
func run(path string, root reflect.Type) error {
	spec, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, t := range structs(root, nil) {
		spec, err = edit(spec, []string{"definitions", t.Name(), "properties"}, func(properties json.RawMessage) (json.RawMessage, error) {
			return rename(t, properties)
		})
		if err != nil {
			return err
		}
	}
	// go-swagger writes the spec with this indentation and no final newline.
	var out bytes.Buffer
	if err = json.Indent(&out, spec, "", "  "); err != nil {
		return err
	}
	return os.WriteFile(path, out.Bytes(), 0644)
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: codecnames swagger.json")
		os.Exit(1)
	}
	// transactions.MultisigSig is the type of partial_multisig in the requests of kmdapi.
	if err := run(os.Args[1], reflect.TypeFor[transactions.MultisigSig]()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
