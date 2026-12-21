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
	_ "embed"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// explorerTemplate is the opcode explorer page. writeExplorer replaces
// explorerDataMarker in it with the opcode data, so the generated page needs
// no other files and can be opened straight from a checkout.
//
//go:embed explorer.html
var explorerTemplate string

const explorerDataMarker = "/*OPCODE_DATA*/"

// explorerSource names the eval function of an opcode and the file in the
// logic package that defines it. Line numbers are left out so that the
// generated page changes only when a function moves to another file.
type explorerSource struct {
	Func string
	File string
}

// opSources maps each opcode name to its eval function, as named in the
// OpSpecs table of the logic package source in dir. When a name has several
// OpSpecs, the last one wins.
func opSources(dir string) (map[string]explorerSource, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	funcFiles := make(map[string]string)
	var opSpecs *ast.CompositeLit
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					funcFiles[d.Name.Name] = filepath.Base(path)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "OpSpecs" || len(vs.Values) != 1 {
						continue
					}
					if lit, ok := vs.Values[0].(*ast.CompositeLit); ok {
						opSpecs = lit
					}
				}
			}
		}
	}
	if opSpecs == nil {
		return nil, fmt.Errorf("no OpSpecs table found in %s", dir)
	}

	sources := make(map[string]explorerSource)
	for _, elt := range opSpecs.Elts {
		entry, ok := elt.(*ast.CompositeLit)
		if !ok || len(entry.Elts) < 3 {
			continue
		}
		lit, ok := entry.Elts[1].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			continue
		}
		name, err := strconv.Unquote(lit.Value)
		if err != nil {
			return nil, err
		}
		fn, ok := entry.Elts[2].(*ast.Ident)
		if !ok {
			continue
		}
		if file, ok := funcFiles[fn.Name]; ok {
			sources[name] = explorerSource{Func: fn.Name, File: file}
		}
	}
	return sources, nil
}

// writeExplorer writes the opcode explorer page. specs[i] must be the language
// spec for version i+1.
//
// To keep the page small, each opcode record is stored once for each run of
// versions over which it is unchanged, without its fields. The fields are
// stored once per opcode, from the newest version: every field records the
// version that introduced it, and the page shows a version's fields by
// filtering on that. writeExplorer checks that the filtering reproduces the
// fields of every version.
//
// The data is written one record per line so that changes to it are readable
// in a diff.
func writeExplorer(w io.Writer, specs []*LanguageSpec, sources map[string]explorerSource) error {
	latest := specs[len(specs)-1]
	fields := make(map[string][]argDetail)
	for _, op := range latest.Ops {
		if len(op.ArgDetails) > 0 {
			fields[op.Name] = op.ArgDetails
		}
	}

	type variant struct {
		from, to uint64
		op       []byte
	}
	var variants []*variant
	current := make(map[string]*variant)
	for _, spec := range specs {
		v := spec.Version
		for _, op := range spec.Ops {
			want := slices.DeleteFunc(slices.Clone(fields[op.Name]), func(d argDetail) bool { return d.Version > v })
			if !slices.Equal(want, op.ArgDetails) {
				return fmt.Errorf("fields of %s in version %d are not the newest version's fields introduced by then", op.Name, v)
			}
			op.ArgEnum, op.ArgEnumTypes, op.ArgDetails = nil, nil, nil
			enc, err := json.Marshal(op)
			if err != nil {
				return err
			}
			if last := current[op.Name]; last != nil && last.to == v-1 && bytes.Equal(last.op, enc) {
				last.to = v
				continue
			}
			nv := &variant{from: v, to: v, op: enc}
			variants = append(variants, nv)
			current[op.Name] = nv
		}
	}

	var data strings.Builder
	fmt.Fprintf(&data, "{\n\"Latest\": %d,\n\"Stable\": %d,\n", latest.Version, latest.LogicSigVersion)
	if err := writeJSONMap(&data, "Sources", sources); err != nil {
		return err
	}
	data.WriteString(",\n")
	if err := writeJSONMap(&data, "Fields", fields); err != nil {
		return err
	}
	data.WriteString(",\n\"Ops\": [\n")
	for i, vr := range variants {
		if i > 0 {
			data.WriteString(",\n")
		}
		fmt.Fprintf(&data, `{"From": %d, "To": %d, "Op": %s}`, vr.from, vr.to, vr.op)
	}
	data.WriteString("\n]\n}")

	if n := strings.Count(explorerTemplate, explorerDataMarker); n != 1 {
		return fmt.Errorf("explorer.html has %d data markers, want 1", n)
	}
	_, err := io.WriteString(w, strings.Replace(explorerTemplate, explorerDataMarker, data.String(), 1))
	return err
}

// writeJSONMap writes "key": {...} with one map entry per line, in key order.
// json.Marshal escapes <, > and &, so the output is safe inside a script element.
func writeJSONMap[T any](w io.Writer, key string, m map[string]T) error {
	if _, err := fmt.Fprintf(w, "%q: {", key); err != nil {
		return err
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.Sort(names)
	for i, name := range names {
		k, err := json.Marshal(name)
		if err != nil {
			return err
		}
		val, err := json.Marshal(m[name])
		if err != nil {
			return err
		}
		sep := ","
		if i == 0 {
			sep = ""
		}
		if _, err := fmt.Fprintf(w, "%s\n%s: %s", sep, k, val); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, "\n}")
	return err
}
