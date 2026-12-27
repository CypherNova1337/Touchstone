// Package schema writes JSON Schemas for Touchstone's file formats from the
// Go types that read and write them, with each field's code comment as its
// description, so the published schemas can't drift from the code.
package schema

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Comments collects the comment on every struct field in the Go files of
// dirs, keyed "Type.Field".
func Comments(dirs ...string) map[string]string {
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, f, nil, parser.ParseComments)
			if err != nil {
				continue
			}
			ast.Inspect(file, func(n ast.Node) bool {
				ts, ok := n.(*ast.TypeSpec)
				if !ok {
					return true
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					return true
				}
				for _, fld := range st.Fields.List {
					text := ""
					if fld.Doc != nil {
						text = fld.Doc.Text()
					}
					if fld.Comment != nil {
						text = fld.Comment.Text()
					}
					text = strings.Join(strings.Fields(text), " ")
					for _, name := range fld.Names {
						if text != "" {
							out[ts.Name.Name+"."+name.Name] = text
						}
					}
				}
				return true
			})
		}
	}
	return out
}

// Options shape a schema.
type Options struct {
	ID, Title, Description string
	Tag                    string              // yaml or json: which struct tag names the fields
	Strict                 bool                // reject unknown keys, as the loader does
	Docs                   map[string]string   // from Comments
	Enums                  map[string][]string // "Type.Field" -> allowed values
}

type generator struct {
	o    Options
	defs map[string]any
}

// Generate builds a JSON Schema (draft 2020-12) for root.
func Generate(root reflect.Type, o Options) map[string]any {
	g := &generator{o: o, defs: map[string]any{}}
	s := g.object(root)
	s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	s["$id"] = o.ID
	s["title"] = o.Title
	if o.Description != "" {
		s["description"] = o.Description
	}
	if len(g.defs) > 0 {
		s["$defs"] = g.defs
	}
	return s
}

func (g *generator) object(t reflect.Type) map[string]any {
	props := map[string]any{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get(g.o.Tag)
		name := strings.Split(tag, ",")[0]
		switch {
		case name == "-":
			continue
		case name == "" && g.o.Tag == "yaml":
			name = strings.ToLower(f.Name) // what the yaml decoder matches
		case name == "":
			name = f.Name
		}
		key := t.Name() + "." + f.Name
		s := g.typ(f.Type, key)
		if d := g.o.Docs[key]; d != "" {
			s["description"] = d
		}
		props[name] = s
	}
	out := map[string]any{"type": "object", "properties": props}
	if g.o.Strict {
		out["additionalProperties"] = false
	}
	return out
}

func (g *generator) typ(t reflect.Type, key string) map[string]any {
	s := g.base(t, key)
	// Go writes empty lists and maps, and missing objects, as null.
	if g.o.Tag == "json" && (t.Kind() == reflect.Slice || t.Kind() == reflect.Map || t.Kind() == reflect.Pointer) {
		return map[string]any{"anyOf": []any{s, map[string]any{"type": "null"}}}
	}
	return s
}

func (g *generator) base(t reflect.Type, key string) map[string]any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	enum := g.o.Enums[key]
	switch {
	case t == reflect.TypeOf(time.Time{}):
		return map[string]any{"type": "string", "format": "date-time"}
	case t.Kind() == reflect.String:
		s := map[string]any{"type": "string"}
		if len(enum) > 0 {
			s["enum"] = sorted(enum)
		}
		return s
	case t.Kind() == reflect.Bool:
		return map[string]any{"type": "boolean"}
	case t.Kind() >= reflect.Int && t.Kind() <= reflect.Uint64:
		return map[string]any{"type": "integer"}
	case t.Kind() == reflect.Float32 || t.Kind() == reflect.Float64:
		return map[string]any{"type": "number"}
	case t.Kind() == reflect.Slice || t.Kind() == reflect.Array:
		item := g.typ(t.Elem(), key)
		return map[string]any{"type": "array", "items": item}
	case t.Kind() == reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": g.typ(t.Elem(), key)}
	case t.Kind() == reflect.Struct:
		name := t.Name()
		if _, done := g.defs[name]; !done {
			g.defs[name] = map[string]any{} // reserve, for types that refer to themselves
			g.defs[name] = g.object(t)
		}
		return map[string]any{"$ref": "#/$defs/" + name}
	}
	return map[string]any{}
}

func sorted(xs []string) []string {
	out := append([]string(nil), xs...)
	sort.Strings(out)
	return out
}
