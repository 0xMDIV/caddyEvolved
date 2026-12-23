package i18nsync

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ServerTextUse is a text in the Go code that looks German.
type ServerTextUse struct{ Text, Pos string }

var (
	reVerb    = regexp.MustCompile(`%[-+#0]*[\d*]*(\.\d+)?[a-zA-Z]`)
	reValues  = regexp.MustCompile("\x00(\\s*\x00)*")
	reLetter  = regexp.MustCompile(`\{[a-z]\}`)
	reWord    = regexp.MustCompile(`\pL{3,}`)
	reGerman  = regexp.MustCompile(`[äöüßÄÖÜ„]|\b(und|oder|nicht|ist|der|die|das|den|dem|ein|eine|kein|keine|noch|wird|werden|für|mit|von|zu|aus|auf|bei|nur|ohne|erforderlich)\b`)
	reEnglish = regexp.MustCompile(`\b(the|and|with|for|only|per|by|its|is|are)\b`)
	reSingle  = regexp.MustCompile(`^\p{L}+$`)
)

// ServerTexts lists the German texts of the Go code below root, written the
// way the "server" part of the catalogs has them: values are {a}, {b} …, a
// multi-line text is one entry per line. Markup, comments in generated files
// and this package (a tool for developers) are left out. A word is German when the German
// catalog uses it and the English one does not.
func ServerTexts(root string, de, en Flat) ([]ServerTextUse, error) {
	words := func(f Flat) map[string]bool {
		m := map[string]bool{}
		for _, t := range f {
			for _, w := range reWord.FindAllString(t, -1) {
				m[strings.ToLower(w)] = true
			}
		}
		return m
	}
	german, english := words(de), words(en)
	isGerman := func(s string) bool {
		if reGerman.MatchString(s) {
			return true
		}
		if reEnglish.MatchString(s) || !strings.Contains(s, " ") && s != "" && !reSingle.MatchString(strings.TrimSpace(s)) {
			return false
		}
		for _, w := range reWord.FindAllString(s, -1) {
			if w = strings.ToLower(w); german[w] && !english[w] {
				return true
			}
		}
		return false
	}

	var out []ServerTextUse
	seen := map[string]bool{}
	fset := token.NewFileSet()
	add := func(t string, pos token.Pos) {
		if reVerb.MatchString(strings.ReplaceAll(t, "%%", "")) {
			t = reVerb.ReplaceAllString(strings.ReplaceAll(t, "%%", "\x01"), "\x00")
			t = strings.ReplaceAll(t, "\x01", "%")
		} else {
			t = strings.ReplaceAll(t, "%%", "%")
		}
		for _, l := range strings.Split(t, "\n") {
			n := 0
			l = strings.TrimSpace(reValues.ReplaceAllStringFunc(strings.TrimSpace(l), func(string) string {
				n++
				return "{" + string(rune('a'+n-1)) + "}"
			}))
			if seen[l] || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "<") || strings.HasPrefix(l, "{\"") || !isGerman(reLetter.ReplaceAllString(l, " ")) {
				continue
			}
			seen[l] = true
			p := fset.Position(pos)
			out = append(out, ServerTextUse{l, fmt.Sprintf("%s:%d", filepath.ToSlash(p.Filename), p.Line)})
		}
	}

	// calls visits the function calls inside an expression whose own text
	// has been taken already.
	var visit func(n ast.Node)
	calls := func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				visit(c)
				return false
			}
			return true
		})
	}
	visit = func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.Field:
				visit(x.Type) // struct tags are no texts
				return false
			case *ast.CallExpr:
				switch name := calledName(x); name {
				case "MustCompile", "Contains", "HasPrefix", "HasSuffix", "Index":
					return false
				}
			case *ast.BinaryExpr, *ast.BasicLit:
				if t, ok := joined(x.(ast.Expr)); ok {
					add(t, n.Pos())
					calls(n)
					return false
				}
			}
			return true
		})
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "i18nsync" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		visit(f)
		return nil
	})
	return out, err
}

func calledName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.Ident:
		return f.Name
	}
	return ""
}

// joined turns "a " + x + " b" into one text with \x00 for the values; ok
// says whether there was any literal in it.
func joined(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return joined(x.X)
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "\x00", false
		}
		t, _ := strconv.Unquote(x.Value)
		return t, true
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "\x00", false
		}
		a, la := joined(x.X)
		b, lb := joined(x.Y)
		return a + b, la || lb
	}
	return "\x00", false
}
