package scala

import (
	"strconv"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

const maxEvalDepth = 32

// ExprRef pairs an AST expression node with the parsed file and container scope where it lives.
type ExprRef struct {
	Node  *treesitter.Node
	File  *ParsedFile
	Scope string
}

// Evaluator folds static Scala/sbt string and sequence expressions using a SymbolTable.
// It is stateless and safe for concurrent calls.
type Evaluator struct {
	symbols *SymbolTable
}

type evalState struct {
	depth    int
	visiting map[*Binding]bool
}

// NewEvaluator constructs an Evaluator backed by symbols.
func NewEvaluator(symbols *SymbolTable) *Evaluator {
	return &Evaluator{symbols: symbols}
}

// EvalString statically evaluates node to a string, returning ("", false) when unresolved.
func (e *Evaluator) EvalString(file *ParsedFile, scope string, node *treesitter.Node) (string, bool) {
	return e.evalString(file, scope, node, &evalState{visiting: make(map[*Binding]bool)})
}

// EvalExprSeq statically evaluates node to a sequence of expression references.
func (e *Evaluator) EvalExprSeq(file *ParsedFile, scope string, node *treesitter.Node) ([]ExprRef, bool) {
	return e.evalExprSeq(file, scope, node, &evalState{visiting: make(map[*Binding]bool)})
}

// EvalStringSeq statically evaluates node to a slice of strings, failing if any element is unresolved.
func (e *Evaluator) EvalStringSeq(file *ParsedFile, scope string, node *treesitter.Node) ([]string, bool) {
	refs, ok := e.EvalExprSeq(file, scope, node)
	if !ok {
		return nil, false
	}

	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		s, resolved := e.EvalString(ref.File, ref.Scope, ref.Node)
		if !resolved {
			return nil, false
		}
		out = append(out, s)
	}

	return out, true
}

func (e *Evaluator) evalString(file *ParsedFile, scope string, node *treesitter.Node, st *evalState) (string, bool) {
	if e == nil || file == nil || node == nil || st.depth >= maxEvalDepth {
		return "", false
	}
	st.depth++
	defer func() { st.depth-- }()

	node = unwrapExpr(node)
	if node == nil || node.HasError() {
		return "", false
	}

	switch node.Kind() {
	case "string":
		return decodeScalaString(node.Utf8Text(file.Source))
	case "interpolated_string_expression":
		return e.evalInterpolatedString(file, scope, node, st)
	case "infix_expression":
		op := node.ChildByFieldName("operator")
		if op == nil || op.Utf8Text(file.Source) != "+" {
			return "", false
		}
		left, ok := e.evalString(file, scope, node.ChildByFieldName("left"), st)
		if !ok {
			return "", false
		}
		right, ok := e.evalString(file, scope, node.ChildByFieldName("right"), st)
		if !ok {
			return "", false
		}

		return left + right, true
	case "call_expression":
		return e.evalSysGetOrElse(file, scope, node, st)
	case "identifier":
		if e.symbols == nil {
			return "", false
		}
		b, ok := e.symbols.Resolve(file, scope, node.Utf8Text(file.Source))
		if !ok {
			return "", false
		}

		return e.evalBindingString(b, st)
	case "field_expression":
		if e.symbols != nil {
			if parts, ok := extractFieldPath(node, file.Source); ok {
				if b, found := e.symbols.ResolveQualified(file, scope, parts); found {
					return e.evalBindingString(b, st)
				}
			}
		}
		if field := node.ChildByFieldName("field"); field != nil && stripBackticks(field.Utf8Text(file.Source)) == "value" {
			return e.evalString(file, scope, node.ChildByFieldName("value"), st)
		}

		return "", false
	default:
		return "", false
	}
}

func (e *Evaluator) evalBindingString(b *Binding, st *evalState) (string, bool) {
	if b == nil || st.visiting[b] {
		return "", false
	}
	st.visiting[b] = true
	defer delete(st.visiting, b)

	return e.evalString(b.File, b.Scope, b.ValueNode, st)
}

func (e *Evaluator) evalInterpolatedString(file *ParsedFile, scope string, node *treesitter.Node, st *evalState) (string, bool) {
	interp := node.ChildByFieldName("interpolator")
	if interp == nil || interp.Utf8Text(file.Source) != "s" {
		return "", false
	}

	var strNode *treesitter.Node
	for i := range node.NamedChildCount() {
		if c := node.NamedChild(i); c != nil && c.Kind() == "interpolated_string" {
			strNode = c

			break
		}
	}
	if strNode == nil {
		return "", false
	}

	raw := strNode.Utf8Text(file.Source)
	delimLen := 0
	triple := false
	switch {
	case strings.HasPrefix(raw, `"""`) && strings.HasSuffix(raw, `"""`) && len(raw) >= 6:
		delimLen = 3
		triple = true
	case strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`) && len(raw) >= 2:
		delimLen = 1
	default:
		return "", false
	}

	contentStart := strNode.StartByte() + uint(delimLen)
	contentEnd := strNode.EndByte() - uint(delimLen)
	cursor := contentStart

	var out strings.Builder
	for i := range strNode.NamedChildCount() {
		c := strNode.NamedChild(i)
		if c == nil || c.StartByte() < contentStart || c.EndByte() > contentEnd {
			continue
		}
		if c.StartByte() > cursor {
			seg := string(file.Source[cursor:c.StartByte()])
			if !triple {
				seg = decodeScalaEscapes(seg)
			}
			out.WriteString(seg)
		}

		switch c.Kind() {
		case "escape_sequence":
			esc := c.Utf8Text(file.Source)
			switch esc {
			case "$$":
				out.WriteByte('$')
			case `$"`:
				out.WriteByte('"')
			default:
				if triple {
					out.WriteString(esc)
				} else {
					out.WriteString(decodeScalaEscapes(esc))
				}
			}
		case "interpolation":
			if c.NamedChildCount() != 1 {
				return "", false
			}
			val, ok := e.evalString(file, scope, c.NamedChild(0), st)
			if !ok {
				return "", false
			}
			out.WriteString(val)
		default:
			return "", false
		}
		cursor = c.EndByte()
	}

	if cursor < contentEnd {
		seg := string(file.Source[cursor:contentEnd])
		if !triple {
			seg = decodeScalaEscapes(seg)
		}
		out.WriteString(seg)
	}

	return out.String(), true
}

func (e *Evaluator) evalSysGetOrElse(file *ParsedFile, scope string, node *treesitter.Node, st *evalState) (string, bool) {
	parts, ok := extractFieldPath(node.ChildByFieldName("function"), file.Source)
	if !ok {
		return "", false
	}
	if len(parts) == 4 && parts[0] == "scala" {
		parts = parts[1:]
	}
	if len(parts) != 3 || parts[0] != "sys" || (parts[1] != "env" && parts[1] != "props") || parts[2] != "getOrElse" {
		return "", false
	}

	args := node.ChildByFieldName("arguments")
	if args == nil || args.NamedChildCount() != 2 {
		return "", false
	}

	return e.evalString(file, scope, args.NamedChild(1), st)
}

func (e *Evaluator) evalExprSeq(file *ParsedFile, scope string, node *treesitter.Node, st *evalState) ([]ExprRef, bool) {
	if e == nil || file == nil || node == nil || st.depth >= maxEvalDepth {
		return nil, false
	}
	st.depth++
	defer func() { st.depth-- }()

	node = unwrapExpr(node)
	if node == nil || node.HasError() {
		return nil, false
	}

	switch node.Kind() {
	case "identifier":
		name := stripBackticks(node.Utf8Text(file.Source))
		if name == "Nil" {
			return []ExprRef{}, true
		}
		if e.symbols == nil {
			return nil, false
		}
		b, ok := e.symbols.Resolve(file, scope, name)
		if !ok {
			return nil, false
		}

		return e.evalBindingSeq(b, st)
	case "generic_function":
		if isSeqEmpty(node.ChildByFieldName("function"), file.Source) {
			return []ExprRef{}, true
		}

		return nil, false
	case "field_expression":
		if isSeqEmpty(node, file.Source) {
			return []ExprRef{}, true
		}
		if e.symbols != nil {
			if parts, ok := extractFieldPath(node, file.Source); ok {
				if b, found := e.symbols.ResolveQualified(file, scope, parts); found {
					return e.evalBindingSeq(b, st)
				}
			}
		}
		if field := node.ChildByFieldName("field"); field != nil && stripBackticks(field.Utf8Text(file.Source)) == "value" {
			return e.evalExprSeq(file, scope, node.ChildByFieldName("value"), st)
		}

		return nil, false
	case "call_expression":
		if !isSeqConstructor(node.ChildByFieldName("function"), file.Source) {
			return nil, false
		}
		args := node.ChildByFieldName("arguments")
		if args == nil {
			return []ExprRef{}, true
		}
		items := make([]ExprRef, 0, args.NamedChildCount())
		for i := range args.NamedChildCount() {
			arg := args.NamedChild(i)
			if arg == nil {
				continue
			}
			if arg.Kind() == "vararg" && arg.NamedChildCount() >= 1 {
				sub, ok := e.evalExprSeq(file, scope, arg.NamedChild(0), st)
				if !ok {
					return nil, false
				}
				items = append(items, sub...)
			} else {
				items = append(items, ExprRef{Node: arg, File: file, Scope: scope})
			}
		}

		return items, true
	case "infix_expression":
		op := node.ChildByFieldName("operator")
		if op == nil {
			return nil, false
		}
		left := node.ChildByFieldName("left")
		right := node.ChildByFieldName("right")
		switch op.Utf8Text(file.Source) {
		case "++":
			l, ok := e.evalExprSeq(file, scope, left, st)
			if !ok {
				return nil, false
			}
			r, ok := e.evalExprSeq(file, scope, right, st)
			if !ok {
				return nil, false
			}

			return append(append([]ExprRef(nil), l...), r...), true
		case ":+":
			l, ok := e.evalExprSeq(file, scope, left, st)
			if !ok || right == nil {
				return nil, false
			}

			return append(append([]ExprRef(nil), l...), ExprRef{Node: right, File: file, Scope: scope}), true
		case "+:":
			r, ok := e.evalExprSeq(file, scope, right, st)
			if !ok || left == nil {
				return nil, false
			}
			out := make([]ExprRef, 0, len(r)+1)
			out = append(out, ExprRef{Node: left, File: file, Scope: scope})

			return append(out, r...), true
		default:
			return nil, false
		}
	default:
		return nil, false
	}
}

func (e *Evaluator) evalBindingSeq(b *Binding, st *evalState) ([]ExprRef, bool) {
	if b == nil || st.visiting[b] {
		return nil, false
	}
	st.visiting[b] = true
	defer delete(st.visiting, b)

	return e.evalExprSeq(b.File, b.Scope, b.ValueNode, st)
}

func unwrapExpr(node *treesitter.Node) *treesitter.Node {
	for node != nil {
		switch node.Kind() {
		case "parenthesized_expression", "block":
			if node.NamedChildCount() != 1 {
				return node
			}
			node = node.NamedChild(0)
		case "ascription_expression":
			if node.NamedChildCount() < 1 {
				return node
			}
			node = node.NamedChild(0)
		default:
			return node
		}
	}

	return nil
}

func extractFieldPath(node *treesitter.Node, src []byte) ([]string, bool) {
	node = unwrapParens(node)
	if node == nil {
		return nil, false
	}
	switch node.Kind() {
	case "identifier":
		name := stripBackticks(node.Utf8Text(src))
		if name == "" {
			return nil, false
		}

		return []string{name}, true
	case "field_expression":
		prefix, ok := extractFieldPath(node.ChildByFieldName("value"), src)
		if !ok {
			return nil, false
		}
		field := node.ChildByFieldName("field")
		if field == nil {
			return nil, false
		}
		name := stripBackticks(field.Utf8Text(src))
		if name == "" {
			return nil, false
		}

		return append(prefix, name), true
	default:
		return nil, false
	}
}

func isSeqTypeName(parts []string) bool {
	if len(parts) == 0 {
		return false
	}
	last := parts[len(parts)-1]
	if last != "Seq" && last != "List" && last != "Vector" {
		return false
	}
	prefix := strings.Join(parts[:len(parts)-1], ".")

	return prefix == "" || prefix == "scala" || prefix == "scala.collection" || prefix == "scala.collection.immutable"
}

func isSeqConstructor(fn *treesitter.Node, src []byte) bool {
	if fn == nil {
		return false
	}
	if fn.Kind() == "generic_function" {
		fn = fn.ChildByFieldName("function")
	}
	parts, ok := extractFieldPath(fn, src)
	if !ok {
		return false
	}
	if len(parts) >= 2 && parts[len(parts)-1] == "apply" {
		parts = parts[:len(parts)-1]
	}

	return isSeqTypeName(parts)
}

func isSeqEmpty(node *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(node, src)
	if !ok || len(parts) < 2 || parts[len(parts)-1] != "empty" {
		return false
	}

	return isSeqTypeName(parts[:len(parts)-1])
}

func decodeScalaString(raw string) (string, bool) {
	if strings.HasPrefix(raw, `"""`) && strings.HasSuffix(raw, `"""`) && len(raw) >= 6 {
		return raw[3 : len(raw)-3], true
	}
	if strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`) && len(raw) >= 2 {
		return decodeScalaEscapes(raw[1 : len(raw)-1]), true
	}

	return "", false
}

func decodeScalaEscapes(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])

			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case '\\':
			b.WriteByte('\\')
		case '"':
			b.WriteByte('"')
		case '\'':
			b.WriteByte('\'')
		case 'u':
			if i+4 < len(s) {
				if code, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(code))
					i += 4

					continue
				}
			}
			b.WriteString("\\u")
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}

	return b.String()
}
