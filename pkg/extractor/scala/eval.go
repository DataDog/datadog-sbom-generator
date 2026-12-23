package scala

import (
	"strconv"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

const maxEvalDepth = 32

var simpleScalaEscapes = map[byte]byte{
	'n': '\n', 'r': '\r', 't': '\t', 'b': '\b',
	'f': '\f', '\\': '\\', '"': '"', '\'': '\'',
}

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
func NewEvaluator(symbols *SymbolTable) *Evaluator { return &Evaluator{symbols: symbols} }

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

func (e *Evaluator) resolveRef(file *ParsedFile, scope string, node *treesitter.Node) (*Binding, bool) {
	if e == nil || e.symbols == nil || file == nil || node == nil {
		return nil, false
	}
	parts, ok := extractFieldPath(node, file.Source)
	if !ok {
		return nil, false
	}

	return e.symbols.ResolveQualified(file, scope, parts)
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
		if op := node.ChildByFieldName("operator"); op == nil || op.Utf8Text(file.Source) != "+" {
			return "", false
		}
		l, ok := e.evalString(file, scope, node.ChildByFieldName("left"), st)
		if !ok {
			return "", false
		}
		r, ok := e.evalString(file, scope, node.ChildByFieldName("right"), st)
		if !ok {
			return "", false
		}

		return l + r, true
	case "call_expression":
		return e.evalSysGetOrElse(file, scope, node, st)
	case "identifier", "field_expression":
		if b, ok := e.resolveRef(file, scope, node); ok {
			if st.visiting[b] {
				return "", false
			}
			st.visiting[b] = true
			defer delete(st.visiting, b)

			return e.evalString(b.File, b.Scope, b.ValueNode, st)
		}
		if node.Kind() == "field_expression" {
			field := node.ChildByFieldName("field")
			recv := node.ChildByFieldName("value")
			if isIdent(field, file.Source, "value") {
				return e.evalString(file, scope, recv, st)
			}
			if isIdent(field, file.Source, "head") {
				if items, ok := e.evalExprSeq(file, scope, recv, st); ok && len(items) > 0 {
					return e.evalString(items[0].File, items[0].Scope, items[0].Node, st)
				}
			}
		}
	}

	return "", false
}

func (e *Evaluator) evalInterpolatedString(file *ParsedFile, scope string, node *treesitter.Node, st *evalState) (string, bool) {
	if !isIdent(node.ChildByFieldName("interpolator"), file.Source, "s") {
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
	var delimLen uint
	switch {
	case strings.HasPrefix(raw, `"""`) && strings.HasSuffix(raw, `"""`) && len(raw) >= 6:
		delimLen = 3
	case strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`) && len(raw) >= 2:
		delimLen = 1
	default:
		return "", false
	}

	contentStart, contentEnd := strNode.StartByte()+delimLen, strNode.EndByte()-delimLen
	cursor := contentStart
	var out strings.Builder
	writeLiteral := func(seg string) {
		out.WriteString(decodeScalaEscapes(seg))
	}

	for i := range strNode.NamedChildCount() {
		c := strNode.NamedChild(i)
		if c == nil || c.StartByte() < contentStart || c.EndByte() > contentEnd {
			continue
		}
		if c.StartByte() > cursor {
			writeLiteral(string(file.Source[cursor:c.StartByte()]))
		}
		switch c.Kind() {
		case "escape_sequence":
			switch esc := c.Utf8Text(file.Source); esc {
			case "$$":
				out.WriteByte('$')
			case `$"`:
				out.WriteByte('"')
			default:
				writeLiteral(esc)
			}
		case "interpolation":
			children := collectCallArgs(c)
			if len(children) != 1 {
				return "", false
			}
			val, ok := e.evalString(file, scope, children[0], st)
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
		writeLiteral(string(file.Source[cursor:contentEnd]))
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
	args := collectCallArgs(node.ChildByFieldName("arguments"))
	if len(args) != 2 {
		return "", false
	}

	return e.evalString(file, scope, args[1], st)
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
	case "generic_function":
		if isSeqEmpty(node.ChildByFieldName("function"), file.Source) {
			return []ExprRef{}, true
		}
	case "identifier", "field_expression":
		if isIdent(node, file.Source, "Nil") || isSeqEmpty(node, file.Source) {
			return []ExprRef{}, true
		}
		if b, ok := e.resolveRef(file, scope, node); ok {
			if st.visiting[b] {
				return nil, false
			}
			st.visiting[b] = true
			defer delete(st.visiting, b)

			return e.evalExprSeq(b.File, b.Scope, b.ValueNode, st)
		}
		if node.Kind() == "field_expression" && isIdent(node.ChildByFieldName("field"), file.Source, "value") {
			return e.evalExprSeq(file, scope, node.ChildByFieldName("value"), st)
		}
	case "call_expression":
		if !isSeqConstructor(node.ChildByFieldName("function"), file.Source) {
			return nil, false
		}
		args := collectCallArgs(node.ChildByFieldName("arguments"))
		items := make([]ExprRef, 0, len(args))
		for _, arg := range args {
			if arg.Kind() == "vararg" {
				children := collectCallArgs(arg)
				if len(children) < 1 {
					return nil, false
				}
				sub, ok := e.evalExprSeq(file, scope, children[0], st)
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
		left, right := node.ChildByFieldName("left"), node.ChildByFieldName("right")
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
		case "+:", "::":
			r, ok := e.evalExprSeq(file, scope, right, st)
			if !ok || left == nil {
				return nil, false
			}

			return append([]ExprRef{{Node: left, File: file, Scope: scope}}, r...), true
		}
	}

	return nil, false
}

func unwrapExpr(node *treesitter.Node) *treesitter.Node {
	for node != nil {
		switch node.Kind() {
		case "parenthesized_expression", "block", "indented_block":
			children := collectCallArgs(node)
			if len(children) != 1 {
				return node
			}
			node = children[0]
		case "ascription_expression":
			children := collectCallArgs(node)
			if len(children) < 1 {
				return node
			}
			node = children[0]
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
		if name := stripBackticks(node.Utf8Text(src)); name != "" {
			return []string{name}, true
		}
	case "field_expression":
		prefix, ok := extractFieldPath(node.ChildByFieldName("value"), src)
		field := node.ChildByFieldName("field")
		if ok && field != nil {
			if name := stripBackticks(field.Utf8Text(src)); name != "" {
				return append(prefix, name), true
			}
		}
	}

	return nil, false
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

	return ok && len(parts) >= 2 && parts[len(parts)-1] == "empty" && isSeqTypeName(parts[:len(parts)-1])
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
		if rep, ok := simpleScalaEscapes[s[i]]; ok {
			b.WriteByte(rep)
		} else if s[i] == 'u' && i+4 < len(s) {
			if code, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
				b.WriteRune(rune(code))
				i += 4

				continue
			}
			b.WriteString("\\u")
		} else {
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}

	return b.String()
}
