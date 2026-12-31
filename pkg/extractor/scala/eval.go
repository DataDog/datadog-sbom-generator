package scala

import (
	"maps"
	"strconv"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

const maxEvalDepth = 32

var simpleScalaEscapes = map[byte]byte{
	'n': '\n', 'r': '\r', 't': '\t', 'b': '\b',
	'f': '\f', '\\': '\\', '"': '"', '\'': '\'',
}

// ExprRef pairs an AST expression node with the parsed file, container scope,
// and optional lexical bindings (e.g. from Seq(...).map(...)) where it lives.
type ExprRef struct {
	Node  *treesitter.Node
	File  *ParsedFile
	Scope string
	Env   map[string]ExprRef
}

// Evaluator folds static Scala/sbt string and sequence expressions using a SymbolTable.
// It is immutable after construction and safe for concurrent calls.
type Evaluator struct {
	symbols               *SymbolTable
	scalaVersion          string
	thisBuildScalaVersion string
	globalScalaVersion    string
	scalaBinaryVersion    string
}

type evalState struct {
	depth    int
	visiting map[*Binding]bool
}

// NewEvaluator constructs an Evaluator backed by symbols.
func NewEvaluator(symbols *SymbolTable) *Evaluator { return &Evaluator{symbols: symbols} }

// WithScalaVersion returns a copy of e that resolves unqualified scalaVersion.value and
// scalaBinaryVersion.value against version.
func (e *Evaluator) WithScalaVersion(version string) *Evaluator {
	return e.WithScopedScalaVersions(version, "", "")
}

// WithScopedScalaVersions returns a copy of e that resolves scalaVersion.value and
// scalaBinaryVersion.value for the active project, ThisBuild, and Global scopes.
func (e *Evaluator) WithScopedScalaVersions(project, thisBuild, global string) *Evaluator {
	if e == nil {
		return nil
	}

	return &Evaluator{
		symbols:               e.symbols,
		scalaVersion:          project,
		thisBuildScalaVersion: thisBuild,
		globalScalaVersion:    global,
	}
}

// WithScalaBinaryVersion returns a copy of e that resolves scalaBinaryVersion.value
// without setting a full scalaVersion.value.
func (e *Evaluator) WithScalaBinaryVersion(binaryVersion string) *Evaluator {
	if e == nil {
		return nil
	}

	return &Evaluator{
		symbols:            e.symbols,
		scalaBinaryVersion: binaryVersion,
	}
}

// EvalString statically evaluates node to a string, returning ("", false) when unresolved.
func (e *Evaluator) EvalString(file *ParsedFile, scope string, node *treesitter.Node) (string, bool) {
	return e.EvalRefString(ExprRef{Node: node, File: file, Scope: scope})
}

// EvalRefString statically evaluates ref (including any lexical Env) to a string.
func (e *Evaluator) EvalRefString(ref ExprRef) (string, bool) {
	s, _, _, ok := e.EvalRefStringWithNode(ref)

	return s, ok
}

// EvalRefStringWithNode statically evaluates ref to a string and also returns the
// file and AST node where the resolved string value originates.
func (e *Evaluator) EvalRefStringWithNode(ref ExprRef) (string, *ParsedFile, *treesitter.Node, bool) {
	return e.evalStringWithNode(ref, &evalState{visiting: make(map[*Binding]bool)})
}

// EvalExprSeq statically evaluates node to a sequence of expression references.
func (e *Evaluator) EvalExprSeq(file *ParsedFile, scope string, node *treesitter.Node) ([]ExprRef, bool) {
	return e.EvalRefExprSeq(ExprRef{Node: node, File: file, Scope: scope})
}

// EvalRefExprSeq statically evaluates ref (including any lexical Env) to a sequence of expression references.
func (e *Evaluator) EvalRefExprSeq(ref ExprRef) ([]ExprRef, bool) {
	return e.evalExprSeq(ref, &evalState{visiting: make(map[*Binding]bool)})
}

// EvalStringSeq statically evaluates node to a slice of strings, failing if any element is unresolved.
func (e *Evaluator) EvalStringSeq(file *ParsedFile, scope string, node *treesitter.Node) ([]string, bool) {
	refs, ok := e.EvalExprSeq(file, scope, node)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		s, resolved := e.EvalRefString(ref)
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

func (e *Evaluator) evalStringWithNode(ref ExprRef, st *evalState) (string, *ParsedFile, *treesitter.Node, bool) {
	if e == nil || ref.File == nil || ref.Node == nil || st.depth >= maxEvalDepth {
		return "", nil, nil, false
	}
	st.depth++
	defer func() { st.depth-- }()

	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return "", nil, nil, false
	}

	switch node.Kind() {
	case "string":
		s, ok := decodeScalaString(node.Utf8Text(ref.File.Source))
		if !ok {
			return "", nil, nil, false
		}

		return s, ref.File, node, true
	case "interpolated_string_expression":
		s, ok := e.evalInterpolatedString(ref.withNode(node), st)
		if !ok {
			return "", nil, nil, false
		}

		return s, ref.File, node, true
	case "infix_expression":
		if op := node.ChildByFieldName("operator"); op == nil || op.Utf8Text(ref.File.Source) != "+" {
			return "", nil, nil, false
		}
		l, _, _, ok := e.evalStringWithNode(ref.withNode(node.ChildByFieldName("left")), st)
		if !ok {
			return "", nil, nil, false
		}
		r, _, _, ok := e.evalStringWithNode(ref.withNode(node.ChildByFieldName("right")), st)
		if !ok {
			return "", nil, nil, false
		}

		return l + r, ref.File, node, true
	case "call_expression":
		if inner, ok := unwrapDefSetting(node, ref.File.Source); ok {
			return e.evalStringWithNode(ref.withNode(inner), st)
		}
		if s, f, n, ok := e.evalSysGetOrElse(ref.withNode(node), st); ok {
			return s, f, n, true
		}
		if b, ok := e.resolveZeroArgCall(ref.File, ref.Scope, node); ok {
			if st.visiting[b] {
				return "", nil, nil, false
			}
			st.visiting[b] = true
			defer delete(st.visiting, b)

			return e.evalStringWithNode(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, st)
		}
	case "wildcard":
		if bound, ok := ref.Env["_"]; ok {
			return e.evalStringWithNode(bound, st)
		}
	case "identifier", "field_expression":
		if node.Kind() == "identifier" {
			if bound, ok := ref.Env[stripBackticks(node.Utf8Text(ref.File.Source))]; ok {
				return e.evalStringWithNode(bound, st)
			}
		}
		if b, ok := e.resolveRef(ref.File, ref.Scope, node); ok {
			if st.visiting[b] {
				return "", nil, nil, false
			}
			st.visiting[b] = true
			defer delete(st.visiting, b)

			return e.evalStringWithNode(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, st)
		}
		if node.Kind() == "field_expression" {
			field := node.ChildByFieldName("field")
			recv := node.ChildByFieldName("value")
			if isIdent(field, ref.File.Source, "value") {
				if v, ok := e.evalScalaVersionKey(recv, ref.File.Source); ok {
					return v, ref.File, node, true
				}

				return e.evalStringWithNode(ref.withNode(recv), st)
			}
			if isIdent(field, ref.File.Source, "head") {
				if items, ok := e.evalExprSeq(ref.withNode(recv), st); ok && len(items) > 0 {
					return e.evalStringWithNode(items[0], st)
				}
			}
		}
	}

	return "", nil, nil, false
}

func (e *Evaluator) evalScalaVersionKey(node *treesitter.Node, src []byte) (string, bool) {
	key, scope, ok := parseSettingKey(node, src)
	if !ok {
		return "", false
	}
	var version string
	switch scope {
	case "":
		version = e.scalaVersion
	case "ThisBuild":
		version = e.thisBuildScalaVersion
	case "Global":
		version = e.globalScalaVersion
	default:
		return "", false
	}
	switch key {
	case "scalaVersion":
		if version == "" {
			return "", false
		}

		return version, true
	case "scalaBinaryVersion":
		if version != "" {
			return scalaBinaryVersion(version), true
		}
		if e.scalaBinaryVersion != "" {
			return e.scalaBinaryVersion, true
		}

		return "", false
	default:
		return "", false
	}
}

func (e *Evaluator) evalInterpolatedString(ref ExprRef, st *evalState) (string, bool) {
	node, file := ref.Node, ref.File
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
			val, _, _, ok := e.evalStringWithNode(ref.withNode(children[0]), st)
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

func (e *Evaluator) evalSysGetOrElse(ref ExprRef, st *evalState) (string, *ParsedFile, *treesitter.Node, bool) {
	node, file := ref.Node, ref.File
	parts, ok := extractFieldPath(node.ChildByFieldName("function"), file.Source)
	if !ok {
		return "", nil, nil, false
	}
	if len(parts) == 4 && parts[0] == "scala" {
		parts = parts[1:]
	}
	if len(parts) != 3 || parts[0] != "sys" || (parts[1] != "env" && parts[1] != "props") || parts[2] != "getOrElse" {
		return "", nil, nil, false
	}
	args := collectCallArgs(node.ChildByFieldName("arguments"))
	if len(args) != 2 {
		return "", nil, nil, false
	}

	return e.evalStringWithNode(ref.withNode(args[1]), st)
}

func (e *Evaluator) evalExprSeq(ref ExprRef, st *evalState) ([]ExprRef, bool) {
	if e == nil || ref.File == nil || ref.Node == nil || st.depth >= maxEvalDepth {
		return nil, false
	}
	st.depth++
	defer func() { st.depth-- }()

	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return nil, false
	}
	file, scope := ref.File, ref.Scope

	switch node.Kind() {
	case "generic_function":
		if isSeqEmpty(node.ChildByFieldName("function"), file.Source) {
			return []ExprRef{}, true
		}
	case "wildcard":
		if bound, ok := ref.Env["_"]; ok {
			return e.evalExprSeq(bound, st)
		}
	case "identifier", "field_expression":
		if node.Kind() == "identifier" {
			if bound, ok := ref.Env[stripBackticks(node.Utf8Text(file.Source))]; ok {
				return e.evalExprSeq(bound, st)
			}
		}
		if isIdent(node, file.Source, "Nil") || isSeqEmpty(node, file.Source) {
			return []ExprRef{}, true
		}
		if b, ok := e.resolveRef(file, scope, node); ok {
			if st.visiting[b] {
				return nil, false
			}
			st.visiting[b] = true
			defer delete(st.visiting, b)

			return e.evalExprSeq(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, st)
		}
		if node.Kind() == "field_expression" && isIdent(node.ChildByFieldName("field"), file.Source, "value") {
			return e.evalExprSeq(ref.withNode(node.ChildByFieldName("value")), st)
		}
	case "call_expression":
		if inner, ok := unwrapDefSetting(node, file.Source); ok {
			return e.evalExprSeq(ref.withNode(inner), st)
		}
		if items, ok := e.evalMapCall(ref.withNode(node), st); ok {
			return items, true
		}
		if b, ok := e.resolveZeroArgCall(file, scope, node); ok {
			if st.visiting[b] {
				return nil, false
			}
			st.visiting[b] = true
			defer delete(st.visiting, b)

			return e.evalExprSeq(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, st)
		}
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
				sub, ok := e.evalExprSeq(ref.withNode(children[0]), st)
				if !ok {
					return nil, false
				}
				items = append(items, sub...)
			} else {
				items = append(items, ref.withNode(arg))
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
			l, ok := e.evalExprSeq(ref.withNode(left), st)
			if !ok {
				return nil, false
			}
			r, ok := e.evalExprSeq(ref.withNode(right), st)
			if !ok {
				return nil, false
			}

			return append(append([]ExprRef(nil), l...), r...), true
		case ":+":
			l, ok := e.evalExprSeq(ref.withNode(left), st)
			if !ok || right == nil {
				return nil, false
			}

			return append(append([]ExprRef(nil), l...), ref.withNode(right)), true
		case "+:", "::":
			r, ok := e.evalExprSeq(ref.withNode(right), st)
			if !ok || left == nil {
				return nil, false
			}

			return append([]ExprRef{ref.withNode(left)}, r...), true
		case "map":
			return e.evalMap(ref.withNode(left), ref.withNode(right), st)
		}
	}

	return nil, false
}

func (e *Evaluator) evalMapCall(ref ExprRef, st *evalState) ([]ExprRef, bool) {
	fn := ref.Node.ChildByFieldName("function")
	if fn != nil && fn.Kind() == "generic_function" {
		fn = fn.ChildByFieldName("function")
	}
	if fn == nil || fn.Kind() != "field_expression" || !isIdent(fn.ChildByFieldName("field"), ref.File.Source, "map") {
		return nil, false
	}
	argsNode := ref.Node.ChildByFieldName("arguments")
	if argsNode == nil {
		return nil, false
	}
	var fnArg *treesitter.Node
	if argsNode.Kind() == "case_block" {
		fnArg = argsNode
	} else {
		args := collectCallArgs(argsNode)
		if len(args) != 1 {
			return nil, false
		}
		fnArg = args[0]
	}

	return e.evalMap(ref.withNode(fn.ChildByFieldName("value")), ref.withNode(fnArg), st)
}

func (e *Evaluator) evalMap(recvRef ExprRef, fnRef ExprRef, st *evalState) ([]ExprRef, bool) {
	elems, ok := e.evalExprSeq(recvRef, st)
	if !ok {
		return nil, false
	}
	param, body, ok := parseUnaryMapper(fnRef.Node, fnRef.File.Source)
	if !ok {
		return nil, false
	}
	out := make([]ExprRef, 0, len(elems))
	for _, elem := range elems {
		childEnv := make(map[string]ExprRef, len(fnRef.Env)+1)
		maps.Copy(childEnv, fnRef.Env)
		childEnv[param] = elem
		out = append(out, ExprRef{Node: body, File: fnRef.File, Scope: fnRef.Scope, Env: childEnv})
	}

	return out, true
}

func (e *Evaluator) resolveZeroArgCall(file *ParsedFile, scope string, node *treesitter.Node) (*Binding, bool) {
	argsNode := node.ChildByFieldName("arguments")
	if argsNode == nil || argsNode.Kind() != "arguments" || len(collectCallArgs(argsNode)) != 0 {
		return nil, false
	}

	return e.resolveRef(file, scope, node.ChildByFieldName("function"))
}

// parseUnaryMapper parses a single-argument Scala function literal or placeholder expression
// (e.g. x => body, (x: String) => body, { case x => body }, "org" %% _ % v) into (paramName, bodyNode).
func parseUnaryMapper(node *treesitter.Node, src []byte) (string, *treesitter.Node, bool) {
	node = unwrapExpr(node)
	if node == nil || node.HasError() {
		return "", nil, false
	}
	switch node.Kind() {
	case "lambda_expression":
		return parseLambdaExpr(node, src)
	case "case_block":
		clauses := collectCallArgs(node)
		if len(clauses) != 1 || clauses[0].Kind() != "case_clause" {
			return "", nil, false
		}

		return parseCaseClause(clauses[0], src)
	default:
		if countFreeWildcards(node, src) == 1 {
			return "_", node, true
		}

		return "", nil, false
	}
}

func parseLambdaExpr(node *treesitter.Node, src []byte) (string, *treesitter.Node, bool) {
	if node.ChildByFieldName("type_parameters") != nil {
		return "", nil, false
	}
	var arrowIdx uint
	foundArrow := false
	for i := range node.ChildCount() {
		c := node.Child(i)
		if c != nil && !c.IsNamed() && c.Utf8Text(src) == "=>" {
			arrowIdx = i
			foundArrow = true

			break
		}
	}
	if !foundArrow {
		return "", nil, false
	}

	var preNamed []*treesitter.Node
	for i := range arrowIdx {
		if c := node.Child(i); c != nil && c.IsNamed() && !isCommentNode(c) {
			preNamed = append(preNamed, c)
		}
	}
	var postNamed []*treesitter.Node
	for i := arrowIdx + 1; i < node.ChildCount(); i++ {
		if c := node.Child(i); c != nil && c.IsNamed() && !isCommentNode(c) {
			postNamed = append(postNamed, c)
		}
	}
	if len(postNamed) != 1 || len(preNamed) == 0 {
		return "", nil, false
	}

	param, ok := extractLambdaParam(preNamed, src)
	if !ok {
		return "", nil, false
	}

	return param, postNamed[0], true
}

func extractLambdaParam(preNamed []*treesitter.Node, src []byte) (string, bool) {
	first := preNamed[0]
	switch first.Kind() {
	case "identifier":
		if len(preNamed) > 2 {
			return "", false
		}
		name := stripBackticks(first.Utf8Text(src))

		return name, name != ""
	case "wildcard":
		if len(preNamed) > 2 {
			return "", false
		}

		return "_", true
	case "bindings":
		if len(preNamed) != 1 {
			return "", false
		}
		bindings := collectCallArgs(first)
		if len(bindings) != 1 || bindings[0].Kind() != "binding" {
			return "", false
		}
		if nameNode := bindings[0].ChildByFieldName("name"); nameNode != nil && nameNode.Kind() == "identifier" {
			name := stripBackticks(nameNode.Utf8Text(src))

			return name, name != ""
		}
		for i := range bindings[0].NamedChildCount() {
			if c := bindings[0].NamedChild(i); c != nil && c.Kind() == "wildcard" {
				return "_", true
			}
		}
	}

	return "", false
}

func parseCaseClause(clause *treesitter.Node, src []byte) (string, *treesitter.Node, bool) {
	for i := range clause.NamedChildCount() {
		if c := clause.NamedChild(i); c != nil && c.Kind() == "guard" {
			return "", nil, false
		}
	}
	pattern := clause.ChildByFieldName("pattern")
	if pattern == nil {
		return "", nil, false
	}
	var param string
	switch pattern.Kind() {
	case "identifier":
		param = stripBackticks(pattern.Utf8Text(src))
	case "wildcard":
		param = "_"
	case "typed_pattern":
		p := pattern.ChildByFieldName("pattern")
		if p != nil && p.Kind() == "identifier" {
			param = stripBackticks(p.Utf8Text(src))
		} else if p != nil && p.Kind() == "wildcard" {
			param = "_"
		}
	}
	if param == "" {
		return "", nil, false
	}

	var arrowIdx uint
	foundArrow := false
	for i := range clause.ChildCount() {
		c := clause.Child(i)
		if c != nil && !c.IsNamed() && c.Utf8Text(src) == "=>" {
			arrowIdx = i
			foundArrow = true

			break
		}
	}
	if !foundArrow {
		return "", nil, false
	}
	var bodyNodes []*treesitter.Node
	for i := arrowIdx + 1; i < clause.ChildCount(); i++ {
		if c := clause.Child(i); c != nil && c.IsNamed() && !isCommentNode(c) {
			bodyNodes = append(bodyNodes, c)
		}
	}
	if len(bodyNodes) != 1 {
		return "", nil, false
	}

	return param, bodyNodes[0], true
}

func countFreeWildcards(node *treesitter.Node, src []byte) int {
	if node == nil {
		return 0
	}
	switch node.Kind() {
	case "wildcard":
		return 1
	case "lambda_expression", "case_block", "type_parameters", "type_arguments":
		return 0
	case "ascription_expression", "vararg":
		children := collectCallArgs(node)
		if len(children) >= 1 {
			return countFreeWildcards(children[0], src)
		}

		return 0
	case "call_expression":
		fn := node.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "generic_function" {
			fn = fn.ChildByFieldName("function")
		}
		if fn != nil && fn.Kind() == "field_expression" {
			if field := fn.ChildByFieldName("field"); field != nil {
				switch stripBackticks(field.Utf8Text(src)) {
				case "map", "flatMap", "filter", "filterNot", "collect", "foreach":
					// Higher-order method arguments introduce their own placeholder lambda scope.
					return countFreeWildcards(fn, src)
				}
			}
		}
	}
	total := 0
	for i := range node.NamedChildCount() {
		total += countFreeWildcards(node.NamedChild(i), src)
	}

	return total
}

func unwrapDefSetting(node *treesitter.Node, src []byte) (*treesitter.Node, bool) {
	if node == nil || node.Kind() != "call_expression" {
		return nil, false
	}
	fn := node.ChildByFieldName("function")
	if fn != nil && fn.Kind() == "generic_function" {
		fn = fn.ChildByFieldName("function")
	}
	if !hasPathSuffix(fn, src, "Def", "setting") {
		return nil, false
	}
	args := collectCallArgs(node.ChildByFieldName("arguments"))
	if len(args) != 1 {
		return nil, false
	}

	return args[0], true
}

func (r ExprRef) withNode(node *treesitter.Node) ExprRef {
	return ExprRef{Node: node, File: r.File, Scope: r.Scope, Env: r.Env}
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
