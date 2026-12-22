package scala

import (
	"maps"
	"strconv"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

const (
	// maxEvalDepth bounds recursive eval/resolveExpr/expandSeq call frames
	// (each symbol indirection consumes roughly 2 frames).
	maxEvalDepth = 128
	maxListItems = 10000
)

// ValueKind identifies the static type of an evaluated Value.
type ValueKind int

const (
	// ValueUnresolved indicates an expression could not be statically evaluated.
	ValueUnresolved ValueKind = iota
	// ValueString holds a statically resolved string.
	ValueString
	// ValueBool holds a statically resolved boolean.
	ValueBool
	// ValueList holds a statically resolved sequence of values.
	ValueList
)

// Value represents the result of statically evaluating a Scala/sbt expression.
type Value struct {
	Kind ValueKind
	Str  string
	Bool bool
	List []Value
}

// IsResolved reports whether the value was statically resolved.
func (v Value) IsResolved() bool {
	return v.Kind != ValueUnresolved
}

// StringValue returns the string value when Kind is ValueString.
func (v Value) StringValue() (string, bool) {
	if v.Kind != ValueString {
		return "", false
	}

	return v.Str, true
}

// StringList returns the list elements as strings when Kind is ValueList and every element is a ValueString.
func (v Value) StringList() ([]string, bool) {
	if v.Kind != ValueList {
		return nil, false
	}

	out := make([]string, 0, len(v.List))
	for _, elem := range v.List {
		if elem.Kind != ValueString {
			return nil, false
		}
		out = append(out, elem.Str)
	}

	return out, true
}

// BoundExpr pairs an AST node with the lexical context and local environment needed to evaluate it.
type BoundExpr struct {
	File      *ParsedFile
	Node      *treesitter.Node
	Scope     []string
	ScopeNode *ScopeNode
	Env       map[string]Value
}

// Context converts a BoundExpr into an EvalContext.
func (b BoundExpr) Context() EvalContext {
	return EvalContext{
		File:      b.File,
		Scope:     b.Scope,
		ScopeNode: b.ScopeNode,
		Env:       b.Env,
	}
}

func boundExprFromCtx(ctx EvalContext, node *treesitter.Node) BoundExpr {
	return BoundExpr{
		File:      ctx.File,
		Node:      node,
		Scope:     ctx.Scope,
		ScopeNode: ctx.ScopeNode,
		Env:       ctx.Env,
	}
}

func symbolEvalContext(sym *Symbol, env map[string]Value) EvalContext {
	ctx := sym.EvalContext()
	ctx.Env = env

	return ctx
}

func isShadowedByEnv(env map[string]Value, first string) bool {
	if first == "_root_" {
		return false
	}
	_, shadowed := env[first]

	return shadowed
}

// Evaluator statically evaluates Scala/sbt expressions against a shared SymbolTable.
// Evaluator is safe for concurrent use by multiple goroutines.
type Evaluator struct {
	table *SymbolTable
}

type evalState struct {
	active                map[string]bool
	depth                 int
	currentScope          SettingScope
	currentProject        string
	assignments           []SettingAssignment
	assignmentsCollected  bool
	collectingAssignments bool
}

func newEvalState() *evalState {
	return &evalState{
		active: make(map[string]bool),
	}
}

// NewEvaluator creates a new static expression evaluator backed by table.
func NewEvaluator(table *SymbolTable) *Evaluator {
	return &Evaluator{table: table}
}

// Eval statically evaluates node in ctx. Returns Value{Kind: ValueUnresolved} when the
// expression cannot be statically evaluated or hits a cycle/depth/size guard.
func (e *Evaluator) Eval(ctx EvalContext, node *treesitter.Node) Value {
	if e == nil || ctx.File == nil {
		return Value{}
	}

	return e.eval(ctx, node, newEvalState())
}

// EvalString statically evaluates node in ctx and returns its string value.
func (e *Evaluator) EvalString(ctx EvalContext, node *treesitter.Node) (string, bool) {
	return e.Eval(ctx, node).StringValue()
}

// EvalStringList statically evaluates node in ctx and returns its string list value.
func (e *Evaluator) EvalStringList(ctx EvalContext, node *treesitter.Node) ([]string, bool) {
	return e.Eval(ctx, node).StringList()
}

// ResolveExpr follows val/lazy val/def bindings, Def.setting, .value, blocks, and .getOrElse
// down to the underlying AST expression paired with its defining lexical context and bound Env.
func (e *Evaluator) ResolveExpr(ctx EvalContext, node *treesitter.Node) (BoundExpr, bool) {
	if e == nil || ctx.File == nil {
		return BoundExpr{}, false
	}

	return e.resolveExpr(ctx, node, newEvalState())
}

// ExpandSeq expands sequence expressions (Seq/List/Vector/Set/Array/Nil, Def.settings,
// ++, ::, +:, :+, .flatten, .map) into individual BoundExpr items preserving each item's
// lexical scope and Env.
func (e *Evaluator) ExpandSeq(ctx EvalContext, node *treesitter.Node) ([]BoundExpr, bool) {
	if e == nil || ctx.File == nil {
		return nil, false
	}

	return e.expandSeq(ctx, node, newEvalState())
}

func (e *Evaluator) eval(ctx EvalContext, node *treesitter.Node, state *evalState) Value {
	if state.depth >= maxEvalDepth || ctx.File == nil {
		return Value{}
	}

	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return Value{}
	}

	state.depth++
	defer func() { state.depth-- }()

	switch node.Kind() {
	case "string":
		return Value{Kind: ValueString, Str: decodeScalaStringLiteral(node.Utf8Text(ctx.File.Source))}
	case "boolean_literal":
		return Value{Kind: ValueBool, Bool: node.Utf8Text(ctx.File.Source) == "true"}
	case "interpolated_string_expression":
		return e.evalInterpolatedString(ctx, node, state)
	case "wildcard":
		if v, ok := ctx.Env["_"]; ok {
			return v
		}

		return Value{}
	case "identifier":
		return e.evalIdentifier(ctx, node, state)
	case "block", "indented_block":
		return e.evalBlock(ctx, node, state)
	case "generic_function":
		return e.evalGenericFunction(ctx, node, state)
	case "field_expression":
		return e.evalFieldExpression(ctx, node, state)
	case "infix_expression":
		return e.evalInfixExpression(ctx, node, state)
	case "call_expression":
		return e.evalCallExpression(ctx, node, state)
	default:
		return Value{}
	}
}

func (e *Evaluator) evalIdentifier(ctx EvalContext, node *treesitter.Node, state *evalState) Value {
	name := unquoteIdentifier(node.Utf8Text(ctx.File.Source))
	if name == "" {
		return Value{}
	}

	if v, ok := ctx.Env[name]; ok {
		return v
	}

	if name == "Nil" {
		return Value{Kind: ValueList}
	}

	if e.table != nil {
		if sym, ok := e.table.Resolve(ctx, name); ok {
			return e.evalSymbol(sym, nil, ctx, state)
		}
	}

	return Value{}
}

func (e *Evaluator) evalSymbol(sym *Symbol, args []*treesitter.Node, callerCtx EvalContext, state *evalState) Value {
	if sym == nil || sym.Kind == SymbolObject || sym.ExprNode == nil {
		return Value{}
	}
	if state.active[sym.ID] {
		return Value{}
	}

	if sym.Kind == SymbolVal {
		if len(args) > 0 {
			return Value{}
		}
		state.active[sym.ID] = true
		defer delete(state.active, sym.ID)

		return e.eval(sym.EvalContext(), sym.ExprNode, state)
	}

	// SymbolDef
	boundEnv, ok := e.bindDefArgs(sym, args, callerCtx, state)
	if !ok {
		return Value{}
	}

	state.active[sym.ID] = true
	defer delete(state.active, sym.ID)

	return e.eval(symbolEvalContext(sym, boundEnv), sym.ExprNode, state)
}

func (e *Evaluator) bindDefArgs(
	sym *Symbol,
	args []*treesitter.Node,
	callerCtx EvalContext,
	state *evalState,
) (map[string]Value, bool) {
	if len(args) > len(sym.Params) {
		return nil, false
	}
	if len(sym.Params) == 0 {
		return nil, true
	}

	boundEnv := make(map[string]Value, len(sym.Params))
	for i, param := range sym.Params {
		if i < len(args) {
			val := e.eval(callerCtx, args[i], state)
			if !val.IsResolved() {
				return nil, false
			}
			boundEnv[param.Name] = val

			continue
		}

		if param.DefaultNode == nil {
			return nil, false
		}
		val := e.eval(symbolEvalContext(sym, boundEnv), param.DefaultNode, state)
		if !val.IsResolved() {
			return nil, false
		}
		boundEnv[param.Name] = val
	}

	return boundEnv, true
}

func (e *Evaluator) evalBlock(ctx EvalContext, node *treesitter.Node, state *evalState) Value {
	blockCtx, lastExpr, ok := e.prepareBlock(ctx, node, state)
	if !ok {
		return Value{}
	}

	return e.eval(blockCtx, lastExpr, state)
}

func (e *Evaluator) prepareBlock(ctx EvalContext, node *treesitter.Node, state *evalState) (EvalContext, *treesitter.Node, bool) {
	children := nonCommentNamedChildren(node)
	if len(children) == 0 {
		return EvalContext{}, nil, false
	}

	blockCtx := ctx
	envCloned := false
	var lastExpr *treesitter.Node

	for _, child := range children {
		if isErrorOrMissing(child) {
			return EvalContext{}, nil, false
		}
		switch child.Kind() {
		case "val_definition":
			if !envCloned {
				blockCtx.Env = cloneEnv(ctx.Env)
				envCloned = true
			}
			e.bindLocalVal(blockCtx, child, state)

			continue
		case "var_definition":
			if !envCloned {
				blockCtx.Env = cloneEnv(ctx.Env)
				envCloned = true
			}
			// Conservatively mark mutable local vars unresolved so later assignments
			// (including conditional ones) cannot leave a stale initializer value.
			bindPatternUnresolved(blockCtx, child.ChildByFieldName("pattern"))

			continue
		case "function_definition", "def_definition", "object_definition", "class_definition", "trait_definition":
			if !envCloned {
				blockCtx.Env = cloneEnv(ctx.Env)
				envCloned = true
			}
			shadowNamedDecl(blockCtx, child)

			continue
		case "import_declaration":
			continue
		}
		lastExpr = child
	}

	if lastExpr == nil {
		return EvalContext{}, nil, false
	}

	return blockCtx, lastExpr, true
}

func shadowNamedDecl(ctx EvalContext, node *treesitter.Node) {
	nameNode := node.ChildByFieldName("name")
	if isErrorOrMissing(nameNode) {
		return
	}
	name := unquoteIdentifier(nameNode.Utf8Text(ctx.File.Source))
	if name != "" && name != "_" {
		ctx.Env[name] = Value{}
	}
}

func (e *Evaluator) bindLocalVal(ctx EvalContext, node *treesitter.Node, state *evalState) {
	pattern := unwrapParens(node.ChildByFieldName("pattern"))
	if isErrorOrMissing(pattern) {
		return
	}
	valueNode := node.ChildByFieldName("value")
	if isErrorOrMissing(valueNode) {
		bindPatternUnresolved(ctx, pattern)

		return
	}

	e.bindLocalPattern(ctx, pattern, valueNode, state)
}

func (e *Evaluator) bindLocalPattern(
	ctx EvalContext,
	pattern *treesitter.Node,
	valueNode *treesitter.Node,
	state *evalState,
) {
	pattern = unwrapParens(pattern)
	if isErrorOrMissing(pattern) {
		return
	}

	switch pattern.Kind() {
	case "identifier":
		name := unquoteIdentifier(pattern.Utf8Text(ctx.File.Source))
		if name == "" || name == "_" {
			return
		}
		// Always bind the local name (even as ValueUnresolved) so a non-evaluable
		// local initializer shadows any outer symbol instead of falling through to it.
		ctx.Env[name] = e.eval(ctx, valueNode, state)
	case "typed_pattern":
		inner := pattern.ChildByFieldName("pattern")
		if inner == nil && pattern.NamedChildCount() > 0 {
			inner = pattern.NamedChild(0)
		}
		e.bindLocalPattern(ctx, inner, valueNode, state)
	case "tuple_pattern":
		unwrappedVal := unwrapParensOrSingleBlock(valueNode)
		if unwrappedVal == nil || unwrappedVal.Kind() != "tuple_expression" {
			bindPatternUnresolved(ctx, pattern)

			return
		}
		pats := nonCommentNamedChildren(pattern)
		vals := nonCommentNamedChildren(unwrappedVal)
		if len(pats) != len(vals) {
			bindPatternUnresolved(ctx, pattern)

			return
		}
		for i := range pats {
			e.bindLocalPattern(ctx, pats[i], vals[i], state)
		}
	default:
		bindPatternUnresolved(ctx, pattern)
	}
}

func bindPatternUnresolved(ctx EvalContext, pattern *treesitter.Node) {
	pattern = unwrapParens(pattern)
	if isErrorOrMissing(pattern) {
		return
	}

	switch pattern.Kind() {
	case "identifier":
		name := unquoteIdentifier(pattern.Utf8Text(ctx.File.Source))
		if name != "" && name != "_" {
			ctx.Env[name] = Value{}
		}
	case "typed_pattern":
		inner := pattern.ChildByFieldName("pattern")
		if inner == nil && pattern.NamedChildCount() > 0 {
			inner = pattern.NamedChild(0)
		}
		bindPatternUnresolved(ctx, inner)
	case "tuple_pattern":
		for _, p := range nonCommentNamedChildren(pattern) {
			bindPatternUnresolved(ctx, p)
		}
	}
}

func (e *Evaluator) evalInterpolatedString(ctx EvalContext, node *treesitter.Node, state *evalState) Value {
	interpNode := node.ChildByFieldName("interpolator")
	if isErrorOrMissing(interpNode) {
		return Value{}
	}
	interpolator := unquoteIdentifier(interpNode.Utf8Text(ctx.File.Source))
	if interpolator != "s" && interpolator != "raw" {
		return Value{}
	}

	var strNode *treesitter.Node
	for i := range node.NamedChildCount() {
		c := node.NamedChild(i)
		if c != nil && c.Kind() == "interpolated_string" {
			strNode = c

			break
		}
	}
	if isErrorOrMissing(strNode) {
		return Value{}
	}

	src := ctx.File.Source
	startByte := strNode.StartByte()
	endByte := strNode.EndByte()
	raw := string(src[startByte:endByte])

	isTriple := strings.HasPrefix(raw, `"""`) && strings.HasSuffix(raw, `"""`) && len(raw) >= 6
	var quoteLen uint = 1
	if isTriple {
		quoteLen = 3
	} else if !strings.HasPrefix(raw, `"`) || !strings.HasSuffix(raw, `"`) || len(raw) < 2 {
		return Value{}
	}

	unescape := interpolator == "s" && !isTriple
	contentStart := startByte + quoteLen
	contentEnd := endByte - quoteLen
	cursor := contentStart

	var b strings.Builder
	for i := range strNode.ChildCount() {
		child := strNode.Child(i)
		if child == nil {
			continue
		}
		kind := child.Kind()
		if kind != "interpolation" && kind != "escape_sequence" {
			continue
		}
		if child.StartByte() < contentStart || child.EndByte() > contentEnd {
			continue
		}

		if child.StartByte() > cursor {
			seg := string(src[cursor:child.StartByte()])
			if unescape {
				seg = unescapeScalaString(seg)
			}
			b.WriteString(seg)
		}

		if kind == "escape_sequence" {
			esc := child.Utf8Text(src)
			switch {
			case esc == "$$":
				b.WriteByte('$')
			case unescape:
				b.WriteString(unescapeScalaString(esc))
			default:
				b.WriteString(esc)
			}
		} else {
			expr := interpolationExpr(child)
			if expr == nil {
				return Value{}
			}
			val := e.eval(ctx, expr, state)
			switch val.Kind {
			case ValueString:
				b.WriteString(val.Str)
			case ValueBool:
				if val.Bool {
					b.WriteString("true")
				} else {
					b.WriteString("false")
				}
			case ValueUnresolved, ValueList:
				return Value{}
			}
		}

		cursor = child.EndByte()
	}

	if contentEnd > cursor {
		seg := string(src[cursor:contentEnd])
		if unescape {
			seg = unescapeScalaString(seg)
		}
		b.WriteString(seg)
	}

	return Value{Kind: ValueString, Str: b.String()}
}

func interpolationExpr(interp *treesitter.Node) *treesitter.Node {
	for i := range interp.NamedChildCount() {
		c := interp.NamedChild(i)
		if c != nil && !isCommentKind(c.Kind()) {
			return c
		}
	}

	return nil
}

func (e *Evaluator) evalGenericFunction(ctx EvalContext, node *treesitter.Node, state *evalState) Value {
	inner := unwrapGenericFunction(node)
	if inner == nil {
		return Value{}
	}

	return e.eval(ctx, inner, state)
}

func (e *Evaluator) evalFieldExpression(ctx EvalContext, node *treesitter.Node, state *evalState) Value {
	recv := node.ChildByFieldName("value")
	fieldNode := node.ChildByFieldName("field")
	if isErrorOrMissing(recv) || isErrorOrMissing(fieldNode) {
		return Value{}
	}

	field := unquoteIdentifier(fieldNode.Utf8Text(ctx.File.Source))

	// Handle empty collection properties: Seq.empty, List.empty, Vector.empty, Set.empty, Array.empty.
	if field == "empty" && isCollectionConstructor(recv, ctx.File.Source) {
		return Value{Kind: ValueList}
	}

	// Try resolving as a qualified symbol path (e.g. V.cats, Versions.value),
	// unless the leading identifier is shadowed by a local variable in ctx.Env.
	// Checked before .value unwrapping so real members named "value" resolve first.
	if e.table != nil {
		if parts, ok := extractFieldPath(node, ctx.File.Source); ok {
			if !isShadowedByEnv(ctx.Env, parts[0]) {
				if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind != SymbolObject {
					return e.evalSymbol(sym, nil, ctx, state)
				}
			}
		}
	}

	// Handle .value unwrapping (Def.setting / sbt setting .value).
	if field == "value" {
		if v := e.eval(ctx, recv, state); v.IsResolved() {
			return v
		}

		return e.evalSettingKeyValue(ctx, recv, state)
	}

	// Zero-arg postfix methods on resolved values.
	return e.evalZeroArgMethod(ctx, recv, field, state)
}

func (e *Evaluator) evalZeroArgMethod(ctx EvalContext, recv *treesitter.Node, method string, state *evalState) Value {
	switch method {
	case "stripMargin":
		v := e.eval(ctx, recv, state)
		if v.Kind != ValueString {
			return Value{}
		}

		return Value{Kind: ValueString, Str: stripMargin(v.Str, '|')}
	case "trim":
		v := e.eval(ctx, recv, state)
		if v.Kind != ValueString {
			return Value{}
		}

		return Value{Kind: ValueString, Str: strings.TrimSpace(v.Str)}
	case "head":
		v := e.eval(ctx, recv, state)
		if v.Kind != ValueList || len(v.List) == 0 {
			return Value{}
		}

		return v.List[0]
	case "last":
		v := e.eval(ctx, recv, state)
		if v.Kind != ValueList || len(v.List) == 0 {
			return Value{}
		}

		return v.List[len(v.List)-1]
	case "flatten":
		v := e.eval(ctx, recv, state)
		if v.Kind != ValueList {
			return Value{}
		}

		var flat []Value
		for _, item := range v.List {
			if item.Kind != ValueList {
				return Value{}
			}
			if len(flat)+len(item.List) > maxListItems {
				return Value{}
			}
			flat = append(flat, item.List...)
		}

		return Value{Kind: ValueList, List: flat}
	case "toSeq", "toList", "toVector", "toSet":
		v := e.eval(ctx, recv, state)
		if v.Kind != ValueList {
			return Value{}
		}

		return v
	default:
		return Value{}
	}
}

func (e *Evaluator) evalInfixExpression(ctx EvalContext, node *treesitter.Node, state *evalState) Value {
	opNode := node.ChildByFieldName("operator")
	left := node.ChildByFieldName("left")
	right := node.ChildByFieldName("right")
	if isErrorOrMissing(opNode) || isErrorOrMissing(left) || isErrorOrMissing(right) {
		return Value{}
	}

	op := unquoteIdentifier(opNode.Utf8Text(ctx.File.Source))
	switch op {
	case "+":
		lv := e.eval(ctx, left, state)
		rv := e.eval(ctx, right, state)
		if lv.Kind == ValueString && rv.Kind == ValueString {
			return Value{Kind: ValueString, Str: lv.Str + rv.Str}
		}

		return Value{}
	case "++", ":::":
		lv := e.eval(ctx, left, state)
		rv := e.eval(ctx, right, state)
		if lv.Kind != ValueList || rv.Kind != ValueList {
			return Value{}
		}
		if len(lv.List)+len(rv.List) > maxListItems {
			return Value{}
		}
		out := make([]Value, 0, len(lv.List)+len(rv.List))
		out = append(out, lv.List...)
		out = append(out, rv.List...)

		return Value{Kind: ValueList, List: out}
	case "::", "+:":
		elem := e.eval(ctx, left, state)
		listVal := e.eval(ctx, right, state)
		if !elem.IsResolved() || listVal.Kind != ValueList {
			return Value{}
		}
		if len(listVal.List)+1 > maxListItems {
			return Value{}
		}
		out := make([]Value, 0, len(listVal.List)+1)
		out = append(out, elem)
		out = append(out, listVal.List...)

		return Value{Kind: ValueList, List: out}
	case ":+":
		listVal := e.eval(ctx, left, state)
		elem := e.eval(ctx, right, state)
		if listVal.Kind != ValueList || !elem.IsResolved() {
			return Value{}
		}
		if len(listVal.List)+1 > maxListItems {
			return Value{}
		}
		out := make([]Value, 0, len(listVal.List)+1)
		out = append(out, listVal.List...)
		out = append(out, elem)

		return Value{Kind: ValueList, List: out}
	case "map":
		return e.evalMapCall(ctx, left, right, state)
	case "getOrElse":
		return e.evalGetOrElse(ctx, left, []*treesitter.Node{right}, state)
	default:
		return Value{}
	}
}

func (e *Evaluator) evalCallExpression(ctx EvalContext, node *treesitter.Node, state *evalState) Value {
	baseFn, args := flattenCurriedCall(node)
	baseFn = unwrapGenericFunction(unwrapParens(baseFn))
	if isErrorOrMissing(baseFn) {
		return Value{}
	}

	// 1. Def.setting(...) / Def.task(...) unwrapping.
	if isDefMethod(baseFn, ctx.File.Source, "setting", "task") && len(args) == 1 {
		return e.eval(ctx, args[0], state)
	}

	// 2. Collection constructors: Seq(...), List(...), Vector(...), Set(...), Array(...).
	if isCollectionConstructor(baseFn, ctx.File.Source) {
		if len(args) > maxListItems {
			return Value{}
		}
		out := make([]Value, 0, len(args))
		for _, arg := range args {
			if inner, isVararg := unwrapVararg(arg); isVararg {
				v := e.eval(ctx, inner, state)
				if v.Kind != ValueList || len(out)+len(v.List) > maxListItems {
					return Value{}
				}
				out = append(out, v.List...)

				continue
			}
			v := e.eval(ctx, arg, state)
			if !v.IsResolved() || len(out)+1 > maxListItems {
				return Value{}
			}
			out = append(out, v)
		}

		return Value{Kind: ValueList, List: out}
	}

	// 3. Method calls on a receiver: .map(...), .getOrElse(...), System.getProperty(k, default), etc.
	if baseFn.Kind() == "field_expression" {
		recv := baseFn.ChildByFieldName("value")
		fieldNode := baseFn.ChildByFieldName("field")
		if !isErrorOrMissing(recv) && !isErrorOrMissing(fieldNode) {
			method := unquoteIdentifier(fieldNode.Utf8Text(ctx.File.Source))
			switch method {
			case "map":
				if len(args) == 1 {
					return e.evalMapCall(ctx, recv, args[0], state)
				}
			case "getOrElse":
				return e.evalGetOrElse(ctx, recv, args, state)
			case "getProperty":
				if isSystemReceiver(recv, ctx.File.Source) {
					if len(args) == 2 {
						return e.eval(ctx, args[1], state)
					}

					return Value{}
				}
			case "stripMargin":
				if len(args) == 0 {
					return e.evalZeroArgMethod(ctx, recv, "stripMargin", state)
				}
				if len(args) == 1 {
					v := e.eval(ctx, recv, state)
					if v.Kind == ValueString {
						if ch, ok := extractCharLiteral(args[0], ctx.File.Source); ok {
							return Value{Kind: ValueString, Str: stripMargin(v.Str, ch)}
						}
					}
				}
			case "trim", "head", "last", "flatten", "toSeq", "toList", "toVector", "toSet":
				if len(args) == 0 {
					return e.evalZeroArgMethod(ctx, recv, method, state)
				}
			}
		}
	}

	// 4. User-defined def calls (including qualified Obj.helper(...) and curried calls).
	if e.table != nil {
		if parts, ok := extractFieldPath(baseFn, ctx.File.Source); ok {
			if !isShadowedByEnv(ctx.Env, parts[0]) {
				if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind == SymbolDef {
					return e.evalSymbol(sym, args, ctx, state)
				}
			}
		}
	}

	return Value{}
}

func (e *Evaluator) evalMapCall(ctx EvalContext, recv *treesitter.Node, mapper *treesitter.Node, state *evalState) Value {
	listVal := e.eval(ctx, recv, state)
	if listVal.Kind != ValueList || len(listVal.List) > maxListItems {
		return Value{}
	}

	boundItems, activeSymID, ok := e.applyMapper(ctx, listVal.List, mapper, state)
	if !ok {
		return Value{}
	}
	if activeSymID != "" {
		state.active[activeSymID] = true
		defer delete(state.active, activeSymID)
	}

	out := make([]Value, 0, len(boundItems))
	for _, item := range boundItems {
		v := e.eval(item.Context(), item.Node, state)
		if !v.IsResolved() {
			return Value{}
		}
		out = append(out, v)
	}

	return Value{Kind: ValueList, List: out}
}

// applyMapper applies a .map(...) argument (lambda, case_block, def reference, or placeholder _)
// to each Value in elems, producing one BoundExpr per element.
func (e *Evaluator) applyMapper(
	ctx EvalContext,
	elems []Value,
	mapper *treesitter.Node,
	state *evalState,
) ([]BoundExpr, string, bool) {
	mapper = unwrapParens(mapper)
	if isErrorOrMissing(mapper) {
		return nil, "", false
	}

	// Unwrap { x => ... } or Scala 3 indented single-lambda block.
	if mapper.Kind() == "block" || mapper.Kind() == "indented_block" {
		inner := singleNonCommentNamedChild(mapper)
		if inner != nil && inner.Kind() == "lambda_expression" {
			mapper = inner
		}
	}

	// 1. Explicit lambda: x => body or (x: String) => body.
	if mapper.Kind() == "lambda_expression" {
		paramName, body, ok := parseSingleParamLambda(mapper, ctx.File.Source)
		if !ok {
			return nil, "", false
		}

		return bindParamToElems(ctx, elems, paramName, body, false), "", true
	}

	// 2. Single-case partial function block: { case x => body }.
	if mapper.Kind() == "case_block" {
		paramName, body, ok := parseSingleCaseBlock(mapper, ctx.File.Source)
		if !ok {
			return nil, "", false
		}

		return bindParamToElems(ctx, elems, paramName, body, false), "", true
	}

	// 3. Placeholder syntax: e.g. "prefix-" + _ or helper(_).
	if countPlaceholders(mapper) == 1 {
		return bindParamToElems(ctx, elems, "_", mapper, true), "", true
	}

	// 4. Function / def reference: .map(helper) or .map(Obj.helper).
	if e.table != nil {
		if parts, ok := extractFieldPath(mapper, ctx.File.Source); ok {
			if !isShadowedByEnv(ctx.Env, parts[0]) {
				if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind == SymbolDef && len(sym.Params) >= 1 {
					if state.active[sym.ID] {
						return nil, "", false
					}
					out := make([]BoundExpr, 0, len(elems))
					for _, elem := range elems {
						env, ok := e.bindDefSingleValue(sym, elem, state)
						if !ok {
							return nil, "", false
						}
						out = append(out, boundExprFromCtx(symbolEvalContext(sym, env), sym.ExprNode))
					}

					return out, sym.ID, true
				}
			}
		}
	}

	return nil, "", false
}

func bindParamToElems(
	ctx EvalContext,
	elems []Value,
	paramName string,
	body *treesitter.Node,
	bindWildcard bool,
) []BoundExpr {
	out := make([]BoundExpr, 0, len(elems))
	for _, elem := range elems {
		env := cloneEnv(ctx.Env)
		if bindWildcard || paramName != "_" {
			env[paramName] = elem
		}
		elemCtx := ctx
		elemCtx.Env = env
		out = append(out, boundExprFromCtx(elemCtx, body))
	}

	return out
}

func (e *Evaluator) bindDefSingleValue(sym *Symbol, firstVal Value, state *evalState) (map[string]Value, bool) {
	if len(sym.Params) < 1 {
		return nil, false
	}

	env := make(map[string]Value, len(sym.Params))
	env[sym.Params[0].Name] = firstVal
	for i := 1; i < len(sym.Params); i++ {
		param := sym.Params[i]
		if param.DefaultNode == nil {
			return nil, false
		}
		val := e.eval(symbolEvalContext(sym, env), param.DefaultNode, state)
		if !val.IsResolved() {
			return nil, false
		}
		env[param.Name] = val
	}

	return env, true
}

// selectGetOrElseBranch picks which BoundExpr branch of <recv>.getOrElse(<args...>) applies statically.
func (e *Evaluator) selectGetOrElseBranch(
	ctx EvalContext,
	recv *treesitter.Node,
	args []*treesitter.Node,
	state *evalState,
) (BoundExpr, bool) {
	resolvedRecv, ok := e.resolveExpr(ctx, recv, state)
	if !ok {
		return BoundExpr{}, false
	}
	rCtx := resolvedRecv.Context()
	rNode := unwrapParens(resolvedRecv.Node)
	if isErrorOrMissing(rNode) {
		return BoundExpr{}, false
	}
	src := rCtx.File.Source

	// sys.props.getOrElse(k, default) / sys.env.getOrElse(k, default)
	if isSysPropsOrEnv(rNode, src) {
		if len(args) == 2 {
			return boundExprFromCtx(ctx, args[1]), true
		}

		return BoundExpr{}, false
	}

	if len(args) != 1 {
		return BoundExpr{}, false
	}
	defaultBranch := boundExprFromCtx(ctx, args[0])

	// None.getOrElse(default)
	if rNode.Kind() == "identifier" && unquoteIdentifier(rNode.Utf8Text(src)) == "None" {
		return defaultBranch, true
	}

	if rNode.Kind() == "call_expression" {
		recvFn, recvArgs := flattenCurriedCall(rNode)
		recvFn = unwrapGenericFunction(unwrapParens(recvFn))
		if isErrorOrMissing(recvFn) {
			return BoundExpr{}, false
		}

		// sys.props.get(k).getOrElse(default) / sys.env.get(k).getOrElse(default)
		if recvFn.Kind() == "field_expression" {
			f := recvFn.ChildByFieldName("field")
			if f != nil && unquoteIdentifier(f.Utf8Text(src)) == "get" && isSysPropsOrEnv(recvFn.ChildByFieldName("value"), src) {
				return defaultBranch, true
			}
		}

		// Some(x).getOrElse(default) -> always x (evaluated in Some's defining context)
		if name, ok := constructorName(recvFn, src); ok && name == "Some" && len(recvArgs) == 1 {
			return boundExprFromCtx(rCtx, recvArgs[0]), true
		}

		// Option(x).getOrElse(default) -> x when statically resolved and non-null, else default
		if name, ok := constructorName(recvFn, src); ok && name == "Option" && len(recvArgs) == 1 {
			inner := unwrapParens(recvArgs[0])
			if isErrorOrMissing(inner) || inner.Kind() == "null_literal" {
				return defaultBranch, true
			}
			if v := e.eval(rCtx, inner, state); v.IsResolved() {
				return boundExprFromCtx(rCtx, inner), true
			}

			return defaultBranch, true
		}
	}

	// headOption.getOrElse(default) on a resolved sequence (both non-empty and empty).
	if rNode.Kind() == "field_expression" {
		f := rNode.ChildByFieldName("field")
		if f != nil && unquoteIdentifier(f.Utf8Text(src)) == "headOption" {
			if items, ok := e.expandSeq(rCtx, rNode.ChildByFieldName("value"), state); ok {
				if len(items) > 0 {
					return items[0], true
				}

				return defaultBranch, true
			}
		}
	}

	return BoundExpr{}, false
}

func (e *Evaluator) evalGetOrElse(
	ctx EvalContext,
	recv *treesitter.Node,
	args []*treesitter.Node,
	state *evalState,
) Value {
	branch, ok := e.selectGetOrElseBranch(ctx, recv, args, state)
	if !ok {
		return Value{}
	}

	return e.eval(branch.Context(), branch.Node, state)
}

func (e *Evaluator) resolveExpr(ctx EvalContext, node *treesitter.Node, state *evalState) (BoundExpr, bool) {
	if state.depth >= maxEvalDepth || ctx.File == nil {
		return BoundExpr{}, false
	}

	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return BoundExpr{}, false
	}

	state.depth++
	defer func() { state.depth-- }()

	switch node.Kind() {
	case "block", "indented_block":
		blockCtx, lastExpr, ok := e.prepareBlock(ctx, node, state)
		if !ok {
			return BoundExpr{}, false
		}

		return e.resolveExpr(blockCtx, lastExpr, state)
	case "identifier":
		name := unquoteIdentifier(node.Utf8Text(ctx.File.Source))
		if _, inEnv := ctx.Env[name]; inEnv {
			return boundExprFromCtx(ctx, node), true
		}
		if e.table != nil {
			if sym, found := e.table.Resolve(ctx, name); found && sym.Kind != SymbolObject {
				return e.resolveSymbolExpr(sym, nil, ctx, state)
			}
		}

		return boundExprFromCtx(ctx, node), true
	case "field_expression":
		if e.table != nil {
			if parts, ok := extractFieldPath(node, ctx.File.Source); ok {
				if !isShadowedByEnv(ctx.Env, parts[0]) {
					if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind != SymbolObject {
						return e.resolveSymbolExpr(sym, nil, ctx, state)
					}
				}
			}
		}
		recv := node.ChildByFieldName("value")
		fieldNode := node.ChildByFieldName("field")
		if !isErrorOrMissing(recv) && !isErrorOrMissing(fieldNode) {
			if unquoteIdentifier(fieldNode.Utf8Text(ctx.File.Source)) == "value" {
				return e.resolveExpr(ctx, recv, state)
			}
		}

		return boundExprFromCtx(ctx, node), true
	case "call_expression":
		baseFn, args := flattenCurriedCall(node)
		baseFn = unwrapGenericFunction(unwrapParens(baseFn))
		if isErrorOrMissing(baseFn) {
			return BoundExpr{}, false
		}
		if isDefMethod(baseFn, ctx.File.Source, "setting", "task") && len(args) == 1 {
			return e.resolveExpr(ctx, args[0], state)
		}
		if baseFn.Kind() == "field_expression" {
			f := baseFn.ChildByFieldName("field")
			if f != nil && unquoteIdentifier(f.Utf8Text(ctx.File.Source)) == "getOrElse" {
				if branch, ok := e.selectGetOrElseBranch(ctx, baseFn.ChildByFieldName("value"), args, state); ok {
					return e.resolveExpr(branch.Context(), branch.Node, state)
				}
			}
		}
		if e.table != nil {
			if parts, ok := extractFieldPath(baseFn, ctx.File.Source); ok {
				if !isShadowedByEnv(ctx.Env, parts[0]) {
					if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind == SymbolDef {
						return e.resolveSymbolExpr(sym, args, ctx, state)
					}
				}
			}
		}

		return boundExprFromCtx(ctx, node), true
	case "infix_expression":
		opNode := node.ChildByFieldName("operator")
		if opNode != nil && unquoteIdentifier(opNode.Utf8Text(ctx.File.Source)) == "getOrElse" {
			left := node.ChildByFieldName("left")
			right := node.ChildByFieldName("right")
			if branch, ok := e.selectGetOrElseBranch(ctx, left, []*treesitter.Node{right}, state); ok {
				return e.resolveExpr(branch.Context(), branch.Node, state)
			}
		}

		return boundExprFromCtx(ctx, node), true
	default:
		return boundExprFromCtx(ctx, node), true
	}
}

func (e *Evaluator) resolveSymbolExpr(
	sym *Symbol,
	args []*treesitter.Node,
	callerCtx EvalContext,
	state *evalState,
) (BoundExpr, bool) {
	if sym == nil || sym.ExprNode == nil || state.active[sym.ID] {
		return BoundExpr{}, false
	}

	var boundEnv map[string]Value
	if sym.Kind == SymbolDef {
		var ok bool
		boundEnv, ok = e.bindDefArgs(sym, args, callerCtx, state)
		if !ok {
			return BoundExpr{}, false
		}
	} else if len(args) > 0 {
		return BoundExpr{}, false
	}

	state.active[sym.ID] = true
	defer delete(state.active, sym.ID)

	return e.resolveExpr(symbolEvalContext(sym, boundEnv), sym.ExprNode, state)
}

func (e *Evaluator) expandSeq(ctx EvalContext, node *treesitter.Node, state *evalState) ([]BoundExpr, bool) {
	if state.depth >= maxEvalDepth || ctx.File == nil {
		return nil, false
	}

	resolved, ok := e.resolveExpr(ctx, node, state)
	if !ok {
		return nil, false
	}

	state.depth++
	defer func() { state.depth-- }()

	rCtx := resolved.Context()
	rNode := unwrapGenericFunction(unwrapParens(resolved.Node))
	if isErrorOrMissing(rNode) {
		return nil, false
	}

	switch rNode.Kind() {
	case "identifier":
		if unquoteIdentifier(rNode.Utf8Text(rCtx.File.Source)) == "Nil" {
			return nil, true
		}

		return nil, false
	case "field_expression":
		recv := rNode.ChildByFieldName("value")
		fieldNode := rNode.ChildByFieldName("field")
		if isErrorOrMissing(recv) || isErrorOrMissing(fieldNode) {
			return nil, false
		}
		field := unquoteIdentifier(fieldNode.Utf8Text(rCtx.File.Source))
		switch field {
		case "empty":
			if isCollectionConstructor(recv, rCtx.File.Source) {
				return nil, true
			}
		case "flatten":
			return e.expandFlatten(rCtx, recv, state)
		case "toSeq", "toList", "toVector", "toSet":
			return e.expandSeq(rCtx, recv, state)
		}

		return nil, false
	case "infix_expression":
		return e.expandInfixSeq(rCtx, rNode, state)
	case "call_expression":
		return e.expandCallSeq(rCtx, rNode, state)
	default:
		return nil, false
	}
}

func (e *Evaluator) expandInfixSeq(ctx EvalContext, node *treesitter.Node, state *evalState) ([]BoundExpr, bool) {
	opNode := node.ChildByFieldName("operator")
	left := node.ChildByFieldName("left")
	right := node.ChildByFieldName("right")
	if isErrorOrMissing(opNode) || isErrorOrMissing(left) || isErrorOrMissing(right) {
		return nil, false
	}

	op := unquoteIdentifier(opNode.Utf8Text(ctx.File.Source))
	switch op {
	case "++", ":::":
		lItems, lok := e.expandSeq(ctx, left, state)
		rItems, rok := e.expandSeq(ctx, right, state)
		if !lok || !rok || len(lItems)+len(rItems) > maxListItems {
			return nil, false
		}
		out := make([]BoundExpr, 0, len(lItems)+len(rItems))
		out = append(out, lItems...)
		out = append(out, rItems...)

		return out, true
	case "::", "+:":
		item, iok := e.resolveExpr(ctx, left, state)
		rest, rok := e.expandSeq(ctx, right, state)
		if !iok || !rok || len(rest)+1 > maxListItems {
			return nil, false
		}
		out := make([]BoundExpr, 0, len(rest)+1)
		out = append(out, item)
		out = append(out, rest...)

		return out, true
	case ":+":
		rest, lok := e.expandSeq(ctx, left, state)
		item, iok := e.resolveExpr(ctx, right, state)
		if !lok || !iok || len(rest)+1 > maxListItems {
			return nil, false
		}
		out := make([]BoundExpr, 0, len(rest)+1)
		out = append(out, rest...)
		out = append(out, item)

		return out, true
	case "map":
		return e.expandMapSeq(ctx, left, right, state)
	default:
		return nil, false
	}
}

func (e *Evaluator) expandCallSeq(ctx EvalContext, node *treesitter.Node, state *evalState) ([]BoundExpr, bool) {
	baseFn, args := flattenCurriedCall(node)
	baseFn = unwrapGenericFunction(unwrapParens(baseFn))
	if isErrorOrMissing(baseFn) {
		return nil, false
	}

	if isCollectionConstructor(baseFn, ctx.File.Source) || isDefMethod(baseFn, ctx.File.Source, "settings") {
		if len(args) > maxListItems {
			return nil, false
		}
		out := make([]BoundExpr, 0, len(args))
		for _, arg := range args {
			if inner, isVararg := unwrapVararg(arg); isVararg {
				items, ok := e.expandSeq(ctx, inner, state)
				if !ok || len(out)+len(items) > maxListItems {
					return nil, false
				}
				out = append(out, items...)

				continue
			}
			item, ok := e.resolveExpr(ctx, arg, state)
			if !ok || len(out)+1 > maxListItems {
				return nil, false
			}
			out = append(out, item)
		}

		return out, true
	}

	if baseFn.Kind() == "field_expression" {
		recv := baseFn.ChildByFieldName("value")
		fieldNode := baseFn.ChildByFieldName("field")
		if !isErrorOrMissing(recv) && !isErrorOrMissing(fieldNode) {
			method := unquoteIdentifier(fieldNode.Utf8Text(ctx.File.Source))
			switch method {
			case "map":
				if len(args) == 1 {
					return e.expandMapSeq(ctx, recv, args[0], state)
				}
			case "flatten":
				if len(args) == 0 {
					return e.expandFlatten(ctx, recv, state)
				}
			case "toSeq", "toList", "toVector", "toSet":
				if len(args) == 0 {
					return e.expandSeq(ctx, recv, state)
				}
			}
		}
	}

	return nil, false
}

func (e *Evaluator) expandMapSeq(
	ctx EvalContext,
	recv *treesitter.Node,
	mapper *treesitter.Node,
	state *evalState,
) ([]BoundExpr, bool) {
	listVal := e.eval(ctx, recv, state)
	if listVal.Kind != ValueList || len(listVal.List) > maxListItems {
		return nil, false
	}

	mapped, activeSymID, ok := e.applyMapper(ctx, listVal.List, mapper, state)
	if !ok {
		return nil, false
	}
	if activeSymID != "" {
		state.active[activeSymID] = true
		defer delete(state.active, activeSymID)
	}

	out := make([]BoundExpr, 0, len(mapped))
	for _, item := range mapped {
		resolved, ok := e.resolveExpr(item.Context(), item.Node, state)
		if !ok {
			return nil, false
		}
		out = append(out, resolved)
	}

	return out, true
}

func (e *Evaluator) expandFlatten(ctx EvalContext, recv *treesitter.Node, state *evalState) ([]BoundExpr, bool) {
	outer, ok := e.expandSeq(ctx, recv, state)
	if !ok {
		return nil, false
	}

	var flat []BoundExpr
	for _, item := range outer {
		inner, iok := e.expandSeq(item.Context(), item.Node, state)
		if !iok || len(flat)+len(inner) > maxListItems {
			return nil, false
		}
		flat = append(flat, inner...)
	}

	return flat, true
}

func flattenCurriedCall(call *treesitter.Node) (*treesitter.Node, []*treesitter.Node) {
	var argGroups [][]*treesitter.Node
	cur := call
	for cur != nil && cur.Kind() == "call_expression" {
		argGroups = append(argGroups, callArgNodes(cur))
		fn := unwrapParens(cur.ChildByFieldName("function"))
		if fn == nil || fn.Kind() != "call_expression" {
			cur = fn

			break
		}
		cur = fn
	}

	var allArgs []*treesitter.Node
	for i := len(argGroups) - 1; i >= 0; i-- {
		allArgs = append(allArgs, argGroups[i]...)
	}

	return cur, allArgs
}

func unwrapGenericFunction(node *treesitter.Node) *treesitter.Node {
	for node != nil && node.Kind() == "generic_function" {
		node = node.ChildByFieldName("function")
	}

	return node
}

func callArgNodes(callNode *treesitter.Node) []*treesitter.Node {
	argsNode := callNode.ChildByFieldName("arguments")
	if isErrorOrMissing(argsNode) {
		return nil
	}
	if argsNode.Kind() == "block" || argsNode.Kind() == "case_block" || argsNode.Kind() == "indented_block" {
		return []*treesitter.Node{argsNode}
	}

	return nonCommentNamedChildren(argsNode)
}

func constructorName(fn *treesitter.Node, src []byte) (string, bool) {
	fn = unwrapGenericFunction(unwrapParens(fn))
	if isErrorOrMissing(fn) {
		return "", false
	}

	switch fn.Kind() {
	case "identifier":
		return unquoteIdentifier(fn.Utf8Text(src)), true
	case "field_expression":
		field := fn.ChildByFieldName("field")
		if isErrorOrMissing(field) {
			return "", false
		}
		fieldName := unquoteIdentifier(field.Utf8Text(src))
		if fieldName == "apply" {
			return constructorName(fn.ChildByFieldName("value"), src)
		}

		return fieldName, true
	default:
		return "", false
	}
}

func isDefMethod(fn *treesitter.Node, src []byte, methods ...string) bool {
	parts, ok := extractFieldPath(fn, src)
	if !ok {
		return false
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}

	var method string
	switch {
	case len(parts) == 2 && parts[0] == "Def":
		method = parts[1]
	case len(parts) == 3 && parts[0] == "sbt" && parts[1] == "Def":
		method = parts[2]
	default:
		return false
	}

	for _, m := range methods {
		if method == m {
			return true
		}
	}

	return false
}

func isCollectionConstructor(node *treesitter.Node, src []byte) bool {
	name, ok := constructorName(node, src)
	if !ok {
		return false
	}

	switch name {
	case "Seq", "List", "Vector", "Set", "Array":
		return true
	default:
		return false
	}
}

func isSysPropsOrEnv(node *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(node, src)
	if !ok {
		return false
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}
	if len(parts) == 2 && parts[0] == "sys" && (parts[1] == "props" || parts[1] == "env") {
		return true
	}
	if len(parts) == 3 && parts[0] == "scala" && parts[1] == "sys" && (parts[2] == "props" || parts[2] == "env") {
		return true
	}

	return false
}

func isSystemReceiver(node *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(node, src)
	if !ok {
		return false
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}
	if len(parts) == 1 && parts[0] == "System" {
		return true
	}
	if len(parts) == 3 && parts[0] == "java" && parts[1] == "lang" && parts[2] == "System" {
		return true
	}

	return false
}

func parseSingleParamLambda(node *treesitter.Node, src []byte) (string, *treesitter.Node, bool) {
	params := node.ChildByFieldName("parameters")
	if isErrorOrMissing(params) {
		return "", nil, false
	}

	var paramName string
	switch params.Kind() {
	case "identifier":
		paramName = unquoteIdentifier(params.Utf8Text(src))
	case "wildcard":
		paramName = "_"
	case "bindings":
		children := nonCommentNamedChildren(params)
		if len(children) != 1 {
			return "", nil, false
		}
		b := children[0]
		switch b.Kind() {
		case "binding":
			n := b.ChildByFieldName("name")
			if isErrorOrMissing(n) {
				return "", nil, false
			}
			paramName = unquoteIdentifier(n.Utf8Text(src))
		case "identifier":
			paramName = unquoteIdentifier(b.Utf8Text(src))
		case "wildcard":
			paramName = "_"
		default:
			return "", nil, false
		}
	default:
		return "", nil, false
	}

	// Body is the named child after parameters.
	var body *treesitter.Node
	for i := range node.NamedChildCount() {
		c := node.NamedChild(i)
		if c == nil || isCommentKind(c.Kind()) || c.Id() == params.Id() {
			continue
		}
		body = c
	}
	if isErrorOrMissing(body) {
		return "", nil, false
	}

	return paramName, body, true
}

func parseSingleCaseBlock(node *treesitter.Node, src []byte) (string, *treesitter.Node, bool) {
	clauses := nonCommentNamedChildren(node)
	if len(clauses) != 1 || clauses[0].Kind() != "case_clause" {
		return "", nil, false
	}
	clause := clauses[0]
	if clause.ChildByFieldName("guard") != nil {
		return "", nil, false
	}

	pat := unwrapParens(clause.ChildByFieldName("pattern"))
	body := clause.ChildByFieldName("body")
	if isErrorOrMissing(pat) || isErrorOrMissing(body) {
		return "", nil, false
	}

	if pat.Kind() == "typed_pattern" {
		inner := pat.ChildByFieldName("pattern")
		if inner == nil && pat.NamedChildCount() > 0 {
			inner = pat.NamedChild(0)
		}
		pat = unwrapParens(inner)
	}
	if isErrorOrMissing(pat) {
		return "", nil, false
	}

	switch pat.Kind() {
	case "identifier":
		return unquoteIdentifier(pat.Utf8Text(src)), body, true
	case "wildcard":
		return "_", body, true
	default:
		return "", nil, false
	}
}

func countPlaceholders(node *treesitter.Node) int {
	if node == nil || isCommentKind(node.Kind()) {
		return 0
	}
	if node.Kind() == "wildcard" {
		return 1
	}
	// Do not descend into nested lambdas or case blocks when counting outer placeholders.
	if node.Kind() == "lambda_expression" || node.Kind() == "case_block" {
		return 0
	}

	count := 0
	for i := range node.ChildCount() {
		count += countPlaceholders(node.Child(i))
	}

	return count
}

// decodeScalaStringLiteral decodes a Scala string literal: triple-quoted strings are
// returned verbatim without escape processing; double-quoted strings interpret standard
// Scala escape sequences (\", \\, \', \n, \r, \t, \b, \f, \uXXXX).
func decodeScalaStringLiteral(raw string) string {
	if strings.HasPrefix(raw, `"""`) && strings.HasSuffix(raw, `"""`) && len(raw) >= 6 {
		return raw[3 : len(raw)-3]
	}
	if !strings.HasPrefix(raw, `"`) || !strings.HasSuffix(raw, `"`) || len(raw) < 2 {
		return raw
	}

	return unescapeScalaString(raw[1 : len(raw)-1])
}

func unescapeScalaString(s string) string {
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
		case '"':
			b.WriteByte('"')
		case '\'':
			b.WriteByte('\'')
		case '\\':
			b.WriteByte('\\')
		case 'u':
			if i+4 < len(s) {
				if r, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(r))
					i += 4

					continue
				}
			}
			b.WriteByte('\\')
			b.WriteByte('u')
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}

	return b.String()
}

func stripMargin(s string, marginChar byte) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if len(trimmed) > 0 && trimmed[0] == marginChar {
			lines[i] = trimmed[1:]
		}
	}

	return strings.Join(lines, "\n")
}

func extractCharLiteral(node *treesitter.Node, src []byte) (byte, bool) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) || node.Kind() != "character_literal" {
		return 0, false
	}
	raw := node.Utf8Text(src)
	if len(raw) == 3 && raw[0] == '\'' && raw[2] == '\'' {
		return raw[1], true
	}

	return 0, false
}

func cloneEnv(env map[string]Value) map[string]Value {
	if len(env) == 0 {
		return make(map[string]Value)
	}
	cp := make(map[string]Value, len(env)+1)
	maps.Copy(cp, env)

	return cp
}
