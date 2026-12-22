package scala

import (
	"maps"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

const (
	maxEvalDepth = 64
	maxListItems = 10000
)

// Evaluator statically evaluates Scala/sbt expressions against a shared SymbolTable.
// Evaluator is safe for concurrent use by multiple goroutines.
type Evaluator struct {
	table *SymbolTable
}

type evalState struct {
	active         map[string]bool
	depth          int
	currentProject string
}

func newEvalState(project string) *evalState {
	return &evalState{
		active:         make(map[string]bool),
		currentProject: project,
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

	return e.eval(ctx, node, newEvalState(""))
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

	return e.resolveExpr(ctx, node, newEvalState(""))
}

// ExpandSeq expands sequence expressions (Seq/List/Vector/Set/Array/Nil, ++, ::, +:, :+,
// .flatten, .map) into individual BoundExpr items preserving each item lexical scope and Env.
func (e *Evaluator) ExpandSeq(ctx EvalContext, node *treesitter.Node) ([]BoundExpr, bool) {
	if e == nil || ctx.File == nil {
		return nil, false
	}

	return e.expandSeq(ctx, node, newEvalState(""))
}

// ScalaVersion resolves the effective scalaVersion for project (or "" for the root build)
// using sbt precedence: project-scoped -> root unscoped -> ThisBuild -> Global.
func (e *Evaluator) ScalaVersion(project string) (string, bool) {
	if e == nil || e.table == nil {
		return "", false
	}

	return e.evalScalaVersion(project, newEvalState(project))
}

// CrossScalaVersions resolves the effective crossScalaVersions list for project (or "" for
// the root build) using sbt precedence: project-scoped -> root unscoped -> ThisBuild -> Global.
func (e *Evaluator) CrossScalaVersions(project string) ([]string, bool) {
	if e == nil || e.table == nil {
		return nil, false
	}

	return e.evalCrossScalaVersions(project, newEvalState(project))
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

	// Support sbt setting references such as crossScalaVersions.value.head or scalaVersion.value.
	switch name {
	case "scalaVersion":
		if ver, ok := e.evalScalaVersion(state.currentProject, state); ok {
			return Value{Kind: ValueString, Str: ver}
		}
	case "crossScalaVersions":
		if vers, ok := e.evalCrossScalaVersions(state.currentProject, state); ok {
			return stringSliceToValue(vers)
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

		defCtx := EvalContext{File: sym.File, Scope: sym.Scope}

		return e.eval(defCtx, sym.ExprNode, state)
	}

	// SymbolDef
	boundEnv, ok := e.bindDefArgs(sym, args, callerCtx, state)
	if !ok {
		return Value{}
	}

	state.active[sym.ID] = true
	defer delete(state.active, sym.ID)

	defCtx := EvalContext{File: sym.File, Scope: sym.Scope, Env: boundEnv}

	return e.eval(defCtx, sym.ExprNode, state)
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
		defCtx := EvalContext{File: sym.File, Scope: sym.Scope, Env: boundEnv}
		val := e.eval(defCtx, param.DefaultNode, state)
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
		if child.Kind() == "val_definition" || child.Kind() == "var_definition" {
			if !envCloned {
				blockCtx.Env = cloneEnv(ctx.Env)
				envCloned = true
			}
			e.bindLocalVal(blockCtx, child, state)

			continue
		}
		if child.Kind() == "import_declaration" {
			continue
		}
		lastExpr = child
	}

	if lastExpr == nil {
		return EvalContext{}, nil, false
	}

	return blockCtx, lastExpr, true
}

func (e *Evaluator) bindLocalVal(ctx EvalContext, node *treesitter.Node, state *evalState) {
	pattern := unwrapParens(node.ChildByFieldName("pattern"))
	valueNode := node.ChildByFieldName("value")
	if isErrorOrMissing(pattern) || isErrorOrMissing(valueNode) {
		return
	}

	switch pattern.Kind() {
	case "identifier":
		name := unquoteIdentifier(pattern.Utf8Text(ctx.File.Source))
		if name == "" || name == "_" {
			return
		}
		if val := e.eval(ctx, valueNode, state); val.IsResolved() {
			ctx.Env[name] = val
		}
	case "typed_pattern":
		inner := pattern.ChildByFieldName("pattern")
		if inner == nil && pattern.NamedChildCount() > 0 {
			inner = pattern.NamedChild(0)
		}
		inner = unwrapParens(inner)
		if inner != nil && inner.Kind() == "identifier" {
			name := unquoteIdentifier(inner.Utf8Text(ctx.File.Source))
			if val := e.eval(ctx, valueNode, state); val.IsResolved() {
				ctx.Env[name] = val
			}
		}
	case "tuple_pattern":
		unwrappedVal := unwrapParensOrSingleBlock(valueNode)
		if unwrappedVal == nil || unwrappedVal.Kind() != "tuple_expression" {
			return
		}
		pats := nonCommentNamedChildren(pattern)
		vals := nonCommentNamedChildren(unwrappedVal)
		if len(pats) != len(vals) {
			return
		}
		for i := range pats {
			p := unwrapParens(pats[i])
			if p != nil && p.Kind() == "identifier" {
				name := unquoteIdentifier(p.Utf8Text(ctx.File.Source))
				if name != "" && name != "_" {
					if val := e.eval(ctx, vals[i], state); val.IsResolved() {
						ctx.Env[name] = val
					}
				}
			}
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
	if field == "empty" && isEmptyCollectionReceiver(recv, ctx.File.Source) {
		return Value{Kind: ValueList}
	}

	// Handle .value unwrapping (Def.setting / sbt setting .value).
	if field == "value" {
		return e.eval(ctx, recv, state)
	}

	// Try resolving as a qualified symbol path (e.g. V.cats, Dependencies.Compile.config).
	if e.table != nil {
		if parts, ok := extractFieldPath(node, ctx.File.Source); ok {
			if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind != SymbolObject {
				return e.evalSymbol(sym, nil, ctx, state)
			}
		}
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
	if isDefSettingOrTask(baseFn, ctx.File.Source) && len(args) == 1 {
		return e.eval(ctx, args[0], state)
	}

	// 2. Collection constructors: Seq(...), List(...), Vector(...), Set(...), Array(...).
	if isSeqConstructorFn(baseFn, ctx.File.Source) {
		if len(args) > maxListItems {
			return Value{}
		}
		out := make([]Value, 0, len(args))
		for _, arg := range args {
			v := e.eval(ctx, arg, state)
			if !v.IsResolved() {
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
			if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind == SymbolDef {
				return e.evalSymbol(sym, args, ctx, state)
			}
		}
	}

	return Value{}
}

func (e *Evaluator) evalMapCall(ctx EvalContext, recv *treesitter.Node, mapper *treesitter.Node, state *evalState) Value {
	listVal := e.eval(ctx, recv, state)
	if listVal.Kind != ValueList {
		return Value{}
	}
	if len(listVal.List) > maxListItems {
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

	// Unwrap `{ x => ... }` or Scala 3 indented single-lambda block.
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
		out := make([]BoundExpr, 0, len(elems))
		for _, elem := range elems {
			env := cloneEnv(ctx.Env)
			if paramName != "_" {
				env[paramName] = elem
			}
			out = append(out, BoundExpr{
				File:  ctx.File,
				Node:  body,
				Scope: ctx.Scope,
				Env:   env,
			})
		}

		return out, "", true
	}

	// 2. Single-case partial function block: { case x => body }.
	if mapper.Kind() == "case_block" {
		paramName, body, ok := parseSingleCaseBlock(mapper, ctx.File.Source)
		if !ok {
			return nil, "", false
		}
		out := make([]BoundExpr, 0, len(elems))
		for _, elem := range elems {
			env := cloneEnv(ctx.Env)
			if paramName != "_" {
				env[paramName] = elem
			}
			out = append(out, BoundExpr{
				File:  ctx.File,
				Node:  body,
				Scope: ctx.Scope,
				Env:   env,
			})
		}

		return out, "", true
	}

	// 3. Placeholder syntax: e.g. "prefix-" + _ or helper(_).
	if countPlaceholders(mapper) == 1 {
		out := make([]BoundExpr, 0, len(elems))
		for _, elem := range elems {
			env := cloneEnv(ctx.Env)
			env["_"] = elem
			out = append(out, BoundExpr{
				File:  ctx.File,
				Node:  mapper,
				Scope: ctx.Scope,
				Env:   env,
			})
		}

		return out, "", true
	}

	// 4. Function / def reference: .map(helper) or .map(Obj.helper).
	if e.table != nil {
		if parts, ok := extractFieldPath(mapper, ctx.File.Source); ok {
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
					out = append(out, BoundExpr{
						File:  sym.File,
						Node:  sym.ExprNode,
						Scope: sym.Scope,
						Env:   env,
					})
				}

				return out, sym.ID, true
			}
		}
	}

	return nil, "", false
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
		defCtx := EvalContext{File: sym.File, Scope: sym.Scope, Env: env}
		val := e.eval(defCtx, param.DefaultNode, state)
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
			return BoundExpr{File: ctx.File, Node: args[1], Scope: ctx.Scope, Env: ctx.Env}, true
		}

		return BoundExpr{}, false
	}

	if len(args) != 1 {
		return BoundExpr{}, false
	}
	defaultBranch := BoundExpr{File: ctx.File, Node: args[0], Scope: ctx.Scope, Env: ctx.Env}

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

		// Some(x).getOrElse(default) -> always x (evaluated in Some defining context)
		if name, ok := constructorName(recvFn, src); ok && name == "Some" && len(recvArgs) == 1 {
			return BoundExpr{File: rCtx.File, Node: recvArgs[0], Scope: rCtx.Scope, Env: rCtx.Env}, true
		}

		// Option(x).getOrElse(default) -> x when statically resolved and non-null, else default
		if name, ok := constructorName(recvFn, src); ok && name == "Option" && len(recvArgs) == 1 {
			inner := unwrapParens(recvArgs[0])
			if isErrorOrMissing(inner) || inner.Kind() == "null_literal" {
				return defaultBranch, true
			}
			if v := e.eval(rCtx, inner, state); v.IsResolved() {
				return BoundExpr{File: rCtx.File, Node: inner, Scope: rCtx.Scope, Env: rCtx.Env}, true
			}

			return defaultBranch, true
		}
	}

	// headOption.getOrElse(default) on a resolved list.
	if rNode.Kind() == "field_expression" {
		f := rNode.ChildByFieldName("field")
		if f != nil && unquoteIdentifier(f.Utf8Text(src)) == "headOption" {
			listVal := e.eval(rCtx, rNode.ChildByFieldName("value"), state)
			if listVal.Kind == ValueList && len(listVal.List) == 0 {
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
	// Handle non-empty list.headOption.getOrElse(default) directly.
	if resolvedRecv, ok := e.resolveExpr(ctx, recv, state); ok && len(args) == 1 {
		rNode := unwrapParens(resolvedRecv.Node)
		rCtx := resolvedRecv.Context()
		if rNode != nil && rNode.Kind() == "field_expression" {
			f := rNode.ChildByFieldName("field")
			if f != nil && unquoteIdentifier(f.Utf8Text(rCtx.File.Source)) == "headOption" {
				listVal := e.eval(rCtx, rNode.ChildByFieldName("value"), state)
				if listVal.Kind == ValueList {
					if len(listVal.List) > 0 {
						return listVal.List[0]
					}

					return e.eval(ctx, args[0], state)
				}
			}
		}
	}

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
			return BoundExpr{File: ctx.File, Node: node, Scope: ctx.Scope, Env: ctx.Env}, true
		}
		if e.table != nil {
			if sym, found := e.table.Resolve(ctx, name); found && sym.Kind != SymbolObject {
				return e.resolveSymbolExpr(sym, nil, ctx, state)
			}
		}

		return BoundExpr{File: ctx.File, Node: node, Scope: ctx.Scope, Env: ctx.Env}, true
	case "field_expression":
		recv := node.ChildByFieldName("value")
		fieldNode := node.ChildByFieldName("field")
		if !isErrorOrMissing(recv) && !isErrorOrMissing(fieldNode) {
			if unquoteIdentifier(fieldNode.Utf8Text(ctx.File.Source)) == "value" {
				return e.resolveExpr(ctx, recv, state)
			}
		}
		if e.table != nil {
			if parts, ok := extractFieldPath(node, ctx.File.Source); ok {
				if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind != SymbolObject {
					return e.resolveSymbolExpr(sym, nil, ctx, state)
				}
			}
		}

		return BoundExpr{File: ctx.File, Node: node, Scope: ctx.Scope, Env: ctx.Env}, true
	case "call_expression":
		baseFn, args := flattenCurriedCall(node)
		baseFn = unwrapGenericFunction(unwrapParens(baseFn))
		if isErrorOrMissing(baseFn) {
			return BoundExpr{}, false
		}
		if isDefSettingOrTask(baseFn, ctx.File.Source) && len(args) == 1 {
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
				if sym, found := e.table.ResolveQualified(ctx, parts); found && sym.Kind == SymbolDef {
					return e.resolveSymbolExpr(sym, args, ctx, state)
				}
			}
		}

		return BoundExpr{File: ctx.File, Node: node, Scope: ctx.Scope, Env: ctx.Env}, true
	case "infix_expression":
		opNode := node.ChildByFieldName("operator")
		if opNode != nil && unquoteIdentifier(opNode.Utf8Text(ctx.File.Source)) == "getOrElse" {
			left := node.ChildByFieldName("left")
			right := node.ChildByFieldName("right")
			if branch, ok := e.selectGetOrElseBranch(ctx, left, []*treesitter.Node{right}, state); ok {
				return e.resolveExpr(branch.Context(), branch.Node, state)
			}
		}

		return BoundExpr{File: ctx.File, Node: node, Scope: ctx.Scope, Env: ctx.Env}, true
	default:
		return BoundExpr{File: ctx.File, Node: node, Scope: ctx.Scope, Env: ctx.Env}, true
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

	defCtx := EvalContext{File: sym.File, Scope: sym.Scope, Env: boundEnv}

	return e.resolveExpr(defCtx, sym.ExprNode, state)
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
			if isEmptyCollectionReceiver(recv, rCtx.File.Source) {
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

	if isSeqConstructorFn(baseFn, ctx.File.Source) || isDefSettingsFn(baseFn, ctx.File.Source) {
		if len(args) > maxListItems {
			return nil, false
		}
		out := make([]BoundExpr, 0, len(args))
		for _, arg := range args {
			item, ok := e.resolveExpr(ctx, arg, state)
			if !ok {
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

func (e *Evaluator) evalScalaVersion(project string, state *evalState) (string, bool) {
	guardKey := "setting:scalaVersion:" + project
	if state.active[guardKey] {
		return "", false
	}
	state.active[guardKey] = true
	defer delete(state.active, guardKey)

	prevProject := state.currentProject
	state.currentProject = project
	defer func() { state.currentProject = prevProject }()

	groups := e.collectVersionAssignments("scalaVersion", project, state)
	for _, assigns := range groups {
		var resolved string
		found := false
		for _, a := range assigns {
			if a.Operator != ":=" {
				continue
			}
			ctx := EvalContext{File: a.File, Scope: a.LexicalScope}
			if v, ok := e.eval(ctx, a.ValueNode, state).StringValue(); ok {
				resolved = v
				found = true
			}
		}
		if found {
			return resolved, true
		}
	}

	return "", false
}

func (e *Evaluator) evalCrossScalaVersions(project string, state *evalState) ([]string, bool) {
	guardKey := "setting:crossScalaVersions:" + project
	if state.active[guardKey] {
		return nil, false
	}
	state.active[guardKey] = true
	defer delete(state.active, guardKey)

	prevProject := state.currentProject
	state.currentProject = project
	defer func() { state.currentProject = prevProject }()

	groups := e.collectVersionAssignments("crossScalaVersions", project, state)
	for _, assigns := range groups {
		var resolved []string
		found := false
		for _, a := range assigns {
			ctx := EvalContext{File: a.File, Scope: a.LexicalScope}
			switch a.Operator {
			case ":=":
				if list, ok := e.eval(ctx, a.ValueNode, state).StringList(); ok {
					resolved = list
					found = true
				}
			case "++=":
				if list, ok := e.eval(ctx, a.ValueNode, state).StringList(); ok && len(resolved)+len(list) <= maxListItems {
					resolved = append(resolved, list...)
					found = true
				}
			case "+=":
				if item, ok := e.eval(ctx, a.ValueNode, state).StringValue(); ok && len(resolved)+1 <= maxListItems {
					resolved = append(resolved, item)
					found = true
				}
			}
		}
		if found {
			return resolved, true
		}
	}

	return nil, false
}

// collectVersionAssignments returns candidate assignments grouped in precedence order:
// for a named project: [project-scoped, root unscoped, ThisBuild, Global]
// for the root build (""): [root unscoped, root-dir project, ThisBuild, Global].
func (e *Evaluator) collectVersionAssignments(key string, project string, state *evalState) [][]SettingAssignment {
	var projectAssigns []SettingAssignment
	var rootDirAssigns []SettingAssignment
	var rootAssigns []SettingAssignment
	var thisBuildAssigns []SettingAssignment
	var globalAssigns []SettingAssignment

	if project != "" {
		if spec, ok := e.table.subprojects[project]; ok {
			projectAssigns = append(projectAssigns, e.expandSubprojectSettings(spec, key, state)...)
		}
	} else {
		for _, name := range e.table.Subprojects() {
			spec := e.table.subprojects[name]
			if spec != nil && spec.IsRootDir {
				rootDirAssigns = append(rootDirAssigns, e.expandSubprojectSettings(spec, key, state)...)
			}
		}
	}

	for _, a := range e.table.Settings {
		if a.Key == "" && a.Scope == SettingScopeThisBuild {
			ctx := EvalContext{File: a.File, Scope: a.LexicalScope}
			thisBuildAssigns = append(thisBuildAssigns, e.extractSettingsFromExpr(ctx, a.ValueNode, key, SettingScopeThisBuild, "", state)...)

			continue
		}
		if a.Key != key {
			continue
		}
		switch a.Scope {
		case SettingScopeProject:
			if project != "" && a.Project == project {
				projectAssigns = append(projectAssigns, a)
			}
		case SettingScopeRoot:
			rootAssigns = append(rootAssigns, a)
		case SettingScopeThisBuild:
			thisBuildAssigns = append(thisBuildAssigns, a)
		case SettingScopeGlobal:
			globalAssigns = append(globalAssigns, a)
		}
	}

	if project != "" {
		return [][]SettingAssignment{projectAssigns, rootAssigns, thisBuildAssigns, globalAssigns}
	}

	return [][]SettingAssignment{rootAssigns, rootDirAssigns, thisBuildAssigns, globalAssigns}
}

func (e *Evaluator) expandSubprojectSettings(spec *SubprojectSpec, key string, state *evalState) []SettingAssignment {
	if spec == nil || spec.File == nil {
		return nil
	}

	ctx := EvalContext{File: spec.File, Scope: spec.LexicalScope}
	var out []SettingAssignment
	for _, node := range spec.SettingsNodes {
		out = append(out, e.extractSettingsFromExpr(ctx, node, key, SettingScopeProject, spec.Name, state)...)
	}

	return out
}

func (e *Evaluator) extractSettingsFromExpr(
	ctx EvalContext,
	node *treesitter.Node,
	key string,
	defaultScope SettingScopeKind,
	defaultProject string,
	state *evalState,
) []SettingAssignment {
	if state.depth >= maxEvalDepth || ctx.File == nil {
		return nil
	}

	// Direct setting assignment?
	if assign, ok := e.table.parseVersionSettingAssignment(ctx, node, defaultScope, defaultProject); ok {
		if assign.Key == key {
			return []SettingAssignment{assign}
		}

		return nil
	}

	// Expand sequence / commonSettings val / ++ / Def.settings(...).
	if items, ok := e.expandSeq(ctx, node, state); ok {
		var out []SettingAssignment
		for _, item := range items {
			out = append(out, e.extractSettingsFromExpr(item.Context(), item.Node, key, defaultScope, defaultProject, state)...)
		}

		return out
	}

	// Single resolved setting expression (e.g. val myScalaVer = scalaVersion := "3.3.3").
	if resolved, ok := e.resolveExpr(ctx, node, state); ok && resolved.Node != node {
		if assign, ok := e.table.parseVersionSettingAssignment(resolved.Context(), resolved.Node, defaultScope, defaultProject); ok && assign.Key == key {
			return []SettingAssignment{assign}
		}
	}

	return nil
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

func isDefSettingOrTask(fn *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(fn, src)
	if !ok {
		return false
	}
	if len(parts) == 2 && parts[0] == "Def" && (parts[1] == "setting" || parts[1] == "task") {
		return true
	}
	if len(parts) == 3 && parts[0] == "sbt" && parts[1] == "Def" && (parts[2] == "setting" || parts[2] == "task") {
		return true
	}

	return false
}

func isDefSettingsFn(fn *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(fn, src)
	if !ok {
		return false
	}
	if len(parts) == 2 && parts[0] == "Def" && parts[1] == "settings" {
		return true
	}
	if len(parts) == 3 && parts[0] == "sbt" && parts[1] == "Def" && parts[2] == "settings" {
		return true
	}

	return false
}

func isSeqConstructorFn(fn *treesitter.Node, src []byte) bool {
	name, ok := constructorName(fn, src)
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

func isEmptyCollectionReceiver(recv *treesitter.Node, src []byte) bool {
	name, ok := constructorName(recv, src)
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

func stringSliceToValue(items []string) Value {
	list := make([]Value, len(items))
	for i, s := range items {
		list[i] = Value{Kind: ValueString, Str: s}
	}

	return Value{Kind: ValueList, List: list}
}
