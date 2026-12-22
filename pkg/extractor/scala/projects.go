package scala

import (
	"fmt"
	"path"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

const maxProjectPeelDepth = 16

// SettingScope classifies the sbt scope axis of a setting assignment.
type SettingScope int

const (
	// SettingScopeRoot represents an unscoped setting in a root *.sbt file.
	SettingScopeRoot SettingScope = iota
	// SettingScopeThisBuild represents a ThisBuild-scoped setting.
	SettingScopeThisBuild
	// SettingScopeGlobal represents a Global- or Zero-scoped setting.
	SettingScopeGlobal
	// SettingScopeProject represents a setting scoped to a specific subproject.
	SettingScopeProject
)

// Subproject describes an sbt Project definition indexed from root *.sbt files.
type Subproject struct {
	Name     string
	ID       string
	Dir      string
	IDExpr   BoundExpr
	DirExpr  BoundExpr
	File     *ParsedFile
	Settings []BoundExpr
}

// SettingAssignment describes a single scoped sbt setting assignment (:=, +=, ++=).
type SettingAssignment struct {
	Key       string
	Op        string
	Scope     SettingScope
	Project   string
	ValueExpr BoundExpr
}

type settingEntry struct {
	scope   SettingScope
	project string
	exprs   []BoundExpr
}

type exprVisitKey struct {
	file   *ParsedFile
	nodeID uintptr
}

var projectPassthroughMethods = map[string]struct{}{
	"aggregate":       {},
	"dependsOn":       {},
	"enablePlugins":   {},
	"disablePlugins":  {},
	"configs":         {},
	"overrideConfigs": {},
	"configure":       {},
	"configureEach":   {},
}

var nonMainConfigAxes = map[string]struct{}{
	"Test":            {},
	"IntegrationTest": {},
	"Runtime":         {},
	"Provided":        {},
	"Optional":        {},
	"Plugin":          {},
	"CompileInternal": {},
	"TestInternal":    {},
	"RuntimeInternal": {},
	"Docs":            {},
	"Benchmark":       {},
	"It":              {},
}

// Subproject looks up an indexed subproject by its val Name or Project ID.
func (t *SymbolTable) Subproject(nameOrID string) (*Subproject, bool) {
	if t == nil || nameOrID == "" {
		return nil, false
	}

	for _, sp := range t.Subprojects {
		if sp.Name == nameOrID {
			return sp, true
		}
	}
	for _, sp := range t.Subprojects {
		if sp.ID != "" && sp.ID == nameOrID {
			return sp, true
		}
	}

	return nil, false
}

// indexProjectsAndSettings runs Pass 2 over root *.sbt files to index sbt Project
// definitions and top-level setting statements in exact file and source order.
func (t *SymbolTable) indexProjectsAndSettings() {
	eval := NewEvaluator(t)

	for _, pf := range t.SbtFiles {
		if pf == nil || pf.Tree == nil {
			continue
		}
		root := pf.Tree.RootNode()
		if root == nil {
			continue
		}
		fileScope := t.FileScopes[pf]
		fileCtx := EvalContext{
			File:      pf,
			ScopeNode: fileScope,
		}

		for i := range root.NamedChildCount() {
			child := root.NamedChild(i)
			if isErrorOrMissing(child) || isCommentKind(child.Kind()) {
				continue
			}

			switch child.Kind() {
			case "import_declaration", "package_clause", "object_definition",
				"trait_definition", "class_definition", "package_object",
				"function_definition", "def_definition":
				continue
			case "val_definition", "var_definition":
				if sp := t.tryIndexSubproject(fileCtx, child, eval); sp != nil {
					t.Subprojects = append(t.Subprojects, sp)
					if len(sp.Settings) > 0 {
						t.settingEntries = append(t.settingEntries, settingEntry{
							scope:   SettingScopeProject,
							project: sp.Name,
							exprs:   sp.Settings,
						})
					}
				}
			default:
				t.settingEntries = append(t.settingEntries, settingEntry{
					scope: SettingScopeRoot,
					exprs: []BoundExpr{boundExprFromCtx(fileCtx, child)},
				})
			}
		}
	}
}

func (t *SymbolTable) tryIndexSubproject(ctx EvalContext, node *treesitter.Node, eval *Evaluator) *Subproject {
	pattern := unwrapTypedPattern(unwrapParens(node.ChildByFieldName("pattern")))
	valueNode := node.ChildByFieldName("value")
	if isErrorOrMissing(pattern) || isErrorOrMissing(valueNode) || pattern.Kind() != "identifier" {
		return nil
	}

	name := unquoteIdentifier(pattern.Utf8Text(ctx.File.Source))
	if name == "" || name == "_" {
		return nil
	}

	seen := make(map[string]bool)
	if sym, ok := t.Resolve(ctx, name); ok && sym.File == ctx.File && sym.ExprNode != nil && sym.ExprNode.Id() == valueNode.Id() {
		seen[sym.ID] = true
	}

	info, ok := t.peelProjectExpr(ctx, valueNode, eval, nil, seen, 0)
	if !ok {
		return nil
	}

	sp := &Subproject{
		Name:     name,
		IDExpr:   info.idExpr,
		DirExpr:  info.dirExpr,
		File:     ctx.File,
		Settings: info.settings,
	}

	if info.idExpr.Node != nil {
		if id, resolved := eval.EvalString(info.idExpr.Context(), info.idExpr.Node); resolved && id != "" {
			sp.ID = id
		}
	} else {
		sp.ID = name
	}

	if info.dirExpr.Node != nil {
		if dir, resolved := eval.evalDirExpr(info.dirExpr.Context(), info.dirExpr.Node, newEvalState()); resolved {
			sp.Dir = dir
		}
	} else {
		sp.Dir = name
	}

	return sp
}

type boundParamExpr struct {
	expr   BoundExpr
	params map[string]boundParamExpr
}

type peeledProject struct {
	idExpr   BoundExpr
	dirExpr  BoundExpr
	settings []BoundExpr
}

func (t *SymbolTable) peelProjectExpr(
	ctx EvalContext,
	node *treesitter.Node,
	eval *Evaluator,
	paramExprs map[string]boundParamExpr,
	seen map[string]bool,
	depth int,
) (peeledProject, bool) {
	if depth >= maxProjectPeelDepth || ctx.File == nil {
		return peeledProject{}, false
	}

	var idExpr BoundExpr
	var dirExpr BoundExpr
	var settingsGroups [][]BoundExpr
	var baseSettings []BoundExpr

	cur := node
	curCtx := ctx

	for {
		cur = unwrapAscription(unwrapParens(cur))
		if isErrorOrMissing(cur) {
			return peeledProject{}, false
		}

		if cur.Kind() == "block" || cur.Kind() == "indented_block" {
			blockCtx, lastExpr, ok := eval.prepareBlock(curCtx, cur, newEvalState())
			if !ok {
				return peeledProject{}, false
			}
			curCtx = blockCtx
			cur = lastExpr

			continue
		}

		src := curCtx.File.Source

		switch cur.Kind() {
		case "call_expression":
			fn := unwrapGenericFunction(unwrapParens(cur.ChildByFieldName("function")))
			if isErrorOrMissing(fn) {
				return peeledProject{}, false
			}

			// Base constructor: Project("id", file("dir")) / sbt.Project(...) / Project.apply(...)
			if isProjectConstructor(fn, src) {
				idArg, baseArg := extractProjectConstructorArgs(callArgNodes(cur), src)
				if idExpr.Node == nil && idArg != nil {
					idExpr = substituteParamExpr(curCtx, idArg, paramExprs)
				}
				if dirExpr.Node == nil && baseArg != nil {
					dirExpr = substituteParamExpr(curCtx, baseArg, paramExprs)
				}

				return finalizePeeledProject(idExpr, dirExpr, baseSettings, settingsGroups), true
			}

			// Chained builder method: recv.settings(...), recv.in(...), recv.withId(...), etc.
			if fn.Kind() == "field_expression" {
				recv := fn.ChildByFieldName("value")
				fieldNode := fn.ChildByFieldName("field")
				if !isErrorOrMissing(recv) && !isErrorOrMissing(fieldNode) {
					method := unquoteIdentifier(fieldNode.Utf8Text(src))
					args := callArgNodes(cur)
					switch method {
					case "settings":
						group := make([]BoundExpr, 0, len(args))
						for _, arg := range args {
							group = append(group, substituteParamExpr(curCtx, arg, paramExprs))
						}
						settingsGroups = append(settingsGroups, group)
						cur = recv

						continue
					case "in":
						if len(args) == 1 && dirExpr.Node == nil {
							dirExpr = substituteParamExpr(curCtx, args[0], paramExprs)
						}
						cur = recv

						continue
					case "withId":
						if len(args) == 1 && idExpr.Node == nil {
							idExpr = substituteParamExpr(curCtx, args[0], paramExprs)
						}
						cur = recv

						continue
					default:
						if _, ok := projectPassthroughMethods[method]; ok {
							cur = recv

							continue
						}
					}
				}
			}

			// Project factory helper def call: mkProject("api", file("modules/api"))
			baseFn, allArgs := flattenCurriedCall(cur)
			baseFn = unwrapGenericFunction(unwrapParens(baseFn))
			if parts, ok := extractFieldPath(baseFn, src); ok && !isShadowedByEnv(curCtx.Env, parts[0]) {
				if sym, found := t.ResolveQualified(curCtx, parts); found && sym.Kind == SymbolDef && sym.ExprNode != nil && !seen[sym.ID] {
					base, matched := t.peelProjectFactory(curCtx, sym, allArgs, eval, paramExprs, seen, depth+1)
					if matched {
						if idExpr.Node == nil {
							idExpr = base.idExpr
						}
						if dirExpr.Node == nil {
							dirExpr = base.dirExpr
						}
						baseSettings = base.settings

						return finalizePeeledProject(idExpr, dirExpr, baseSettings, settingsGroups), true
					}
				}
			}

			return peeledProject{}, false

		case "infix_expression":
			opNode := cur.ChildByFieldName("operator")
			left := cur.ChildByFieldName("left")
			right := cur.ChildByFieldName("right")
			if isErrorOrMissing(opNode) || isErrorOrMissing(left) || isErrorOrMissing(right) {
				return peeledProject{}, false
			}

			op := unquoteIdentifier(opNode.Utf8Text(src))
			switch op {
			case "in":
				if dirExpr.Node == nil {
					dirExpr = substituteParamExpr(curCtx, right, paramExprs)
				}
				cur = left

				continue
			case "withId":
				if idExpr.Node == nil {
					idExpr = substituteParamExpr(curCtx, right, paramExprs)
				}
				cur = left

				continue
			case "settings":
				args := infixSettingsArgs(right)
				group := make([]BoundExpr, 0, len(args))
				for _, arg := range args {
					group = append(group, substituteParamExpr(curCtx, arg, paramExprs))
				}
				settingsGroups = append(settingsGroups, group)
				cur = left

				continue
			default:
				if _, ok := projectPassthroughMethods[op]; ok {
					cur = left

					continue
				}

				return peeledProject{}, false
			}

		case "identifier", "field_expression":
			parts, ok := extractFieldPath(cur, src)
			if !ok || len(parts) == 0 {
				return peeledProject{}, false
			}

			// Substitute parameter references inside a project factory body using the
			// caller's parameter environment and incremented depth so same-named caller
			// arguments (e.g. def mk(base: Project) = base; mk(base)) never loop.
			if len(parts) == 1 && len(paramExprs) > 0 {
				if bound, exists := paramExprs[parts[0]]; exists && bound.expr.Node != nil {
					base, matched := t.peelProjectExpr(bound.expr.Context(), bound.expr.Node, eval, bound.params, seen, depth+1)
					if !matched {
						return peeledProject{}, false
					}
					if idExpr.Node == nil {
						idExpr = base.idExpr
					}
					if dirExpr.Node == nil {
						dirExpr = base.dirExpr
					}
					baseSettings = base.settings

					return finalizePeeledProject(idExpr, dirExpr, baseSettings, settingsGroups), true
				}
			}

			// Explicit sbt.project / _root_.sbt.project.
			if isQualifiedSbtProject(parts) {
				return finalizePeeledProject(idExpr, dirExpr, baseSettings, settingsGroups), true
			}

			// Bare "project" unless shadowed by a user-defined symbol.
			if len(parts) == 1 && parts[0] == "project" {
				if _, found := t.Resolve(curCtx, "project"); !found {
					return finalizePeeledProject(idExpr, dirExpr, baseSettings, settingsGroups), true
				}
			}

			// Project val or zero-arg def alias (e.g. val baseProject = project.settings(...)).
			if !isShadowedByEnv(curCtx.Env, parts[0]) {
				if sym, found := t.ResolveQualified(curCtx, parts); found && sym.ExprNode != nil && !seen[sym.ID] {
					if sym.Kind == SymbolVal || (sym.Kind == SymbolDef && len(sym.Params) == 0) {
						seen[sym.ID] = true
						base, matched := t.peelProjectExpr(sym.EvalContext(), sym.ExprNode, eval, nil, seen, depth+1)
						delete(seen, sym.ID)
						if matched {
							if idExpr.Node == nil {
								idExpr = base.idExpr
							}
							if dirExpr.Node == nil {
								dirExpr = base.dirExpr
							}
							baseSettings = base.settings

							return finalizePeeledProject(idExpr, dirExpr, baseSettings, settingsGroups), true
						}
					}
				}
			}

			return peeledProject{}, false

		default:
			return peeledProject{}, false
		}
	}
}

func (t *SymbolTable) peelProjectFactory(
	callerCtx EvalContext,
	sym *Symbol,
	args []*treesitter.Node,
	eval *Evaluator,
	callerParamExprs map[string]boundParamExpr,
	seen map[string]bool,
	depth int,
) (peeledProject, bool) {
	boundEnv := make(map[string]Value, len(sym.Params))
	childParamExprs := make(map[string]boundParamExpr, len(sym.Params))

	paramIndexByName := make(map[string]int, len(sym.Params))
	for i, p := range sym.Params {
		paramIndexByName[p.Name] = i
	}

	// Bind caller arguments (positional or named).
	posIdx := 0
	for _, arg := range args {
		arg = unwrapParens(arg)
		if isErrorOrMissing(arg) {
			continue
		}
		var paramName string
		exprNode := arg
		if arg.Kind() == "assignment_expression" {
			lhs := unwrapParens(arg.ChildByFieldName("left"))
			rhs := arg.ChildByFieldName("right")
			if !isErrorOrMissing(lhs) && lhs.Kind() == "identifier" && !isErrorOrMissing(rhs) {
				paramName = unquoteIdentifier(lhs.Utf8Text(callerCtx.File.Source))
				exprNode = rhs
			}
		}
		if paramName == "" {
			if posIdx >= len(sym.Params) {
				break
			}
			paramName = sym.Params[posIdx].Name
			posIdx++
		} else if idx, exists := paramIndexByName[paramName]; exists && idx >= posIdx {
			posIdx = idx + 1
		}

		boundArg := bindCallerParamExpr(callerCtx, exprNode, callerParamExprs)
		childParamExprs[paramName] = boundArg
		if v := eval.Eval(boundArg.expr.Context(), boundArg.expr.Node); v.IsResolved() {
			boundEnv[paramName] = v
		}
	}

	// Fill defaults for omitted parameters.
	for _, p := range sym.Params {
		if _, set := childParamExprs[p.Name]; set || p.DefaultNode == nil {
			continue
		}
		defCtx := symbolEvalContext(sym, boundEnv)
		childParamExprs[p.Name] = boundParamExpr{expr: boundExprFromCtx(defCtx, p.DefaultNode)}
		if v := eval.Eval(defCtx, p.DefaultNode); v.IsResolved() {
			boundEnv[p.Name] = v
		}
	}

	seen[sym.ID] = true
	defer delete(seen, sym.ID)

	return t.peelProjectExpr(symbolEvalContext(sym, boundEnv), sym.ExprNode, eval, childParamExprs, seen, depth)
}

func finalizePeeledProject(
	idExpr BoundExpr,
	dirExpr BoundExpr,
	baseSettings []BoundExpr,
	settingsGroups [][]BoundExpr,
) peeledProject {
	total := len(baseSettings)
	for _, g := range settingsGroups {
		total += len(g)
	}
	settings := make([]BoundExpr, 0, total)
	settings = append(settings, baseSettings...)
	// Reverse peeled groups so earlier .settings(...) precede later .settings(...).
	for i := len(settingsGroups) - 1; i >= 0; i-- {
		settings = append(settings, settingsGroups[i]...)
	}

	return peeledProject{
		idExpr:   idExpr,
		dirExpr:  dirExpr,
		settings: settings,
	}
}

func bindCallerParamExpr(ctx EvalContext, node *treesitter.Node, paramExprs map[string]boundParamExpr) boundParamExpr {
	if len(paramExprs) > 0 {
		unwrapped := unwrapParens(node)
		if !isErrorOrMissing(unwrapped) && unwrapped.Kind() == "identifier" {
			name := unquoteIdentifier(unwrapped.Utf8Text(ctx.File.Source))
			if bound, ok := paramExprs[name]; ok && bound.expr.Node != nil {
				return bound
			}
		}
	}

	return boundParamExpr{
		expr:   boundExprFromCtx(ctx, node),
		params: paramExprs,
	}
}

func substituteParamExpr(ctx EvalContext, node *treesitter.Node, paramExprs map[string]boundParamExpr) BoundExpr {
	return bindCallerParamExpr(ctx, node, paramExprs).expr
}

func extractProjectConstructorArgs(args []*treesitter.Node, src []byte) (*treesitter.Node, *treesitter.Node) {
	var idArg, baseArg *treesitter.Node
	pos := 0
	for _, arg := range args {
		arg = unwrapParens(arg)
		if isErrorOrMissing(arg) {
			continue
		}
		if arg.Kind() == "assignment_expression" {
			lhs := unwrapParens(arg.ChildByFieldName("left"))
			rhs := arg.ChildByFieldName("right")
			if !isErrorOrMissing(lhs) && lhs.Kind() == "identifier" && !isErrorOrMissing(rhs) {
				switch unquoteIdentifier(lhs.Utf8Text(src)) {
				case "id":
					idArg = rhs
				case "base":
					baseArg = rhs
				}

				continue
			}
		}
		switch pos {
		case 0:
			if idArg == nil {
				idArg = arg
			}
		case 1:
			if baseArg == nil {
				baseArg = arg
			}
		}
		pos++
	}

	return idArg, baseArg
}

func isProjectConstructor(fn *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(fn, src)
	if !ok || len(parts) == 0 {
		return false
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}
	if len(parts) > 1 && parts[len(parts)-1] == "apply" {
		parts = parts[:len(parts)-1]
	}

	return (len(parts) == 1 && parts[0] == "Project") ||
		(len(parts) == 2 && parts[0] == "sbt" && parts[1] == "Project")
}

func isQualifiedSbtProject(parts []string) bool {
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}

	return len(parts) == 2 && parts[0] == "sbt" && parts[1] == "project"
}

func infixSettingsArgs(right *treesitter.Node) []*treesitter.Node {
	right = unwrapParens(right)
	if isErrorOrMissing(right) {
		return nil
	}
	if right.Kind() == "tuple_expression" {
		return nonCommentNamedChildren(right)
	}

	return []*treesitter.Node{right}
}

func unwrapTypedPattern(node *treesitter.Node) *treesitter.Node {
	for node != nil && node.Kind() == "typed_pattern" {
		inner := node.ChildByFieldName("pattern")
		if inner == nil && node.NamedChildCount() > 0 {
			inner = node.NamedChild(0)
		}
		node = unwrapParens(inner)
	}

	return node
}

func unwrapVararg(node *treesitter.Node) (*treesitter.Node, bool) {
	node = unwrapParens(node)
	if node == nil || node.Kind() != "vararg" {
		return node, false
	}
	for i := range node.NamedChildCount() {
		c := node.NamedChild(i)
		if c != nil && !isCommentKind(c.Kind()) {
			return c, true
		}
	}

	return nil, false
}

func unwrapAscription(node *treesitter.Node) *treesitter.Node {
	for node != nil && node.Kind() == "ascription_expression" {
		typeNode := node.ChildByFieldName("type")
		var inner *treesitter.Node
		for i := range node.NamedChildCount() {
			c := node.NamedChild(i)
			if c == nil || isCommentKind(c.Kind()) {
				continue
			}
			if typeNode != nil && c.Id() == typeNode.Id() {
				continue
			}
			inner = c

			break
		}
		if inner == nil {
			break
		}
		node = unwrapParens(inner)
	}

	return node
}

// evalDirExpr statically evaluates sbt File expressions such as file("core"),
// new File("core"), new java.io.File("core"), file(".") / "core", and baseDirectory.value / "core".
func (e *Evaluator) evalDirExpr(ctx EvalContext, node *treesitter.Node, state *evalState) (string, bool) {
	if e == nil || ctx.File == nil || state.depth >= maxEvalDepth {
		return "", false
	}

	resolved, ok := e.resolveExpr(ctx, node, state)
	if !ok {
		return "", false
	}

	state.depth++
	defer func() { state.depth-- }()

	rCtx := resolved.Context()
	rNode := unwrapAscription(unwrapParens(resolved.Node))
	if isErrorOrMissing(rNode) {
		return "", false
	}
	src := rCtx.File.Source

	switch rNode.Kind() {
	case "call_expression":
		fn := unwrapGenericFunction(unwrapParens(rNode.ChildByFieldName("function")))
		args := callArgNodes(rNode)
		if isFileConstructor(fn, src) && len(args) == 1 {
			if s, ok := e.eval(rCtx, args[0], state).StringValue(); ok {
				cleaned := cleanProjectDir(s)

				return cleaned, cleaned != ""
			}
		}
	case "instance_expression":
		if isJavaFileInstance(rNode, src) {
			args := instanceArgNodes(rNode)
			if len(args) == 1 {
				if s, ok := e.eval(rCtx, args[0], state).StringValue(); ok {
					cleaned := cleanProjectDir(s)

					return cleaned, cleaned != ""
				}
			}
			if len(args) == 2 {
				parent, pok := e.evalDirExpr(rCtx, args[0], state)
				if !pok {
					parent, pok = e.eval(rCtx, args[0], state).StringValue()
				}
				child, cok := e.eval(rCtx, args[1], state).StringValue()
				if pok && cok {
					cleaned := cleanProjectDir(parent + "/" + child)

					return cleaned, cleaned != ""
				}
			}
		}
	case "infix_expression":
		opNode := rNode.ChildByFieldName("operator")
		left := rNode.ChildByFieldName("left")
		right := rNode.ChildByFieldName("right")
		if !isErrorOrMissing(opNode) && !isErrorOrMissing(left) && !isErrorOrMissing(right) {
			if unquoteIdentifier(opNode.Utf8Text(src)) == "/" {
				parent, pok := e.evalDirExpr(rCtx, left, state)
				child, cok := e.eval(rCtx, right, state).StringValue()
				if pok && cok {
					cleaned := cleanProjectDir(parent + "/" + child)

					return cleaned, cleaned != ""
				}
			}
		}
	case "identifier":
		if unquoteIdentifier(rNode.Utf8Text(src)) == "baseDirectory" {
			return ".", true
		}
	case "field_expression":
		if parts, ok := extractFieldPath(rNode, src); ok {
			if len(parts) == 2 && parts[0] == "baseDirectory" && parts[1] == "value" {
				return ".", true
			}
		}
	}

	return "", false
}

func isFileConstructor(fn *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(fn, src)
	if !ok || len(parts) == 0 {
		return false
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}

	return (len(parts) == 1 && (parts[0] == "file" || parts[0] == "File")) ||
		(len(parts) == 2 && parts[0] == "sbt" && parts[1] == "file") ||
		(len(parts) == 3 && parts[0] == "java" && parts[1] == "io" && parts[2] == "File")
}

func isJavaFileInstance(node *treesitter.Node, src []byte) bool {
	for i := range node.NamedChildCount() {
		c := node.NamedChild(i)
		if c == nil || isCommentKind(c.Kind()) || c.Kind() == "arguments" {
			continue
		}
		tp := extractTypePath(c, src)
		if tp == "File" || tp == "java.io.File" || tp == "sbt.File" {
			return true
		}
	}

	return false
}

func instanceArgNodes(node *treesitter.Node) []*treesitter.Node {
	argsNode := node.ChildByFieldName("arguments")
	if isErrorOrMissing(argsNode) {
		return nil
	}

	return nonCommentNamedChildren(argsNode)
}

func cleanProjectDir(raw string) string {
	normalized := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if normalized == "" {
		return ""
	}

	return path.Clean(normalized)
}

// ScalaVersion resolves the effective scalaVersion for the root build (project == "")
// or a named subproject (matching by val Name or Project ID).
//
// Precedence follows sbt scoping rules: subproject → ThisBuild → Global.
// Bare root settings also apply when project == "" or when project refers to the root
// subproject (Dir == "."). When explicit scalaVersion is omitted across the entire
// precedence chain, it falls back to the first entry of CrossScalaVersions(project).
func (e *Evaluator) ScalaVersion(project string) (string, bool) {
	if e == nil || e.table == nil {
		return "", false
	}

	scope := SettingScopeRoot
	if project != "" {
		scope = SettingScopeProject
	}

	return e.resolveScalaVersion(scope, project, newEvalState())
}

// CrossScalaVersions resolves the effective crossScalaVersions list for the root build
// (project == "") or a named subproject (matching by val Name or Project ID).
//
// Precedence follows sbt scoping rules: subproject → ThisBuild → Global.
// Within each scope, := replaces, += appends a single version, and ++= appends a list.
func (e *Evaluator) CrossScalaVersions(project string) ([]string, bool) {
	if e == nil || e.table == nil {
		return nil, false
	}

	scope := SettingScopeRoot
	if project != "" {
		scope = SettingScopeProject
	}

	return e.resolveCrossScalaVersions(scope, project, newEvalState())
}

func (e *Evaluator) resolveScalaVersion(scope SettingScope, project string, state *evalState) (string, bool) {
	if e == nil || e.table == nil || state.depth >= maxEvalDepth {
		return "", false
	}

	canonicalProj, matchedSubproj := e.canonicalizeProject(scope, project, state)
	activeKey := fmt.Sprintf("setting:%d:%s:scalaVersion", scope, canonicalProj)
	if state.active[activeKey] {
		return "", false
	}
	state.active[activeKey] = true
	defer delete(state.active, activeKey)

	state.depth++
	defer func() { state.depth-- }()

	tiers := e.assignmentTiers("scalaVersion", scope, canonicalProj, matchedSubproj, state)

	var resolved string
	var hasValue bool
	for _, tier := range tiers {
		for _, a := range tier {
			if a.Op != ":=" {
				continue
			}
			v := e.evalAssignmentValue(a, state)
			if s, ok := v.StringValue(); ok && s != "" {
				resolved = s
				hasValue = true
			}
		}
	}

	if hasValue {
		return resolved, true
	}

	// Fallback to the primary (first) entry of crossScalaVersions when scalaVersion is omitted.
	cross, ok := e.resolveCrossScalaVersions(scope, project, state)
	if ok && len(cross) > 0 && cross[0] != "" {
		return cross[0], true
	}

	return "", false
}

func (e *Evaluator) resolveCrossScalaVersions(scope SettingScope, project string, state *evalState) ([]string, bool) {
	if e == nil || e.table == nil || state.depth >= maxEvalDepth {
		return nil, false
	}

	canonicalProj, matchedSubproj := e.canonicalizeProject(scope, project, state)
	activeKey := fmt.Sprintf("setting:%d:%s:crossScalaVersions", scope, canonicalProj)
	if state.active[activeKey] {
		return nil, false
	}
	state.active[activeKey] = true
	defer delete(state.active, activeKey)

	state.depth++
	defer func() { state.depth-- }()

	tiers := e.assignmentTiers("crossScalaVersions", scope, canonicalProj, matchedSubproj, state)

	var versions []string
	var hasValue bool
	for _, tier := range tiers {
		for _, a := range tier {
			v := e.evalAssignmentValue(a, state)
			switch a.Op {
			case ":=":
				if list, ok := v.StringList(); ok {
					versions = list
					hasValue = true
				}
			case "+=":
				if s, ok := v.StringValue(); ok && len(versions)+1 <= maxListItems {
					versions = append(versions, s)
					hasValue = true
				}
			case "++=":
				if list, ok := v.StringList(); ok && len(versions)+len(list) <= maxListItems {
					versions = append(versions, list...)
					hasValue = true
				}
			}
		}
	}

	if !hasValue {
		return nil, false
	}
	if versions == nil {
		versions = []string{}
	}

	return versions, true
}

func (e *Evaluator) evalAssignmentValue(a SettingAssignment, state *evalState) Value {
	prevScope := state.currentScope
	prevProject := state.currentProject
	state.currentScope = a.Scope
	state.currentProject = a.Project
	defer func() {
		state.currentScope = prevScope
		state.currentProject = prevProject
	}()

	return e.eval(a.ValueExpr.Context(), a.ValueExpr.Node, state)
}

func (e *Evaluator) assignmentTiers(
	key string,
	scope SettingScope,
	canonicalProj string,
	matchedSubproj *Subproject,
	state *evalState,
) [][]SettingAssignment {
	all := e.collectAssignments(state)

	isRootSubproj := matchedSubproj != nil && e.subprojectDir(matchedSubproj, state) == "."

	var globalTier []SettingAssignment
	var thisBuildTier []SettingAssignment
	var targetTier []SettingAssignment

	for _, a := range all {
		if a.Key != key {
			continue
		}
		switch a.Scope {
		case SettingScopeGlobal:
			globalTier = append(globalTier, a)
		case SettingScopeThisBuild:
			thisBuildTier = append(thisBuildTier, a)
		case SettingScopeRoot:
			if scope == SettingScopeRoot || (scope == SettingScopeProject && isRootSubproj) {
				targetTier = append(targetTier, a)
			}
		case SettingScopeProject:
			if scope == SettingScopeProject && a.Project == canonicalProj {
				targetTier = append(targetTier, a)
			} else if scope == SettingScopeRoot && e.isRootDirProjectName(a.Project, state) {
				targetTier = append(targetTier, a)
			}
		}
	}

	switch scope {
	case SettingScopeGlobal:
		return [][]SettingAssignment{globalTier}
	case SettingScopeThisBuild:
		return [][]SettingAssignment{globalTier, thisBuildTier}
	case SettingScopeRoot, SettingScopeProject:
		return [][]SettingAssignment{globalTier, thisBuildTier, targetTier}
	default:
		return nil
	}
}

func (e *Evaluator) canonicalizeProject(scope SettingScope, project string, state *evalState) (string, *Subproject) {
	if scope != SettingScopeProject || project == "" {
		return "", nil
	}
	if sp, ok := e.findSubproject(project, state); ok {
		return sp.Name, sp
	}

	return project, nil
}

func (e *Evaluator) findSubproject(nameOrID string, state *evalState) (*Subproject, bool) {
	if e == nil || e.table == nil || nameOrID == "" {
		return nil, false
	}
	if sp, ok := e.table.Subproject(nameOrID); ok {
		return sp, true
	}
	for _, sp := range e.table.Subprojects {
		if sp.ID == "" && sp.IDExpr.Node != nil {
			if id, ok := e.eval(sp.IDExpr.Context(), sp.IDExpr.Node, state).StringValue(); ok && id == nameOrID {
				return sp, true
			}
		}
	}

	return nil, false
}

func (e *Evaluator) subprojectDir(sp *Subproject, state *evalState) string {
	if sp == nil {
		return ""
	}
	if sp.Dir != "" {
		return sp.Dir
	}
	if sp.DirExpr.Node != nil {
		if dir, ok := e.evalDirExpr(sp.DirExpr.Context(), sp.DirExpr.Node, state); ok {
			return dir
		}
	}

	return ""
}

func (e *Evaluator) isRootDirProjectName(projName string, state *evalState) bool {
	if sp, ok := e.findSubproject(projName, state); ok {
		return e.subprojectDir(sp, state) == "."
	}

	return false
}

func (e *Evaluator) collectAssignments(state *evalState) []SettingAssignment {
	if state.assignmentsCollected {
		return state.assignments
	}
	if state.collectingAssignments || e.table == nil {
		return nil
	}

	state.collectingAssignments = true
	defer func() { state.collectingAssignments = false }()

	var out []SettingAssignment
	activeNodes := make(map[exprVisitKey]bool)

	for _, entry := range e.table.settingEntries {
		for _, expr := range entry.exprs {
			e.expandSettingExpr(expr, entry.scope, entry.project, state, activeNodes, &out)
		}
	}

	state.assignments = out
	state.assignmentsCollected = true

	return out
}

func (e *Evaluator) expandSettingExpr(
	expr BoundExpr,
	scope SettingScope,
	project string,
	state *evalState,
	activeNodes map[exprVisitKey]bool,
	out *[]SettingAssignment,
) {
	if state.depth >= maxEvalDepth || expr.File == nil || len(*out) >= maxListItems {
		return
	}

	node := unwrapSettingExpr(expr.Node)
	if isErrorOrMissing(node) {
		return
	}

	visitKey := exprVisitKey{file: expr.File, nodeID: node.Id()}
	if activeNodes[visitKey] {
		return
	}
	activeNodes[visitKey] = true
	defer delete(activeNodes, visitKey)

	state.depth++
	defer func() { state.depth-- }()

	ctx := expr.Context()
	src := ctx.File.Source

	switch node.Kind() {
	case "block", "indented_block":
		e.expandSettingBlock(ctx, node, scope, project, state, activeNodes, out)

		return

	case "infix_expression":
		opNode := node.ChildByFieldName("operator")
		left := node.ChildByFieldName("left")
		right := node.ChildByFieldName("right")
		if isErrorOrMissing(opNode) || isErrorOrMissing(left) || isErrorOrMissing(right) {
			return
		}
		op := unquoteIdentifier(opNode.Utf8Text(src))
		switch op {
		case ":=", "+=", "++=":
			if a, ok := e.parseSettingAssignment(ctx, left, op, right, scope, project, state); ok {
				*out = append(*out, a)
			}

			return
		case "++", ":::", "::", "+:", ":+":
			e.expandSettingExpr(boundExprFromCtx(ctx, left), scope, project, state, activeNodes, out)
			e.expandSettingExpr(boundExprFromCtx(ctx, right), scope, project, state, activeNodes, out)

			return
		}

	case "call_expression":
		baseFn, args := flattenCurriedCall(node)
		baseFn = unwrapGenericFunction(unwrapParens(baseFn))
		if isErrorOrMissing(baseFn) {
			return
		}

		// Scope wrappers: inThisBuild(...), inScope(...)(...), inConfig(...)(...), inSettings(...), inTask(...)(...)
		if handled := e.expandScopeWrapper(ctx, baseFn, args, scope, project, state, activeNodes, out); handled {
			return
		}

		// Collection constructors & Def.settings(...): expand each arg independently so an
		// unresolvable sibling setting does not drop valid scalaVersion/crossScalaVersions settings.
		if isCollectionConstructor(baseFn, src) || isDefMethod(baseFn, src, "settings") {
			for _, arg := range args {
				e.expandSettingExpr(boundExprFromCtx(ctx, arg), scope, project, state, activeNodes, out)
			}

			return
		}

		// Zero-arg collection conversions on a receiver: expr.toSeq / .toList / .flatten.
		if baseFn.Kind() == "field_expression" && len(args) == 0 {
			fieldNode := baseFn.ChildByFieldName("field")
			if fieldNode != nil {
				switch unquoteIdentifier(fieldNode.Utf8Text(src)) {
				case "toSeq", "toList", "toVector", "toSet", "flatten":
					e.expandSettingExpr(boundExprFromCtx(ctx, baseFn.ChildByFieldName("value")), scope, project, state, activeNodes, out)

					return
				}
			}
		}

	case "field_expression":
		fieldNode := node.ChildByFieldName("field")
		if fieldNode != nil {
			switch unquoteIdentifier(fieldNode.Utf8Text(src)) {
			case "toSeq", "toList", "toVector", "toSet", "flatten":
				e.expandSettingExpr(boundExprFromCtx(ctx, node.ChildByFieldName("value")), scope, project, state, activeNodes, out)

				return
			}
		}
	}

	// Follow symbol / def / .getOrElse / block indirection via Evaluator.resolveExpr.
	if resolved, ok := e.resolveExpr(ctx, node, state); ok && resolved.Node != nil {
		if resolved.File != ctx.File || resolved.Node.Id() != node.Id() {
			e.expandSettingExpr(resolved, scope, project, state, activeNodes, out)

			return
		}
	}

	// Fallback for sequence transformations like .map(...) handled by Evaluator.expandSeq.
	if items, ok := e.expandSeq(ctx, node, state); ok {
		for _, item := range items {
			e.expandSettingExpr(item, scope, project, state, activeNodes, out)
		}
	}
}

func (e *Evaluator) expandSettingBlock(
	ctx EvalContext,
	node *treesitter.Node,
	scope SettingScope,
	project string,
	state *evalState,
	activeNodes map[exprVisitKey]bool,
	out *[]SettingAssignment,
) {
	children := nonCommentNamedChildren(node)
	if len(children) == 0 {
		return
	}

	blockCtx := ctx
	envCloned := false
	exprs := make([]*treesitter.Node, 0, len(children))

	for _, child := range children {
		if isErrorOrMissing(child) {
			continue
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
		exprs = append(exprs, child)
	}

	for _, childExpr := range exprs {
		e.expandSettingExpr(boundExprFromCtx(blockCtx, childExpr), scope, project, state, activeNodes, out)
	}
}

func (e *Evaluator) expandScopeWrapper(
	ctx EvalContext,
	baseFn *treesitter.Node,
	args []*treesitter.Node,
	scope SettingScope,
	project string,
	state *evalState,
	activeNodes map[exprVisitKey]bool,
	out *[]SettingAssignment,
) bool {
	parts, ok := extractFieldPath(baseFn, ctx.File.Source)
	if !ok || len(parts) == 0 {
		return false
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}
	if len(parts) == 2 && parts[0] == "sbt" {
		parts = parts[1:]
	}
	if len(parts) != 1 {
		return false
	}

	switch parts[0] {
	case "inThisBuild":
		if len(args) == 1 {
			e.expandSettingExpr(boundExprFromCtx(ctx, args[0]), SettingScopeThisBuild, "", state, activeNodes, out)
		}

		return true
	case "inScope":
		if len(args) == 2 {
			newScope, newProj, skip := e.applyScopeAxis(ctx, args[0], scope, project, state)
			if !skip {
				e.expandSettingExpr(boundExprFromCtx(ctx, args[1]), newScope, newProj, state, activeNodes, out)
			}
		}

		return true
	case "inConfig":
		if len(args) == 2 {
			newScope, newProj, skip := e.applyScopeAxis(ctx, args[0], scope, project, state)
			if !skip {
				e.expandSettingExpr(boundExprFromCtx(ctx, args[1]), newScope, newProj, state, activeNodes, out)
			}
		}

		return true
	case "inSettings":
		if len(args) == 1 {
			e.expandSettingExpr(boundExprFromCtx(ctx, args[0]), scope, project, state, activeNodes, out)
		} else if len(args) == 2 {
			newScope, newProj, skip := e.applyScopeAxis(ctx, args[0], scope, project, state)
			if !skip {
				e.expandSettingExpr(boundExprFromCtx(ctx, args[1]), newScope, newProj, state, activeNodes, out)
			}
		}

		return true
	case "inTask":
		if len(args) == 2 {
			if isGlobalOrZeroAxis(args[0], ctx.File.Source) {
				e.expandSettingExpr(boundExprFromCtx(ctx, args[1]), scope, project, state, activeNodes, out)
			}
		}

		return true
	default:
		return false
	}
}

func (e *Evaluator) parseSettingAssignment(
	ctx EvalContext,
	lhs *treesitter.Node,
	op string,
	rhs *treesitter.Node,
	enclosingScope SettingScope,
	enclosingProject string,
	state *evalState,
) (SettingAssignment, bool) {
	key, scope, project, ok := e.parseSettingTarget(ctx, lhs, enclosingScope, enclosingProject, state)
	if !ok {
		return SettingAssignment{}, false
	}
	if key != "scalaVersion" && key != "crossScalaVersions" {
		return SettingAssignment{}, false
	}

	return SettingAssignment{
		Key:       key,
		Op:        op,
		Scope:     scope,
		Project:   project,
		ValueExpr: boundExprFromCtx(ctx, rhs),
	}, true
}

func (e *Evaluator) parseSettingTarget(
	ctx EvalContext,
	lhs *treesitter.Node,
	enclosingScope SettingScope,
	enclosingProject string,
	state *evalState,
) (string, SettingScope, string, bool) {
	keyNode, axisNodes := peelScopeAndKey(lhs, ctx.File.Source)
	if isErrorOrMissing(keyNode) {
		return "", 0, "", false
	}

	key, ok := e.table.ResolveSettingAlias(ctx, keyNode)
	if !ok || (key != "scalaVersion" && key != "crossScalaVersions") {
		return "", 0, "", false
	}

	scope := enclosingScope
	project := enclosingProject
	for _, axisNode := range axisNodes {
		var skip bool
		scope, project, skip = e.applyScopeAxis(ctx, axisNode, scope, project, state)
		if skip {
			return "", 0, "", false
		}
	}

	return key, scope, project, true
}

func peelScopeAndKey(node *treesitter.Node, src []byte) (*treesitter.Node, []*treesitter.Node) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return nil, nil
	}

	switch node.Kind() {
	case "infix_expression":
		opNode := node.ChildByFieldName("operator")
		left := node.ChildByFieldName("left")
		right := node.ChildByFieldName("right")
		if isErrorOrMissing(opNode) || isErrorOrMissing(left) || isErrorOrMissing(right) {
			return node, nil
		}
		op := unquoteIdentifier(opNode.Utf8Text(src))
		switch op {
		case "/":
			axes := collectSlashAxes(left, src)
			key, innerAxes := peelScopeAndKey(right, src)

			return key, append(axes, innerAxes...)
		case "in":
			key, innerAxes := peelScopeAndKey(left, src)
			axes := collectInAxes(right)

			return key, append(innerAxes, axes...)
		}
	case "call_expression":
		fn := unwrapParens(node.ChildByFieldName("function"))
		if fn != nil && fn.Kind() == "field_expression" {
			fieldNode := fn.ChildByFieldName("field")
			if fieldNode != nil && unquoteIdentifier(fieldNode.Utf8Text(src)) == "in" {
				key, innerAxes := peelScopeAndKey(fn.ChildByFieldName("value"), src)
				var axes []*treesitter.Node
				for _, arg := range callArgNodes(node) {
					axes = append(axes, collectInAxes(arg)...)
				}

				return key, append(innerAxes, axes...)
			}
		}
	}

	return node, nil
}

func collectSlashAxes(node *treesitter.Node, src []byte) []*treesitter.Node {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return nil
	}
	if node.Kind() == "infix_expression" {
		opNode := node.ChildByFieldName("operator")
		if opNode != nil && unquoteIdentifier(opNode.Utf8Text(src)) == "/" {
			left := collectSlashAxes(node.ChildByFieldName("left"), src)
			right := collectSlashAxes(node.ChildByFieldName("right"), src)

			return append(left, right...)
		}
	}

	return []*treesitter.Node{node}
}

func collectInAxes(node *treesitter.Node) []*treesitter.Node {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return nil
	}
	if node.Kind() == "tuple_expression" {
		return nonCommentNamedChildren(node)
	}

	return []*treesitter.Node{node}
}

func (e *Evaluator) applyScopeAxis(
	ctx EvalContext,
	axisNode *treesitter.Node,
	scope SettingScope,
	project string,
	state *evalState,
) (SettingScope, string, bool) {
	axisNode = unwrapParens(axisNode)
	if isErrorOrMissing(axisNode) {
		return scope, project, true
	}
	src := ctx.File.Source

	// Unwrap ThisScope.in(axis...) or ThisScope in axis.
	if axisNode.Kind() == "call_expression" {
		fn := unwrapGenericFunction(unwrapParens(axisNode.ChildByFieldName("function")))
		args := callArgNodes(axisNode)

		if fn != nil && fn.Kind() == "field_expression" {
			fieldNode := fn.ChildByFieldName("field")
			if fieldNode != nil && unquoteIdentifier(fieldNode.Utf8Text(src)) == "in" {
				curScope, curProj, skip := e.applyScopeAxis(ctx, fn.ChildByFieldName("value"), scope, project, state)
				if skip {
					return curScope, curProj, true
				}
				for _, arg := range args {
					for _, sub := range collectInAxes(arg) {
						curScope, curProj, skip = e.applyScopeAxis(ctx, sub, curScope, curProj, state)
						if skip {
							return curScope, curProj, true
						}
					}
				}

				return curScope, curProj, false
			}
		}

		// LocalProject("id") / sbt.LocalProject("id").
		if isLocalProjectCall(fn, src) && len(args) == 1 {
			id, ok := e.eval(ctx, args[0], state).StringValue()
			if !ok || id == "" {
				return scope, project, true
			}
			if sp, found := e.findSubproject(id, state); found {
				return SettingScopeProject, sp.Name, false
			}

			return SettingScopeProject, id, false
		}

		return scope, project, true
	}

	if axisNode.Kind() == "infix_expression" {
		opNode := axisNode.ChildByFieldName("operator")
		if opNode != nil && unquoteIdentifier(opNode.Utf8Text(src)) == "in" {
			curScope, curProj, skip := e.applyScopeAxis(ctx, axisNode.ChildByFieldName("left"), scope, project, state)
			if skip {
				return curScope, curProj, true
			}
			for _, sub := range collectInAxes(axisNode.ChildByFieldName("right")) {
				curScope, curProj, skip = e.applyScopeAxis(ctx, sub, curScope, curProj, state)
				if skip {
					return curScope, curProj, true
				}
			}

			return curScope, curProj, false
		}

		return scope, project, true
	}

	parts, ok := extractFieldPath(axisNode, src)
	if !ok || len(parts) == 0 {
		return scope, project, true
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}
	if len(parts) >= 2 && parts[0] == "sbt" {
		parts = parts[1:]
	}
	if len(parts) == 2 && parts[0] == "Scope" && parts[1] == "Global" {
		return SettingScopeGlobal, "", false
	}
	if len(parts) != 1 {
		return scope, project, true
	}

	name := parts[0]
	switch name {
	case "ThisBuild":
		return SettingScopeThisBuild, "", false
	case "Global", "Zero":
		return SettingScopeGlobal, "", false
	case "LocalRootProject":
		return SettingScopeRoot, "", false
	case "ThisProject", "ThisScope", "Compile":
		return scope, project, false
	}

	if _, isNonMain := nonMainConfigAxes[name]; isNonMain {
		return scope, project, true
	}

	if sp, found := e.findSubproject(name, state); found {
		return SettingScopeProject, sp.Name, false
	}

	return scope, project, true
}

func isLocalProjectCall(fn *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(fn, src)
	if !ok || len(parts) == 0 {
		return false
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}
	if len(parts) > 1 && parts[len(parts)-1] == "apply" {
		parts = parts[:len(parts)-1]
	}

	return (len(parts) == 1 && parts[0] == "LocalProject") ||
		(len(parts) == 2 && parts[0] == "sbt" && parts[1] == "LocalProject")
}

func isGlobalOrZeroAxis(node *treesitter.Node, src []byte) bool {
	parts, ok := extractFieldPath(unwrapParens(node), src)
	if !ok || len(parts) == 0 {
		return false
	}
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}
	if len(parts) >= 2 && parts[0] == "sbt" {
		parts = parts[1:]
	}

	return (len(parts) == 1 && (parts[0] == "Global" || parts[0] == "Zero")) ||
		(len(parts) == 2 && parts[0] == "Scope" && parts[1] == "Global")
}

func unwrapSettingExpr(node *treesitter.Node) *treesitter.Node {
	for {
		next := unwrapAscription(unwrapParens(node))
		if inner, isVararg := unwrapVararg(next); isVararg {
			node = inner

			continue
		}

		return next
	}
}

// evalSettingKeyValue resolves sbt setting-key .value references such as
// crossScalaVersions.value.head or (ThisBuild / scalaVersion).value.
func (e *Evaluator) evalSettingKeyValue(ctx EvalContext, recv *treesitter.Node, state *evalState) Value {
	if e == nil || e.table == nil || ctx.File == nil || state.collectingAssignments {
		return Value{}
	}

	key, scope, project, ok := e.parseSettingTarget(ctx, recv, state.currentScope, state.currentProject, state)
	if !ok {
		return Value{}
	}

	switch key {
	case "scalaVersion":
		if sv, found := e.resolveScalaVersion(scope, project, state); found {
			return Value{Kind: ValueString, Str: sv}
		}
	case "crossScalaVersions":
		if list, found := e.resolveCrossScalaVersions(scope, project, state); found {
			vals := make([]Value, 0, len(list))
			for _, s := range list {
				vals = append(vals, Value{Kind: ValueString, Str: s})
			}

			return Value{Kind: ValueList, List: vals}
		}
	}

	return Value{}
}
