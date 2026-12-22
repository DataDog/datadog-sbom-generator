package scala

import (
	"fmt"
	"sort"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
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

// EvalContext describes the file, enclosing lexical scope, and local variable bindings
// in which an AST expression is resolved or evaluated.
type EvalContext struct {
	File  *ParsedFile
	Scope []string
	Env   map[string]Value
}

// BoundExpr pairs an AST node with the lexical context and local environment needed to evaluate it.
type BoundExpr struct {
	File  *ParsedFile
	Node  *treesitter.Node
	Scope []string
	Env   map[string]Value
}

// Context converts a BoundExpr into an EvalContext.
func (b BoundExpr) Context() EvalContext {
	return EvalContext{
		File:  b.File,
		Scope: b.Scope,
		Env:   b.Env,
	}
}

// SymbolKind classifies an indexed Scala/sbt symbol.
type SymbolKind int

const (
	// SymbolVal represents a val, lazy val, or var binding.
	SymbolVal SymbolKind = iota
	// SymbolDef represents a def method/function binding.
	SymbolDef
	// SymbolObject represents an object, trait, class, or package object scope.
	SymbolObject
)

// ParamSpec describes a single parameter of a def binding.
type ParamSpec struct {
	Name        string
	DefaultNode *treesitter.Node
}

// Symbol describes a single indexed binding inside a BuildRoot.
type Symbol struct {
	ID       string
	Name     string
	Kind     SymbolKind
	File     *ParsedFile
	Scope    []string
	ExprNode *treesitter.Node
	Params   []ParamSpec
	Object   *ScopeNode
}

// ImportSpec represents one clause of a Scala 2 or Scala 3 import declaration.
type ImportSpec struct {
	Prefix   []string
	Wildcard bool
	Selected map[string]string   // localName -> originalName
	Excluded map[string]struct{} // excluded original names (name => _ / name as _)
}

// ScopeNode represents a file, package, object, trait, or class lexical scope.
type ScopeNode struct {
	Name         string
	Path         []string
	Package      []string
	File         *ParsedFile
	Symbols      map[string]*Symbol
	Objects      map[string]*ScopeNode
	Imports      []ImportSpec
	Parents      []string
	IsAutoPlugin bool
}

// SettingScopeKind identifies the sbt scope of a scalaVersion or crossScalaVersions assignment.
type SettingScopeKind int

const (
	// SettingScopeGlobal represents Global / key or key in Global.
	SettingScopeGlobal SettingScopeKind = iota
	// SettingScopeThisBuild represents ThisBuild / key, key in ThisBuild, or inThisBuild(...).
	SettingScopeThisBuild
	// SettingScopeRoot represents an unscoped top-level key := value in a root *.sbt file.
	SettingScopeRoot
	// SettingScopeProject represents a subproject-scoped setting (proj / key, key in proj, or proj.settings(...)).
	SettingScopeProject
)

// SettingAssignment records a single scalaVersion or crossScalaVersions assignment expression.
type SettingAssignment struct {
	Key          string
	Operator     string
	Scope        SettingScopeKind
	Project      string
	File         *ParsedFile
	LexicalScope []string
	ValueNode    *treesitter.Node
}

// SubprojectSpec records a discovered sbt subproject and its .settings(...) argument nodes.
type SubprojectSpec struct {
	Name          string
	IsRootDir     bool
	File          *ParsedFile
	LexicalScope  []string
	SettingsNodes []*treesitter.Node
}

// SymbolTable is a shared cross-file symbol table for a single sbt BuildRoot.
type SymbolTable struct {
	RootScope   *ScopeNode
	FileScopes  map[*ParsedFile]*ScopeNode
	AutoImports []*ScopeNode
	SbtFiles    []*ParsedFile
	Settings    []SettingAssignment
	subprojects map[string]*SubprojectSpec
}

var knownSettingKeys = map[string]struct{}{
	"libraryDependencies":   {},
	"dependencyOverrides":   {},
	"scalaVersion":          {},
	"crossScalaVersions":    {},
	"mimaPreviousArtifacts": {},
	"sbtVersion":            {},
	"organization":          {},
	"name":                  {},
	"version":               {},
}

var versionSettingKeys = map[string]struct{}{
	"scalaVersion":       {},
	"crossScalaVersions": {},
}

const maxAliasDepth = 32

func newScopeNode(name string, path []string, file *ParsedFile) *ScopeNode {
	pathCopy := append([]string(nil), path...)

	return &ScopeNode{
		Name:    name,
		Path:    pathCopy,
		File:    file,
		Symbols: make(map[string]*Symbol),
		Objects: make(map[string]*ScopeNode),
	}
}

// BuildSymbolTable indexes all project/*.scala and root *.sbt files in parsed into one shared SymbolTable.
func BuildSymbolTable(parsed *ParsedBuildRoot) *SymbolTable {
	table := &SymbolTable{
		RootScope:   newScopeNode("", nil, nil),
		FileScopes:  make(map[*ParsedFile]*ScopeNode),
		subprojects: make(map[string]*SubprojectSpec),
	}
	if parsed == nil {
		return table
	}

	table.SbtFiles = parsed.SbtFiles

	// Pass 1: index definitions, nested objects, imports, and subprojects across project/*.scala and *.sbt.
	for _, pf := range parsed.ProjectScalaFiles {
		table.indexFile(pf)
	}
	for _, pf := range parsed.SbtFiles {
		table.indexFile(pf)
	}

	// Pass 2: index top-level scalaVersion / crossScalaVersions assignments now that
	// setting aliases (e.g. val sv = scalaVersion) and imports are available.
	for _, pf := range parsed.SbtFiles {
		table.indexFileSettings(pf)
	}

	return table
}

// Subprojects returns all discovered subproject names in deterministic sorted order.
func (t *SymbolTable) Subprojects() []string {
	if t == nil || len(t.subprojects) == 0 {
		return nil
	}

	names := make([]string, 0, len(t.subprojects))
	for name := range t.subprojects {
		names = append(names, name)
	}
	sort.Strings(names)

	return names
}

// FileContext returns the top-level EvalContext for pf.
func (t *SymbolTable) FileContext(pf *ParsedFile) EvalContext {
	return EvalContext{File: pf}
}

func (t *SymbolTable) indexFile(pf *ParsedFile) {
	if pf == nil || pf.Tree == nil {
		return
	}
	root := pf.Tree.RootNode()
	if root == nil {
		return
	}

	fileScope := newScopeNode("", nil, pf)
	t.FileScopes[pf] = fileScope

	pkgPath := extractPackagePath(root, pf.Source)
	fileScope.Package = pkgPath

	var globalTarget *ScopeNode
	if !pf.IsSbt {
		globalTarget = t.ensurePackageScope(pkgPath)
	}

	t.indexContainerChildren(pf, root, fileScope, globalTarget, nil)
}

func (t *SymbolTable) ensurePackageScope(pkgPath []string) *ScopeNode {
	cur := t.RootScope
	for i, seg := range pkgPath {
		next, ok := cur.Objects[seg]
		if !ok {
			next = newScopeNode(seg, pkgPath[:i+1], nil)
			cur.Objects[seg] = next
		}
		cur = next
	}

	return cur
}

func (t *SymbolTable) indexContainerChildren(
	pf *ParsedFile,
	container *treesitter.Node,
	scope *ScopeNode,
	globalTarget *ScopeNode,
	scopePath []string,
) {
	for i := range container.NamedChildCount() {
		child := container.NamedChild(i)
		if isErrorOrMissing(child) || isCommentKind(child.Kind()) {
			continue
		}

		switch child.Kind() {
		case "import_declaration":
			imports := parseImportDeclaration(child, pf.Source)
			scope.Imports = append(scope.Imports, imports...)
		case "val_definition", "var_definition":
			t.indexValDefinition(pf, child, scope, globalTarget, scopePath)
		case "function_definition":
			t.indexFunctionDefinition(pf, child, scope, globalTarget, scopePath)
		case "object_definition", "trait_definition", "class_definition", "package_object":
			t.indexObjectDefinition(pf, child, scope, globalTarget, scopePath)
		}
	}
}

func (t *SymbolTable) indexValDefinition(
	pf *ParsedFile,
	node *treesitter.Node,
	scope *ScopeNode,
	globalTarget *ScopeNode,
	scopePath []string,
) {
	pattern := unwrapParens(node.ChildByFieldName("pattern"))
	valueNode := node.ChildByFieldName("value")
	if isErrorOrMissing(pattern) || isErrorOrMissing(valueNode) {
		return
	}

	t.bindPattern(pf, pattern, valueNode, scope, globalTarget, scopePath)
}

func (t *SymbolTable) bindPattern(
	pf *ParsedFile,
	pattern *treesitter.Node,
	valueNode *treesitter.Node,
	scope *ScopeNode,
	globalTarget *ScopeNode,
	scopePath []string,
) {
	if isErrorOrMissing(pattern) || isErrorOrMissing(valueNode) {
		return
	}

	switch pattern.Kind() {
	case "identifier":
		name := unquoteIdentifier(pattern.Utf8Text(pf.Source))
		if name == "" || name == "_" {
			return
		}
		sym := &Symbol{
			ID:       makeSymbolID(pf, pattern, name),
			Name:     name,
			Kind:     SymbolVal,
			File:     pf,
			Scope:    append([]string(nil), scopePath...),
			ExprNode: valueNode,
		}
		scope.Symbols[name] = sym
		if globalTarget != nil {
			globalTarget.Symbols[name] = sym
		}

		if pf.IsSbt && len(scopePath) == 0 {
			t.maybeIndexSubproject(pf, name, valueNode, scopePath)
		}
	case "typed_pattern":
		inner := pattern.ChildByFieldName("pattern")
		if inner == nil && pattern.NamedChildCount() > 0 {
			inner = pattern.NamedChild(0)
		}
		t.bindPattern(pf, unwrapParens(inner), valueNode, scope, globalTarget, scopePath)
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
			t.bindPattern(pf, unwrapParens(pats[i]), vals[i], scope, globalTarget, scopePath)
		}
	}
}

func (t *SymbolTable) indexFunctionDefinition(
	pf *ParsedFile,
	node *treesitter.Node,
	scope *ScopeNode,
	globalTarget *ScopeNode,
	scopePath []string,
) {
	nameNode := node.ChildByFieldName("name")
	bodyNode := node.ChildByFieldName("body")
	if isErrorOrMissing(nameNode) || isErrorOrMissing(bodyNode) {
		return
	}

	name := unquoteIdentifier(nameNode.Utf8Text(pf.Source))
	if name == "" {
		return
	}

	var params []ParamSpec
	for i := range node.NamedChildCount() {
		child := node.NamedChild(i)
		if child == nil || child.Kind() != "parameters" {
			continue
		}
		for j := range child.NamedChildCount() {
			p := child.NamedChild(j)
			if p == nil || p.Kind() != "parameter" {
				continue
			}
			pNameNode := p.ChildByFieldName("name")
			if isErrorOrMissing(pNameNode) {
				continue
			}
			params = append(params, ParamSpec{
				Name:        unquoteIdentifier(pNameNode.Utf8Text(pf.Source)),
				DefaultNode: p.ChildByFieldName("default_value"),
			})
		}
	}

	sym := &Symbol{
		ID:       makeSymbolID(pf, nameNode, name),
		Name:     name,
		Kind:     SymbolDef,
		File:     pf,
		Scope:    append([]string(nil), scopePath...),
		ExprNode: bodyNode,
		Params:   params,
	}
	scope.Symbols[name] = sym
	if globalTarget != nil {
		globalTarget.Symbols[name] = sym
	}
}

func (t *SymbolTable) indexObjectDefinition(
	pf *ParsedFile,
	node *treesitter.Node,
	parentScope *ScopeNode,
	globalTarget *ScopeNode,
	parentPath []string,
) {
	nameNode := node.ChildByFieldName("name")
	if isErrorOrMissing(nameNode) {
		return
	}

	name := unquoteIdentifier(nameNode.Utf8Text(pf.Source))
	if name == "" {
		return
	}

	childPath := append(append([]string(nil), parentPath...), name)
	objScope := newScopeNode(name, childPath, pf)
	objScope.Parents = extractExtendsParents(node.ChildByFieldName("extend"), pf.Source)
	for _, p := range objScope.Parents {
		if p == "AutoPlugin" || p == "sbt.AutoPlugin" {
			objScope.IsAutoPlugin = true

			break
		}
	}

	parentScope.Objects[name] = objScope
	sym := &Symbol{
		ID:     makeSymbolID(pf, nameNode, name),
		Name:   name,
		Kind:   SymbolObject,
		File:   pf,
		Scope:  append([]string(nil), parentPath...),
		Object: objScope,
	}
	parentScope.Symbols[name] = sym

	if globalTarget != nil {
		globalTarget.Objects[name] = objScope
		globalTarget.Symbols[name] = sym
	}

	body := node.ChildByFieldName("body")
	if body != nil && !isErrorOrMissing(body) {
		t.indexContainerChildren(pf, body, objScope, nil, childPath)
	}

	if parentScope.IsAutoPlugin && name == "autoImport" {
		t.AutoImports = append(t.AutoImports, objScope)
	}
}

func (t *SymbolTable) maybeIndexSubproject(pf *ParsedFile, name string, valueNode *treesitter.Node, scopePath []string) {
	isProj, isRootDir, settingsNodes := inspectSubprojectExpr(valueNode, pf.Source)
	if !isProj {
		return
	}

	spec := t.getOrCreateSubproject(name, pf, scopePath)
	spec.IsRootDir = spec.IsRootDir || isRootDir
	spec.SettingsNodes = append(spec.SettingsNodes, settingsNodes...)
}

func (t *SymbolTable) getOrCreateSubproject(name string, pf *ParsedFile, scopePath []string) *SubprojectSpec {
	if existing, ok := t.subprojects[name]; ok {
		return existing
	}

	spec := &SubprojectSpec{
		Name:         name,
		File:         pf,
		LexicalScope: append([]string(nil), scopePath...),
	}
	t.subprojects[name] = spec

	return spec
}

// inspectSubprojectExpr checks whether expr is an sbt project builder expression
// (project, project in file(...), project.in(file(...)), crossProject(...), etc.)
// and extracts any .settings(...) argument nodes in application order.
func inspectSubprojectExpr(node *treesitter.Node, src []byte) (bool, bool, []*treesitter.Node) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return false, false, nil
	}

	switch node.Kind() {
	case "indented_block", "block":
		children := nonCommentNamedChildren(node)
		if len(children) == 0 {
			return false, false, nil
		}

		return inspectSubprojectExpr(children[len(children)-1], src)
	case "identifier":
		return unquoteIdentifier(node.Utf8Text(src)) == "project", false, nil
	case "infix_expression":
		opNode := node.ChildByFieldName("operator")
		if opNode == nil {
			return false, false, nil
		}
		op := unquoteIdentifier(opNode.Utf8Text(src))
		left := node.ChildByFieldName("left")
		right := node.ChildByFieldName("right")

		isProj, isRootDir, settings := inspectSubprojectExpr(left, src)
		if !isProj {
			return false, false, nil
		}
		if op == "in" && isRootFileExpr(right, src) {
			isRootDir = true
		}

		return true, isRootDir, settings
	case "field_expression":
		return inspectSubprojectExpr(node.ChildByFieldName("value"), src)
	case "call_expression":
		fn := unwrapGenericFunction(unwrapParens(node.ChildByFieldName("function")))
		if isErrorOrMissing(fn) {
			return false, false, nil
		}

		if fn.Kind() == "identifier" {
			fnName := unquoteIdentifier(fn.Utf8Text(src))
			if fnName == "project" || fnName == "crossProject" || fnName == "Project" {
				isRoot := fnName == "Project" && hasRootFileArg(node.ChildByFieldName("arguments"), src)

				return true, isRoot, nil
			}

			return false, false, nil
		}

		if fn.Kind() == "field_expression" {
			recv := fn.ChildByFieldName("value")
			fieldNode := fn.ChildByFieldName("field")
			if isErrorOrMissing(fieldNode) {
				return false, false, nil
			}
			method := unquoteIdentifier(fieldNode.Utf8Text(src))

			if method == "crossProject" || method == "Project" {
				return true, hasRootFileArg(node.ChildByFieldName("arguments"), src), nil
			}

			isProj, isRootDir, settings := inspectSubprojectExpr(recv, src)
			if !isProj {
				return false, false, nil
			}

			args := callArgNodes(node)
			if method == "in" && len(args) > 0 && isRootFileExpr(args[0], src) {
				isRootDir = true
			}
			if method == "settings" {
				settings = append(settings, args...)
			}

			return true, isRootDir, settings
		}
	}

	return false, false, nil
}

func isRootFileExpr(node *treesitter.Node, src []byte) bool {
	node = unwrapParens(node)
	if isErrorOrMissing(node) || node.Kind() != "call_expression" {
		return false
	}

	fn := unwrapParens(node.ChildByFieldName("function"))
	if isErrorOrMissing(fn) || fn.Kind() != "identifier" || unquoteIdentifier(fn.Utf8Text(src)) != "file" {
		return false
	}

	args := callArgNodes(node)
	if len(args) != 1 {
		return false
	}
	arg := unwrapParens(args[0])
	if isErrorOrMissing(arg) || arg.Kind() != "string" {
		return false
	}

	return decodeScalaStringLiteral(arg.Utf8Text(src)) == "."
}

func hasRootFileArg(argsNode *treesitter.Node, src []byte) bool {
	if isErrorOrMissing(argsNode) {
		return false
	}
	for _, arg := range nonCommentNamedChildren(argsNode) {
		if isRootFileExpr(arg, src) {
			return true
		}
	}

	return false
}

func (t *SymbolTable) indexFileSettings(pf *ParsedFile) {
	if pf == nil || pf.Tree == nil {
		return
	}
	root := pf.Tree.RootNode()
	if root == nil {
		return
	}

	ctx := EvalContext{File: pf}
	for i := range root.NamedChildCount() {
		child := root.NamedChild(i)
		if isErrorOrMissing(child) || isCommentKind(child.Kind()) {
			continue
		}

		t.indexTopLevelSettingExpr(ctx, child)
	}
}

func (t *SymbolTable) indexTopLevelSettingExpr(ctx EvalContext, node *treesitter.Node) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return
	}

	// Handle inThisBuild(List(...)) / inThisBuild(Seq(...))
	if node.Kind() == "call_expression" {
		fn := unwrapGenericFunction(unwrapParens(node.ChildByFieldName("function")))
		if fn != nil && fn.Kind() == "identifier" && unquoteIdentifier(fn.Utf8Text(ctx.File.Source)) == "inThisBuild" {
			for _, arg := range callArgNodes(node) {
				t.indexScopedSettingsList(ctx, arg, SettingScopeThisBuild, "")
			}

			return
		}
	}

	if assign, ok := t.parseVersionSettingAssignment(ctx, node, SettingScopeRoot, ""); ok {
		t.Settings = append(t.Settings, assign)
		if assign.Scope == SettingScopeProject && assign.Project != "" {
			t.getOrCreateSubproject(assign.Project, ctx.File, ctx.Scope)
		}
	}
}

func (t *SymbolTable) indexScopedSettingsList(
	ctx EvalContext,
	node *treesitter.Node,
	defaultScope SettingScopeKind,
	defaultProject string,
) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return
	}

	if assign, ok := t.parseVersionSettingAssignment(ctx, node, defaultScope, defaultProject); ok {
		t.Settings = append(t.Settings, assign)

		return
	}

	if node.Kind() == "call_expression" && isSeqConstructor(node, ctx.File.Source) {
		for _, arg := range callArgNodes(node) {
			t.indexScopedSettingsList(ctx, arg, defaultScope, defaultProject)
		}

		return
	}

	if defaultScope == SettingScopeThisBuild {
		t.Settings = append(t.Settings, SettingAssignment{
			Scope:        SettingScopeThisBuild,
			File:         ctx.File,
			LexicalScope: append([]string(nil), ctx.Scope...),
			ValueNode:    node,
		})
	}
}

// parseVersionSettingAssignment parses scalaVersion / crossScalaVersions assignments
// including scoped forms (ThisBuild / ..., ... in ThisBuild, core / ..., ... in core) and aliases.
func (t *SymbolTable) parseVersionSettingAssignment(
	ctx EvalContext,
	node *treesitter.Node,
	defaultScope SettingScopeKind,
	defaultProject string,
) (SettingAssignment, bool) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) || node.Kind() != "infix_expression" {
		return SettingAssignment{}, false
	}

	opNode := node.ChildByFieldName("operator")
	if isErrorOrMissing(opNode) {
		return SettingAssignment{}, false
	}
	op := opNode.Utf8Text(ctx.File.Source)
	if op != ":=" && op != "+=" && op != "++=" {
		return SettingAssignment{}, false
	}

	lhs := unwrapParens(node.ChildByFieldName("left"))
	rhs := node.ChildByFieldName("right")
	if isErrorOrMissing(lhs) || isErrorOrMissing(rhs) {
		return SettingAssignment{}, false
	}

	scope, project, keyNode := t.parseSettingTarget(ctx, lhs, defaultScope, defaultProject)
	keyName, ok := t.ResolveSettingAlias(ctx, keyNode)
	if !ok {
		return SettingAssignment{}, false
	}
	if _, isVerKey := versionSettingKeys[keyName]; !isVerKey {
		return SettingAssignment{}, false
	}

	return SettingAssignment{
		Key:          keyName,
		Operator:     op,
		Scope:        scope,
		Project:      project,
		File:         ctx.File,
		LexicalScope: append([]string(nil), ctx.Scope...),
		ValueNode:    rhs,
	}, true
}

func (t *SymbolTable) parseSettingTarget(
	ctx EvalContext,
	lhs *treesitter.Node,
	defaultScope SettingScopeKind,
	defaultProject string,
) (SettingScopeKind, string, *treesitter.Node) {
	lhs = unwrapParens(lhs)
	if isErrorOrMissing(lhs) {
		return defaultScope, defaultProject, lhs
	}

	if lhs.Kind() != "infix_expression" {
		return defaultScope, defaultProject, lhs
	}

	opNode := lhs.ChildByFieldName("operator")
	if isErrorOrMissing(opNode) {
		return defaultScope, defaultProject, lhs
	}

	op := unquoteIdentifier(opNode.Utf8Text(ctx.File.Source))
	switch op {
	case "/":
		keyNode := unwrapParens(lhs.ChildByFieldName("right"))
		scopePart := unwrapParens(lhs.ChildByFieldName("left"))
		scopeKind, project := classifySlashScope(scopePart, ctx.File.Source, defaultScope, defaultProject)

		return scopeKind, project, keyNode
	case "in":
		left := unwrapParens(lhs.ChildByFieldName("left"))
		right := unwrapParens(lhs.ChildByFieldName("right"))
		scopeKind, project := classifyInScope(right, ctx.File.Source, defaultScope, defaultProject)

		if left != nil && left.Kind() == "infix_expression" {
			leftOp := left.ChildByFieldName("operator")
			if leftOp != nil && unquoteIdentifier(leftOp.Utf8Text(ctx.File.Source)) == "in" {
				innerScope, innerProj, keyNode := t.parseSettingTarget(ctx, left, defaultScope, defaultProject)

				return innerScope, innerProj, keyNode
			}
		}

		return scopeKind, project, left
	}

	return defaultScope, defaultProject, lhs
}

func classifySlashScope(
	node *treesitter.Node,
	src []byte,
	defaultScope SettingScopeKind,
	defaultProject string,
) (SettingScopeKind, string) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return defaultScope, defaultProject
	}

	if node.Kind() == "infix_expression" {
		opNode := node.ChildByFieldName("operator")
		if opNode != nil && opNode.Utf8Text(src) == "/" {
			return classifySlashScope(node.ChildByFieldName("left"), src, defaultScope, defaultProject)
		}
	}

	return classifyScopeIdentifier(node, src, defaultScope, defaultProject)
}

func classifyInScope(
	node *treesitter.Node,
	src []byte,
	defaultScope SettingScopeKind,
	defaultProject string,
) (SettingScopeKind, string) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return defaultScope, defaultProject
	}

	if node.Kind() == "tuple_expression" {
		children := nonCommentNamedChildren(node)
		if len(children) > 0 {
			return classifyScopeIdentifier(children[0], src, defaultScope, defaultProject)
		}
	}

	return classifyScopeIdentifier(node, src, defaultScope, defaultProject)
}

func classifyScopeIdentifier(
	node *treesitter.Node,
	src []byte,
	defaultScope SettingScopeKind,
	defaultProject string,
) (SettingScopeKind, string) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) || node.Kind() != "identifier" {
		return defaultScope, defaultProject
	}

	name := unquoteIdentifier(node.Utf8Text(src))
	switch name {
	case "ThisBuild":
		return SettingScopeThisBuild, ""
	case "Global":
		return SettingScopeGlobal, ""
	case "Compile", "Test", "Runtime", "Provided", "IntegrationTest", "Optional":
		return defaultScope, defaultProject
	default:
		return SettingScopeProject, name
	}
}

// Resolve resolves an unqualified identifier name in ctx, searching enclosing lexical scopes
// (including inherited parents and scope-level imports), same-package siblings, other root *.sbt
// files, project/*.scala default-package bindings, and AutoPlugin autoImport objects.
func (t *SymbolTable) Resolve(ctx EvalContext, name string) (*Symbol, bool) {
	if t == nil || name == "" {
		return nil, false
	}

	visited := make(map[*ScopeNode]bool)

	return t.resolve(ctx, name, visited)
}

func (t *SymbolTable) resolve(ctx EvalContext, name string, visited map[*ScopeNode]bool) (*Symbol, bool) {
	// 1. Search enclosing lexical scopes upward within ctx.File.
	if ctx.File != nil {
		if fileScope, ok := t.FileScopes[ctx.File]; ok {
			chain := scopeChain(fileScope, ctx.Scope)
			for i := len(chain) - 1; i >= 0; i-- {
				sc := chain[i]
				if sym, found := t.lookupInScope(sc, name, visited); found {
					return sym, true
				}
				if sym, found := t.lookupViaImports(sc, ctx.File, chain[:i+1], name, visited); found {
					return sym, true
				}
			}

			// 2. Same-package siblings in other project/*.scala files.
			if len(fileScope.Package) > 0 {
				if pkgScope := t.findPackageScope(fileScope.Package); pkgScope != nil {
					if sym, found := t.lookupInScope(pkgScope, name, visited); found {
						return sym, true
					}
				}
			}
		}
	}

	// 3. Other root *.sbt files top-level bindings (sbt shares root *.sbt scope).
	if ctx.File == nil || ctx.File.IsSbt {
		for _, sbtFile := range t.SbtFiles {
			if sbtFile == ctx.File {
				continue
			}
			if sbtScope, ok := t.FileScopes[sbtFile]; ok {
				if sym, found := t.lookupInScope(sbtScope, name, visited); found {
					return sym, true
				}
			}
		}
	}

	// 4. Default-package top-level objects/symbols from project/*.scala.
	if sym, found := t.lookupInScope(t.RootScope, name, visited); found {
		return sym, true
	}

	// 5. AutoPlugin autoImport objects (visible automatically in *.sbt files).
	if ctx.File == nil || ctx.File.IsSbt {
		for _, autoScope := range t.AutoImports {
			if sym, found := t.lookupInScope(autoScope, name, visited); found {
				return sym, true
			}
		}
	}

	return nil, false
}

// ResolveQualified resolves a dotted path such as ["V", "cats"] or ["Dependencies", "Compile", "config"] in ctx.
func (t *SymbolTable) ResolveQualified(ctx EvalContext, parts []string) (*Symbol, bool) {
	if t == nil || len(parts) == 0 {
		return nil, false
	}

	if parts[0] == "_root_" && len(parts) > 1 {
		parts = parts[1:]
	}

	if len(parts) == 1 {
		return t.Resolve(ctx, parts[0])
	}

	visited := make(map[*ScopeNode]bool)

	return t.resolveQualified(ctx, parts, visited)
}

func (t *SymbolTable) resolveQualified(ctx EvalContext, parts []string, visited map[*ScopeNode]bool) (*Symbol, bool) {
	if len(parts) == 0 {
		return nil, false
	}
	if parts[0] == "_root_" && len(parts) > 1 {
		parts = parts[1:]
	}
	if len(parts) == 1 {
		return t.resolve(ctx, parts[0], visited)
	}

	// Resolve head segment in ctx first (handles local/imported/aliased objects like import Versions.{Jackson => J}; J.core).
	if headSym, ok := t.resolve(ctx, parts[0], visited); ok && headSym.Object != nil {
		if sym, found := t.walkScopePath(headSym.Object, parts[1:], visited); found {
			return sym, true
		}
	}

	// Fallback: walk from RootScope for fully-qualified package paths like com.example.V.cats.
	if sym, found := t.walkScopePath(t.RootScope, parts, visited); found {
		return sym, true
	}

	return nil, false
}

func (t *SymbolTable) walkScopePath(start *ScopeNode, parts []string, visited map[*ScopeNode]bool) (*Symbol, bool) {
	cur := start
	for i, part := range parts {
		if cur == nil {
			return nil, false
		}
		if i == len(parts)-1 {
			return t.lookupInScope(cur, part, visited)
		}
		nextSym, ok := t.lookupInScope(cur, part, visited)
		if !ok || nextSym.Object == nil {
			return nil, false
		}
		cur = nextSym.Object
	}

	return nil, false
}

func (t *SymbolTable) lookupInScope(scope *ScopeNode, name string, visited map[*ScopeNode]bool) (*Symbol, bool) {
	if scope == nil || visited[scope] {
		return nil, false
	}

	if sym, ok := scope.Symbols[name]; ok {
		return sym, true
	}
	if obj, ok := scope.Objects[name]; ok {
		return &Symbol{
			ID:     "scope:" + strings.Join(obj.Path, "."),
			Name:   obj.Name,
			Kind:   SymbolObject,
			File:   obj.File,
			Scope:  obj.Path,
			Object: obj,
		}, true
	}

	if len(scope.Parents) == 0 {
		return nil, false
	}

	visited[scope] = true
	defer delete(visited, scope)

	parentCtx := EvalContext{
		File:  scope.File,
		Scope: parentScopePath(scope.Path),
	}
	for _, parentRef := range scope.Parents {
		parentParts := splitQualifiedName(parentRef)
		parentSym, ok := t.resolveQualified(parentCtx, parentParts, visited)
		if !ok || parentSym.Object == nil {
			continue
		}
		if sym, found := t.lookupInScope(parentSym.Object, name, visited); found {
			return sym, true
		}
	}

	return nil, false
}

func (t *SymbolTable) lookupViaImports(
	scope *ScopeNode,
	file *ParsedFile,
	chain []*ScopeNode,
	name string,
	visited map[*ScopeNode]bool,
) (*Symbol, bool) {
	if scope == nil || len(scope.Imports) == 0 || visited[scope] {
		return nil, false
	}

	visited[scope] = true
	defer delete(visited, scope)

	importScopePath := scope.Path
	if len(chain) > 0 {
		importScopePath = chain[len(chain)-1].Path
	}
	importCtx := EvalContext{
		File:  file,
		Scope: importScopePath,
	}

	// Check explicit selectors first (later imports shadow earlier ones).
	for i := len(scope.Imports) - 1; i >= 0; i-- {
		imp := scope.Imports[i]
		origName, selected := imp.Selected[name]
		if !selected {
			continue
		}
		targetParts := append(append([]string(nil), imp.Prefix...), origName)
		if sym, ok := t.resolveQualified(importCtx, targetParts, visited); ok {
			return sym, true
		}
	}

	// Then check wildcard imports (later imports shadow earlier ones), honoring exclusions.
	for i := len(scope.Imports) - 1; i >= 0; i-- {
		imp := scope.Imports[i]
		if !imp.Wildcard {
			continue
		}
		if _, excluded := imp.Excluded[name]; excluded {
			continue
		}
		targetParts := append(append([]string(nil), imp.Prefix...), name)
		if sym, ok := t.resolveQualified(importCtx, targetParts, visited); ok {
			return sym, true
		}
	}

	return nil, false
}

func (t *SymbolTable) findPackageScope(pkgPath []string) *ScopeNode {
	cur := t.RootScope
	for _, seg := range pkgPath {
		next, ok := cur.Objects[seg]
		if !ok {
			return nil
		}
		cur = next
	}

	return cur
}

// ResolveSettingAlias resolves a setting key expression (such as libraryDependencies,
// sbt.Keys.libraryDependencies, or an alias val l = libraryDependencies including
// transitive and imported aliases) to its canonical sbt setting key name.
func (t *SymbolTable) ResolveSettingAlias(ctx EvalContext, node *treesitter.Node) (string, bool) {
	if t == nil || ctx.File == nil {
		return "", false
	}

	seen := make(map[string]bool)

	return t.resolveSettingAlias(ctx, node, seen, 0)
}

func (t *SymbolTable) resolveSettingAlias(
	ctx EvalContext,
	node *treesitter.Node,
	seen map[string]bool,
	depth int,
) (string, bool) {
	if depth > maxAliasDepth || ctx.File == nil {
		return "", false
	}

	node = unwrapParensOrSingleBlock(node)
	if isErrorOrMissing(node) {
		return "", false
	}

	parts, ok := extractFieldPath(node, ctx.File.Source)
	if !ok || len(parts) == 0 {
		return "", false
	}

	// Strip sbt. / Keys. / sbt.Keys. prefixes first.
	if stripped, wasPrefixed := stripSbtKeysPrefix(parts); wasPrefixed {
		return stripped, true
	}

	// A bare known sbt setting key resolves directly without accidentally chasing a
	// same-named string val (e.g. import Versions._; ThisBuild / scalaVersion := scalaVersion).
	if len(parts) == 1 {
		if _, known := knownSettingKeys[parts[0]]; known {
			return parts[0], true
		}
	}

	// Try resolving via symbol table as a val / lazy val / zero-arg def alias.
	var sym *Symbol
	var found bool
	if len(parts) == 1 {
		sym, found = t.Resolve(ctx, parts[0])
	} else {
		sym, found = t.ResolveQualified(ctx, parts)
	}

	if !found {
		// Unbound single identifier could be an sbt setting key not in knownSettingKeys.
		if len(parts) == 1 {
			return parts[0], true
		}

		return "", false
	}

	if sym.Kind == SymbolObject || (sym.Kind == SymbolDef && len(sym.Params) > 0) || sym.ExprNode == nil {
		return "", false
	}

	if seen[sym.ID] {
		return "", false
	}
	seen[sym.ID] = true
	defer delete(seen, sym.ID)

	nextCtx := EvalContext{
		File:  sym.File,
		Scope: sym.Scope,
	}

	return t.resolveSettingAlias(nextCtx, sym.ExprNode, seen, depth+1)
}

func stripSbtKeysPrefix(parts []string) (string, bool) {
	if len(parts) == 2 && (parts[0] == "sbt" || parts[0] == "Keys") {
		return parts[1], true
	}
	if len(parts) == 3 && parts[0] == "sbt" && parts[1] == "Keys" {
		return parts[2], true
	}

	return "", false
}

// extractFieldPath extracts ["a", "b", "c"] from a, a.b, a.b.c.
func extractFieldPath(node *treesitter.Node, src []byte) ([]string, bool) {
	node = unwrapParens(node)
	if isErrorOrMissing(node) {
		return nil, false
	}

	switch node.Kind() {
	case "identifier":
		return []string{unquoteIdentifier(node.Utf8Text(src))}, true
	case "field_expression":
		left, ok := extractFieldPath(node.ChildByFieldName("value"), src)
		if !ok {
			return nil, false
		}
		field := node.ChildByFieldName("field")
		if isErrorOrMissing(field) {
			return nil, false
		}

		return append(left, unquoteIdentifier(field.Utf8Text(src))), true
	default:
		return nil, false
	}
}

func scopeChain(fileScope *ScopeNode, scopePath []string) []*ScopeNode {
	chain := []*ScopeNode{fileScope}
	cur := fileScope
	for _, seg := range scopePath {
		next, ok := cur.Objects[seg]
		if !ok {
			break
		}
		chain = append(chain, next)
		cur = next
	}

	return chain
}

func parentScopePath(path []string) []string {
	if len(path) <= 1 {
		return nil
	}

	return path[:len(path)-1]
}

func splitQualifiedName(raw string) []string {
	rawParts := strings.Split(raw, ".")
	parts := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		trimmed := unquoteIdentifier(strings.TrimSpace(p))
		if trimmed != "" {
			parts = append(parts, trimmed)
		}
	}

	return parts
}

func extractPackagePath(root *treesitter.Node, src []byte) []string {
	for i := range root.NamedChildCount() {
		child := root.NamedChild(i)
		if child == nil || child.Kind() != "package_clause" {
			continue
		}
		nameNode := child.ChildByFieldName("name")
		if isErrorOrMissing(nameNode) {
			continue
		}

		return splitQualifiedName(nameNode.Utf8Text(src))
	}

	return nil
}

func extractExtendsParents(extendsNode *treesitter.Node, src []byte) []string {
	if isErrorOrMissing(extendsNode) {
		return nil
	}

	var parents []string
	for i := range extendsNode.NamedChildCount() {
		child := extendsNode.NamedChild(i)
		if isErrorOrMissing(child) || isCommentKind(child.Kind()) {
			continue
		}
		if name := extractTypePath(child, src); name != "" {
			parents = append(parents, name)
		}
	}

	return parents
}

func extractTypePath(node *treesitter.Node, src []byte) string {
	if isErrorOrMissing(node) {
		return ""
	}

	switch node.Kind() {
	case "type_identifier", "identifier":
		return unquoteIdentifier(node.Utf8Text(src))
	case "stable_type_identifier":
		var parts []string
		for i := range node.NamedChildCount() {
			c := node.NamedChild(i)
			if c != nil && !isCommentKind(c.Kind()) {
				parts = append(parts, unquoteIdentifier(c.Utf8Text(src)))
			}
		}

		return strings.Join(parts, ".")
	case "generic_type":
		return extractTypePath(node.ChildByFieldName("type"), src)
	default:
		return ""
	}
}

// parseImportDeclaration parses all comma-separated clauses inside a single import_declaration.
func parseImportDeclaration(node *treesitter.Node, src []byte) []ImportSpec {
	var specs []ImportSpec
	var curPath []string
	var curWildcard bool
	var curSelected map[string]string
	var curExcluded map[string]struct{}

	flush := func() {
		if len(curPath) == 0 {
			return
		}
		if curPath[0] == "_root_" && len(curPath) > 1 {
			curPath = curPath[1:]
		}

		if curWildcard || len(curSelected) > 0 || len(curExcluded) > 0 {
			specs = append(specs, ImportSpec{
				Prefix:   append([]string(nil), curPath...),
				Wildcard: curWildcard,
				Selected: curSelected,
				Excluded: curExcluded,
			})
		} else if len(curPath) >= 2 {
			last := curPath[len(curPath)-1]
			specs = append(specs, ImportSpec{
				Prefix:   append([]string(nil), curPath[:len(curPath)-1]...),
				Selected: map[string]string{last: last},
			})
		}

		curPath = nil
		curWildcard = false
		curSelected = nil
		curExcluded = nil
	}

	for i := range node.ChildCount() {
		child := node.Child(i)
		if child == nil || isCommentKind(child.Kind()) {
			continue
		}

		kind := child.Kind()
		switch kind {
		case "import", ".":
			continue
		case ",":
			flush()
		case "identifier":
			curPath = append(curPath, unquoteIdentifier(child.Utf8Text(src)))
		case "namespace_wildcard":
			curWildcard = true
		case "namespace_selectors":
			curSelected, curExcluded, curWildcard = parseNamespaceSelectors(child, src)
		}
	}
	flush()

	return specs
}

func parseNamespaceSelectors(node *treesitter.Node, src []byte) (map[string]string, map[string]struct{}, bool) {
	selected := make(map[string]string)
	excluded := make(map[string]struct{})
	wildcard := false

	for i := range node.NamedChildCount() {
		child := node.NamedChild(i)
		if isErrorOrMissing(child) || isCommentKind(child.Kind()) {
			continue
		}

		switch child.Kind() {
		case "identifier":
			name := unquoteIdentifier(child.Utf8Text(src))
			selected[name] = name
		case "namespace_wildcard":
			wildcard = true
		case "arrow_renamed_identifier", "as_renamed_identifier":
			origNode := child.ChildByFieldName("name")
			aliasNode := child.ChildByFieldName("alias")
			if isErrorOrMissing(origNode) || isErrorOrMissing(aliasNode) {
				continue
			}
			orig := unquoteIdentifier(origNode.Utf8Text(src))
			if aliasNode.Kind() == "wildcard" {
				excluded[orig] = struct{}{}
			} else {
				alias := unquoteIdentifier(aliasNode.Utf8Text(src))
				selected[alias] = orig
				// Renaming orig => alias hides orig from a sibling wildcard selector.
				if alias != orig {
					excluded[orig] = struct{}{}
				}
			}
		}
	}

	if len(selected) == 0 {
		selected = nil
	}
	if len(excluded) == 0 {
		excluded = nil
	}

	return selected, excluded, wildcard
}

func unwrapParensOrSingleBlock(node *treesitter.Node) *treesitter.Node {
	for {
		node = unwrapParens(node)
		if node == nil || (node.Kind() != "indented_block" && node.Kind() != "block") {
			return node
		}
		inner := singleNonCommentNamedChild(node)
		if inner == nil {
			return node
		}
		node = inner
	}
}

func unwrapGenericFunction(node *treesitter.Node) *treesitter.Node {
	for node != nil && node.Kind() == "generic_function" {
		node = node.ChildByFieldName("function")
	}

	return node
}

func nonCommentNamedChildren(node *treesitter.Node) []*treesitter.Node {
	if node == nil {
		return nil
	}

	out := make([]*treesitter.Node, 0, node.NamedChildCount())
	for i := range node.NamedChildCount() {
		c := node.NamedChild(i)
		if c == nil || isCommentKind(c.Kind()) {
			continue
		}
		out = append(out, c)
	}

	return out
}

func callArgNodes(callNode *treesitter.Node) []*treesitter.Node {
	argsNode := callNode.ChildByFieldName("arguments")
	if isErrorOrMissing(argsNode) {
		return nil
	}
	if argsNode.Kind() == "block" || argsNode.Kind() == "case_block" {
		return []*treesitter.Node{argsNode}
	}

	return nonCommentNamedChildren(argsNode)
}

func isSeqConstructor(callNode *treesitter.Node, src []byte) bool {
	fn := unwrapGenericFunction(unwrapParens(callNode.ChildByFieldName("function")))
	if isErrorOrMissing(fn) {
		return false
	}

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

func makeSymbolID(pf *ParsedFile, node *treesitter.Node, name string) string {
	path := ""
	if pf != nil {
		path = pf.Path
	}
	var start uint
	if node != nil {
		start = node.StartByte()
	}

	return fmt.Sprintf("%s:%d:%s", path, start, name)
}
