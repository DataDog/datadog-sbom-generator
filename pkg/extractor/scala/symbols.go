package scala

import (
	"fmt"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

// EvalContext describes the file and enclosing lexical scope in which an AST expression is resolved.
type EvalContext struct {
	File      *ParsedFile
	Scope     []string
	ScopeNode *ScopeNode
}

// SymbolKind classifies an indexed Scala/sbt symbol.
type SymbolKind int

const (
	// SymbolVal represents a val, lazy val, or var binding.
	SymbolVal SymbolKind = iota
	// SymbolDef represents a def method/function binding.
	SymbolDef
	// SymbolObject represents an object or package object scope.
	SymbolObject
)

// ParamSpec describes a single parameter of a def binding.
type ParamSpec struct {
	Name        string
	DefaultNode *treesitter.Node
}

// Symbol describes a single indexed binding inside a BuildRoot.
type Symbol struct {
	ID        string
	Name      string
	Kind      SymbolKind
	File      *ParsedFile
	Scope     []string
	ScopeNode *ScopeNode
	ExprNode  *treesitter.Node
	Params    []ParamSpec
	Object    *ScopeNode
}

// EvalContext returns the defining EvalContext for s.
func (s *Symbol) EvalContext() EvalContext {
	if s == nil {
		return EvalContext{}
	}

	return EvalContext{
		File:      s.File,
		Scope:     s.Scope,
		ScopeNode: s.ScopeNode,
	}
}

// ImportSpec represents one clause of a Scala 2 or Scala 3 import declaration.
type ImportSpec struct {
	Prefix   []string
	Rooted   bool
	Wildcard bool
	Selected map[string]string   // localName -> originalName
	Excluded map[string]struct{} // excluded original names (name => _ / name as _)
}

// ScopeNode represents a file, package, object, trait, or class lexical scope.
type ScopeNode struct {
	Name            string
	Path            []string
	Package         []string
	File            *ParsedFile
	Parent          *ScopeNode
	Symbols         map[string]*Symbol
	Objects         map[string]*ScopeNode
	Types           map[string]*ScopeNode
	Imports         []ImportSpec
	Parents         []string
	IsAutoPlugin    bool
	isPackageClause bool
}

type lookupKind int

const (
	lookupTerm lookupKind = iota
	lookupType
)

type importVisitKey struct {
	scope *ScopeNode
	index int
}

type importPrefixKey struct {
	scope *ScopeNode
	index int
	kind  lookupKind
}

type resolveState struct {
	visitedScopes  map[*ScopeNode]bool
	activeImports  map[importVisitKey]bool
	importPrefixes map[importPrefixKey]*ScopeNode
}

func newResolveState() *resolveState {
	return &resolveState{
		visitedScopes:  make(map[*ScopeNode]bool),
		activeImports:  make(map[importVisitKey]bool),
		importPrefixes: make(map[importPrefixKey]*ScopeNode),
	}
}

// SymbolTable is a shared cross-file symbol table for a single sbt BuildRoot.
type SymbolTable struct {
	RootScope   *ScopeNode
	FileScopes  map[*ParsedFile]*ScopeNode
	AutoImports []*ScopeNode
	SbtFiles    []*ParsedFile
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

const maxAliasDepth = 32

func newScopeNode(name string, path []string, file *ParsedFile) *ScopeNode {
	pathCopy := append([]string(nil), path...)

	return &ScopeNode{
		Name:    name,
		Path:    pathCopy,
		File:    file,
		Symbols: make(map[string]*Symbol),
		Objects: make(map[string]*ScopeNode),
		Types:   make(map[string]*ScopeNode),
	}
}

// BuildSymbolTable indexes all project/*.scala and root *.sbt files in parsed into one shared SymbolTable.
func BuildSymbolTable(parsed *ParsedBuildRoot) *SymbolTable {
	table := &SymbolTable{
		RootScope:  newScopeNode("", nil, nil),
		FileScopes: make(map[*ParsedFile]*ScopeNode),
	}
	if parsed == nil {
		return table
	}

	table.SbtFiles = parsed.SbtFiles

	for _, pf := range parsed.ProjectScalaFiles {
		table.indexFile(pf)
	}
	for _, pf := range parsed.SbtFiles {
		table.indexFile(pf)
	}

	return table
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
			next.Parent = cur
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
		case "package_clause":
			t.indexPackageClause(pf, child, scope, globalTarget, scopePath)
		}
	}
}

func (t *SymbolTable) indexPackageClause(
	pf *ParsedFile,
	node *treesitter.Node,
	parentScope *ScopeNode,
	globalTarget *ScopeNode,
	parentPath []string,
) {
	body := node.ChildByFieldName("body")
	if body == nil || isErrorOrMissing(body) {
		return
	}

	nameNode := node.ChildByFieldName("name")
	if isErrorOrMissing(nameNode) {
		return
	}

	clauseParts := splitQualifiedName(nameNode.Utf8Text(pf.Source))
	if len(clauseParts) == 0 {
		return
	}

	var basePkgPath []string
	if clauseParts[0] == "_root_" && len(clauseParts) > 1 {
		clauseParts = clauseParts[1:]
	} else if globalTarget != nil {
		basePkgPath = globalTarget.Path
	}

	nestedPkgPath := append(append([]string(nil), basePkgPath...), clauseParts...)
	pkgScope, childScopePath := ensureChildScopePath(parentScope, parentPath, clauseParts, pf)
	pkgScope.Package = nestedPkgPath

	var nestedGlobalTarget *ScopeNode
	if globalTarget != nil {
		nestedGlobalTarget = t.ensurePackageScope(nestedPkgPath)
	}

	t.indexContainerChildren(pf, body, pkgScope, nestedGlobalTarget, childScopePath)
}

func ensureChildScopePath(parent *ScopeNode, basePath []string, parts []string, file *ParsedFile) (*ScopeNode, []string) {
	cur := parent
	curPath := append([]string(nil), basePath...)
	for _, seg := range parts {
		curPath = append(curPath, seg)
		next, ok := cur.Objects[seg]
		if !ok {
			next = newScopeNode(seg, curPath, file)
			next.Parent = cur
			next.isPackageClause = true
			cur.Objects[seg] = next
		}
		cur = next
	}

	return cur, curPath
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
			ID:        makeSymbolID(pf, pattern, name),
			Name:      name,
			Kind:      SymbolVal,
			File:      pf,
			Scope:     append([]string(nil), scopePath...),
			ScopeNode: scope,
			ExprNode:  valueNode,
		}
		scope.Symbols[name] = sym
		if globalTarget != nil {
			globalTarget.Symbols[name] = sym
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
		ID:        makeSymbolID(pf, nameNode, name),
		Name:      name,
		Kind:      SymbolDef,
		File:      pf,
		Scope:     append([]string(nil), scopePath...),
		ScopeNode: scope,
		ExprNode:  bodyNode,
		Params:    params,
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
	objScope.Parent = parentScope
	objScope.Parents = extractExtendsParents(node.ChildByFieldName("extend"), pf.Source)
	for _, p := range objScope.Parents {
		if p == "AutoPlugin" || p == "sbt.AutoPlugin" {
			objScope.IsAutoPlugin = true

			break
		}
	}

	isTypeDef := node.Kind() == "trait_definition" || node.Kind() == "class_definition"
	isPackageObj := node.Kind() == "package_object"
	var bodyGlobalTarget *ScopeNode

	switch {
	case isTypeDef:
		parentScope.Types[name] = objScope
		if globalTarget != nil {
			globalTarget.Types[name] = objScope
		}
	case isPackageObj:
		parentScope.Objects[name] = objScope
		symObj := objScope
		if globalTarget != nil {
			sharedPkg, exists := globalTarget.Objects[name]
			if !exists {
				pkgPath := append(append([]string(nil), globalTarget.Path...), name)
				sharedPkg = newScopeNode(name, pkgPath, pf)
				sharedPkg.Parent = globalTarget
				globalTarget.Objects[name] = sharedPkg
			}
			if len(objScope.Parents) > 0 {
				if sharedPkg.File == nil {
					sharedPkg.File = pf
				}
				sharedPkg.Parents = append(sharedPkg.Parents, objScope.Parents...)
			}
			if objScope.IsAutoPlugin {
				sharedPkg.IsAutoPlugin = true
			}
			objScope.Package = append([]string(nil), sharedPkg.Path...)
			bodyGlobalTarget = sharedPkg
			symObj = sharedPkg
		}
		parentScope.Symbols[name] = &Symbol{
			ID:        makeSymbolID(pf, nameNode, name),
			Name:      name,
			Kind:      SymbolObject,
			File:      pf,
			Scope:     append([]string(nil), parentPath...),
			ScopeNode: parentScope,
			Object:    symObj,
		}
	default:
		parentScope.Objects[name] = objScope
		sym := &Symbol{
			ID:        makeSymbolID(pf, nameNode, name),
			Name:      name,
			Kind:      SymbolObject,
			File:      pf,
			Scope:     append([]string(nil), parentPath...),
			ScopeNode: parentScope,
			Object:    objScope,
		}
		parentScope.Symbols[name] = sym

		if globalTarget != nil {
			globalTarget.Objects[name] = objScope
			globalTarget.Symbols[name] = sym
		}
	}

	body := node.ChildByFieldName("body")
	if body != nil && !isErrorOrMissing(body) {
		t.indexContainerChildren(pf, body, objScope, bodyGlobalTarget, childPath)
	}

	if !isTypeDef && parentScope.IsAutoPlugin && name == "autoImport" {
		t.AutoImports = append(t.AutoImports, objScope)
	}
}

// Resolve resolves an unqualified identifier name in ctx, searching enclosing lexical scopes
// (including inherited parents and scope-level imports), same-package siblings, other root *.sbt
// files, project/*.scala default-package bindings, and AutoPlugin autoImport objects.
func (t *SymbolTable) Resolve(ctx EvalContext, name string) (*Symbol, bool) {
	if t == nil || name == "" {
		return nil, false
	}

	return t.resolve(ctx, name, lookupTerm, newResolveState())
}

func (t *SymbolTable) resolve(ctx EvalContext, name string, kind lookupKind, state *resolveState) (*Symbol, bool) {
	// 1. Search enclosing lexical scopes upward within ctx.File.
	if ctx.File != nil {
		if fileScope, ok := t.FileScopes[ctx.File]; ok {
			chain := scopeChain(fileScope, ctx)
			for i := len(chain) - 1; i >= 0; i-- {
				sc := chain[i]
				if sym, found := t.lookupInScope(sc, name, kind, state); found {
					return sym, true
				}
				if sym, found := t.lookupViaImports(sc, ctx.File, name, kind, state); found {
					return sym, true
				}
			}

			// 2. Same-package siblings in other project/*.scala files.
			for i := len(chain) - 1; i >= 0; i-- {
				if len(chain[i].Package) == 0 {
					continue
				}
				if pkgScope := t.findPackageScope(chain[i].Package); pkgScope != nil {
					if sym, found := t.lookupInScope(pkgScope, name, kind, state); found {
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
				if sym, found := t.lookupInScope(sbtScope, name, kind, state); found {
					return sym, true
				}
			}
		}
	}

	// 4. Default-package top-level objects/symbols from project/*.scala.
	if sym, found := t.lookupInScope(t.RootScope, name, kind, state); found {
		return sym, true
	}

	// 5. AutoPlugin autoImport objects (visible automatically in *.sbt files).
	if ctx.File == nil || ctx.File.IsSbt {
		for _, autoScope := range t.AutoImports {
			if sym, found := t.lookupInScope(autoScope, name, kind, state); found {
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

	if parts[0] == "_root_" {
		if len(parts) == 1 {
			return nil, false
		}

		return t.walkScopePath(t.RootScope, parts[1:], lookupTerm, newResolveState())
	}

	if len(parts) == 1 {
		return t.Resolve(ctx, parts[0])
	}

	return t.resolveQualified(ctx, parts, lookupTerm, newResolveState())
}

func (t *SymbolTable) resolveQualified(ctx EvalContext, parts []string, kind lookupKind, state *resolveState) (*Symbol, bool) {
	if len(parts) == 0 {
		return nil, false
	}
	if parts[0] == "_root_" {
		if len(parts) == 1 {
			return nil, false
		}

		return t.walkScopePath(t.RootScope, parts[1:], kind, state)
	}
	if len(parts) == 1 {
		return t.resolve(ctx, parts[0], kind, state)
	}

	// Resolve head segment in ctx first (handles local/imported/aliased objects like import Versions.{Jackson => J}; J.core).
	termHead, termOK := t.resolve(ctx, parts[0], lookupTerm, state)
	if termOK && termHead.Object != nil {
		if sym, found := t.walkScopePath(termHead.Object, parts[1:], kind, state); found {
			return sym, true
		}
	}
	typeOK := false
	if kind == lookupType {
		if typeHead, ok := t.resolve(ctx, parts[0], lookupType, state); ok {
			typeOK = true
			if typeHead.Object != nil {
				if sym, found := t.walkScopePath(typeHead.Object, parts[1:], kind, state); found {
					return sym, true
				}
			}
		}
	}

	// Stop here if parts[0] resolved to a non-package-clause binding in ctx so a local shadow
	// (e.g. val Versions = ... or local object Versions {}) does not fall back to RootScope.
	if (termOK && (termHead.Object == nil || !termHead.Object.isPackageClause)) || typeOK {
		return nil, false
	}

	// Fallback: walk from RootScope for fully-qualified package paths like com.example.V.cats.
	if sym, found := t.walkScopePath(t.RootScope, parts, kind, state); found {
		return sym, true
	}

	return nil, false
}

func (t *SymbolTable) walkScopePath(start *ScopeNode, parts []string, kind lookupKind, state *resolveState) (*Symbol, bool) {
	cur := start
	for i, part := range parts {
		if cur == nil {
			return nil, false
		}
		if i == len(parts)-1 {
			return t.lookupInScope(cur, part, kind, state)
		}
		nextSym, ok := t.lookupInScope(cur, part, lookupTerm, state)
		if (!ok || nextSym.Object == nil) && kind == lookupType {
			nextSym, ok = t.lookupInScope(cur, part, lookupType, state)
		}
		if !ok || nextSym.Object == nil {
			return nil, false
		}
		cur = nextSym.Object
	}

	return nil, false
}

func scopeSymbol(obj *ScopeNode) *Symbol {
	return &Symbol{
		ID:        "scope:" + strings.Join(obj.Path, "."),
		Name:      obj.Name,
		Kind:      SymbolObject,
		File:      obj.File,
		Scope:     parentScopePath(obj.Path),
		ScopeNode: obj.Parent,
		Object:    obj,
	}
}

func lookupDirectInScope(scope *ScopeNode, name string, kind lookupKind) (*Symbol, bool) {
	if kind == lookupType {
		if typ, ok := scope.Types[name]; ok {
			return scopeSymbol(typ), true
		}
		if obj, ok := scope.Objects[name]; ok {
			return scopeSymbol(obj), true
		}

		return nil, false
	}

	if sym, ok := scope.Symbols[name]; ok {
		return sym, true
	}
	if obj, ok := scope.Objects[name]; ok {
		return scopeSymbol(obj), true
	}

	return nil, false
}

func (t *SymbolTable) linearizeScope(scope *ScopeNode, state *resolveState) []*ScopeNode {
	if scope == nil || state.visitedScopes[scope] {
		return nil
	}

	state.visitedScopes[scope] = true
	defer delete(state.visitedScopes, scope)

	if len(scope.Parents) == 0 {
		return []*ScopeNode{scope}
	}

	parentCtx := EvalContext{
		File:      scope.File,
		Scope:     parentScopePath(scope.Path),
		ScopeNode: scope.Parent,
	}

	var raw []*ScopeNode
	for i := len(scope.Parents) - 1; i >= 0; i-- {
		parentParts := splitQualifiedName(scope.Parents[i])
		parentSym, ok := t.resolveQualified(parentCtx, parentParts, lookupType, state)
		if !ok || parentSym.Object == nil {
			continue
		}
		raw = append(raw, t.linearizeScope(parentSym.Object, state)...)
	}

	// Deduplicate keeping the rightmost occurrence per Scala linearization rules.
	seen := make(map[*ScopeNode]bool, len(raw)+1)
	seen[scope] = true
	dedupRev := make([]*ScopeNode, 0, len(raw))
	for i := len(raw) - 1; i >= 0; i-- {
		sc := raw[i]
		if seen[sc] {
			continue
		}
		seen[sc] = true
		dedupRev = append(dedupRev, sc)
	}

	result := make([]*ScopeNode, 0, 1+len(dedupRev))
	result = append(result, scope)
	for i := len(dedupRev) - 1; i >= 0; i-- {
		result = append(result, dedupRev[i])
	}

	return result
}

func (t *SymbolTable) lookupInScope(scope *ScopeNode, name string, kind lookupKind, state *resolveState) (*Symbol, bool) {
	if scope == nil || state.visitedScopes[scope] {
		return nil, false
	}

	if sym, ok := lookupDirectInScope(scope, name, kind); ok {
		return sym, true
	}

	if len(scope.Parents) == 0 {
		return nil, false
	}

	lin := t.linearizeScope(scope, state)
	for i := 1; i < len(lin); i++ {
		if sym, found := lookupDirectInScope(lin[i], name, kind); found {
			return sym, true
		}
	}

	return nil, false
}

func (t *SymbolTable) resolveImportPrefix(
	scope *ScopeNode,
	index int,
	imp ImportSpec,
	importCtx EvalContext,
	kind lookupKind,
	state *resolveState,
) (*ScopeNode, bool) {
	if imp.Rooted && len(imp.Prefix) == 0 {
		return t.RootScope, true
	}
	if len(imp.Prefix) == 0 {
		return nil, false
	}

	prefixKey := importPrefixKey{scope: scope, index: index, kind: kind}
	if cached, ok := state.importPrefixes[prefixKey]; ok {
		return cached, cached != nil
	}

	visitKey := importVisitKey{scope: scope, index: index}
	if state.activeImports[visitKey] {
		return nil, false
	}

	state.activeImports[visitKey] = true
	var prefixSym *Symbol
	var ok bool
	if imp.Rooted {
		prefixSym, ok = t.walkScopePath(t.RootScope, imp.Prefix, lookupTerm, state)
		if (!ok || prefixSym.Object == nil) && kind == lookupType {
			prefixSym, ok = t.walkScopePath(t.RootScope, imp.Prefix, lookupType, state)
		}
	} else {
		prefixSym, ok = t.resolveQualified(importCtx, imp.Prefix, lookupTerm, state)
		if (!ok || prefixSym.Object == nil) && kind == lookupType {
			prefixSym, ok = t.resolveQualified(importCtx, imp.Prefix, lookupType, state)
		}
	}
	delete(state.activeImports, visitKey)

	var target *ScopeNode
	if ok && prefixSym != nil {
		target = prefixSym.Object
	}
	state.importPrefixes[prefixKey] = target

	return target, target != nil
}

func (t *SymbolTable) lookupViaImports(
	scope *ScopeNode,
	file *ParsedFile,
	name string,
	kind lookupKind,
	state *resolveState,
) (*Symbol, bool) {
	if scope == nil || len(scope.Imports) == 0 {
		return nil, false
	}

	importCtx := EvalContext{
		File:      file,
		Scope:     scope.Path,
		ScopeNode: scope,
	}

	resolveImportTarget := func(index int, imp ImportSpec, targetName string) (*Symbol, bool) {
		visitKey := importVisitKey{scope: scope, index: index}
		if state.activeImports[visitKey] {
			return nil, false
		}
		prefixScope, ok := t.resolveImportPrefix(scope, index, imp, importCtx, kind, state)
		if !ok {
			return nil, false
		}
		state.activeImports[visitKey] = true
		sym, found := t.lookupInScope(prefixScope, targetName, kind, state)
		delete(state.activeImports, visitKey)

		return sym, found
	}

	// Check explicit selectors first (later imports shadow earlier ones).
	for i := len(scope.Imports) - 1; i >= 0; i-- {
		imp := scope.Imports[i]
		origName, selected := imp.Selected[name]
		if !selected {
			continue
		}
		if sym, ok := resolveImportTarget(i, imp, origName); ok {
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
		if sym, ok := resolveImportTarget(i, imp, name); ok {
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
		if imported, ok := t.resolveImportedSettingKey(ctx, parts); ok {
			return imported, true
		}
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

	return t.resolveSettingAlias(sym.EvalContext(), sym.ExprNode, seen, depth+1)
}

func (t *SymbolTable) resolveImportedSettingKey(ctx EvalContext, parts []string) (string, bool) {
	if ctx.File == nil || len(parts) == 0 {
		return "", false
	}
	fileScope, ok := t.FileScopes[ctx.File]
	if !ok {
		return "", false
	}

	chain := scopeChain(fileScope, ctx)
	for i := len(chain) - 1; i >= 0; i-- {
		sc := chain[i]
		for j := len(sc.Imports) - 1; j >= 0; j-- {
			imp := sc.Imports[j]
			origHead, selected := imp.Selected[parts[0]]
			if !selected {
				continue
			}
			expanded := make([]string, 0, len(imp.Prefix)+len(parts))
			expanded = append(expanded, imp.Prefix...)
			expanded = append(expanded, origHead)
			expanded = append(expanded, parts[1:]...)
			if stripped, matched := stripSbtKeysPrefix(expanded); matched {
				return stripped, true
			}
		}
	}

	return "", false
}

func stripSbtKeysPrefix(parts []string) (string, bool) {
	if len(parts) > 1 && parts[0] == "_root_" {
		parts = parts[1:]
	}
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

func scopeChain(fileScope *ScopeNode, ctx EvalContext) []*ScopeNode {
	if ctx.ScopeNode != nil {
		var rev []*ScopeNode
		for cur := ctx.ScopeNode; cur != nil; cur = cur.Parent {
			rev = append(rev, cur)
			if cur == fileScope {
				break
			}
		}
		if len(rev) > 0 && rev[len(rev)-1] == fileScope {
			for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
				rev[i], rev[j] = rev[j], rev[i]
			}

			return rev
		}
	}

	chain := []*ScopeNode{fileScope}
	cur := fileScope
	for _, seg := range ctx.Scope {
		if obj, ok := cur.Objects[seg]; ok {
			chain = append(chain, obj)
			cur = obj
		} else if typ, ok := cur.Types[seg]; ok {
			chain = append(chain, typ)
			cur = typ
		} else {
			break
		}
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
	var pkgPath []string
	for i := range root.NamedChildCount() {
		child := root.NamedChild(i)
		if child == nil || child.Kind() != "package_clause" {
			continue
		}
		if body := child.ChildByFieldName("body"); body != nil && !isErrorOrMissing(body) {
			continue
		}
		nameNode := child.ChildByFieldName("name")
		if isErrorOrMissing(nameNode) {
			continue
		}
		parts := splitQualifiedName(nameNode.Utf8Text(src))
		if len(parts) == 0 {
			continue
		}
		if parts[0] == "_root_" && len(parts) > 1 {
			pkgPath = append([]string(nil), parts[1:]...)

			continue
		}
		pkgPath = append(pkgPath, parts...)
	}

	return pkgPath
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
		if len(curPath) == 0 && !curWildcard && len(curSelected) == 0 && len(curExcluded) == 0 {
			return
		}
		rooted := false
		if len(curPath) > 0 && curPath[0] == "_root_" {
			rooted = true
			curPath = curPath[1:]
		}

		if curWildcard || len(curSelected) > 0 || len(curExcluded) > 0 {
			if len(curSelected) == 0 {
				curSelected = nil
			}
			if len(curExcluded) == 0 {
				curExcluded = nil
			}
			specs = append(specs, ImportSpec{
				Prefix:   append([]string(nil), curPath...),
				Rooted:   rooted,
				Wildcard: curWildcard,
				Selected: curSelected,
				Excluded: curExcluded,
			})
		} else if len(curPath) >= 2 {
			last := curPath[len(curPath)-1]
			specs = append(specs, ImportSpec{
				Prefix:   append([]string(nil), curPath[:len(curPath)-1]...),
				Rooted:   rooted,
				Selected: map[string]string{last: last},
			})
		} else if rooted && len(curPath) == 1 {
			last := curPath[0]
			specs = append(specs, ImportSpec{
				Rooted:   true,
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
		case "arrow_renamed_identifier", "as_renamed_identifier":
			if curSelected == nil {
				curSelected = make(map[string]string)
			}
			if curExcluded == nil {
				curExcluded = make(map[string]struct{})
			}
			applyRenamedSelector(child, src, curSelected, curExcluded)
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
			applyRenamedSelector(child, src, selected, excluded)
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

func applyRenamedSelector(
	node *treesitter.Node,
	src []byte,
	selected map[string]string,
	excluded map[string]struct{},
) {
	origNode := node.ChildByFieldName("name")
	aliasNode := node.ChildByFieldName("alias")
	if isErrorOrMissing(origNode) || isErrorOrMissing(aliasNode) {
		return
	}
	orig := unquoteIdentifier(origNode.Utf8Text(src))
	if aliasNode.Kind() == "wildcard" {
		excluded[orig] = struct{}{}

		return
	}

	alias := unquoteIdentifier(aliasNode.Utf8Text(src))
	selected[alias] = orig
	// Renaming orig => alias hides orig from a sibling wildcard selector.
	if alias != orig {
		excluded[orig] = struct{}{}
	}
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
