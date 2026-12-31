package scala

import (
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

// Binding represents an indexed val / lazy val / final val / zero-arg def binding.
type Binding struct {
	Name      string
	ValueNode *treesitter.Node
	File      *ParsedFile
	Scope     string // enclosing container FQN, or "" for file top-level
}

// ImportEntry represents a single parsed import selector.
type ImportEntry struct {
	Qualifier string
	Member    string
	Alias     string
	Wildcard  bool
}

// Container represents an object, trait, or package object definition.
type Container struct {
	FQN      string
	Name     string
	Parent   string
	Package  string
	File     *ParsedFile
	Extends  []string
	Bindings map[string]*Binding
	Children map[string]*Container
	Imports  []ImportEntry
}

// FileScope holds file-local top-level bindings, containers, package prefix, and imports.
type FileScope struct {
	Package    string
	Bindings   map[string]*Binding
	Containers map[string]*Container
	Imports    []ImportEntry
}

// SymbolTable indexes val bindings and containers across project/*.scala and root *.sbt files.
// It is immutable after construction and safe for concurrent reads.
type SymbolTable struct {
	Files       map[*ParsedFile]*FileScope
	Containers  map[string]*Container
	RootObjects map[string]*Container
}

func newSymbolTableForFiles(fileGroups ...[]*ParsedFile) *SymbolTable {
	st := &SymbolTable{
		Files:       make(map[*ParsedFile]*FileScope),
		Containers:  make(map[string]*Container),
		RootObjects: make(map[string]*Container),
	}
	for _, files := range fileGroups {
		for _, pf := range files {
			st.indexFile(pf)
		}
	}

	return st
}

// NewSymbolTable indexes all parsed project/*.scala and root *.sbt files in build.
func NewSymbolTable(build *ParsedBuild) *SymbolTable {
	if build == nil {
		return newSymbolTableForFiles()
	}

	return newSymbolTableForFiles(build.ProjectFiles, build.SbtFiles)
}

func newProjectSbtSymbolTable(build *ParsedBuild) *SymbolTable {
	if build == nil {
		return newSymbolTableForFiles()
	}

	return newSymbolTableForFiles(build.ProjectFiles, build.ProjectSbtFiles)
}

// Resolve looks up an unqualified identifier from (file, scope).
func (st *SymbolTable) Resolve(file *ParsedFile, scope string, name string) (*Binding, bool) {
	name = stripBackticks(name)
	if st == nil || name == "" {
		return nil, false
	}
	for cur := st.Containers[scope]; cur != nil; cur = st.Containers[cur.Parent] {
		if b, ok := st.lookupMember(cur, name); ok {
			return b, true
		}
		if b, ok := st.resolveFromImports(cur.File, cur.FQN, cur.Imports, name); ok {
			return b, true
		}
	}
	fs := st.Files[file]
	if fs == nil {
		return nil, false
	}
	if b, ok := fs.Bindings[name]; ok {
		return b, true
	}

	return st.resolveFromImports(file, "", fs.Imports, name)
}

// ResolveQualified looks up a dot-separated reference (e.g. ["Versions", "cats"]) from (file, scope).
func (st *SymbolTable) ResolveQualified(file *ParsedFile, scope string, parts []string) (*Binding, bool) {
	if st == nil || len(parts) == 0 {
		return nil, false
	}
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = stripBackticks(p); p == "" {
			return nil, false
		}
		cleaned = append(cleaned, p)
	}
	if len(cleaned) > 1 && cleaned[0] == "_root_" {
		cleaned = cleaned[1:]
	}
	if len(cleaned) == 1 {
		return st.Resolve(file, scope, cleaned[0])
	}
	c := st.resolveContainerPath(file, scope, cleaned[:len(cleaned)-1], make(map[string]bool))
	if c == nil {
		return nil, false
	}

	return st.lookupMember(c, cleaned[len(cleaned)-1])
}

func (st *SymbolTable) indexFile(pf *ParsedFile) {
	if pf == nil || pf.RootNode() == nil {
		return
	}
	fs := &FileScope{Bindings: make(map[string]*Binding), Containers: make(map[string]*Container)}
	st.Files[pf] = fs
	st.indexStatements(pf, fs, pf.RootNode(), "", nil)
}

func (st *SymbolTable) indexStatements(pf *ParsedFile, fs *FileScope, block *treesitter.Node, pkg string, parent *Container) {
	curPkg := pkg
	for i := range block.NamedChildCount() {
		child := block.NamedChild(i)
		if child == nil {
			continue
		}
		switch child.Kind() {
		case "package_clause":
			name := extractQualifiedName(child.ChildByFieldName("name"), pf.Source)
			if body := child.ChildByFieldName("body"); body != nil {
				bracedPkg := joinFQN(curPkg, name)
				if parent == nil && fs.Package == "" {
					fs.Package = bracedPkg
				}
				st.indexStatements(pf, fs, body, bracedPkg, parent)
			} else if name != "" {
				curPkg = joinFQN(curPkg, name)
				if parent == nil && fs.Package == "" {
					fs.Package = curPkg
				}
			}
		case "import_declaration":
			imps := parseImportDeclaration(child, pf.Source)
			if parent != nil {
				parent.Imports = append(parent.Imports, imps...)
			} else {
				fs.Imports = append(fs.Imports, imps...)
			}
		case "val_definition":
			st.indexValDefinition(pf, fs, child, parent)
		case "function_definition":
			st.indexZeroArgDef(pf, fs, child, parent)
		case "object_definition", "trait_definition", "package_object":
			st.indexContainer(pf, fs, child, curPkg, parent)
		}
	}
}

func (st *SymbolTable) indexValDefinition(pf *ParsedFile, fs *FileScope, node *treesitter.Node, parent *Container) {
	valNode, pattern := node.ChildByFieldName("value"), node.ChildByFieldName("pattern")
	if valNode == nil || pattern == nil {
		return
	}
	var names []string
	switch pattern.Kind() {
	case "identifier":
		if name := stripBackticks(pattern.Utf8Text(pf.Source)); name != "" {
			names = append(names, name)
		}
	case "identifiers":
		for i := range pattern.NamedChildCount() {
			if id := pattern.NamedChild(i); id != nil && id.Kind() == "identifier" {
				if name := stripBackticks(id.Utf8Text(pf.Source)); name != "" {
					names = append(names, name)
				}
			}
		}
	default:
		return
	}
	scope, dst := "", fs.Bindings
	if parent != nil {
		scope, dst = parent.FQN, parent.Bindings
	}
	for _, name := range names {
		dst[name] = &Binding{Name: name, ValueNode: valNode, File: pf, Scope: scope}
	}
}

func (st *SymbolTable) indexZeroArgDef(pf *ParsedFile, fs *FileScope, node *treesitter.Node, parent *Container) {
	nameNode, bodyNode := node.ChildByFieldName("name"), node.ChildByFieldName("body")
	if nameNode == nil || nameNode.Kind() != "identifier" || bodyNode == nil {
		return
	}
	paramLists := 0
	for i := range node.NamedChildCount() {
		c := node.NamedChild(i)
		if c == nil {
			continue
		}
		switch c.Kind() {
		case "type_parameters":
			return
		case "parameters":
			paramLists++
			if paramLists > 1 || len(collectCallArgs(c)) > 0 {
				return
			}
		}
	}
	name := stripBackticks(nameNode.Utf8Text(pf.Source))
	if name == "" {
		return
	}
	scope, dst := "", fs.Bindings
	if parent != nil {
		scope, dst = parent.FQN, parent.Bindings
	}
	dst[name] = &Binding{Name: name, ValueNode: bodyNode, File: pf, Scope: scope}
}

func (st *SymbolTable) indexContainer(pf *ParsedFile, fs *FileScope, node *treesitter.Node, pkg string, parent *Container) {
	nameNode := node.ChildByFieldName("name")
	if nameNode == nil {
		return
	}
	name := stripBackticks(nameNode.Utf8Text(pf.Source))
	if name == "" {
		return
	}
	parentFQN, fqn := "", joinFQN(pkg, name)
	if parent != nil {
		parentFQN, fqn = parent.FQN, joinFQN(parent.FQN, name)
	}
	c, exists := st.Containers[fqn]
	if !exists {
		c = &Container{
			FQN: fqn, Name: name, Parent: parentFQN, Package: pkg, File: pf,
			Bindings: make(map[string]*Binding), Children: make(map[string]*Container),
		}
		st.Containers[fqn] = c
	} else if c.Package == "" {
		c.Package = pkg
	}
	if ext := node.ChildByFieldName("extend"); ext != nil {
		for i := range ext.NamedChildCount() {
			if t := extractQualifiedName(ext.NamedChild(i), pf.Source); t != "" {
				c.Extends = append(c.Extends, t)
			}
		}
	}
	if parent != nil {
		parent.Children[name] = c
	} else {
		fs.Containers[name] = c
		if !pf.IsSbt && pkg == "" && (node.Kind() == "object_definition" || node.Kind() == "package_object") {
			st.RootObjects[name] = c
		}
	}
	if body := node.ChildByFieldName("body"); body != nil {
		st.indexStatements(pf, fs, body, pkg, c)
	}
}

func (st *SymbolTable) walkHierarchy(c *Container, visited map[*Container]bool, visit func(*Container) bool) bool {
	if c == nil || visited[c] {
		return false
	}
	visited[c] = true
	if visit(c) {
		return true
	}
	for _, parentName := range c.Extends {
		parent := st.resolveContainerPath(c.File, c.Parent, strings.Split(parentName, "."), make(map[string]bool))
		if parent == nil && c.Package != "" {
			parent = st.Containers[joinFQN(c.Package, parentName)]
		}
		if st.walkHierarchy(parent, visited, visit) {
			return true
		}
	}

	return false
}

func (st *SymbolTable) lookupMember(c *Container, name string) (*Binding, bool) {
	var found *Binding
	st.walkHierarchy(c, make(map[*Container]bool), func(cur *Container) bool {
		found = cur.Bindings[name]

		return found != nil
	})

	return found, found != nil
}

func (st *SymbolTable) lookupChildContainer(c *Container, name string) *Container {
	var found *Container
	st.walkHierarchy(c, make(map[*Container]bool), func(cur *Container) bool {
		found = cur.Children[name]

		return found != nil
	})

	return found
}

func (st *SymbolTable) resolveFromImports(file *ParsedFile, scope string, imports []ImportEntry, name string) (*Binding, bool) {
	for _, wild := range []bool{false, true} {
		for _, imp := range imports {
			if imp.Wildcard != wild || (!wild && imp.Alias != name) {
				continue
			}
			member := imp.Member
			if wild {
				member = name
			}
			c := st.resolveContainerPath(file, scope, strings.Split(imp.Qualifier, "."), make(map[string]bool))
			if b, ok := st.lookupMember(c, member); ok {
				return b, true
			}
		}
	}

	return nil, false
}

func (st *SymbolTable) resolveContainerPath(file *ParsedFile, scope string, parts []string, visited map[string]bool) *Container {
	if len(parts) == 0 {
		return nil
	}
	full := strings.Join(parts, ".")
	if visited[scope+"|"+full] {
		return nil
	}
	visited[scope+"|"+full] = true

	if c, ok := st.Containers[full]; ok {
		return c
	}
	if head := st.resolveContainerHead(file, scope, parts[0]); head != nil {
		cur := head
		for _, seg := range parts[1:] {
			if cur = st.lookupChildContainer(cur, seg); cur == nil {
				break
			}
		}
		if cur != nil {
			return cur
		}
	}
	if pkg := st.activePackage(file, scope); pkg != "" {
		if c, ok := st.Containers[joinFQN(pkg, full)]; ok {
			return c
		}
	}
	if fs := st.Files[file]; fs != nil {
		if c := st.resolveContainerViaImports(fs.Imports, parts); c != nil {
			return c
		}
	}

	return nil
}

func (st *SymbolTable) resolveContainerHead(file *ParsedFile, scope string, name string) *Container {
	for cur := st.Containers[scope]; cur != nil; cur = st.Containers[cur.Parent] {
		if cur.Name == name {
			return cur
		}
		if child := st.lookupChildContainer(cur, name); child != nil {
			return child
		}
		if c := st.resolveContainerViaImports(cur.Imports, []string{name}); c != nil {
			return c
		}
	}
	if fs := st.Files[file]; fs != nil {
		if c, ok := fs.Containers[name]; ok {
			return c
		}
	}
	if pkg := st.activePackage(file, scope); pkg != "" {
		if c, ok := st.Containers[joinFQN(pkg, name)]; ok {
			return c
		}
	}
	if fs := st.Files[file]; fs != nil {
		if c := st.resolveContainerViaImports(fs.Imports, []string{name}); c != nil {
			return c
		}
	}

	return st.RootObjects[name]
}

func (st *SymbolTable) activePackage(file *ParsedFile, scope string) string {
	if c := st.Containers[scope]; c != nil && c.Package != "" {
		return c.Package
	}
	if fs := st.Files[file]; fs != nil {
		return fs.Package
	}

	return ""
}

func (st *SymbolTable) resolveContainerViaImports(imports []ImportEntry, parts []string) *Container {
	head, rest := parts[0], strings.Join(parts[1:], ".")
	for _, wild := range []bool{false, true} {
		for _, imp := range imports {
			if imp.Wildcard != wild || (!wild && imp.Alias != head) {
				continue
			}
			fqn := joinFQN(imp.Qualifier, strings.Join(parts, "."))
			if !wild {
				fqn = joinFQN(joinFQN(imp.Qualifier, imp.Member), rest)
			}
			if c, ok := st.Containers[fqn]; ok {
				return c
			}
		}
	}

	return nil
}

func extractQualifiedName(node *treesitter.Node, src []byte) string {
	if node == nil {
		return ""
	}
	switch node.Kind() {
	case "type_identifier", "identifier":
		return stripBackticks(node.Utf8Text(src))
	case "generic_type":
		return extractQualifiedName(node.ChildByFieldName("type"), src)
	case "stable_type_identifier", "package_identifier":
		var parts []string
		for i := range node.NamedChildCount() {
			if seg := extractQualifiedName(node.NamedChild(i), src); seg != "" {
				parts = append(parts, seg)
			}
		}

		return strings.Join(parts, ".")
	default:
		return ""
	}
}

func parseImportDeclaration(node *treesitter.Node, src []byte) []ImportEntry {
	var entries []ImportEntry
	clause := make([]*treesitter.Node, 0, node.NamedChildCount())
	for i := range node.ChildCount() {
		c := node.Child(i)
		if c == nil {
			continue
		}
		if !c.IsNamed() {
			if c.Utf8Text(src) == "," && len(clause) > 0 {
				entries = append(entries, parseImportClause(clause, src)...)
				clause = clause[:0]
			}

			continue
		}
		clause = append(clause, c)
	}
	if len(clause) > 0 {
		entries = append(entries, parseImportClause(clause, src)...)
	}

	return entries
}

func parseImportClause(nodes []*treesitter.Node, src []byte) []ImportEntry {
	var pathParts []string
	var wildcard bool
	var selectors, renamed *treesitter.Node
	for _, n := range nodes {
		switch n.Kind() {
		case "identifier":
			pathParts = append(pathParts, stripBackticks(n.Utf8Text(src)))
		case "namespace_wildcard":
			wildcard = true
		case "namespace_selectors":
			selectors = n
		case "arrow_renamed_identifier", "as_renamed_identifier":
			renamed = n
		}
	}
	if len(pathParts) > 0 && pathParts[0] == "_root_" {
		pathParts = pathParts[1:]
	}
	qual := strings.Join(pathParts, ".")

	switch {
	case wildcard && qual != "":
		return []ImportEntry{{Qualifier: qual, Wildcard: true}}
	case renamed != nil:
		if entry, ok := parseRenamedSelector(qual, renamed, src); ok {
			return []ImportEntry{entry}
		}
	case selectors != nil && qual != "":
		var out []ImportEntry
		for i := range selectors.NamedChildCount() {
			s := selectors.NamedChild(i)
			if s == nil {
				continue
			}
			switch s.Kind() {
			case "identifier":
				if name := stripBackticks(s.Utf8Text(src)); name != "" {
					out = append(out, ImportEntry{Qualifier: qual, Member: name, Alias: name})
				}
			case "namespace_wildcard":
				out = append(out, ImportEntry{Qualifier: qual, Wildcard: true})
			case "arrow_renamed_identifier", "as_renamed_identifier":
				if entry, ok := parseRenamedSelector(qual, s, src); ok {
					out = append(out, entry)
				}
			}
		}

		return out
	case len(pathParts) >= 2:
		member := pathParts[len(pathParts)-1]

		return []ImportEntry{{Qualifier: strings.Join(pathParts[:len(pathParts)-1], "."), Member: member, Alias: member}}
	}

	return nil
}

func parseRenamedSelector(qual string, node *treesitter.Node, src []byte) (ImportEntry, bool) {
	nameNode, aliasNode := node.ChildByFieldName("name"), node.ChildByFieldName("alias")
	if qual == "" || nameNode == nil || aliasNode == nil || aliasNode.Kind() == "wildcard" {
		return ImportEntry{}, false
	}
	member, alias := stripBackticks(nameNode.Utf8Text(src)), stripBackticks(aliasNode.Utf8Text(src))
	if member == "" || alias == "" || alias == "_" {
		return ImportEntry{}, false
	}

	return ImportEntry{Qualifier: qual, Member: member, Alias: alias}, true
}

func stripBackticks(s string) string { return strings.Trim(s, "`") }

func joinFQN(prefix string, name string) string {
	if prefix == "" {
		return name
	}
	if name == "" {
		return prefix
	}

	return prefix + "." + name
}
