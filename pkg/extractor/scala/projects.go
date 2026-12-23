package scala

import (
	"path"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

// Subproject represents a discovered sbt subproject and its expanded settings expressions.
type Subproject struct {
	ID       string
	ValName  string
	Dir      string
	File     *ParsedFile
	Settings []ExprRef
}

type versionScope struct {
	scalaVersion           string
	hasScalaVersion        bool
	scalaVersionFromCross  bool
	scalaVersionCrossScope string

	crossVersions   []string
	crossReplaced   bool
	crossAppended   bool
	crossUnresolved bool
}

// ProjectIndex holds discovered sbt subprojects and scoped scalaVersion / crossScalaVersions values.
type ProjectIndex struct {
	eval        *Evaluator
	subprojects []Subproject
	byID        map[string]int
	byValName   map[string]int
	projScopes  map[string]*versionScope
	rootScope   versionScope
	thisBuild   versionScope
	globalScope versionScope
}

// NewProjectIndex discovers subprojects and collects scoped scalaVersion and crossScalaVersions settings.
func NewProjectIndex(build *ParsedBuild, eval *Evaluator) *ProjectIndex {
	idx := &ProjectIndex{
		eval:       eval,
		byID:       make(map[string]int),
		byValName:  make(map[string]int),
		projScopes: make(map[string]*versionScope),
	}
	if build == nil || eval == nil {
		return idx
	}

	for _, pf := range build.ProjectFiles {
		idx.discoverInBlock(pf, pf.RootNode(), "")
	}
	for _, pf := range build.SbtFiles {
		idx.discoverInBlock(pf, pf.RootNode(), "")
		if root := pf.RootNode(); root != nil {
			for i := range root.NamedChildCount() {
				for _, setting := range idx.ExpandSettings(ExprRef{Node: root.NamedChild(i), File: pf, Scope: ""}) {
					idx.applySetting(setting, &idx.rootScope)
				}
			}
		}
	}
	for _, sp := range idx.subprojects {
		s := &versionScope{}
		idx.projScopes[sp.ID] = s
		for _, setting := range sp.Settings {
			idx.applySetting(setting, s)
		}
	}

	return idx
}

// Subprojects returns all discovered subprojects in declaration order.
func (p *ProjectIndex) Subprojects() []Subproject {
	if p == nil || len(p.subprojects) == 0 {
		return nil
	}

	return append([]Subproject(nil), p.subprojects...)
}

// Subproject looks up a discovered subproject by ID (preferred) or val name.
func (p *ProjectIndex) Subproject(name string) (Subproject, bool) {
	if p == nil || name == "" {
		return Subproject{}, false
	}
	if i, ok := p.byID[name]; ok {
		return p.subprojects[i], true
	}
	if i, ok := p.byValName[name]; ok {
		return p.subprojects[i], true
	}

	return Subproject{}, false
}

// CrossScalaVersions resolves crossScalaVersions for project using sbt precedence:
// subproject -> (root if Dir == "." or project == "") -> ThisBuild -> Global.
// Append operators (+=/++=) preserve delegated values from broader scopes until a scope sets :=.
func (p *ProjectIndex) CrossScalaVersions(project string) []string {
	if p == nil {
		return nil
	}

	return crossScalaVersionsFrom(p.scopeChain(project))
}

func crossScalaVersionsFrom(chain []*versionScope) []string {
	layers := make([][]string, 0, len(chain))
	for _, s := range chain {
		if s == nil || (!s.crossReplaced && !s.crossAppended) {
			continue
		}
		if s.crossUnresolved {
			return nil
		}
		layers = append(layers, s.crossVersions)
		if s.crossReplaced {
			break
		}
	}
	if len(layers) == 0 {
		return nil
	}
	var out []string
	for i := len(layers) - 1; i >= 0; i-- {
		out = append(out, layers[i]...)
	}
	if len(out) == 0 {
		return nil
	}

	return out
}

// ScalaVersion resolves scalaVersion for project using sbt precedence:
// subproject -> (root if Dir == "." or project == "") -> ThisBuild -> Global,
// falling back to the first entry of CrossScalaVersions when scalaVersion is omitted.
func (p *ProjectIndex) ScalaVersion(project string) (string, bool) {
	if p == nil {
		return "", false
	}
	for _, s := range p.scopeChain(project) {
		if s == nil || !s.hasScalaVersion {
			continue
		}
		if s.scalaVersionFromCross {
			var cross []string
			switch s.scalaVersionCrossScope {
			case "Root":
				cross = crossScalaVersionsFrom([]*versionScope{&p.rootScope, &p.thisBuild, &p.globalScope})
			case "ThisBuild":
				cross = crossScalaVersionsFrom([]*versionScope{&p.thisBuild, &p.globalScope})
			case "Global":
				cross = crossScalaVersionsFrom([]*versionScope{&p.globalScope})
			default:
				cross = p.CrossScalaVersions(project)
			}
			if len(cross) > 0 && cross[0] != "" {
				return cross[0], true
			}

			return "", false
		}
		if s.scalaVersion == "" {
			return "", false
		}

		return s.scalaVersion, true
	}
	if cross := p.CrossScalaVersions(project); len(cross) > 0 && cross[0] != "" {
		return cross[0], true
	}

	return "", false
}

// ExpandSettings recursively expands Seq/List/Vector, Def.settings, ++/:+/+:, varargs,
// and symbol references into individual setting expressions.
func (p *ProjectIndex) ExpandSettings(expr ExprRef) []ExprRef {
	if p == nil {
		return nil
	}

	return p.expandSettings(expr, 0, make(map[*Binding]bool))
}

func (p *ProjectIndex) expandSettings(expr ExprRef, depth int, visiting map[*Binding]bool) []ExprRef {
	if expr.File == nil || expr.Node == nil || depth >= maxEvalDepth {
		return nil
	}
	node := unwrapExpr(expr.Node)
	if node == nil || node.HasError() {
		return nil
	}

	switch node.Kind() {
	case "vararg":
		if children := collectCallArgs(node); len(children) >= 1 {
			return p.expandSettings(ExprRef{Node: children[0], File: expr.File, Scope: expr.Scope}, depth+1, visiting)
		}

		return nil
	case "identifier", "field_expression":
		if (node.Kind() == "identifier" && stripBackticks(node.Utf8Text(expr.File.Source)) == "Nil") || isSeqEmpty(node, expr.File.Source) {
			return nil
		}
		if b, ok := p.eval.resolveRef(expr.File, expr.Scope, node); ok {
			if visiting[b] {
				return nil
			}
			visiting[b] = true
			defer delete(visiting, b)

			return p.expandSettings(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, depth+1, visiting)
		}
	case "generic_function":
		if isSeqEmpty(node.ChildByFieldName("function"), expr.File.Source) {
			return nil
		}
	case "call_expression":
		fn := node.ChildByFieldName("function")
		if isSeqConstructor(fn, expr.File.Source) || hasPathSuffix(fn, expr.File.Source, "Def", "settings") {
			var out []ExprRef
			for _, arg := range collectCallArgs(node.ChildByFieldName("arguments")) {
				out = append(out, p.expandSettings(ExprRef{Node: arg, File: expr.File, Scope: expr.Scope}, depth+1, visiting)...)
			}

			return out
		}
	case "infix_expression":
		if op := node.ChildByFieldName("operator"); op != nil {
			if t := op.Utf8Text(expr.File.Source); t == "++" || t == ":+" || t == "+:" || t == "::" {
				l := p.expandSettings(ExprRef{Node: node.ChildByFieldName("left"), File: expr.File, Scope: expr.Scope}, depth+1, visiting)
				r := p.expandSettings(ExprRef{Node: node.ChildByFieldName("right"), File: expr.File, Scope: expr.Scope}, depth+1, visiting)

				return append(l, r...)
			}
		}
	}

	return []ExprRef{expr}
}

func (p *ProjectIndex) scopeChain(project string) []*versionScope {
	if project == "" {
		return []*versionScope{&p.rootScope, &p.thisBuild, &p.globalScope}
	}
	sp, ok := p.Subproject(project)
	if !ok {
		return []*versionScope{&p.thisBuild, &p.globalScope}
	}
	chain := []*versionScope{p.projScopes[sp.ID]}
	if sp.Dir == "." {
		chain = append(chain, &p.rootScope)
	}

	return append(chain, &p.thisBuild, &p.globalScope)
}

func (p *ProjectIndex) discoverInBlock(pf *ParsedFile, block *treesitter.Node, scope string) {
	if pf == nil || block == nil {
		return
	}
	curScope := scope
	for i := range block.NamedChildCount() {
		child := block.NamedChild(i)
		if child == nil {
			continue
		}
		switch child.Kind() {
		case "package_clause":
			name := extractQualifiedName(child.ChildByFieldName("name"), pf.Source)
			if body := child.ChildByFieldName("body"); body != nil {
				p.discoverInBlock(pf, body, joinFQN(curScope, name))
			} else if name != "" {
				curScope = joinFQN(curScope, name)
			}
		case "object_definition", "package_object":
			if nameNode, body := child.ChildByFieldName("name"), child.ChildByFieldName("body"); nameNode != nil && body != nil {
				p.discoverInBlock(pf, body, joinFQN(curScope, stripBackticks(nameNode.Utf8Text(pf.Source))))
			}
		case "val_definition":
			if sp, ok := p.parseSubprojectVal(pf, curScope, child); ok {
				idx := len(p.subprojects)
				p.subprojects = append(p.subprojects, sp)
				p.byID[sp.ID] = idx
				if sp.ValName != "" {
					p.byValName[sp.ValName] = idx
				}
			}
		}
	}
}

type chainStep struct {
	method string
	args   []*treesitter.Node
}

func (p *ProjectIndex) parseSubprojectVal(pf *ParsedFile, scope string, node *treesitter.Node) (Subproject, bool) {
	pattern, valNode := node.ChildByFieldName("pattern"), node.ChildByFieldName("value")
	if pattern == nil || pattern.Kind() != "identifier" || valNode == nil {
		return Subproject{}, false
	}
	valName := stripBackticks(pattern.Utf8Text(pf.Source))
	if valName == "" {
		return Subproject{}, false
	}

	base, steps := unwindProjectChain(valNode, pf.Source)
	id, dir, ok := p.parseProjectBase(pf, scope, valName, base)
	if !ok {
		return Subproject{}, false
	}

	var settings []ExprRef
	for i := len(steps) - 1; i >= 0; i-- {
		switch steps[i].method {
		case "settings":
			for _, arg := range steps[i].args {
				settings = append(settings, p.ExpandSettings(ExprRef{Node: arg, File: pf, Scope: scope})...)
			}
		case "in":
			if len(steps[i].args) >= 1 {
				dir, _ = p.evalFileExpr(pf, scope, steps[i].args[0])
			}
		}
	}

	return Subproject{ID: id, ValName: valName, Dir: dir, File: pf, Settings: settings}, true
}

func unwindProjectChain(node *treesitter.Node, src []byte) (*treesitter.Node, []chainStep) {
	var steps []chainStep
	cur := unwrapExpr(node)
	for cur != nil {
		switch cur.Kind() {
		case "call_expression":
			fn := cur.ChildByFieldName("function")
			if fn == nil || fn.Kind() != "field_expression" {
				return cur, steps
			}
			recv, field := unwrapExpr(fn.ChildByFieldName("value")), fn.ChildByFieldName("field")
			if recv == nil || field == nil {
				return cur, steps
			}
			method := stripBackticks(field.Utf8Text(src))
			if method == "in" && isIdent(recv, src, "project") {
				return cur, steps
			}
			steps = append(steps, chainStep{method: method, args: collectCallArgs(cur.ChildByFieldName("arguments"))})
			cur = recv
		case "infix_expression":
			left, op, right := unwrapExpr(cur.ChildByFieldName("left")), cur.ChildByFieldName("operator"), cur.ChildByFieldName("right")
			if left == nil || op == nil || right == nil {
				return cur, steps
			}
			method := stripBackticks(op.Utf8Text(src))
			if method == "in" && isIdent(left, src, "project") {
				return cur, steps
			}
			switch method {
			case "in", "settings", "enablePlugins", "disablePlugins", "dependsOn", "aggregate", "configure", "configs", "overrideConfigs":
				arg := unwrapParens(right)
				args := []*treesitter.Node{arg}
				if arg != nil && arg.Kind() == "tuple_expression" {
					args = collectCallArgs(arg)
				}
				steps = append(steps, chainStep{method: method, args: args})
				cur = left
			default:
				return cur, steps
			}
		default:
			return cur, steps
		}
	}

	return cur, steps
}

func (p *ProjectIndex) parseProjectBase(pf *ParsedFile, scope string, valName string, base *treesitter.Node) (string, string, bool) {
	if base == nil {
		return "", "", false
	}
	switch base.Kind() {
	case "identifier":
		if isIdent(base, pf.Source, "project") {
			return valName, path.Clean(strings.ReplaceAll(valName, "\\", "/")), true
		}
	case "infix_expression":
		if isIdent(base.ChildByFieldName("operator"), pf.Source, "in") && isIdent(unwrapExpr(base.ChildByFieldName("left")), pf.Source, "project") {
			dir, _ := p.evalFileExpr(pf, scope, base.ChildByFieldName("right"))

			return valName, dir, true
		}
	case "call_expression":
		fn := base.ChildByFieldName("function")
		args := collectCallArgs(base.ChildByFieldName("arguments"))
		if fn != nil && fn.Kind() == "field_expression" &&
			isIdent(unwrapExpr(fn.ChildByFieldName("value")), pf.Source, "project") &&
			isIdent(fn.ChildByFieldName("field"), pf.Source, "in") {
			var dir string
			if len(args) >= 1 {
				dir, _ = p.evalFileExpr(pf, scope, args[0])
			}

			return valName, dir, true
		}
		if hasPathSuffix(fn, pf.Source, "Project") || hasPathSuffix(fn, pf.Source, "Project", "apply") {
			id, dir := valName, ""
			var pos []*treesitter.Node
			for _, arg := range args {
				if arg.Kind() == "assignment_expression" {
					key, val := arg.ChildByFieldName("left"), arg.ChildByFieldName("right")
					if isIdent(key, pf.Source, "id") {
						if s, ok := p.eval.EvalString(pf, scope, val); ok && s != "" {
							id = s
						}
					} else if isIdent(key, pf.Source, "base") {
						dir, _ = p.evalFileExpr(pf, scope, val)
					}
				} else {
					pos = append(pos, arg)
				}
			}
			if len(pos) >= 1 {
				if s, ok := p.eval.EvalString(pf, scope, pos[0]); ok && s != "" {
					id = s
				}
			}
			if len(pos) >= 2 && dir == "" {
				dir, _ = p.evalFileExpr(pf, scope, pos[1])
			}

			return id, dir, true
		}
	}

	return "", "", false
}

func (p *ProjectIndex) evalFileExpr(pf *ParsedFile, scope string, node *treesitter.Node) (string, bool) {
	node = unwrapExpr(node)
	if node == nil {
		return "", false
	}
	switch node.Kind() {
	case "call_expression":
		if !hasPathSuffix(node.ChildByFieldName("function"), pf.Source, "file") {
			return "", false
		}
		args := collectCallArgs(node.ChildByFieldName("arguments"))
		if len(args) != 1 {
			return "", false
		}
		s, ok := p.eval.EvalString(pf, scope, args[0])
		if !ok || s == "" {
			return "", false
		}

		return path.Clean(strings.ReplaceAll(s, "\\", "/")), true
	case "infix_expression":
		if op := node.ChildByFieldName("operator"); op == nil || op.Utf8Text(pf.Source) != "/" {
			return "", false
		}
		l, ok := p.evalFileExpr(pf, scope, node.ChildByFieldName("left"))
		if !ok {
			return "", false
		}
		r, ok := p.eval.EvalString(pf, scope, node.ChildByFieldName("right"))
		if !ok || r == "" {
			return "", false
		}

		return path.Clean(strings.ReplaceAll(l+"/"+r, "\\", "/")), true
	}

	return "", false
}

func (p *ProjectIndex) applySetting(ref ExprRef, defaultTarget *versionScope) {
	if ref.File == nil || ref.Node == nil {
		return
	}
	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return
	}
	if node.Kind() == "call_expression" && hasPathSuffix(node.ChildByFieldName("function"), ref.File.Source, "inThisBuild") {
		for _, arg := range collectCallArgs(node.ChildByFieldName("arguments")) {
			for _, item := range p.ExpandSettings(ExprRef{Node: arg, File: ref.File, Scope: ref.Scope}) {
				p.applySetting(item, &p.thisBuild)
			}
		}

		return
	}
	if node.Kind() != "infix_expression" {
		return
	}
	opNode := node.ChildByFieldName("operator")
	if opNode == nil {
		return
	}
	op := opNode.Utf8Text(ref.File.Source)
	if op != ":=" && op != "++=" && op != "+=" {
		return
	}

	key, explicitScope, ok := parseSettingKey(node.ChildByFieldName("left"), ref.File.Source)
	if !ok {
		return
	}
	target := defaultTarget
	if explicitScope == "ThisBuild" {
		target = &p.thisBuild
	} else if explicitScope == "Global" {
		target = &p.globalScope
	}
	if target == nil {
		return
	}

	rhs := node.ChildByFieldName("right")
	switch key {
	case "scalaVersion":
		if op == ":=" {
			target.hasScalaVersion = true
			target.scalaVersionFromCross = false
			target.scalaVersionCrossScope = ""
			if v, resolved := p.eval.EvalString(ref.File, ref.Scope, rhs); resolved && v != "" {
				target.scalaVersion = v
			} else if crossScope, ok := isCrossScalaVersionsHead(rhs, ref.File.Source); ok {
				if crossScope == "" {
					switch target {
					case &p.thisBuild:
						crossScope = "ThisBuild"
					case &p.globalScope:
						crossScope = "Global"
					case &p.rootScope:
						crossScope = "Root"
					}
				}
				target.scalaVersion = ""
				target.scalaVersionFromCross = true
				target.scalaVersionCrossScope = crossScope
			} else {
				target.scalaVersion = ""
			}
		}
	case "crossScalaVersions":
		switch op {
		case ":=":
			target.crossReplaced = true
			target.crossAppended = false
			if vs, resolved := p.eval.EvalStringSeq(ref.File, ref.Scope, rhs); resolved {
				target.crossVersions = vs
				target.crossUnresolved = false
			} else {
				target.crossVersions = nil
				target.crossUnresolved = true
			}
		case "++=":
			target.crossAppended = true
			if vs, resolved := p.eval.EvalStringSeq(ref.File, ref.Scope, rhs); resolved {
				if !target.crossUnresolved {
					target.crossVersions = append(target.crossVersions, vs...)
				}
			} else {
				target.crossVersions = nil
				target.crossUnresolved = true
			}
		case "+=":
			target.crossAppended = true
			if v, resolved := p.eval.EvalString(ref.File, ref.Scope, rhs); resolved && v != "" {
				if !target.crossUnresolved {
					target.crossVersions = append(target.crossVersions, v)
				}
			} else {
				target.crossVersions = nil
				target.crossUnresolved = true
			}
		}
	}
}

func isCrossScalaVersionsHead(node *treesitter.Node, src []byte) (string, bool) {
	node = unwrapExpr(node)
	if node == nil || node.Kind() != "field_expression" || !isIdent(node.ChildByFieldName("field"), src, "head") {
		return "", false
	}
	valNode := unwrapExpr(node.ChildByFieldName("value"))
	if valNode == nil || valNode.Kind() != "field_expression" || !isIdent(valNode.ChildByFieldName("field"), src, "value") {
		return "", false
	}
	key, explicitScope, ok := parseSettingKey(valNode.ChildByFieldName("value"), src)

	return explicitScope, ok && key == "crossScalaVersions"
}

func parseSettingKey(node *treesitter.Node, src []byte) (string, string, bool) {
	node = unwrapExpr(node)
	if node == nil {
		return "", "", false
	}
	switch node.Kind() {
	case "identifier":
		return stripBackticks(node.Utf8Text(src)), "", true
	case "field_expression":
		if parts, ok := extractFieldPath(node, src); ok && len(parts) >= 2 && (parts[len(parts)-2] == "Keys" || parts[len(parts)-2] == "sbt") {
			return parts[len(parts)-1], "", true
		}
	case "infix_expression":
		op := node.ChildByFieldName("operator")
		if op == nil {
			return "", "", false
		}
		left, right := unwrapExpr(node.ChildByFieldName("left")), unwrapExpr(node.ChildByFieldName("right"))
		switch op.Utf8Text(src) {
		case "/":
			if sc, ok := parseScopeName(left, src); ok {
				if key, _, ok := parseSettingKey(right, src); ok {
					return key, sc, true
				}
			}
		case "in":
			if sc, ok := parseScopeName(right, src); ok {
				if key, _, ok := parseSettingKey(left, src); ok {
					return key, sc, true
				}
			}
		}
	case "call_expression":
		fn := node.ChildByFieldName("function")
		args := collectCallArgs(node.ChildByFieldName("arguments"))
		if fn != nil && fn.Kind() == "field_expression" && isIdent(fn.ChildByFieldName("field"), src, "in") && len(args) == 1 {
			if sc, ok := parseScopeName(args[0], src); ok {
				if key, _, ok := parseSettingKey(fn.ChildByFieldName("value"), src); ok {
					return key, sc, true
				}
			}
		}
	}

	return "", "", false
}

func parseScopeName(node *treesitter.Node, src []byte) (string, bool) {
	parts, ok := extractFieldPath(node, src)
	if !ok || len(parts) == 0 {
		return "", false
	}
	if last := parts[len(parts)-1]; last == "ThisBuild" || last == "Global" {
		return last, true
	}

	return "", false
}

func hasPathSuffix(node *treesitter.Node, src []byte, suffix ...string) bool {
	parts, ok := extractFieldPath(node, src)
	if !ok || len(parts) < len(suffix) {
		return false
	}
	offset := len(parts) - len(suffix)
	for i, want := range suffix {
		if parts[offset+i] != want {
			return false
		}
	}

	return true
}

func isIdent(node *treesitter.Node, src []byte, want string) bool {
	return node != nil && node.Kind() == "identifier" && stripBackticks(node.Utf8Text(src)) == want
}

func isCommentNode(node *treesitter.Node) bool {
	if node == nil {
		return false
	}
	k := node.Kind()

	return k == "comment" || k == "block_comment"
}

func collectCallArgs(args *treesitter.Node) []*treesitter.Node {
	if args == nil {
		return nil
	}
	out := make([]*treesitter.Node, 0, args.NamedChildCount())
	for i := range args.NamedChildCount() {
		if c := args.NamedChild(i); c != nil && !isCommentNode(c) {
			out = append(out, c)
		}
	}

	return out
}
