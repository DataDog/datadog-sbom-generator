package scala

import (
	"path"
	"slices"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

// Platform identifies the target runtime platform for an sbt project.
type Platform string

const (
	PlatformJVM    Platform = "jvm"
	PlatformJS     Platform = "js"
	PlatformNative Platform = "native"
)

// Subproject represents a discovered sbt subproject and its expanded settings expressions.
type orderedProjectSetting struct {
	platform Platform // "" for shared .settings(...), otherwise platform-specific
	ref      ExprRef
}

type Subproject struct {
	ID               string
	ValName          string
	Dir              string
	File             *ParsedFile
	Settings         []ExprRef
	Platforms        []Platform
	PlatformSettings map[Platform][]ExprRef
	orderedSettings  []orderedProjectSetting
}

type versionScope struct {
	scalaVersion           string
	hasScalaVersion        bool
	scalaVersionRef        ExprRef
	scalaVersionFromCross  bool
	scalaVersionCrossScope string

	crossVersions   []string
	crossFirstRef   ExprRef
	crossReplaced   bool
	crossAppended   bool
	crossUnresolved bool

	autoScalaLibrary    bool
	hasAutoScalaLibrary bool

	platform        Platform
	hasPlatform     bool
	pluginPlatforms []Platform
}

type scopeAxes struct {
	buildScope   string // "", "ThisBuild", or "Global"
	projectScope string // resolved Subproject.ID, or ""
	configScope  string // e.g. "Test", "IntegrationTest", or custom config val name
	configRef    ExprRef
}

type settingKeyInfo struct {
	key          string
	buildScope   string // "", "ThisBuild", or "Global"
	projectScope string // resolved Subproject.ID, or ""
	configScope  string // e.g. "Test", "IntegrationTest", or custom config val name
	configRef    ExprRef
}

// ProjectIndex holds discovered sbt subprojects and scoped scalaVersion / crossScalaVersions / platform settings.
type ProjectIndex struct {
	eval                   *Evaluator
	isSbt2                 bool
	subprojects            []Subproject
	byID                   map[string]int
	byValName              map[string]int
	projScopes             map[string]*versionScope
	projSettings           map[string][]ExprRef
	deferredProjSettings   map[string][]ExprRef
	unresolvedSinkSettings []ExprRef
	rootScope              versionScope
	thisBuild              versionScope
	globalScope            versionScope
	rootSettings           []ExprRef
	thisBuildSettings      []ExprRef
	globalSettings         []ExprRef
}

// NewProjectIndex discovers subprojects and collects scoped settings across build files.
func NewProjectIndex(build *ParsedBuild, eval *Evaluator) *ProjectIndex {
	idx := &ProjectIndex{
		eval:                 eval,
		byID:                 make(map[string]int),
		byValName:            make(map[string]int),
		projScopes:           make(map[string]*versionScope),
		projSettings:         make(map[string][]ExprRef),
		deferredProjSettings: make(map[string][]ExprRef),
	}
	if build == nil || eval == nil {
		return idx
	}
	idx.isSbt2 = build.Root.BuildProperties.IsSbt2()

	for _, pf := range build.ProjectFiles {
		idx.discoverInBlock(pf, pf.RootNode(), "")
	}
	for _, pf := range build.SbtFiles {
		idx.discoverInBlock(pf, pf.RootNode(), "")
	}
	for _, sp := range idx.subprojects {
		idx.projScopes[sp.ID] = &versionScope{}
	}
	for _, pf := range build.SbtFiles {
		if root := pf.RootNode(); root != nil {
			for i := range root.NamedChildCount() {
				for _, setting := range idx.ExpandSettings(ExprRef{Node: root.NamedChild(i), File: pf, Scope: ""}) {
					idx.applySetting(setting, "", &idx.rootScope, &idx.rootSettings)
				}
			}
		}
	}
	for _, sp := range idx.subprojects {
		s := idx.projScopes[sp.ID]
		var projBucket []ExprRef
		for _, entry := range sp.orderedSettings {
			if entry.platform == "" {
				idx.applySetting(entry.ref, sp.ID, s, &projBucket)
			} else {
				idx.applySetting(entry.ref, sp.ID, nil, nil)
			}
		}
		idx.projSettings[sp.ID] = projBucket
	}
	// Apply project-axis scoped settings (e.g. `core / libraryDependencies += ...`) after each
	// subproject's own `.settings(...)` so root-level overrides take effect in sbt order.
	for i := range idx.subprojects {
		sp := &idx.subprojects[i]
		deferred := idx.deferredProjSettings[sp.ID]
		if len(deferred) == 0 {
			continue
		}
		s := idx.projScopes[sp.ID]
		projBucket := idx.projSettings[sp.ID]
		for _, setting := range deferred {
			sp.orderedSettings = append(sp.orderedSettings, orderedProjectSetting{platform: "", ref: setting})
			idx.applySetting(setting, sp.ID, s, &projBucket)
		}
		idx.projSettings[sp.ID] = projBucket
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

// RootSettings returns expanded unscoped top-level settings from *.sbt files.
func (p *ProjectIndex) RootSettings() []ExprRef {
	if p == nil {
		return nil
	}

	return append([]ExprRef(nil), p.rootSettings...)
}

// ThisBuildSettings returns expanded ThisBuild-scoped settings.
func (p *ProjectIndex) ThisBuildSettings() []ExprRef {
	if p == nil {
		return nil
	}

	return append([]ExprRef(nil), p.thisBuildSettings...)
}

// GlobalSettings returns expanded Global-scoped settings.
func (p *ProjectIndex) GlobalSettings() []ExprRef {
	if p == nil {
		return nil
	}

	return append([]ExprRef(nil), p.globalSettings...)
}

// UnresolvedSinkSettings returns dependency sink settings whose scope axis could not be resolved.
func (p *ProjectIndex) UnresolvedSinkSettings() []ExprRef {
	if p == nil {
		return nil
	}

	return append([]ExprRef(nil), p.unresolvedSinkSettings...)
}

// ProjectSettings returns expanded project-local (non-ThisBuild, non-Global) settings for project.
func (p *ProjectIndex) ProjectSettings(project string) []ExprRef {
	if p == nil {
		return nil
	}
	sp, ok := p.Subproject(project)
	if !ok {
		return nil
	}

	return append([]ExprRef(nil), p.projSettings[sp.ID]...)
}

// CrossScalaVersions resolves crossScalaVersions for project using sbt precedence:
// subproject -> (root if Dir == ".", project == "", or sbt 2.x) -> ThisBuild -> Global.
// Append operators (+=/++=) preserve delegated values from broader scopes until a scope sets :=.
func (p *ProjectIndex) CrossScalaVersions(project string) []string {
	if p == nil {
		return nil
	}
	vs, _ := crossScalaVersionsFrom(p.scopeChain(project))

	return vs
}

func crossScalaVersionsFrom(chain []*versionScope) ([]string, ExprRef) {
	type layer struct {
		versions []string
		firstRef ExprRef
	}
	layers := make([]layer, 0, len(chain))
	for _, s := range chain {
		if s == nil || (!s.crossReplaced && !s.crossAppended) {
			continue
		}
		if s.crossUnresolved {
			return nil, ExprRef{}
		}
		layers = append(layers, layer{versions: s.crossVersions, firstRef: s.crossFirstRef})
		if s.crossReplaced {
			break
		}
	}
	if len(layers) == 0 {
		return nil, ExprRef{}
	}
	var out []string
	var firstRef ExprRef
	for i := len(layers) - 1; i >= 0; i-- {
		if len(out) == 0 && len(layers[i].versions) > 0 {
			firstRef = layers[i].firstRef
		}
		out = append(out, layers[i].versions...)
	}
	if len(out) == 0 {
		return nil, ExprRef{}
	}

	return out, firstRef
}

// ScalaVersion resolves scalaVersion for project using sbt precedence:
// subproject -> (root if Dir == ".", project == "", or sbt 2.x) -> ThisBuild -> Global,
// falling back to the first entry of CrossScalaVersions when scalaVersion is omitted.
func (p *ProjectIndex) ScalaVersion(project string) (string, bool) {
	v, _, ok := p.ScalaVersionWithRef(project)

	return v, ok
}

// ScalaVersionWithRef resolves scalaVersion for project along with the AST expression
// reference where the winning version was configured.
func (p *ProjectIndex) ScalaVersionWithRef(project string) (string, ExprRef, bool) {
	if p == nil {
		return "", ExprRef{}, false
	}

	return p.scalaVersionFromChain(p.scopeChain(project))
}

// ThisBuildScalaVersion resolves scalaVersion in ThisBuild scope (delegating to Global).
func (p *ProjectIndex) ThisBuildScalaVersion() (string, bool) {
	if p == nil {
		return "", false
	}
	v, _, ok := p.scalaVersionFromChain([]*versionScope{&p.thisBuild, &p.globalScope})

	return v, ok
}

// GlobalScalaVersion resolves scalaVersion in Global scope.
func (p *ProjectIndex) GlobalScalaVersion() (string, bool) {
	if p == nil {
		return "", false
	}
	v, _, ok := p.scalaVersionFromChain([]*versionScope{&p.globalScope})

	return v, ok
}

func (p *ProjectIndex) scalaVersionFromChain(chain []*versionScope) (string, ExprRef, bool) {
	for _, s := range chain {
		if s == nil || !s.hasScalaVersion {
			continue
		}
		if s.scalaVersionFromCross {
			var cross []string
			var firstRef ExprRef
			switch s.scalaVersionCrossScope {
			case "ThisBuild":
				cross, firstRef = crossScalaVersionsFrom([]*versionScope{&p.thisBuild, &p.globalScope})
			case "Global":
				cross, firstRef = crossScalaVersionsFrom([]*versionScope{&p.globalScope})
			default:
				cross, firstRef = crossScalaVersionsFrom(chain)
			}
			if len(cross) > 0 && cross[0] != "" {
				if s.scalaVersionRef.Node != nil {
					return cross[0], s.scalaVersionRef, true
				}

				return cross[0], firstRef, true
			}

			return "", ExprRef{}, false
		}
		if s.scalaVersion == "" {
			return "", ExprRef{}, false
		}

		return s.scalaVersion, s.scalaVersionRef, true
	}
	if cross, firstRef := crossScalaVersionsFrom(chain); len(cross) > 0 && cross[0] != "" {
		return cross[0], firstRef, true
	}

	return "", ExprRef{}, false
}

// AutoScalaLibrary reports whether sbt should automatically add scala-library / scala3-library_3
// for project, defaulting to true unless disabled via autoScalaLibrary := false.
func (p *ProjectIndex) AutoScalaLibrary(project string) bool {
	if p == nil {
		return true
	}

	return autoScalaLibraryFromChain(p.scopeChain(project))
}

func autoScalaLibraryFromChain(chain []*versionScope) bool {
	for _, s := range chain {
		if s != nil && s.hasAutoScalaLibrary {
			return s.autoScalaLibrary
		}
	}

	return true
}

// resolvePlatformTarget replays shared and platform-specific settings for sp in declaration order
// without mutating build-wide scopes.
func (p *ProjectIndex) resolvePlatformTarget(sp *Subproject, plat Platform) ([]ExprRef, string, ExprRef, bool, bool) {
	platScope := &versionScope{}
	var platBucket []ExprRef
	for _, entry := range sp.orderedSettings {
		if entry.platform != "" && entry.platform != plat {
			continue
		}
		p.applySettingWithState(entry.ref, sp.ID, platScope, &platBucket, false, 0, make(map[*Binding]bool), make(map[syntaxNodeKey]bool))
	}
	chain := []*versionScope{platScope}
	if sp.Dir == "." || p.isSbt2 {
		chain = append(chain, &p.rootScope)
	}
	chain = append(chain, &p.thisBuild, &p.globalScope)
	sv, svRef, hasSV := p.scalaVersionFromChain(chain)
	autoScala := autoScalaLibraryFromChain(chain)

	return platBucket, sv, svRef, hasSV, autoScala
}

// Platforms resolves the target platform(s) for project, defaulting to [PlatformJVM].
func (p *ProjectIndex) Platforms(project string) []Platform {
	if p == nil {
		return []Platform{PlatformJVM}
	}
	if sp, ok := p.Subproject(project); ok && len(sp.Platforms) > 0 {
		return append([]Platform(nil), sp.Platforms...)
	}
	for _, s := range p.scopeChain(project) {
		if s == nil {
			continue
		}
		if s.hasPlatform {
			return []Platform{s.platform}
		}
		if len(s.pluginPlatforms) > 0 {
			return append([]Platform(nil), s.pluginPlatforms...)
		}
	}

	return []Platform{PlatformJVM}
}

// ExpandSettings recursively expands Seq/List/Vector, Def.settings, ++/:+/+:/::, varargs,
// and symbol references (including zero-arg def calls) into individual setting expressions.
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
		if b, ok := p.eval.resolveZeroArgCall(expr.File, expr.Scope, node); ok {
			if visiting[b] {
				return nil
			}
			visiting[b] = true
			defer delete(visiting, b)

			return p.expandSettings(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, depth+1, visiting)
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
	if sp.Dir == "." || p.isSbt2 {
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
	id, dir, platforms, ok := p.parseProjectBase(pf, scope, valName, base)
	if !ok {
		return Subproject{}, false
	}

	var settings []ExprRef
	var platformSettings map[Platform][]ExprRef
	var ordered []orderedProjectSetting
	addPlatformSettings := func(pl Platform, args []*treesitter.Node) {
		if platformSettings == nil {
			platformSettings = make(map[Platform][]ExprRef)
		}
		for _, arg := range args {
			expanded := p.ExpandSettings(ExprRef{Node: arg, File: pf, Scope: scope})
			platformSettings[pl] = append(platformSettings[pl], expanded...)
			for _, s := range expanded {
				ordered = append(ordered, orderedProjectSetting{platform: pl, ref: s})
			}
		}
	}

	for i := len(steps) - 1; i >= 0; i-- {
		switch steps[i].method {
		case "settings":
			for _, arg := range steps[i].args {
				expanded := p.ExpandSettings(ExprRef{Node: arg, File: pf, Scope: scope})
				settings = append(settings, expanded...)
				for _, s := range expanded {
					ordered = append(ordered, orderedProjectSetting{platform: "", ref: s})
				}
			}
		case "jvmSettings":
			addPlatformSettings(PlatformJVM, steps[i].args)
		case "jsSettings":
			addPlatformSettings(PlatformJS, steps[i].args)
		case "nativeSettings":
			addPlatformSettings(PlatformNative, steps[i].args)
		case "enablePlugins":
			for _, pl := range extractPluginPlatforms(steps[i].args, pf.Source) {
				if !slices.Contains(platforms, pl) {
					platforms = append(platforms, pl)
				}
			}
		case "in":
			if len(steps[i].args) >= 1 {
				dir, _ = p.evalFileExpr(pf, scope, steps[i].args[0])
			}
		}
	}

	return Subproject{
		ID:               id,
		ValName:          valName,
		Dir:              dir,
		File:             pf,
		Settings:         settings,
		Platforms:        platforms,
		PlatformSettings: platformSettings,
		orderedSettings:  ordered,
	}, true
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
			case "in", "settings", "jvmSettings", "jsSettings", "nativeSettings", "crossType",
				"withoutSuffixFor", "enablePlugins", "disablePlugins", "dependsOn", "aggregate",
				"configure", "jvmConfigure", "jsConfigure", "nativeConfigure", "configs", "overrideConfigs":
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

func (p *ProjectIndex) parseProjectBase(pf *ParsedFile, scope string, valName string, base *treesitter.Node) (string, string, []Platform, bool) {
	if base == nil {
		return "", "", nil, false
	}
	switch base.Kind() {
	case "identifier":
		if isIdent(base, pf.Source, "project") {
			return valName, path.Clean(strings.ReplaceAll(valName, "\\", "/")), nil, true
		}
	case "infix_expression":
		if isIdent(base.ChildByFieldName("operator"), pf.Source, "in") && isIdent(unwrapExpr(base.ChildByFieldName("left")), pf.Source, "project") {
			dir, _ := p.evalFileExpr(pf, scope, base.ChildByFieldName("right"))

			return valName, dir, nil, true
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

			return valName, dir, nil, true
		}
		if hasPathSuffix(fn, pf.Source, "crossProject") || hasPathSuffix(fn, pf.Source, "crossProject", "apply") {
			platforms := extractCrossPlatforms(args, pf.Source)
			dir := path.Clean(strings.ReplaceAll(valName, "\\", "/"))

			return valName, dir, platforms, true
		}
		if fn != nil && fn.Kind() == "call_expression" &&
			(hasPathSuffix(fn.ChildByFieldName("function"), pf.Source, "CrossProject") ||
				hasPathSuffix(fn.ChildByFieldName("function"), pf.Source, "CrossProject", "apply")) {
			id, dir := p.parseProjectIDAndDir(pf, scope, valName, collectCallArgs(fn.ChildByFieldName("arguments")))
			platforms := extractCrossPlatforms(args, pf.Source)

			return id, dir, platforms, true
		}
		if hasPathSuffix(fn, pf.Source, "Project") || hasPathSuffix(fn, pf.Source, "Project", "apply") {
			id, dir := p.parseProjectIDAndDir(pf, scope, valName, args)

			return id, dir, nil, true
		}
	}

	return "", "", nil, false
}

func (p *ProjectIndex) parseProjectIDAndDir(pf *ParsedFile, scope string, valName string, args []*treesitter.Node) (string, string) {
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

	return id, dir
}

func extractCrossPlatforms(args []*treesitter.Node, src []byte) []Platform {
	var platforms []Platform
	for _, arg := range args {
		parts, ok := extractFieldPath(arg, src)
		if !ok || len(parts) == 0 {
			continue
		}
		var pl Platform
		switch parts[len(parts)-1] {
		case "JVMPlatform":
			pl = PlatformJVM
		case "JSPlatform":
			pl = PlatformJS
		case "NativePlatform":
			pl = PlatformNative
		}
		if pl != "" && !slices.Contains(platforms, pl) {
			platforms = append(platforms, pl)
		}
	}

	return platforms
}

func extractPluginPlatforms(args []*treesitter.Node, src []byte) []Platform {
	var platforms []Platform
	for _, arg := range args {
		parts, ok := extractFieldPath(arg, src)
		if !ok || len(parts) == 0 {
			continue
		}
		var pl Platform
		switch parts[len(parts)-1] {
		case "ScalaJSPlugin":
			pl = PlatformJS
		case "ScalaNativePlugin":
			pl = PlatformNative
		}
		if pl != "" && !slices.Contains(platforms, pl) {
			platforms = append(platforms, pl)
		}
	}

	return platforms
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

type syntaxNodeKey struct {
	file  *ParsedFile
	start uint
	end   uint
	kind  string
}

func makeSyntaxNodeKey(file *ParsedFile, node *treesitter.Node) syntaxNodeKey {
	return syntaxNodeKey{
		file:  file,
		start: node.StartByte(),
		end:   node.EndByte(),
		kind:  node.Kind(),
	}
}

func (p *ProjectIndex) applySetting(ref ExprRef, targetProjID string, defaultTarget *versionScope, defaultBucket *[]ExprRef) {
	p.applySettingWithState(ref, targetProjID, defaultTarget, defaultBucket, true, 0, make(map[*Binding]bool), make(map[syntaxNodeKey]bool))
}

func (p *ProjectIndex) applySettingWithState(
	ref ExprRef,
	targetProjID string,
	defaultTarget *versionScope,
	defaultBucket *[]ExprRef,
	allowBuildScopeWrite bool,
	depth int,
	visiting map[*Binding]bool,
	visitingNodes map[syntaxNodeKey]bool,
) {
	if ref.File == nil || ref.Node == nil || depth >= maxEvalDepth {
		return
	}
	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return
	}
	if node.Kind() == "call_expression" {
		fn := node.ChildByFieldName("function")
		if hasPathSuffix(fn, ref.File.Source, "inThisBuild") {
			nodeKey := makeSyntaxNodeKey(ref.File, node)
			if !allowBuildScopeWrite || visitingNodes[nodeKey] {
				return
			}
			visitingNodes[nodeKey] = true
			defer delete(visitingNodes, nodeKey)
			for _, arg := range collectCallArgs(node.ChildByFieldName("arguments")) {
				for _, item := range p.expandSettings(ExprRef{Node: arg, File: ref.File, Scope: ref.Scope}, depth+1, visiting) {
					p.applySettingWithState(item, "", &p.thisBuild, &p.thisBuildSettings, allowBuildScopeWrite, depth+1, visiting, visitingNodes)
				}
			}

			return
		}
		if hasPathSuffix(fn, ref.File.Source, "enablePlugins") && defaultTarget != nil {
			for _, pl := range extractPluginPlatforms(collectCallArgs(node.ChildByFieldName("arguments")), ref.File.Source) {
				if !slices.Contains(defaultTarget.pluginPlatforms, pl) {
					defaultTarget.pluginPlatforms = append(defaultTarget.pluginPlatforms, pl)
				}
			}

			return
		}
		if hasPathSuffix(fn, ref.File.Source, "addCompilerPlugin") {
			if defaultBucket != nil {
				*defaultBucket = append(*defaultBucket, ref)
			}

			return
		}
	}
	if node.Kind() != "infix_expression" {
		return
	}
	opNode := node.ChildByFieldName("operator")
	if opNode == nil {
		return
	}
	op := opNode.Utf8Text(ref.File.Source)
	if op != ":=" && op != "++=" && op != "+=" && op != "~=" {
		return
	}

	lhs := node.ChildByFieldName("left")
	info, ok := p.parseSettingKeyInfo(ref.File, ref.Scope, lhs)
	if !ok {
		if allowBuildScopeWrite && p.isDependencySinkLHS(ref.File, ref.Scope, lhs) {
			p.unresolvedSinkSettings = append(p.unresolvedSinkSettings, ref)
		}

		return
	}
	target, bucket := defaultTarget, defaultBucket
	switch {
	case info.buildScope == "ThisBuild":
		if !allowBuildScopeWrite {
			return
		}
		target, bucket = &p.thisBuild, &p.thisBuildSettings
	case info.buildScope == "Global":
		if !allowBuildScopeWrite {
			return
		}
		target, bucket = &p.globalScope, &p.globalSettings
	case info.projectScope != "":
		if info.projectScope != targetProjID {
			if allowBuildScopeWrite {
				p.deferredProjSettings[info.projectScope] = append(p.deferredProjSettings[info.projectScope], ref)
			}

			return
		}
	}
	if bucket != nil {
		*bucket = append(*bucket, ref)
	}
	if target == nil {
		return
	}

	rhs := node.ChildByFieldName("right")
	switch info.key {
	case "scalaVersion":
		if op == ":=" {
			target.hasScalaVersion = true
			target.scalaVersionFromCross = false
			target.scalaVersionCrossScope = ""
			target.scalaVersionRef = ExprRef{}
			if v, vf, vn, resolved := p.eval.EvalRefStringWithNode(ExprRef{Node: rhs, File: ref.File, Scope: ref.Scope}); resolved && v != "" {
				target.scalaVersion = v
				target.scalaVersionRef = ExprRef{Node: vn, File: vf, Scope: ref.Scope}
			} else if crossScope, ok := isCrossScalaVersionsHead(rhs, ref.File.Source); ok {
				if crossScope == "" {
					switch target {
					case &p.thisBuild:
						crossScope = "ThisBuild"
					case &p.globalScope:
						crossScope = "Global"
					}
				}
				target.scalaVersion = ""
				target.scalaVersionFromCross = true
				target.scalaVersionCrossScope = crossScope
				target.scalaVersionRef = ref
			} else {
				target.scalaVersion = ""
			}
		}
	case "crossScalaVersions":
		p.applyCrossScalaVersions(ref, op, rhs, target)
	case "autoScalaLibrary":
		if op == ":=" && info.configScope == "" && info.configRef.Node == nil {
			if val, resolved := p.evalBool(ref.File, ref.Scope, rhs, 0, make(map[*Binding]bool)); resolved {
				target.autoScalaLibrary = val
				target.hasAutoScalaLibrary = true
			}
		}
	case "platform":
		if op == ":=" {
			if pl, resolved := p.evalPlatform(ref.File, ref.Scope, rhs); resolved {
				target.platform = pl
				target.hasPlatform = true
			}
		}
	}
}

func (p *ProjectIndex) applyCrossScalaVersions(ref ExprRef, op string, rhs *treesitter.Node, target *versionScope) {
	switch op {
	case ":=":
		target.crossReplaced = true
		target.crossAppended = false
		target.crossFirstRef = ExprRef{}
		if refs, ok := p.eval.EvalExprSeq(ref.File, ref.Scope, rhs); ok {
			vs := make([]string, 0, len(refs))
			allOK := true
			for i, r := range refs {
				s, vf, vn, resolved := p.eval.EvalRefStringWithNode(r)
				if !resolved {
					allOK = false

					break
				}
				if i == 0 {
					target.crossFirstRef = ExprRef{Node: vn, File: vf, Scope: r.Scope}
				}
				vs = append(vs, s)
			}
			if allOK {
				target.crossVersions = vs
				target.crossUnresolved = false
			} else {
				target.crossVersions = nil
				target.crossUnresolved = true
			}
		} else {
			target.crossVersions = nil
			target.crossUnresolved = true
		}
	case "++=":
		target.crossAppended = true
		if refs, ok := p.eval.EvalExprSeq(ref.File, ref.Scope, rhs); ok {
			vs := make([]string, 0, len(refs))
			var firstRef ExprRef
			allOK := true
			for i, r := range refs {
				s, vf, vn, resolved := p.eval.EvalRefStringWithNode(r)
				if !resolved {
					allOK = false

					break
				}
				if i == 0 {
					firstRef = ExprRef{Node: vn, File: vf, Scope: r.Scope}
				}
				vs = append(vs, s)
			}
			if allOK {
				if !target.crossUnresolved {
					if len(target.crossVersions) == 0 && len(vs) > 0 {
						target.crossFirstRef = firstRef
					}
					target.crossVersions = append(target.crossVersions, vs...)
				}
			} else {
				target.crossVersions = nil
				target.crossUnresolved = true
			}
		} else {
			target.crossVersions = nil
			target.crossUnresolved = true
		}
	case "+=":
		target.crossAppended = true
		if v, vf, vn, resolved := p.eval.EvalRefStringWithNode(ExprRef{Node: rhs, File: ref.File, Scope: ref.Scope}); resolved && v != "" {
			if !target.crossUnresolved {
				if len(target.crossVersions) == 0 {
					target.crossFirstRef = ExprRef{Node: vn, File: vf, Scope: ref.Scope}
				}
				target.crossVersions = append(target.crossVersions, v)
			}
		} else {
			target.crossVersions = nil
			target.crossUnresolved = true
		}
	}
}

func (p *ProjectIndex) evalBool(pf *ParsedFile, scope string, node *treesitter.Node, depth int, visiting map[*Binding]bool) (bool, bool) {
	if pf == nil || node == nil || depth >= maxEvalDepth {
		return false, false
	}
	node = unwrapExpr(node)
	if node == nil || node.HasError() {
		return false, false
	}
	switch node.Kind() {
	case "boolean_literal":
		switch node.Utf8Text(pf.Source) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	case "call_expression":
		if inner, ok := unwrapDefSetting(node, pf.Source); ok {
			return p.evalBool(pf, scope, inner, depth+1, visiting)
		}
		if b, ok := p.eval.resolveZeroArgCall(pf, scope, node); ok && !visiting[b] {
			visiting[b] = true
			defer delete(visiting, b)

			return p.evalBool(b.File, b.Scope, b.ValueNode, depth+1, visiting)
		}
	case "identifier", "field_expression":
		if b, ok := p.eval.resolveRef(pf, scope, node); ok && !visiting[b] {
			visiting[b] = true
			defer delete(visiting, b)

			return p.evalBool(b.File, b.Scope, b.ValueNode, depth+1, visiting)
		}
	}

	return false, false
}

func (p *ProjectIndex) evalPlatform(pf *ParsedFile, scope string, node *treesitter.Node) (Platform, bool) {
	node = unwrapExpr(node)
	if node == nil || node.HasError() {
		return "", false
	}
	if s, ok := p.eval.EvalString(pf, scope, node); ok {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "jvm":
			return PlatformJVM, true
		case "js":
			return PlatformJS, true
		case "native":
			return PlatformNative, true
		}
	}
	if parts, ok := extractFieldPath(node, pf.Source); ok && len(parts) >= 1 {
		switch strings.ToLower(parts[len(parts)-1]) {
		case "jvm", "jvmplatform":
			return PlatformJVM, true
		case "js", "jsplatform":
			return PlatformJS, true
		case "native", "nativeplatform":
			return PlatformNative, true
		}
	}

	return "", false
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

func (p *ProjectIndex) parseSettingKeyInfo(pf *ParsedFile, scope string, node *treesitter.Node) (settingKeyInfo, bool) {
	return p.parseSettingKeyInfoRec(pf, scope, node, 0, make(map[*Binding]bool))
}

func (p *ProjectIndex) parseSettingKeyInfoRec(pf *ParsedFile, scope string, node *treesitter.Node, depth int, visiting map[*Binding]bool) (settingKeyInfo, bool) {
	if pf == nil || node == nil || depth >= maxEvalDepth {
		return settingKeyInfo{}, false
	}
	node = unwrapExpr(node)
	if node == nil {
		return settingKeyInfo{}, false
	}
	src := pf.Source
	switch node.Kind() {
	case "identifier":
		name := stripBackticks(node.Utf8Text(src))
		if name == "" {
			return settingKeyInfo{}, false
		}
		if p != nil && p.eval != nil {
			if b, ok := p.eval.resolveRef(pf, scope, node); ok && !visiting[b] {
				visiting[b] = true
				resolved, ok := p.parseSettingKeyInfoRec(b.File, b.Scope, b.ValueNode, depth+1, visiting)
				delete(visiting, b)
				if ok {
					return resolved, true
				}
			}
		}

		return settingKeyInfo{key: name}, true
	case "field_expression":
		if parts, ok := extractFieldPath(node, src); ok && len(parts) >= 2 && (parts[len(parts)-2] == "Keys" || parts[len(parts)-2] == "sbt") {
			return settingKeyInfo{key: parts[len(parts)-1]}, true
		}
		if p != nil && p.eval != nil {
			if b, ok := p.eval.resolveRef(pf, scope, node); ok && !visiting[b] {
				visiting[b] = true
				resolved, ok := p.parseSettingKeyInfoRec(b.File, b.Scope, b.ValueNode, depth+1, visiting)
				delete(visiting, b)
				if ok {
					return resolved, true
				}
			}
		}
	case "infix_expression":
		op := node.ChildByFieldName("operator")
		if op == nil {
			return settingKeyInfo{}, false
		}
		left, right := unwrapExpr(node.ChildByFieldName("left")), unwrapExpr(node.ChildByFieldName("right"))
		switch op.Utf8Text(src) {
		case "/":
			inner, ok := p.parseSettingKeyInfoRec(pf, scope, right, depth+1, visiting)
			if !ok {
				return settingKeyInfo{}, false
			}
			axes, ok := p.parseScopeChain(pf, scope, left)
			if !ok {
				return settingKeyInfo{}, false
			}

			return mergeKeyScope(inner, axes), true
		case "in":
			inner, ok := p.parseSettingKeyInfoRec(pf, scope, left, depth+1, visiting)
			if !ok {
				return settingKeyInfo{}, false
			}
			axes, ok := p.parseScopeChain(pf, scope, right)
			if !ok {
				return settingKeyInfo{}, false
			}

			return mergeKeyScope(inner, axes), true
		}
	case "call_expression":
		if p != nil && p.eval != nil {
			if b, ok := p.eval.resolveZeroArgCall(pf, scope, node); ok && !visiting[b] {
				visiting[b] = true
				resolved, ok := p.parseSettingKeyInfoRec(b.File, b.Scope, b.ValueNode, depth+1, visiting)
				delete(visiting, b)
				if ok {
					return resolved, true
				}
			}
		}
		fn := node.ChildByFieldName("function")
		args := collectCallArgs(node.ChildByFieldName("arguments"))
		if fn != nil && fn.Kind() == "field_expression" && isIdent(fn.ChildByFieldName("field"), src, "in") && len(args) >= 1 {
			inner, ok := p.parseSettingKeyInfoRec(pf, scope, fn.ChildByFieldName("value"), depth+1, visiting)
			if !ok {
				return settingKeyInfo{}, false
			}
			for _, arg := range args {
				axes, ok := p.parseScopeChain(pf, scope, arg)
				if !ok {
					return settingKeyInfo{}, false
				}
				inner = mergeKeyScope(inner, axes)
			}

			return inner, true
		}
	}

	return settingKeyInfo{}, false
}

func mergeKeyScope(info settingKeyInfo, axes scopeAxes) settingKeyInfo {
	if info.buildScope == "" && axes.buildScope != "" {
		info.buildScope = axes.buildScope
	}
	if info.projectScope == "" && axes.projectScope != "" {
		info.projectScope = axes.projectScope
	}
	if info.configScope == "" && axes.configScope != "" {
		info.configScope = axes.configScope
		info.configRef = axes.configRef
	}

	return info
}

func combineScopeAxes(left scopeAxes, right scopeAxes) scopeAxes {
	out := left
	if right.buildScope != "" {
		out.buildScope = right.buildScope
	}
	if right.projectScope != "" {
		out.projectScope = right.projectScope
	}
	if right.configScope != "" {
		out.configScope = right.configScope
		out.configRef = right.configRef
	}

	return out
}

// parseScopeChain parses a scope axis expression like ThisBuild, Test, core / Test,
// LocalProject("core") / Test, or (core, Test).
func (p *ProjectIndex) parseScopeChain(pf *ParsedFile, scope string, node *treesitter.Node) (scopeAxes, bool) {
	node = unwrapExpr(node)
	if node == nil {
		return scopeAxes{}, false
	}
	if node.Kind() == "tuple_expression" {
		var combined scopeAxes
		args := collectCallArgs(node)
		if len(args) == 0 {
			return scopeAxes{}, false
		}
		for _, arg := range args {
			a, ok := p.parseScopeChain(pf, scope, arg)
			if !ok {
				return scopeAxes{}, false
			}
			combined = combineScopeAxes(combined, a)
		}

		return combined, true
	}
	if node.Kind() == "infix_expression" {
		if op := node.ChildByFieldName("operator"); op != nil && op.Utf8Text(pf.Source) == "/" {
			a1, ok1 := p.parseScopeChain(pf, scope, node.ChildByFieldName("left"))
			a2, ok2 := p.parseScopeChain(pf, scope, node.ChildByFieldName("right"))
			if !ok1 || !ok2 {
				return scopeAxes{}, false
			}

			return combineScopeAxes(a1, a2), true
		}
	}
	if node.Kind() == "call_expression" {
		fn := node.ChildByFieldName("function")
		if hasPathSuffix(fn, pf.Source, "LocalProject") {
			args := collectCallArgs(node.ChildByFieldName("arguments"))
			if len(args) == 1 && p != nil && p.eval != nil {
				if id, ok := p.eval.EvalString(pf, scope, args[0]); ok && id != "" {
					if sp, found := p.Subproject(id); found {
						return scopeAxes{projectScope: sp.ID}, true
					}
				}
			}

			return scopeAxes{}, false
		}
	}
	if sc, ok := parseScopeName(node, pf.Source); ok {
		return scopeAxes{buildScope: sc}, true
	}
	if parts, ok := extractFieldPath(node, pf.Source); ok && len(parts) > 0 {
		last := parts[len(parts)-1]
		switch last {
		case "ThisProject", "Zero":
			return scopeAxes{}, true
		case "Compile", "Test", "Runtime", "Provided", "Optional", "IntegrationTest":
			return scopeAxes{configScope: last, configRef: ExprRef{Node: node, File: pf, Scope: scope}}, true
		}
		if p != nil && p.eval != nil {
			if b, ok := p.eval.resolveRef(pf, scope, node); ok && isCustomConfigExpr(b.ValueNode, b.File.Source) {
				return scopeAxes{configScope: last, configRef: ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}}, true
			}
		}
		if p != nil {
			if sp, found := p.Subproject(last); found {
				return scopeAxes{projectScope: sp.ID}, true
			}
		}
	}

	return scopeAxes{}, false
}

func (p *ProjectIndex) isDependencySinkLHS(pf *ParsedFile, scope string, node *treesitter.Node) bool {
	return p.isDependencySinkLHSRec(pf, scope, node, 0)
}

func (p *ProjectIndex) isDependencySinkLHSRec(pf *ParsedFile, scope string, node *treesitter.Node, depth int) bool {
	if node == nil || depth >= maxEvalDepth {
		return false
	}
	node = unwrapExpr(node)
	if node == nil {
		return false
	}
	src := pf.Source
	switch node.Kind() {
	case "infix_expression":
		if op := node.ChildByFieldName("operator"); op != nil {
			switch op.Utf8Text(src) {
			case "/":
				return p.isDependencySinkLHSRec(pf, scope, node.ChildByFieldName("right"), depth+1)
			case "in":
				return p.isDependencySinkLHSRec(pf, scope, node.ChildByFieldName("left"), depth+1)
			}
		}
	case "call_expression":
		fn := node.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "field_expression" && isIdent(fn.ChildByFieldName("field"), src, "in") {
			return p.isDependencySinkLHSRec(pf, scope, fn.ChildByFieldName("value"), depth+1)
		}
	}
	info, ok := p.parseSettingKeyInfo(pf, scope, node)

	return ok && (info.key == "libraryDependencies" || info.key == "dependencyOverrides")
}

func isCustomConfigExpr(node *treesitter.Node, src []byte) bool {
	node = unwrapExpr(node)
	if node == nil {
		return false
	}
	switch node.Kind() {
	case "field_expression":
		if isIdent(node.ChildByFieldName("field"), src, "hide") {
			return isCustomConfigExpr(node.ChildByFieldName("value"), src)
		}
	case "postfix_expression":
		if operand, op := splitPostfixExpr(node); operand != nil && isIdent(op, src, "hide") {
			return isCustomConfigExpr(operand, src)
		}
	case "call_expression":
		fn := node.ChildByFieldName("function")
		if hasPathSuffix(fn, src, "config") || hasPathSuffix(fn, src, "Configuration", "of") {
			return true
		}
		if fn != nil && fn.Kind() == "field_expression" && isIdent(fn.ChildByFieldName("field"), src, "extend") {
			return isCustomConfigExpr(fn.ChildByFieldName("value"), src)
		}
	case "infix_expression":
		if isIdent(node.ChildByFieldName("operator"), src, "extend") {
			return isCustomConfigExpr(node.ChildByFieldName("left"), src)
		}
	}

	return false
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
