package scala

import (
	"cmp"
	"slices"
	"strings"
	"unicode"

	"github.com/DataDog/datadog-sbom-generator/internal/utility/converter"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
	"github.com/DataDog/datadog-sbom-generator/pkg/reporter"
	treesitter "github.com/tree-sitter/go-tree-sitter"
)

type extractedDep struct {
	org              string
	rawArtifact      string
	operator         string
	crossVersion     crossVersionKind
	name             string
	version          string
	versionRange     string
	depGroups        []string
	exclusions       []string
	blockLoc         models.FilePosition
	namespaceLoc     *models.FilePosition
	nameLoc          *models.FilePosition
	versionLoc       *models.FilePosition
	isConstraint     bool
	intransitive     bool
	isCompilerPlugin bool
	seq              int
}

type parsedModule struct {
	org              string
	orgFile          *ParsedFile
	orgNode          *treesitter.Node
	artifact         string
	artifactFile     *ParsedFile
	artifactNode     *treesitter.Node
	operator         string
	version          string
	versionFile      *ParsedFile
	versionNode      *treesitter.Node
	hasVersion       bool
	crossVersion     crossVersionKind
	hasScope         bool
	depGroups        []string
	exclusions       []string
	intransitive     bool
	isCompilerPlugin bool
}

type peeledModifier struct {
	exclusions   []string
	hasScope     bool
	depGroups    []string
	crossVersion crossVersionKind
	intransitive bool
}

type depExtractor struct {
	build  *ParsedBuild
	eval   *Evaluator
	idx    *ProjectIndex
	rep    reporter.Reporter
	isSbt2 bool
}

type targetEvalCtx struct {
	eval               *Evaluator
	scalaVersion       string
	scalaBinaryVersion string
	platform           Platform
	isSbt2             bool
}

func (c targetEvalCtx) resolveArtifactName(artifact, operator string, cv crossVersionKind, platform Platform) (string, bool) {
	if c.scalaVersion == "" && (cv == crossVersionFull || cv == crossVersionPatch) {
		return "", false
	}
	sv := c.scalaVersion
	if sv == "" {
		sv = c.scalaBinaryVersion
	}

	return resolveArtifactName(artifact, operator, cv, sv, platform, c.isSbt2)
}

var harmlessModuleModifiers = map[string]bool{
	"withSources": true,
	"withJavadoc": true,
	"force":       true,
	"changing":    true,
	"classifier":  true,
	"from":        true,
	"artifacts":   true,
	"extra":       true,
	"inhibitIvy":  true,
	"sources":     true,
	"javadoc":     true,
	"pomOnly":     true,
	"jar":         true,
	"branch":      true,
}

// ExtractDependencies statically extracts direct Maven-ecosystem dependencies,
// version overrides, and implicit Scala runtime libraries from an sbt build.
func ExtractDependencies(build *ParsedBuild, r reporter.Reporter) []extractor.PackageDetails {
	if build == nil {
		return nil
	}
	st := NewSymbolTable(build)
	eval := NewEvaluator(st)
	idx := NewProjectIndex(build, eval)
	de := &depExtractor{
		build:  build,
		eval:   eval,
		idx:    idx,
		rep:    r,
		isSbt2: build.Root.BuildProperties.IsSbt2(),
	}

	return de.extractAll()
}

func (d *depExtractor) warnAt(pf *ParsedFile, node *treesitter.Node, format string, args ...any) {
	if d.rep == nil {
		return
	}
	path := "<unknown>"
	line := 1
	if pf != nil && pf.Path != "" {
		path = pf.Path
	}
	if node != nil {
		if l, err := converter.SafeUIntToInt(node.StartPosition().Row + 1); err == nil {
			line = l
		}
	}
	prefixArgs := append([]any{path, line}, args...)
	d.rep.Warnf("sbt: %s:%d: "+format+"\n", prefixArgs...)
}

func (d *depExtractor) extractAll() []extractor.PackageDetails {
	var all []extractedDep

	subs := d.idx.Subprojects()
	if len(subs) == 0 {
		all = append(all, d.extractForProject("", false, nil)...)
	} else {
		hasRootSubproject := false
		for i := range subs {
			sp := &subs[i]
			if sp.Dir == "." {
				hasRootSubproject = true
			}
			all = append(all, d.extractForProject(sp.ID, sp.Dir == "." || d.isSbt2, sp)...)
		}
		if !hasRootSubproject && len(d.idx.RootSettings()) > 0 {
			all = append(all, d.extractForProject("", false, nil)...)
		}
	}

	for _, ref := range d.idx.UnresolvedSinkSettings() {
		d.warnAt(ref.File, ref.Node, "skipping dependency setting with unresolvable scope")
	}

	all = append(all, d.extractProjectSbtDeps()...)

	return deduplicateAndBuildPackages(all)
}

func (d *depExtractor) extractProjectSbtDeps() []extractedDep {
	if len(d.build.ProjectSbtFiles) == 0 {
		return nil
	}

	pluginSuffix, metaScalaVersion, knownSbtVersion := d.build.Root.BuildProperties.PluginCrossSuffix()
	warnedUnknownSbt := false
	warnUnknownSbt := func(pf *ParsedFile, node *treesitter.Node) {
		if knownSbtVersion || warnedUnknownSbt {
			return
		}
		warnedUnknownSbt = true
		if d.build.Root.BuildProperties.HasSbtVersion() {
			d.warnAt(pf, node, "unrecognized sbt.version %q in project/build.properties; defaulting sbt plugin cross-version suffix to %s", d.build.Root.BuildProperties.SbtVersion, pluginSuffix)
		} else {
			d.warnAt(pf, node, "missing project/build.properties; defaulting sbt plugin cross-version suffix to %s", pluginSuffix)
		}
	}

	metaEval := NewEvaluator(newProjectSbtSymbolTable(d.build)).WithScalaBinaryVersion(metaScalaVersion)
	meta := &depExtractor{
		build:  d.build,
		eval:   metaEval,
		idx:    &ProjectIndex{eval: metaEval},
		rep:    d.rep,
		isSbt2: d.isSbt2,
	}
	ctx := targetEvalCtx{
		eval:               metaEval,
		scalaBinaryVersion: metaScalaVersion,
		platform:           PlatformJVM,
		isSbt2:             d.isSbt2,
	}

	var depsBuckets configBuckets
	var ignoredOverrides configBuckets

	for _, pf := range d.build.ProjectSbtFiles {
		root := pf.RootNode()
		if root == nil {
			continue
		}
		for i := range root.NamedChildCount() {
			settings := meta.expandProjectSbtSettings(ExprRef{Node: root.NamedChild(i), File: pf, Scope: ""}, 0, make(map[syntaxNodeKey]bool))
			for _, ref := range settings {
				node := unwrapExpr(ref.Node)
				if node == nil || node.HasError() {
					continue
				}
				switch node.Kind() {
				case "call_expression":
					fn := node.ChildByFieldName("function")
					switch {
					case hasPathSuffix(fn, ref.File.Source, "addSbtPlugin"):
						if dep, ok := meta.parseAddSbtPlugin(ref, node, ctx, pluginSuffix, warnUnknownSbt); ok {
							depsBuckets.stamp(&dep)
							dst := depsBuckets.bucket("")
							*dst = append(*dst, dep)
						}
					case hasPathSuffix(fn, ref.File.Source, "addCompilerPlugin"):
						prevSeq := depsBuckets.nextSeq
						meta.processAddCompilerPlugin(ref, node, ctx, &depsBuckets)
						if !knownSbtVersion && !warnedUnknownSbt && hasNewCrossVersionDep(&depsBuckets, prevSeq) {
							warnUnknownSbt(ref.File, node)
						}
					}
				case "infix_expression":
					info, ok := meta.idx.parseSettingKeyInfo(ref.File, ref.Scope, node.ChildByFieldName("left"))
					if !ok || info.key != "libraryDependencies" {
						continue
					}
					prevSeq := depsBuckets.nextSeq
					meta.processSetting(ref, ctx, &depsBuckets, &ignoredOverrides)
					if !knownSbtVersion && !warnedUnknownSbt && hasNewCrossVersionDep(&depsBuckets, prevSeq) {
						warnUnknownSbt(ref.File, node)
					}
				}
			}
		}
	}

	deps := depsBuckets.flatten()
	for i := range deps {
		if !knownSbtVersion && !warnedUnknownSbt && depUsesCrossVersion(deps[i]) {
			warnUnknownSbt(d.build.ProjectSbtFiles[0], nil)
		}
		deps[i].depGroups = []string{string(models.DepGroupBuild)}
	}

	return deps
}

func (d *depExtractor) expandProjectSbtSettings(expr ExprRef, depth int, visitingNodes map[syntaxNodeKey]bool) []ExprRef {
	if depth >= maxEvalDepth {
		return nil
	}
	expanded := d.idx.ExpandSettings(expr)
	out := make([]ExprRef, 0, len(expanded))
	for _, item := range expanded {
		node := unwrapExpr(item.Node)
		if node == nil || node.HasError() {
			continue
		}
		if node.Kind() == "call_expression" && hasPathSuffix(node.ChildByFieldName("function"), item.File.Source, "inThisBuild") {
			nodeKey := makeSyntaxNodeKey(item.File, node)
			if visitingNodes[nodeKey] {
				continue
			}
			visitingNodes[nodeKey] = true
			for _, arg := range collectCallArgs(node.ChildByFieldName("arguments")) {
				out = append(out, d.expandProjectSbtSettings(ExprRef{Node: arg, File: item.File, Scope: item.Scope}, depth+1, visitingNodes)...)
			}
			delete(visitingNodes, nodeKey)

			continue
		}
		out = append(out, item)
	}

	return out
}

func (d *depExtractor) parseAddSbtPlugin(
	ref ExprRef,
	node *treesitter.Node,
	ctx targetEvalCtx,
	pluginSuffix string,
	warnUnknownSbt func(*ParsedFile, *treesitter.Node),
) (extractedDep, bool) {
	args := collectCallArgs(node.ChildByFieldName("arguments"))
	if len(args) < 1 || len(args) > 3 {
		d.warnAt(ref.File, node, "skipping unresolvable addSbtPlugin expression")
		return extractedDep{}, false
	}
	pm, ok := d.parseModuleExpr(ref.withNode(args[0]), ctx, 0, make(map[*Binding]bool))
	if !ok || !pm.hasVersion || pm.org == "" || pm.artifact == "" || pm.version == "" {
		d.warnAt(ref.File, node, "skipping unresolvable addSbtPlugin expression")
		return extractedDep{}, false
	}

	resolvedSuffix := pluginSuffix
	if len(args) == 1 {
		warnUnknownSbt(ref.File, node)
	} else {
		explicitSbtVersion, sbtOK := d.eval.EvalString(ref.File, ref.Scope, args[1])
		if !sbtOK {
			d.warnAt(ref.File, node, "skipping unresolvable addSbtPlugin expression")
			return extractedDep{}, false
		}

		explicitScalaVersion := ""
		if len(args) == 3 {
			var scalaOK bool
			explicitScalaVersion, scalaOK = d.eval.EvalString(ref.File, ref.Scope, args[2])
			if !scalaOK || strings.TrimSpace(explicitScalaVersion) == "" {
				d.warnAt(ref.File, node, "skipping unresolvable addSbtPlugin expression")
				return extractedDep{}, false
			}
		}

		var usesRunningScala, known bool
		resolvedSuffix, usesRunningScala, known = pluginCrossSuffixForExplicitArgs(explicitSbtVersion, ctx.scalaBinaryVersion, explicitScalaVersion)
		if !known {
			d.warnAt(ref.File, node, "skipping unresolvable addSbtPlugin expression")
			return extractedDep{}, false
		}
		if usesRunningScala {
			warnUnknownSbt(ref.File, node)
		}
	}

	version, versionRange := pm.version, ""
	if isIvyDynamicVersion(pm.version) {
		version, versionRange = "", pm.version
	}
	resolvedArtifact := pm.artifact + resolvedSuffix

	return extractedDep{
		org:          pm.org,
		rawArtifact:  resolvedArtifact,
		operator:     "%",
		name:         pm.org + ":" + resolvedArtifact,
		version:      version,
		versionRange: versionRange,
		depGroups:    []string{string(models.DepGroupBuild)},
		exclusions:   pm.exclusions,
		blockLoc:     nodeFilePosition(ref.File, node),
		namespaceLoc: nodeFilePositionPtr(pm.orgFile, pm.orgNode),
		nameLoc:      nodeFilePositionPtr(pm.artifactFile, pm.artifactNode),
		versionLoc:   nodeFilePositionPtr(pm.versionFile, pm.versionNode),
		intransitive: pm.intransitive,
	}, true
}

func depUsesCrossVersion(dep extractedDep) bool {
	if dep.crossVersion == crossVersionDisabled {
		return false
	}

	return dep.operator == "%%" || dep.operator == "%%%" || dep.crossVersion != crossVersionDefault
}

func hasNewCrossVersionDep(buckets *configBuckets, prevSeq int) bool {
	for _, key := range buckets.order {
		for _, dep := range *buckets.entries[key] {
			if dep.seq > prevSeq && depUsesCrossVersion(dep) {
				return true
			}
		}
	}

	return false
}

type configBuckets struct {
	order   []string
	entries map[string]*[]extractedDep
	nextSeq int
}

func (b *configBuckets) bucket(key string) *[]extractedDep {
	if b.entries == nil {
		b.entries = make(map[string]*[]extractedDep)
	}
	if ptr, exists := b.entries[key]; exists {
		return ptr
	}
	var s []extractedDep
	b.order = append(b.order, key)
	b.entries[key] = &s

	return &s
}

func (b *configBuckets) stamp(dep *extractedDep) {
	b.nextSeq++
	dep.seq = b.nextSeq
}

func (b *configBuckets) stampAll(items []extractedDep) []extractedDep {
	for i := range items {
		b.nextSeq++
		items[i].seq = b.nextSeq
	}

	return items
}

func (b *configBuckets) flatten() []extractedDep {
	var out []extractedDep
	for _, key := range b.order {
		out = append(out, *b.entries[key]...)
	}
	slices.SortFunc(out, func(a, b extractedDep) int {
		return cmp.Compare(a.seq, b.seq)
	})

	return out
}

func normalizeConfigBucketKey(scope string) string {
	s := strings.ToLower(strings.TrimSpace(scope))
	if s == "it" {
		return "integrationtest"
	}

	return s
}

func (d *depExtractor) extractForProject(projectID string, includeRoot bool, sp *Subproject) []extractedDep {
	thisBuildSV, _ := d.idx.ThisBuildScalaVersion()
	globalSV, _ := d.idx.GlobalScalaVersion()
	baseSV, baseSVRef, hasBaseSV := d.idx.ScalaVersionWithRef(projectID)
	baseAutoScala := d.idx.AutoScalaLibrary(projectID)
	platforms := d.idx.Platforms(projectID)
	if len(platforms) == 0 {
		platforms = []Platform{PlatformJVM}
	}

	var sharedPrefix []ExprRef
	sharedPrefix = append(sharedPrefix, d.idx.GlobalSettings()...)
	sharedPrefix = append(sharedPrefix, d.idx.ThisBuildSettings()...)
	if projectID == "" || includeRoot || d.isSbt2 {
		sharedPrefix = append(sharedPrefix, d.idx.RootSettings()...)
	}

	var out []extractedDep
	for _, plat := range platforms {
		sv, svRef, hasSV := baseSV, baseSVRef, hasBaseSV
		autoScala := baseAutoScala
		settings := append([]ExprRef(nil), sharedPrefix...)
		if sp != nil && len(sp.PlatformSettings) > 0 {
			var projSettings []ExprRef
			projSettings, sv, svRef, hasSV, autoScala = d.idx.resolvePlatformTarget(sp, plat)
			settings = append(settings, projSettings...)
		} else if projectID != "" {
			settings = append(settings, d.idx.ProjectSettings(projectID)...)
		}

		ctx := targetEvalCtx{
			eval:         d.eval.WithScopedScalaVersions(sv, thisBuildSV, globalSV),
			scalaVersion: sv,
			platform:     plat,
			isSbt2:       d.isSbt2,
		}

		var depsBuckets configBuckets
		var overrideBuckets configBuckets
		for _, setting := range settings {
			d.processSetting(setting, ctx, &depsBuckets, &overrideBuckets)
		}

		deps := depsBuckets.flatten()
		if autoScala && hasSV && sv != "" {
			if implicitDep, ok := buildImplicitScalaDep(sv, svRef, deps); ok {
				deps = append(deps, implicitDep)
			}
		}

		out = append(out, deps...)
		out = append(out, overrideBuckets.flatten()...)
	}

	return out
}

func buildImplicitScalaDep(scalaVersion string, svRef ExprRef, explicitDeps []extractedDep) (extractedDep, bool) {
	artifact := "scala-library"
	if isScala3Version(scalaVersion) {
		artifact = "scala3-library_" + scalaBinaryVersion(scalaVersion)
	}
	fullName := "org.scala-lang:" + artifact
	for _, dep := range explicitDeps {
		if dep.name == fullName && dep.version == scalaVersion && dep.versionRange == "" && len(dep.depGroups) == 0 {
			return extractedDep{}, false
		}
	}
	blockLoc := nodeFilePosition(svRef.File, svRef.Node)
	var versionLoc *models.FilePosition
	if blockLoc.IsStartSet() {
		vl := blockLoc
		versionLoc = &vl
	}

	return extractedDep{
		org:         "org.scala-lang",
		rawArtifact: artifact,
		operator:    "%",
		name:        fullName,
		version:     scalaVersion,
		blockLoc:    blockLoc,
		versionLoc:  versionLoc,
	}, true
}

func (d *depExtractor) processSetting(ref ExprRef, ctx targetEvalCtx, deps *configBuckets, overrides *configBuckets) {
	if ref.File == nil || ref.Node == nil {
		return
	}
	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return
	}
	if node.Kind() == "call_expression" {
		if hasPathSuffix(node.ChildByFieldName("function"), ref.File.Source, "addCompilerPlugin") {
			d.processAddCompilerPlugin(ref, node, ctx, deps)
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
	if op != "+=" && op != "++=" && op != ":=" && op != "~=" {
		return
	}

	lhs := node.ChildByFieldName("left")
	info, ok := d.idx.parseSettingKeyInfo(ref.File, ref.Scope, lhs)
	if !ok {
		if d.idx.isDependencySinkLHS(ref.File, ref.Scope, lhs) {
			d.warnAt(ref.File, ref.Node, "skipping dependency setting with unresolvable scope")
		}

		return
	}

	var buckets *configBuckets
	var isConstraint bool
	switch info.key {
	case "libraryDependencies":
		buckets = deps
	case "dependencyOverrides":
		buckets = overrides
		isConstraint = true
	default:
		// Explicitly ignore mimaPreviousArtifacts and all non-dependency keys.
		return
	}

	var defaultGroups []string
	if info.configScope != "" {
		if groups, ok := d.resolveConfigScope(info.configRef, ctx); ok {
			defaultGroups = groups
		} else {
			defaultGroups = mapScopeToDepGroups(info.configScope)
		}
	}
	dst := buckets.bucket(normalizeConfigBucketKey(info.configScope))
	rhsRef := ExprRef{Node: node.ChildByFieldName("right"), File: ref.File, Scope: ref.Scope, Env: ref.Env}

	switch op {
	case "+=":
		if dep, ok := d.parseAndResolveDep(rhsRef, ctx, defaultGroups, isConstraint); ok {
			buckets.stamp(&dep)
			*dst = append(*dst, dep)
		}
	case "++=":
		if items, ok := d.evalDepSeq(rhsRef, ctx, defaultGroups, isConstraint); ok {
			*dst = append(*dst, buckets.stampAll(items)...)
		}
	case ":=":
		if items, ok := d.evalDepSeq(rhsRef, ctx, defaultGroups, isConstraint); ok {
			*dst = buckets.stampAll(items)
		}
	case "~=":
		d.applyTransform(rhsRef, ctx, defaultGroups, isConstraint, buckets, dst)
	}
}

func (d *depExtractor) evalDepSeq(seqRef ExprRef, ctx targetEvalCtx, defaultGroups []string, isConstraint bool) ([]extractedDep, bool) {
	refs, ok := ctx.eval.EvalRefExprSeq(seqRef)
	if !ok {
		d.warnAt(seqRef.File, seqRef.Node, "skipping unresolvable dependency sequence expression")
		return nil, false
	}
	out := make([]extractedDep, 0, len(refs))
	for _, item := range refs {
		if dep, ok := d.parseAndResolveDep(item, ctx, defaultGroups, isConstraint); ok {
			out = append(out, dep)
		}
	}

	return out, true
}

func (d *depExtractor) applyTransform(rhsRef ExprRef, ctx targetEvalCtx, defaultGroups []string, isConstraint bool, buckets *configBuckets, dst *[]extractedDep) {
	param, body, ok := parseUnaryMapper(rhsRef.Node, rhsRef.File.Source)
	if !ok {
		d.warnAt(rhsRef.File, rhsRef.Node, "skipping unrecognized ~= dependency transform")
		return
	}
	body = unwrapExpr(body)
	if body == nil {
		d.warnAt(rhsRef.File, rhsRef.Node, "skipping unrecognized ~= dependency transform")
		return
	}

	matchesParam := func(n *treesitter.Node) bool {
		n = unwrapExpr(n)
		if n == nil {
			return false
		}
		if param == "_" {
			return n.Kind() == "wildcard"
		}

		return isIdent(n, rhsRef.File.Source, param)
	}

	if body.Kind() == "infix_expression" {
		if op := body.ChildByFieldName("operator"); op != nil {
			left, right := body.ChildByFieldName("left"), body.ChildByFieldName("right")
			switch op.Utf8Text(rhsRef.File.Source) {
			case "++":
				if matchesParam(left) {
					if items, ok := d.evalDepSeq(rhsRef.withNode(right), ctx, defaultGroups, isConstraint); ok {
						*dst = append(*dst, buckets.stampAll(items)...)
					}

					return
				}
				if matchesParam(right) {
					if added, ok := d.evalDepSeq(rhsRef.withNode(left), ctx, defaultGroups, isConstraint); ok {
						*dst = append(buckets.stampAll(added), *dst...)
					}

					return
				}
			case ":+":
				if matchesParam(left) {
					if dep, ok := d.parseAndResolveDep(rhsRef.withNode(right), ctx, defaultGroups, isConstraint); ok {
						buckets.stamp(&dep)
						*dst = append(*dst, dep)
					}

					return
				}
			case "+:", "::":
				if matchesParam(right) {
					if dep, ok := d.parseAndResolveDep(rhsRef.withNode(left), ctx, defaultGroups, isConstraint); ok {
						buckets.stamp(&dep)
						*dst = append([]extractedDep{dep}, *dst...)
					}

					return
				}
			case "map":
				if matchesParam(left) && d.applyMapModifierTransform(rhsRef.withNode(right), ctx, dst) {
					return
				}
			}
		}
	}

	if body.Kind() == "call_expression" {
		fn := body.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "generic_function" {
			fn = fn.ChildByFieldName("function")
		}
		if fn != nil && fn.Kind() == "field_expression" &&
			isIdent(fn.ChildByFieldName("field"), rhsRef.File.Source, "map") &&
			matchesParam(fn.ChildByFieldName("value")) {
			argsNode := body.ChildByFieldName("arguments")
			var fnArg *treesitter.Node
			if argsNode != nil && argsNode.Kind() == "case_block" {
				fnArg = argsNode
			} else if args := collectCallArgs(argsNode); len(args) == 1 {
				fnArg = args[0]
			}
			if fnArg != nil && d.applyMapModifierTransform(rhsRef.withNode(fnArg), ctx, dst) {
				return
			}
		}
	}

	// Constant replacement like `_ => Seq(...)` where body does not reference param.
	if !nodeMentionsParam(body, rhsRef.File.Source, param) {
		if refs, ok := ctx.eval.EvalRefExprSeq(rhsRef.withNode(body)); ok {
			var next []extractedDep
			for _, item := range refs {
				if dep, ok := d.parseAndResolveDep(item, ctx, defaultGroups, isConstraint); ok {
					buckets.stamp(&dep)
					next = append(next, dep)
				}
			}
			*dst = next

			return
		}
	}

	d.warnAt(rhsRef.File, rhsRef.Node, "skipping unrecognized ~= dependency transform")
}

func nodeMentionsParam(node *treesitter.Node, src []byte, param string) bool {
	if node == nil {
		return false
	}
	if param == "_" && node.Kind() == "wildcard" {
		return true
	}
	if param != "_" && isIdent(node, src, param) {
		return true
	}
	for i := range node.NamedChildCount() {
		if nodeMentionsParam(node.NamedChild(i), src, param) {
			return true
		}
	}

	return false
}

func (d *depExtractor) applyMapModifierTransform(fnRef ExprRef, ctx targetEvalCtx, dst *[]extractedDep) bool {
	param, body, ok := parseUnaryMapper(fnRef.Node, fnRef.File.Source)
	if !ok {
		return false
	}
	var extraExclusions []string
	var hasScope bool
	var extraGroups []string
	var extraCV crossVersionKind
	var extraIntransitive bool

	cur := unwrapExpr(body)
	for cur != nil {
		if (param == "_" && cur.Kind() == "wildcard") || (param != "_" && isIdent(cur, fnRef.File.Source, param)) {
			kept := (*dst)[:0]
			for i := range *dst {
				dep := (*dst)[i]
				for _, excl := range extraExclusions {
					if !slices.Contains(dep.exclusions, excl) {
						dep.exclusions = append(dep.exclusions, excl)
					}
				}
				if hasScope && !dep.isCompilerPlugin {
					dep.depGroups = append([]string(nil), extraGroups...)
				}
				if extraCV != crossVersionDefault {
					platform := ctx.platform
					if dep.isCompilerPlugin {
						platform = PlatformJVM
					}
					resolvedArt, ok := ctx.resolveArtifactName(dep.rawArtifact, dep.operator, extraCV, platform)
					if !ok {
						d.warnAt(fnRef.File, fnRef.Node, "skipping cross-versioned dependency %s:%s because scalaVersion could not be resolved", dep.org, dep.rawArtifact)
						continue
					}
					dep.crossVersion = extraCV
					dep.name = dep.org + ":" + resolvedArt
				}
				if extraIntransitive {
					dep.intransitive = true
				}
				kept = append(kept, dep)
			}
			*dst = kept

			return true
		}
		next, mod, peeled := d.peelSingleModifier(fnRef.withNode(cur), ctx)
		if !peeled {
			return false
		}
		extraExclusions = append(mod.exclusions, extraExclusions...)
		if mod.hasScope && !hasScope {
			hasScope = true
			extraGroups = mod.depGroups
		}
		if mod.crossVersion != crossVersionDefault && extraCV == crossVersionDefault {
			extraCV = mod.crossVersion
		}
		if mod.intransitive {
			extraIntransitive = true
		}
		cur = unwrapExpr(next)
	}

	return false
}

func (d *depExtractor) processAddCompilerPlugin(ref ExprRef, node *treesitter.Node, ctx targetEvalCtx, deps *configBuckets) {
	args := collectCallArgs(node.ChildByFieldName("arguments"))
	if len(args) != 1 {
		d.warnAt(ref.File, node, "skipping unresolvable addCompilerPlugin expression")
		return
	}
	pm, ok := d.parseModuleExpr(ref.withNode(args[0]), ctx, 0, make(map[*Binding]bool))
	if !ok || !pm.hasVersion || pm.org == "" || pm.artifact == "" || pm.version == "" {
		d.warnAt(ref.File, node, "skipping unresolvable addCompilerPlugin expression")
		return
	}
	pm.isCompilerPlugin = true
	pm.hasScope = true
	pm.depGroups = []string{string(models.DepGroupBuild)}

	if dep, ok := d.resolveParsedModule(pm, ref.File, node, ctx, nil, false); ok {
		deps.stamp(&dep)
		dst := deps.bucket("")
		*dst = append(*dst, dep)
	}
}

func (d *depExtractor) parseAndResolveDep(ref ExprRef, ctx targetEvalCtx, defaultGroups []string, isConstraint bool) (extractedDep, bool) {
	if ref.File == nil || ref.Node == nil {
		return extractedDep{}, false
	}
	pm, ok := d.parseModuleExpr(ref, ctx, 0, make(map[*Binding]bool))
	if !ok || !pm.hasVersion || pm.org == "" || pm.artifact == "" || pm.version == "" {
		d.warnAt(ref.File, ref.Node, "skipping unresolvable dependency expression")
		return extractedDep{}, false
	}

	blockNode := unwrapExpr(ref.Node)
	if blockNode == nil {
		blockNode = ref.Node
	}

	return d.resolveParsedModule(pm, ref.File, blockNode, ctx, defaultGroups, isConstraint)
}

func (d *depExtractor) resolveParsedModule(
	pm parsedModule,
	blockFile *ParsedFile,
	blockNode *treesitter.Node,
	ctx targetEvalCtx,
	defaultGroups []string,
	isConstraint bool,
) (extractedDep, bool) {
	platform := ctx.platform
	if pm.isCompilerPlugin {
		platform = PlatformJVM
	}

	resolvedArtifact, ok := ctx.resolveArtifactName(pm.artifact, pm.operator, pm.crossVersion, platform)
	if !ok {
		d.warnAt(blockFile, blockNode, "skipping cross-versioned dependency %s:%s because scalaVersion could not be resolved", pm.org, pm.artifact)
		return extractedDep{}, false
	}

	var depGroups []string
	if !isConstraint {
		switch {
		case pm.isCompilerPlugin:
			depGroups = []string{string(models.DepGroupBuild)}
		case pm.hasScope:
			depGroups = pm.depGroups
		case len(defaultGroups) > 0:
			depGroups = append([]string(nil), defaultGroups...)
		}
	}

	version, versionRange := pm.version, ""
	if isIvyDynamicVersion(pm.version) {
		version, versionRange = "", pm.version
	}

	return extractedDep{
		org:              pm.org,
		rawArtifact:      pm.artifact,
		operator:         pm.operator,
		crossVersion:     pm.crossVersion,
		name:             pm.org + ":" + resolvedArtifact,
		version:          version,
		versionRange:     versionRange,
		depGroups:        depGroups,
		exclusions:       pm.exclusions,
		blockLoc:         nodeFilePosition(blockFile, blockNode),
		namespaceLoc:     nodeFilePositionPtr(pm.orgFile, pm.orgNode),
		nameLoc:          nodeFilePositionPtr(pm.artifactFile, pm.artifactNode),
		versionLoc:       nodeFilePositionPtr(pm.versionFile, pm.versionNode),
		isConstraint:     isConstraint,
		intransitive:     pm.intransitive,
		isCompilerPlugin: pm.isCompilerPlugin,
	}, true
}

func (d *depExtractor) parseModuleExpr(ref ExprRef, ctx targetEvalCtx, depth int, visiting map[*Binding]bool) (parsedModule, bool) {
	if ref.File == nil || ref.Node == nil || depth >= maxEvalDepth {
		return parsedModule{}, false
	}
	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return parsedModule{}, false
	}
	src := ref.File.Source

	switch node.Kind() {
	case "call_expression":
		fn := node.ChildByFieldName("function")
		if hasPathSuffix(fn, src, "compilerPlugin") {
			args := collectCallArgs(node.ChildByFieldName("arguments"))
			if len(args) != 1 {
				return parsedModule{}, false
			}
			pm, ok := d.parseModuleExpr(ref.withNode(args[0]), ctx, depth+1, visiting)
			if !ok {
				return pm, false
			}
			pm.isCompilerPlugin = true
			pm.hasScope = true
			pm.depGroups = []string{string(models.DepGroupBuild)}

			return pm, true
		}
		if inner, ok := unwrapDefSetting(node, src); ok {
			return d.parseModuleExpr(ref.withNode(inner), ctx, depth+1, visiting)
		}
		if b, ok := ctx.eval.resolveZeroArgCall(ref.File, ref.Scope, node); ok {
			if visiting[b] {
				return parsedModule{}, false
			}
			visiting[b] = true
			defer delete(visiting, b)

			return d.parseModuleExpr(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, ctx, depth+1, visiting)
		}
		if next, mod, peeled := d.peelSingleModifier(ref.withNode(node), ctx); peeled {
			pm, ok := d.parseModuleExpr(ref.withNode(next), ctx, depth+1, visiting)
			if !ok {
				return pm, false
			}
			applyPeeledModifiers(&pm, mod)

			return pm, true
		}
	case "wildcard":
		if bound, ok := ref.Env["_"]; ok {
			return d.parseModuleExpr(bound, ctx, depth+1, visiting)
		}
	case "identifier", "field_expression":
		if node.Kind() == "identifier" {
			if bound, ok := ref.Env[stripBackticks(node.Utf8Text(src))]; ok {
				return d.parseModuleExpr(bound, ctx, depth+1, visiting)
			}
		}
		if b, ok := ctx.eval.resolveRef(ref.File, ref.Scope, node); ok {
			if visiting[b] {
				return parsedModule{}, false
			}
			visiting[b] = true
			defer delete(visiting, b)

			return d.parseModuleExpr(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, ctx, depth+1, visiting)
		}
		if node.Kind() == "field_expression" {
			field := node.ChildByFieldName("field")
			recv := node.ChildByFieldName("value")
			if isIdent(field, src, "value") {
				return d.parseModuleExpr(ref.withNode(recv), ctx, depth+1, visiting)
			}
			if field != nil {
				name := stripBackticks(field.Utf8Text(src))
				if isIntransitiveModifier(name) {
					pm, ok := d.parseModuleExpr(ref.withNode(recv), ctx, depth+1, visiting)
					if !ok {
						return pm, false
					}
					pm.intransitive = true

					return pm, true
				}
				if harmlessModuleModifiers[name] {
					return d.parseModuleExpr(ref.withNode(recv), ctx, depth+1, visiting)
				}
			}
		}
	case "postfix_expression":
		if operand, op := splitPostfixExpr(node); operand != nil && op != nil {
			name := stripBackticks(op.Utf8Text(src))
			if isIntransitiveModifier(name) {
				pm, ok := d.parseModuleExpr(ref.withNode(operand), ctx, depth+1, visiting)
				if !ok {
					return pm, false
				}
				pm.intransitive = true

				return pm, true
			}
			if harmlessModuleModifiers[name] {
				return d.parseModuleExpr(ref.withNode(operand), ctx, depth+1, visiting)
			}
		}
	case "infix_expression":
		opNode := node.ChildByFieldName("operator")
		if opNode == nil {
			return parsedModule{}, false
		}
		op := stripBackticks(opNode.Utf8Text(src))
		left, right := node.ChildByFieldName("left"), node.ChildByFieldName("right")
		switch op {
		case "%%", "%%%":
			org, orgF, orgN, okOrg := ctx.eval.EvalRefStringWithNode(ref.withNode(left))
			art, artF, artN, okArt := ctx.eval.EvalRefStringWithNode(ref.withNode(right))
			if !okOrg || !okArt || org == "" || art == "" {
				return parsedModule{}, false
			}

			return parsedModule{
				org: org, orgFile: orgF, orgNode: orgN,
				artifact: art, artifactFile: artF, artifactNode: artN,
				operator: op,
			}, true
		case "%":
			// Could be: (1) org % artifact, (2) (org %/%%/%%% artifact) % version, or (3) moduleID % scope.
			if leftMod, ok := d.parseModuleExpr(ref.withNode(left), ctx, depth+1, visiting); ok {
				if !leftMod.hasVersion {
					ver, verF, verN, okVer := ctx.eval.EvalRefStringWithNode(ref.withNode(right))
					if !okVer || ver == "" {
						return parsedModule{}, false
					}
					leftMod.version = ver
					leftMod.versionFile = verF
					leftMod.versionNode = verN
					leftMod.hasVersion = true

					return leftMod, true
				}
				groups, okScope := d.resolveConfigScope(ref.withNode(right), ctx)
				if !okScope {
					return parsedModule{}, false
				}
				leftMod.hasScope = true
				leftMod.depGroups = groups

				return leftMod, true
			}
			org, orgF, orgN, okOrg := ctx.eval.EvalRefStringWithNode(ref.withNode(left))
			art, artF, artN, okArt := ctx.eval.EvalRefStringWithNode(ref.withNode(right))
			if !okOrg || !okArt || org == "" || art == "" {
				return parsedModule{}, false
			}

			return parsedModule{
				org: org, orgFile: orgF, orgNode: orgN,
				artifact: art, artifactFile: artF, artifactNode: artN,
				operator: "%",
			}, true
		default:
			if next, mod, peeled := d.peelSingleModifier(ref.withNode(node), ctx); peeled {
				pm, ok := d.parseModuleExpr(ref.withNode(next), ctx, depth+1, visiting)
				if !ok {
					return pm, false
				}
				applyPeeledModifiers(&pm, mod)

				return pm, true
			}
		}
	}

	return parsedModule{}, false
}

func isIntransitiveModifier(name string) bool {
	return name == "intransitive" || name == "notTransitive"
}

func applyPeeledModifiers(pm *parsedModule, mod peeledModifier) {
	for _, excl := range mod.exclusions {
		if !slices.Contains(pm.exclusions, excl) {
			pm.exclusions = append(pm.exclusions, excl)
		}
	}
	if mod.hasScope {
		pm.hasScope = true
		pm.depGroups = mod.depGroups
	}
	if mod.crossVersion != crossVersionDefault {
		pm.crossVersion = mod.crossVersion
	}
	if mod.intransitive {
		pm.intransitive = true
	}
}

// peelSingleModifier peels one outer ModuleID modifier (.exclude, .excludeAll, .cross, % scope,
// .intransitive()/.notTransitive(), or harmless modifiers like .withSources()) and returns the receiver node.
func (d *depExtractor) peelSingleModifier(ref ExprRef, ctx targetEvalCtx) (*treesitter.Node, peeledModifier, bool) {
	node := unwrapExpr(ref.Node)
	if node == nil {
		return nil, peeledModifier{}, false
	}
	src := ref.File.Source

	switch node.Kind() {
	case "call_expression":
		fn := node.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "field_expression" {
			return nil, peeledModifier{}, false
		}
		method := stripBackticks(fn.ChildByFieldName("field").Utf8Text(src))
		args := collectCallArgs(node.ChildByFieldName("arguments"))
		recv := fn.ChildByFieldName("value")

		return d.parseModifierMethod(ref, ctx, recv, method, args)
	case "field_expression":
		if field := node.ChildByFieldName("field"); field != nil {
			name := stripBackticks(field.Utf8Text(src))
			if isIntransitiveModifier(name) {
				return node.ChildByFieldName("value"), peeledModifier{intransitive: true}, true
			}
			if harmlessModuleModifiers[name] {
				return node.ChildByFieldName("value"), peeledModifier{}, true
			}
		}
	case "postfix_expression":
		if operand, op := splitPostfixExpr(node); operand != nil && op != nil {
			name := stripBackticks(op.Utf8Text(src))
			if isIntransitiveModifier(name) {
				return operand, peeledModifier{intransitive: true}, true
			}
			if harmlessModuleModifiers[name] {
				return operand, peeledModifier{}, true
			}
		}
	case "infix_expression":
		opNode := node.ChildByFieldName("operator")
		if opNode == nil {
			return nil, peeledModifier{}, false
		}
		method := stripBackticks(opNode.Utf8Text(src))
		recv := node.ChildByFieldName("left")
		right := node.ChildByFieldName("right")
		if method == "%" {
			g, okScope := d.resolveConfigScope(ref.withNode(right), ctx)
			if !okScope {
				return nil, peeledModifier{}, false
			}

			return recv, peeledModifier{hasScope: true, depGroups: g}, true
		}
		var args []*treesitter.Node
		if r := unwrapParens(right); r != nil {
			switch r.Kind() {
			case "tuple_expression":
				args = collectCallArgs(r)
			case "unit":
				args = nil
			default:
				args = []*treesitter.Node{r}
			}
		}

		return d.parseModifierMethod(ref, ctx, recv, method, args)
	}

	return nil, peeledModifier{}, false
}

func (d *depExtractor) parseModifierMethod(ref ExprRef, ctx targetEvalCtx, recv *treesitter.Node, method string, args []*treesitter.Node) (*treesitter.Node, peeledModifier, bool) {
	switch method {
	case "exclude":
		excl, ok := d.parseExcludeArgs(ref, ctx, args)
		if !ok {
			return nil, peeledModifier{}, false
		}

		return recv, peeledModifier{exclusions: []string{excl}}, true
	case "excludeAll":
		excls, ok := d.parseExcludeAllArgs(ref, ctx, args)
		if !ok {
			return nil, peeledModifier{}, false
		}

		return recv, peeledModifier{exclusions: excls}, true
	case "cross":
		if len(args) != 1 {
			return nil, peeledModifier{}, false
		}
		cv, ok := d.parseCrossVersionExpr(ref.withNode(args[0]), ctx, 0, make(map[*Binding]bool))
		if !ok {
			return nil, peeledModifier{}, false
		}

		return recv, peeledModifier{crossVersion: cv}, true
	case "intransitive", "notTransitive":
		return recv, peeledModifier{intransitive: true}, true
	default:
		if harmlessModuleModifiers[method] {
			return recv, peeledModifier{}, true
		}
	}

	return nil, peeledModifier{}, false
}

func (d *depExtractor) parseExcludeArgs(ref ExprRef, ctx targetEvalCtx, args []*treesitter.Node) (string, bool) {
	var org, name string
	var pos []*treesitter.Node
	for _, arg := range args {
		if arg.Kind() == "assignment_expression" {
			k, v := arg.ChildByFieldName("left"), arg.ChildByFieldName("right")
			if isIdent(k, ref.File.Source, "org") || isIdent(k, ref.File.Source, "organization") {
				s, ok := ctx.eval.EvalRefString(ref.withNode(v))
				if !ok {
					return "", false
				}
				org = s
			} else if isIdent(k, ref.File.Source, "name") {
				s, ok := ctx.eval.EvalRefString(ref.withNode(v))
				if !ok {
					return "", false
				}
				name = s
			}
		} else {
			pos = append(pos, arg)
		}
	}
	if org == "" && len(pos) >= 1 {
		s, ok := ctx.eval.EvalRefString(ref.withNode(pos[0]))
		if !ok {
			return "", false
		}
		org = s
	}
	if name == "" && len(pos) >= 2 {
		s, ok := ctx.eval.EvalRefString(ref.withNode(pos[1]))
		if !ok {
			return "", false
		}
		name = s
	}
	if org == "" || name == "" {
		return "", false
	}

	return org + ":" + name, true
}

func (d *depExtractor) parseExcludeAllArgs(ref ExprRef, ctx targetEvalCtx, args []*treesitter.Node) ([]string, bool) {
	if len(args) == 0 {
		return nil, false
	}
	var out []string
	for _, arg := range args {
		if arg.Kind() == "vararg" {
			children := collectCallArgs(arg)
			if len(children) < 1 {
				d.warnAt(ref.File, arg, "skipping unresolvable excludeAll rule")
				continue
			}
			seqRefs, ok := ctx.eval.EvalRefExprSeq(ref.withNode(children[0]))
			if !ok {
				d.warnAt(ref.File, arg, "skipping unresolvable excludeAll rule")
				continue
			}
			for _, item := range seqRefs {
				excl, ok := d.parseExclusionRule(item, ctx, 0, make(map[*Binding]bool))
				if !ok {
					d.warnAt(item.File, item.Node, "skipping unresolvable excludeAll rule")
					continue
				}
				if excl != "" && !slices.Contains(out, excl) {
					out = append(out, excl)
				}
			}

			continue
		}
		excl, ok := d.parseExclusionRule(ref.withNode(arg), ctx, 0, make(map[*Binding]bool))
		if !ok {
			d.warnAt(ref.File, arg, "skipping unresolvable excludeAll rule")
			continue
		}
		if excl != "" && !slices.Contains(out, excl) {
			out = append(out, excl)
		}
	}

	return out, true
}

func (d *depExtractor) parseExclusionRule(ref ExprRef, ctx targetEvalCtx, depth int, visiting map[*Binding]bool) (string, bool) {
	if ref.File == nil || ref.Node == nil || depth >= maxEvalDepth {
		return "", false
	}
	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return "", false
	}
	src := ref.File.Source

	switch node.Kind() {
	case "identifier", "field_expression":
		if node.Kind() == "identifier" {
			if bound, ok := ref.Env[stripBackticks(node.Utf8Text(src))]; ok {
				return d.parseExclusionRule(bound, ctx, depth+1, visiting)
			}
		}
		if b, ok := ctx.eval.resolveRef(ref.File, ref.Scope, node); ok && !visiting[b] {
			visiting[b] = true
			defer delete(visiting, b)

			return d.parseExclusionRule(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, ctx, depth+1, visiting)
		}
	case "wildcard":
		if bound, ok := ref.Env["_"]; ok {
			return d.parseExclusionRule(bound, ctx, depth+1, visiting)
		}
	case "infix_expression":
		if op := node.ChildByFieldName("operator"); op != nil && stripBackticks(op.Utf8Text(src)) == "%" {
			org, okOrg := ctx.eval.EvalRefString(ref.withNode(node.ChildByFieldName("left")))
			name, okName := ctx.eval.EvalRefString(ref.withNode(node.ChildByFieldName("right")))
			if okOrg && okName && org != "" && name != "" {
				return org + ":" + name, true
			}
		}
	case "call_expression":
		if b, ok := ctx.eval.resolveZeroArgCall(ref.File, ref.Scope, node); ok && !visiting[b] {
			visiting[b] = true
			defer delete(visiting, b)

			return d.parseExclusionRule(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, ctx, depth+1, visiting)
		}
		fn := node.ChildByFieldName("function")
		if hasPathSuffix(fn, src, "ExclusionRule") ||
			hasPathSuffix(fn, src, "ExclusionRule", "apply") ||
			hasPathSuffix(fn, src, "InclExclRule") {
			args := collectCallArgs(node.ChildByFieldName("arguments"))
			org, name := "*", "*"
			hasOrgOrName := false
			var pos []*treesitter.Node
			for _, arg := range args {
				if arg.Kind() == "assignment_expression" {
					k, v := arg.ChildByFieldName("left"), arg.ChildByFieldName("right")
					if isIdent(k, src, "organization") || isIdent(k, src, "org") {
						s, ok := ctx.eval.EvalRefString(ref.withNode(v))
						if !ok || s == "" {
							return "", false
						}
						org = s
						hasOrgOrName = true
					} else if isIdent(k, src, "name") {
						s, ok := ctx.eval.EvalRefString(ref.withNode(v))
						if !ok || s == "" {
							return "", false
						}
						name = s
						hasOrgOrName = true
					}
				} else {
					pos = append(pos, arg)
				}
			}
			if len(pos) >= 1 {
				s, ok := ctx.eval.EvalRefString(ref.withNode(pos[0]))
				if !ok || s == "" {
					return "", false
				}
				org = s
				hasOrgOrName = true
			}
			if len(pos) >= 2 {
				s, ok := ctx.eval.EvalRefString(ref.withNode(pos[1]))
				if !ok || s == "" {
					return "", false
				}
				name = s
				hasOrgOrName = true
			}
			if !hasOrgOrName {
				return "", true
			}

			return org + ":" + name, true
		}
	}

	if org, ok := ctx.eval.EvalRefString(ref.withNode(node)); ok && org != "" {
		return org + ":*", true
	}

	return "", false
}

func (d *depExtractor) parseCrossVersionExpr(ref ExprRef, ctx targetEvalCtx, depth int, visiting map[*Binding]bool) (crossVersionKind, bool) {
	if ref.File == nil || ref.Node == nil || depth >= maxEvalDepth {
		return crossVersionDefault, false
	}
	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return crossVersionDefault, false
	}
	src := ref.File.Source

	if node.Kind() == "call_expression" {
		fn := node.ChildByFieldName("function")
		if hasPathSuffix(fn, src, "CrossVersion", "for3Use2_13With") {
			return crossVersionFor3Use2_13, true
		}
		if hasPathSuffix(fn, src, "CrossVersion", "for2_13Use3With") {
			return crossVersionFor2_13Use3, true
		}
		if hasPathSuffix(fn, src, "CrossVersion", "full") || hasPathSuffix(fn, src, "CrossVersion", "Full") {
			return crossVersionFull, true
		}
		if hasPathSuffix(fn, src, "CrossVersion", "binary") || hasPathSuffix(fn, src, "CrossVersion", "Binary") {
			return crossVersionBinary, true
		}
		if b, ok := ctx.eval.resolveZeroArgCall(ref.File, ref.Scope, node); ok && !visiting[b] {
			visiting[b] = true
			defer delete(visiting, b)

			return d.parseCrossVersionExpr(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, ctx, depth+1, visiting)
		}
	}

	if parts, ok := extractFieldPath(node, src); ok && len(parts) > 0 {
		if len(parts) >= 2 && parts[len(parts)-2] == "CrossVersion" {
			switch parts[len(parts)-1] {
			case "full", "Full":
				return crossVersionFull, true
			case "binary", "Binary":
				return crossVersionBinary, true
			case "disabled", "Disabled":
				return crossVersionDisabled, true
			case "patch", "Patch":
				return crossVersionPatch, true
			case "for3Use2_13":
				return crossVersionFor3Use2_13, true
			case "for2_13Use3":
				return crossVersionFor2_13Use3, true
			}
		}
		if b, ok := ctx.eval.resolveRef(ref.File, ref.Scope, node); ok && !visiting[b] {
			visiting[b] = true
			defer delete(visiting, b)

			return d.parseCrossVersionExpr(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, ctx, depth+1, visiting)
		}
	}

	return crossVersionDefault, false
}

func (d *depExtractor) resolveConfigScope(ref ExprRef, ctx targetEvalCtx) ([]string, bool) {
	return d.resolveConfigScopeRec(ref, ctx, 0, make(map[*Binding]bool))
}

func (d *depExtractor) resolveConfigScopeRec(ref ExprRef, ctx targetEvalCtx, depth int, visiting map[*Binding]bool) ([]string, bool) {
	if ref.File == nil || ref.Node == nil || depth >= maxEvalDepth {
		return nil, false
	}
	node := unwrapExpr(ref.Node)
	if node == nil || node.HasError() {
		return nil, false
	}
	src := ref.File.Source

	if s, ok := ctx.eval.EvalRefString(ref.withNode(node)); ok {
		return mapScopeToDepGroups(s), true
	}

	if parts, ok := extractFieldPath(node, src); ok && len(parts) > 0 {
		last := parts[len(parts)-1]
		switch last {
		case "Compile", "Test", "Runtime", "Provided", "Optional", "IntegrationTest":
			return mapScopeToDepGroups(last), true
		}
		if b, ok := ctx.eval.resolveRef(ref.File, ref.Scope, node); ok && !visiting[b] {
			visiting[b] = true
			defer delete(visiting, b)

			return d.resolveConfigScopeRec(ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope}, ctx, depth+1, visiting)
		}
		// Uppercase Scala configuration identifiers from external plugins (e.g. Benchmark, Jmh).
		if len(last) > 0 && unicode.IsUpper(rune(last[0])) {
			return mapScopeToDepGroups(last), true
		}
	}

	// Custom sbt config: `config("fun") extend Test`, `config("it").extend(Test)`, or `.hide`.
	switch node.Kind() {
	case "field_expression":
		if isIdent(node.ChildByFieldName("field"), src, "hide") {
			return d.resolveConfigScopeRec(ref.withNode(node.ChildByFieldName("value")), ctx, depth+1, visiting)
		}
	case "postfix_expression":
		if operand, op := splitPostfixExpr(node); operand != nil && isIdent(op, src, "hide") {
			return d.resolveConfigScopeRec(ref.withNode(operand), ctx, depth+1, visiting)
		}
	case "infix_expression":
		if isIdent(node.ChildByFieldName("operator"), src, "extend") {
			right := unwrapExpr(node.ChildByFieldName("right"))
			var parentNodes []*treesitter.Node
			if right != nil && right.Kind() == "tuple_expression" {
				parentNodes = collectCallArgs(right)
			} else if right != nil {
				parentNodes = []*treesitter.Node{right}
			}
			for _, p := range parentNodes {
				if groups, ok := d.resolveConfigScopeRec(ref.withNode(p), ctx, depth+1, visiting); ok {
					return groups, true
				}
			}

			return d.resolveConfigScopeRec(ref.withNode(node.ChildByFieldName("left")), ctx, depth+1, visiting)
		}
	case "call_expression":
		fn := node.ChildByFieldName("function")
		args := collectCallArgs(node.ChildByFieldName("arguments"))
		if fn != nil && fn.Kind() == "field_expression" && isIdent(fn.ChildByFieldName("field"), src, "extend") {
			for _, arg := range args {
				if groups, ok := d.resolveConfigScopeRec(ref.withNode(arg), ctx, depth+1, visiting); ok {
					return groups, true
				}
			}

			return d.resolveConfigScopeRec(ref.withNode(fn.ChildByFieldName("value")), ctx, depth+1, visiting)
		}
		if (hasPathSuffix(fn, src, "config") || hasPathSuffix(fn, src, "Configuration", "of")) && len(args) >= 1 {
			if s, ok := ctx.eval.EvalRefString(ref.withNode(args[0])); ok {
				return mapScopeToDepGroups(s), true
			}
		}
	}

	return nil, false
}

func splitPostfixExpr(node *treesitter.Node) (*treesitter.Node, *treesitter.Node) {
	if node == nil || node.Kind() != "postfix_expression" {
		return nil, nil
	}
	var children []*treesitter.Node
	for i := range node.NamedChildCount() {
		c := node.NamedChild(i)
		if c != nil && !isCommentNode(c) {
			children = append(children, c)
		}
	}
	if len(children) != 2 {
		return nil, nil
	}

	return children[0], children[1]
}

func nodeFilePosition(pf *ParsedFile, node *treesitter.Node) models.FilePosition {
	if pf == nil || node == nil || pf.Path == "" {
		return models.FilePosition{}
	}
	start := node.StartPosition()
	end := node.EndPosition()
	startLine, err1 := converter.SafeUIntToInt(start.Row + 1)
	endLine, err2 := converter.SafeUIntToInt(end.Row + 1)
	startCol, err3 := converter.SafeUIntToInt(start.Column + 1)
	endCol, err4 := converter.SafeUIntToInt(end.Column + 1)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return models.FilePosition{}
	}

	return models.FilePosition{
		Line:     models.Position{Start: startLine, End: endLine},
		Column:   models.Position{Start: startCol, End: endCol},
		Filename: pf.Path,
	}
}

func nodeFilePositionPtr(pf *ParsedFile, node *treesitter.Node) *models.FilePosition {
	pos := nodeFilePosition(pf, node)
	if !pos.IsStartSet() {
		return nil
	}

	return &pos
}

type depDedupKey struct {
	name         string
	version      string
	versionRange string
	isConstraint bool
}

func deduplicateAndBuildPackages(deps []extractedDep) []extractor.PackageDetails {
	if len(deps) == 0 {
		return nil
	}
	byKey := make(map[depDedupKey]int, len(deps))
	out := make([]extractor.PackageDetails, 0, len(deps))

	for _, dep := range deps {
		key := depDedupKey{
			name:         dep.name,
			version:      dep.version,
			versionRange: dep.versionRange,
			isConstraint: dep.isConstraint,
		}
		if idx, exists := byKey[key]; exists {
			if !dep.isConstraint {
				existingBuildOnly := isBuildOnlyGroups(out[idx].DepGroups)
				incomingBuildOnly := isBuildOnlyGroups(dep.depGroups)
				switch {
				case existingBuildOnly && !incomingBuildOnly:
					// A regular project dependency takes precedence over an earlier build-only declaration.
					out[idx] = buildPackageDetails(dep)
				case !existingBuildOnly && incomingBuildOnly:
					// Keep the regular project dependency unchanged when a build-only declaration matches it.
				default:
					out[idx].DepGroups = mergeDepGroups(out[idx].DepGroups, dep.depGroups)
					switch {
					case !dep.intransitive && !out[idx].RequiresTransitiveEnrichment:
						out[idx].RequiresTransitiveEnrichment = true
						out[idx].Exclusions = append([]string(nil), dep.exclusions...)
					case !dep.intransitive:
						out[idx].Exclusions = intersectExclusions(out[idx].Exclusions, dep.exclusions)
					case !out[idx].RequiresTransitiveEnrichment:
						out[idx].Exclusions = intersectExclusions(out[idx].Exclusions, dep.exclusions)
					}
				}
			} else {
				out[idx].Exclusions = intersectExclusions(out[idx].Exclusions, dep.exclusions)
			}

			continue
		}

		byKey[key] = len(out)
		out = append(out, buildPackageDetails(dep))
	}

	slices.SortFunc(out, func(a, b extractor.PackageDetails) int {
		if a.IsVersionConstraint != b.IsVersionConstraint {
			if !a.IsVersionConstraint {
				return -1
			}

			return 1
		}
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Version, b.Version); c != 0 {
			return c
		}

		return cmp.Compare(a.VersionRange, b.VersionRange)
	})

	return out
}

func isBuildOnlyGroups(groups []string) bool {
	return len(groups) == 1 && groups[0] == string(models.DepGroupBuild)
}

func buildPackageDetails(dep extractedDep) extractor.PackageDetails {
	return extractor.PackageDetails{
		Name:                         dep.name,
		Version:                      dep.version,
		VersionRange:                 dep.versionRange,
		Ecosystem:                    models.EcosystemMaven,
		PackageManager:               models.Sbt,
		BlockLocation:                dep.blockLoc,
		LocationRole:                 models.LocationRoleManifest,
		NamespaceLocation:            dep.namespaceLoc,
		NameLocation:                 dep.nameLoc,
		VersionLocation:              dep.versionLoc,
		IsDirect:                     !dep.isConstraint,
		IsVersionConstraint:          dep.isConstraint,
		RequiresTransitiveEnrichment: !dep.isConstraint && !dep.intransitive,
		DepGroups:                    append([]string(nil), dep.depGroups...),
		Exclusions:                   append([]string(nil), dep.exclusions...),
	}
}

func intersectExclusions(existing, incoming []string) []string {
	if len(existing) == 0 || len(incoming) == 0 {
		return nil
	}
	var common []string
	for _, left := range existing {
		for _, right := range incoming {
			if merged, ok := intersectExclusionRule(left, right); ok && !slices.Contains(common, merged) {
				common = append(common, merged)
			}
		}
	}
	slices.Sort(common)

	return common
}

func intersectExclusionRule(left, right string) (string, bool) {
	lOrg, lName, lOK := strings.Cut(left, ":")
	rOrg, rName, rOK := strings.Cut(right, ":")
	if !lOK || !rOK {
		if left == right {
			return left, true
		}

		return "", false
	}
	org, ok := intersectExclusionSegment(lOrg, rOrg)
	if !ok {
		return "", false
	}
	name, ok := intersectExclusionSegment(lName, rName)
	if !ok {
		return "", false
	}

	return org + ":" + name, true
}

func intersectExclusionSegment(a, b string) (string, bool) {
	if a == "" || b == "" {
		return "", false
	}
	if a == "*" {
		return b, true
	}
	if b == "*" || a == b {
		return a, true
	}

	return "", false
}
