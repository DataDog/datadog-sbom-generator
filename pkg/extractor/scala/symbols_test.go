package scala_test

import (
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	treesitter "github.com/tree-sitter/go-tree-sitter"
)

func mustBuildTable(t *testing.T, sbtFiles, projectScalaFiles []scala.SourceFile) (*scala.ParsedBuildRoot, *scala.SymbolTable) {
	t.Helper()

	parsed, err := scala.ParseBuildRootSources(scala.BuildRoot{Dir: "/repo"}, sbtFiles, projectScalaFiles)
	require.NoError(t, err)
	t.Cleanup(parsed.Close)

	return parsed, scala.BuildSymbolTable(parsed)
}

func findValExprNode(t *testing.T, pf *scala.ParsedFile, valName string) *treesitter.Node {
	t.Helper()

	root := pf.Tree.RootNode()
	for i := range root.NamedChildCount() {
		c := root.NamedChild(i)
		if c == nil || (c.Kind() != "val_definition" && c.Kind() != "var_definition") {
			continue
		}
		pat := c.ChildByFieldName("pattern")
		if pat != nil && pat.Utf8Text(pf.Source) == valName {
			return c.ChildByFieldName("value")
		}
	}
	t.Fatalf("val %q not found in %s", valName, pf.Path)

	return nil
}

func TestSymbolTableCrossFileAndNestedObjects(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import Dependencies._
val rootVal = Compile.config
`),
			},
			{
				Path:    "versions.sbt",
				Content: []byte(`val siblingVer = "9.9.9"`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Versions.scala",
				Content: []byte(`
object V {
  val cats = "2.12.0"
  lazy val (circeCore, circeParser) = ("0.14.9", "0.14.10")
  def zeroArg = "1.0.0"
  def circe(mod: String, ver: String = circeCore) = s"circe-$mod:$ver"
  def curried(a: String)(b: String) = a + "-" + b
  object Jackson {
    val core = "2.17.2"
  }
}
`),
			},
			{
				Path: "project/Dependencies.scala",
				Content: []byte(`
object Dependencies {
  private val internalConfigVer = "1.4.3"
  object Compile {
    val config = internalConfigVer
  }
}
`),
			},
		},
	)

	sbtCtx := table.FileContext(parsed.SbtFiles[0])
	eval := scala.NewEvaluator(table)

	// Qualified lookups across default-package objects & nested objects.
	sym, ok := table.ResolveQualified(sbtCtx, []string{"V", "cats"})
	require.True(t, ok)
	assert.Equal(t, scala.SymbolVal, sym.Kind)
	assert.Equal(t, []string{"V"}, sym.Scope)

	sym, ok = table.ResolveQualified(sbtCtx, []string{"V", "Jackson", "core"})
	require.True(t, ok)
	assert.Equal(t, []string{"V", "Jackson"}, sym.Scope)

	// Tuple destructuring.
	sym, ok = table.ResolveQualified(sbtCtx, []string{"V", "circeParser"})
	require.True(t, ok)
	v, vok := eval.EvalString(scala.EvalContext{File: sym.File, Scope: sym.Scope}, sym.ExprNode)
	require.True(t, vok)
	assert.Equal(t, "0.14.10", v)

	// Parameterized & curried defs indexed with params and defaults.
	circeSym, ok := table.ResolveQualified(sbtCtx, []string{"V", "circe"})
	require.True(t, ok)
	assert.Equal(t, scala.SymbolDef, circeSym.Kind)
	require.Len(t, circeSym.Params, 2)
	assert.Equal(t, "mod", circeSym.Params[0].Name)
	assert.Nil(t, circeSym.Params[0].DefaultNode)
	assert.Equal(t, "ver", circeSym.Params[1].Name)
	assert.NotNil(t, circeSym.Params[1].DefaultNode)

	curriedSym, ok := table.ResolveQualified(sbtCtx, []string{"V", "curried"})
	require.True(t, ok)
	require.Len(t, curriedSym.Params, 2)

	// Cross-file lexical scope evaluation: rootVal -> Dependencies.Compile.config -> Dependencies.internalConfigVer.
	rootValExpr := findValExprNode(t, parsed.SbtFiles[0], "rootVal")
	cfgVer, ok := eval.EvalString(sbtCtx, rootValExpr)
	require.True(t, ok)
	assert.Equal(t, "1.4.3", cfgVer)

	// Sibling root *.sbt bindings are visible across *.sbt files.
	sibSym, ok := table.Resolve(sbtCtx, "siblingVer")
	require.True(t, ok)
	assert.Equal(t, "versions.sbt", sibSym.File.Path)
}

func TestSymbolTableImportsScala2AndScala3(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import com.example.Versions.{cats, circe => circeV, hidden => _, *}
import Scala3Catalog.{http4s as h4s, ignored as _, _}
import MultiA.a, MultiB._
val r1 = cats
val r2 = circeV
val r3 = fs2
val r4 = hidden
val r5 = h4s
val r6 = tapir
val r7 = ignored
val r8 = a
val r9 = b
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Versions.scala",
				Content: []byte(`
package com.example
object Versions {
  val cats = "2.12.0"
  val circe = "0.14.9"
  val fs2 = "3.10.2"
  val hidden = "secret"
}
`),
			},
			{
				Path: "project/Scala3Catalog.scala",
				Content: []byte(`
object Scala3Catalog:
  val http4s = "0.23.27"
  val tapir = "1.11.0"
  val ignored = "nope"
  object Nested:
    val inner = "42"

object MultiA:
  val a = "alpha"

object MultiB:
  val b = "beta"
`),
			},
		},
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	checkStr := func(valName, want string) {
		t.Helper()
		got, ok := eval.EvalString(ctx, findValExprNode(t, sbt, valName))
		require.True(t, ok, "expected %s to resolve", valName)
		assert.Equal(t, want, got, "val %s", valName)
	}

	checkStr("r1", "2.12.0")
	checkStr("r2", "0.14.9")
	checkStr("r3", "3.10.2")
	checkStr("r5", "0.23.27")
	checkStr("r6", "1.11.0")
	checkStr("r8", "alpha")
	checkStr("r9", "beta")

	// Excluded names must not resolve through wildcard.
	_, ok := table.Resolve(ctx, "hidden")
	assert.False(t, ok)
	_, ok = table.Resolve(ctx, "ignored")
	assert.False(t, ok)
	// Renamed original name is also hidden from sibling wildcard.
	_, ok = table.Resolve(ctx, "circe")
	assert.False(t, ok)
	_, ok = table.Resolve(ctx, "http4s")
	assert.False(t, ok)

	// Scala 3 nested indentation object lookup.
	sym, ok := table.ResolveQualified(ctx, []string{"Scala3Catalog", "Nested", "inner"})
	require.True(t, ok)
	got, ok := eval.EvalString(scala.EvalContext{File: sym.File, Scope: sym.Scope}, sym.ExprNode)
	require.True(t, ok)
	assert.Equal(t, "42", got)
}

func TestSymbolTableInheritanceAutoPluginBackticksAndComments(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte("// val commentedOut = \"bad\"\n" +
					"/* val blockCommented = \"bad\" */\n" +
					"val `my-ver` = \"5.0.0\"\n" +
					"val fromMixin = Deps.baseVer\n" +
					"val fromOverride = Deps.shared\n" +
					"val fromPlugin = autoPluginVer\n" +
					"val fromBacktick = `my-ver`\n"),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Deps.scala",
				Content: []byte(`
trait BaseDeps {
  val baseVer = "1.1.1"
  val shared = "from-base"
}
object Deps extends BaseDeps {
  val shared = "from-child"
}
object MyPlugin extends AutoPlugin {
  object autoImport {
    val autoPluginVer = "7.8.9"
  }
}
`),
			},
		},
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	_, ok := table.Resolve(ctx, "commentedOut")
	assert.False(t, ok)
	_, ok = table.Resolve(ctx, "blockCommented")
	assert.False(t, ok)

	v, ok := eval.EvalString(ctx, findValExprNode(t, sbt, "fromMixin"))
	require.True(t, ok)
	assert.Equal(t, "1.1.1", v)

	v, ok = eval.EvalString(ctx, findValExprNode(t, sbt, "fromOverride"))
	require.True(t, ok)
	assert.Equal(t, "from-child", v)

	v, ok = eval.EvalString(ctx, findValExprNode(t, sbt, "fromPlugin"))
	require.True(t, ok)
	assert.Equal(t, "7.8.9", v)

	v, ok = eval.EvalString(ctx, findValExprNode(t, sbt, "fromBacktick"))
	require.True(t, ok)
	assert.Equal(t, "5.0.0", v)
}

func TestSymbolTableResolveSettingAlias(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import Aliases._
import Versions._
val l = libraryDependencies
val l2 = l
val k1 = sbt.Keys.libraryDependencies
val k2 = Keys.dependencyOverrides
def defAlias = libraryDependencies
val cycA = cycB
val cycB = cycA
val notAlias = "hello"
val refDirect = libraryDependencies
val refL = l
val refL2 = l2
val refK1 = k1
val refK2 = k2
val refImported = importedDeps
val refDef = defAlias
val refCycle = cycA
val refNotAlias = notAlias
val refScalaVerKey = scalaVersion
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Aliases.scala",
				Content: []byte(`
object Aliases {
  val importedDeps = sbt.Keys.libraryDependencies
}
object Versions {
  val scalaVersion = "2.13.14"
}
`),
			},
		},
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)

	tests := []struct {
		valName string
		wantKey string
		wantOK  bool
	}{
		{"refDirect", "libraryDependencies", true},
		{"refL", "libraryDependencies", true},
		{"refL2", "libraryDependencies", true},
		{"refK1", "libraryDependencies", true},
		{"refK2", "dependencyOverrides", true},
		{"refImported", "libraryDependencies", true},
		{"refDef", "libraryDependencies", true},
		{"refScalaVerKey", "scalaVersion", true},
		{"refCycle", "", false},
		{"refNotAlias", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.valName, func(t *testing.T) {
			t.Parallel()
			key, ok := table.ResolveSettingAlias(ctx, findValExprNode(t, sbt, tt.valName))
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantKey, key)
		})
	}
}

func TestSymbolTableSubprojectsSorted(t *testing.T) {
	t.Parallel()

	_, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
lazy val zeta = (project in file("zeta"))
lazy val alpha = project.in(file("alpha"))
lazy val mid = crossProject(JVMPlatform, JSPlatform).in(file("mid"))
beta / scalaVersion := "3.3.3"
`),
			},
		},
		nil,
	)

	assert.Equal(t, []string{"alpha", "beta", "mid", "zeta"}, table.Subprojects())
}

func TestSymbolTableScala3IndentedBlocks(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
val depsAlias =
  libraryDependencies

val refAlias = depsAlias

lazy val core =
  project
    .in(file("core"))
    .settings(scalaVersion := "3.4.1")
`),
			},
		},
		nil,
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	key, ok := table.ResolveSettingAlias(ctx, findValExprNode(t, sbt, "refAlias"))
	require.True(t, ok)
	assert.Equal(t, "libraryDependencies", key)

	assert.Equal(t, []string{"core"}, table.Subprojects())

	sv, ok := eval.ScalaVersion("core")
	require.True(t, ok)
	assert.Equal(t, "3.4.1", sv)
}
