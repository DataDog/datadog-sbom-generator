package scala_test

import (
	"testing"
	"time"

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

func symbolExprText(sym *scala.Symbol) string {
	return sym.ExprNode.Utf8Text(sym.File.Source)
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

	// Qualified lookups across default-package objects & nested objects.
	sym, ok := table.ResolveQualified(sbtCtx, []string{"V", "cats"})
	require.True(t, ok)
	assert.Equal(t, scala.SymbolVal, sym.Kind)
	assert.Equal(t, []string{"V"}, sym.Scope)
	assert.Equal(t, `"2.12.0"`, symbolExprText(sym))

	sym, ok = table.ResolveQualified(sbtCtx, []string{"V", "Jackson", "core"})
	require.True(t, ok)
	assert.Equal(t, []string{"V", "Jackson"}, sym.Scope)
	assert.Equal(t, `"2.17.2"`, symbolExprText(sym))

	// Tuple destructuring.
	sym, ok = table.ResolveQualified(sbtCtx, []string{"V", "circeCore"})
	require.True(t, ok)
	assert.Equal(t, `"0.14.9"`, symbolExprText(sym))

	sym, ok = table.ResolveQualified(sbtCtx, []string{"V", "circeParser"})
	require.True(t, ok)
	assert.Equal(t, `"0.14.10"`, symbolExprText(sym))

	// Zero-arg, parameterized, & curried defs indexed with params and defaults.
	zeroSym, ok := table.ResolveQualified(sbtCtx, []string{"V", "zeroArg"})
	require.True(t, ok)
	assert.Equal(t, scala.SymbolDef, zeroSym.Kind)
	assert.Empty(t, zeroSym.Params)
	assert.Equal(t, `"1.0.0"`, symbolExprText(zeroSym))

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

	// Cross-file lexical scope resolution: build.sbt -> Compile.config -> Dependencies.internalConfigVer.
	cfgSym, ok := table.ResolveQualified(sbtCtx, []string{"Compile", "config"})
	require.True(t, ok)
	assert.Equal(t, "project/Dependencies.scala", cfgSym.File.Path)
	assert.Equal(t, []string{"Dependencies", "Compile"}, cfgSym.Scope)
	assert.Equal(t, "internalConfigVer", symbolExprText(cfgSym))

	internalSym, ok := table.Resolve(cfgSym.EvalContext(), "internalConfigVer")
	require.True(t, ok)
	assert.Equal(t, []string{"Dependencies"}, internalSym.Scope)
	assert.Equal(t, `"1.4.3"`, symbolExprText(internalSym))

	// Sibling root *.sbt bindings are visible across *.sbt files.
	sibSym, ok := table.Resolve(sbtCtx, "siblingVer")
	require.True(t, ok)
	assert.Equal(t, "versions.sbt", sibSym.File.Path)
	assert.Equal(t, `"9.9.9"`, symbolExprText(sibSym))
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

	checkResolved := func(name, wantExpr string) {
		t.Helper()
		sym, ok := table.Resolve(ctx, name)
		require.True(t, ok, "expected %s to resolve", name)
		assert.Equal(t, wantExpr, symbolExprText(sym), "symbol %s", name)
	}

	checkResolved("cats", `"2.12.0"`)
	checkResolved("circeV", `"0.14.9"`)
	checkResolved("fs2", `"3.10.2"`)
	checkResolved("h4s", `"0.23.27"`)
	checkResolved("tapir", `"1.11.0"`)
	checkResolved("a", `"alpha"`)
	checkResolved("b", `"beta"`)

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
	assert.Equal(t, `"42"`, symbolExprText(sym))
}

func TestSymbolTableInheritanceAutoPluginBackticksAndComments(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte("// val commentedOut = \"bad\"\n" +
					"/* val blockCommented = \"bad\" */\n" +
					"val `my-ver` = \"5.0.0\"\n"),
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

	_, ok := table.Resolve(ctx, "commentedOut")
	assert.False(t, ok)
	_, ok = table.Resolve(ctx, "blockCommented")
	assert.False(t, ok)

	sym, ok := table.ResolveQualified(ctx, []string{"Deps", "baseVer"})
	require.True(t, ok)
	assert.Equal(t, `"1.1.1"`, symbolExprText(sym))

	sym, ok = table.ResolveQualified(ctx, []string{"Deps", "shared"})
	require.True(t, ok)
	assert.Equal(t, `"from-child"`, symbolExprText(sym))

	sym, ok = table.Resolve(ctx, "autoPluginVer")
	require.True(t, ok)
	assert.Equal(t, `"7.8.9"`, symbolExprText(sym))

	sym, ok = table.Resolve(ctx, "my-ver")
	require.True(t, ok)
	assert.Equal(t, `"5.0.0"`, symbolExprText(sym))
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

val (firstVer, secondVer) =
  ("1.0.0", "2.0.0")
`),
			},
		},
		nil,
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)

	key, ok := table.ResolveSettingAlias(ctx, findValExprNode(t, sbt, "refAlias"))
	require.True(t, ok)
	assert.Equal(t, "libraryDependencies", key)

	firstSym, ok := table.Resolve(ctx, "firstVer")
	require.True(t, ok)
	assert.Equal(t, `"1.0.0"`, symbolExprText(firstSym))

	secondSym, ok := table.Resolve(ctx, "secondVer")
	require.True(t, ok)
	assert.Equal(t, `"2.0.0"`, symbolExprText(secondSym))
}

func TestSymbolTablePackageClauses(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import com.example.Braced.cats
import com.scala3.Indented.tapir
import com.stacked.inner.Stacked.fs2
import com.mixed.sub.Mixed.circe
import com.nested.deep.Deep.http4s
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Braced.scala",
				Content: []byte(`
package com.example {
  object Braced {
    val cats = "2.12.0"
  }
}
`),
			},
			{
				Path: "project/BracedSibling.scala",
				Content: []byte(`
package com.example {
  object Sibling {
    val ref = Braced.cats
  }
}
`),
			},
			{
				Path: "project/Indented.scala",
				Content: []byte(`
package com.scala3:
  object Indented:
    val tapir = "1.11.0"
`),
			},
			{
				Path: "project/Stacked.scala",
				Content: []byte(`
package com.stacked
package inner
object Stacked {
  val fs2 = "3.10.2"
}
`),
			},
			{
				Path: "project/Mixed.scala",
				Content: []byte(`
package com.mixed
package sub {
  object Mixed {
    val circe = "0.14.9"
  }
}
`),
			},
			{
				Path: "project/Nested.scala",
				Content: []byte(`
package com.nested {
  package deep {
    object Deep {
      val http4s = "0.23.27"
    }
  }
}
`),
			},
		},
	)

	sbtCtx := table.FileContext(parsed.SbtFiles[0])

	checkImport := func(name, wantExpr string) {
		t.Helper()
		sym, ok := table.Resolve(sbtCtx, name)
		require.True(t, ok, "expected %s to resolve", name)
		assert.Equal(t, wantExpr, symbolExprText(sym), "symbol %s", name)
	}

	checkImport("cats", `"2.12.0"`)
	checkImport("tapir", `"1.11.0"`)
	checkImport("fs2", `"3.10.2"`)
	checkImport("circe", `"0.14.9"`)
	checkImport("http4s", `"0.23.27"`)

	// Direct qualified lookups across all package clause forms.
	sym, ok := table.ResolveQualified(sbtCtx, []string{"com", "stacked", "inner", "Stacked", "fs2"})
	require.True(t, ok)
	assert.Equal(t, `"3.10.2"`, symbolExprText(sym))

	// Same-package sibling lookup from inside a braced package_clause body.
	sibRef, ok := table.ResolveQualified(sbtCtx, []string{"com", "example", "Sibling", "ref"})
	require.True(t, ok)
	bracedCats, ok := table.ResolveQualified(sibRef.EvalContext(), []string{"Braced", "cats"})
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, symbolExprText(bracedCats))
}

func TestSymbolTableTopLevelScala3RenameImports(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import Versions.cats as catsV
import Versions.fs2 as _
import com.example.PkgVersions.circe as circeV, com.example.PkgVersions.ignored as _
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Versions.scala",
				Content: []byte(`
object Versions {
  val cats = "2.12.0"
  val fs2 = "3.10.2"
}
`),
			},
			{
				Path: "project/PkgVersions.scala",
				Content: []byte(`
package com.example
object PkgVersions {
  val circe = "0.14.9"
  val ignored = "0.0.1"
}
`),
			},
		},
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)

	catsSym, ok := table.Resolve(ctx, "catsV")
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, symbolExprText(catsSym))

	_, ok = table.Resolve(ctx, "cats")
	assert.False(t, ok)

	_, ok = table.Resolve(ctx, "fs2")
	assert.False(t, ok)

	circeSym, ok := table.Resolve(ctx, "circeV")
	require.True(t, ok)
	assert.Equal(t, `"0.14.9"`, symbolExprText(circeSym))

	_, ok = table.Resolve(ctx, "ignored")
	assert.False(t, ok)

	_, ok = table.Resolve(ctx, "PkgVersions")
	assert.False(t, ok)

	// Verify exclusion specs record fs2 and ignored in Excluded and not in Selected.
	imports := table.FileScopes[sbt].Imports
	require.Len(t, imports, 4)

	assert.Equal(t, []string{"Versions"}, imports[0].Prefix)
	assert.Equal(t, map[string]string{"catsV": "cats"}, imports[0].Selected)

	assert.Equal(t, []string{"Versions"}, imports[1].Prefix)
	assert.Nil(t, imports[1].Selected)
	assert.Contains(t, imports[1].Excluded, "fs2")

	assert.Equal(t, []string{"com", "example", "PkgVersions"}, imports[2].Prefix)
	assert.Equal(t, map[string]string{"circeV": "circe"}, imports[2].Selected)

	assert.Equal(t, []string{"com", "example", "PkgVersions"}, imports[3].Prefix)
	assert.Nil(t, imports[3].Selected)
	assert.Contains(t, imports[3].Excluded, "ignored")
}

func TestSymbolTableChainedAndLocalImports(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import catalog.Versions
import Versions._

object LocalV {
  val circe = "0.14.9"
}
import LocalV._

import CycleA.CycleB
import CycleB.CycleA
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Catalog.scala",
				Content: []byte(`
package catalog
object Versions {
  val cats = "2.12.0"
}
`),
			},
		},
	)

	ctx := table.FileContext(parsed.SbtFiles[0])

	// Chained import: import catalog.Versions followed by import Versions._.
	catsSym, ok := table.Resolve(ctx, "cats")
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, symbolExprText(catsSym))

	// Wildcard import of a locally defined object in the same *.sbt file.
	circeSym, ok := table.Resolve(ctx, "circe")
	require.True(t, ok)
	assert.Equal(t, `"0.14.9"`, symbolExprText(circeSym))

	// Mutual cyclic imports must terminate cleanly without infinite recursion.
	_, ok = table.Resolve(ctx, "CycleA")
	assert.False(t, ok)
	_, ok = table.Resolve(ctx, "CycleB")
	assert.False(t, ok)
}

func TestSymbolTableRightmostMixinPrecedence(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path:    "build.sbt",
				Content: []byte("val v = Deps.version\n"),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Deps.scala",
				Content: []byte(`
trait Base {
  val version = "1"
  val baseOnly = "b"
}
trait Updated extends Base {
  override val version = "2"
}
object Deps extends Base with Updated
`),
			},
		},
	)

	ctx := table.FileContext(parsed.SbtFiles[0])

	verSym, ok := table.ResolveQualified(ctx, []string{"Deps", "version"})
	require.True(t, ok)
	assert.Equal(t, `"2"`, symbolExprText(verSym))

	baseSym, ok := table.ResolveQualified(ctx, []string{"Deps", "baseOnly"})
	require.True(t, ok)
	assert.Equal(t, `"b"`, symbolExprText(baseSym))
}

func TestSymbolTableCompanionObjectAndClassSeparation(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path:    "build.sbt",
				Content: []byte("val v = Catalog.version\n"),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Catalog.scala",
				Content: []byte(`
object Catalog {
  val version = "1.2.3"
}
class Catalog {
  val instanceOnly = "nope"
}

class ReverseCatalog {
  val instanceOnly = "nope"
}
object ReverseCatalog {
  val version = "4.5.6"
}

class Standalone {
  val onlyInst = "nope"
}

object BaseTrait {
  val companionVal = "from-companion"
}
trait BaseTrait {
  val traitVal = "from-trait"
}
object Child extends BaseTrait
`),
			},
		},
	)

	ctx := table.FileContext(parsed.SbtFiles[0])

	// object followed by class: companion object term members stay intact, class members do not leak.
	verSym, ok := table.ResolveQualified(ctx, []string{"Catalog", "version"})
	require.True(t, ok)
	assert.Equal(t, `"1.2.3"`, symbolExprText(verSym))

	_, ok = table.ResolveQualified(ctx, []string{"Catalog", "instanceOnly"})
	assert.False(t, ok)

	// class followed by object: companion object term members resolve, class members do not leak.
	revSym, ok := table.ResolveQualified(ctx, []string{"ReverseCatalog", "version"})
	require.True(t, ok)
	assert.Equal(t, `"4.5.6"`, symbolExprText(revSym))

	_, ok = table.ResolveQualified(ctx, []string{"ReverseCatalog", "instanceOnly"})
	assert.False(t, ok)

	// Standalone class without companion object is not resolvable as a term.
	_, ok = table.Resolve(ctx, "Standalone")
	assert.False(t, ok)
	_, ok = table.ResolveQualified(ctx, []string{"Standalone", "onlyInst"})
	assert.False(t, ok)

	// Inheritance resolves the trait type scope rather than its companion object.
	childTraitSym, ok := table.ResolveQualified(ctx, []string{"Child", "traitVal"})
	require.True(t, ok)
	assert.Equal(t, `"from-trait"`, symbolExprText(childTraitSym))

	_, ok = table.ResolveQualified(ctx, []string{"Child", "companionVal"})
	assert.False(t, ok)

	compSym, ok := table.ResolveQualified(ctx, []string{"BaseTrait", "companionVal"})
	require.True(t, ok)
	assert.Equal(t, `"from-companion"`, symbolExprText(compSym))

	_, ok = table.ResolveQualified(ctx, []string{"BaseTrait", "traitVal"})
	assert.False(t, ok)
}

func TestSymbolTableCompanionDefiningEvalContext(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path:    "build.sbt",
				Content: []byte("val v = Deps.selected\n"),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Catalog.scala",
				Content: []byte(`
trait Catalog {
  val version = "1"
  val traitOnly = "from-trait"
  val selected = version
}
object Catalog {
  val version = "2"
  val objOnly = "from-obj"
  val objSelected = version
}
object Deps extends Catalog
`),
			},
		},
	)

	ctx := table.FileContext(parsed.SbtFiles[0])

	// Deps.selected is defined in trait Catalog: its defining EvalContext must resolve trait Catalog's version ("1").
	selectedSym, ok := table.ResolveQualified(ctx, []string{"Deps", "selected"})
	require.True(t, ok)
	assert.Equal(t, "version", symbolExprText(selectedSym))

	traitVerSym, ok := table.Resolve(selectedSym.EvalContext(), "version")
	require.True(t, ok)
	assert.Equal(t, `"1"`, symbolExprText(traitVerSym))

	// Trait's defining context must not see companion object-only members.
	_, ok = table.Resolve(selectedSym.EvalContext(), "objOnly")
	assert.False(t, ok)

	// Catalog.objSelected is defined in object Catalog: its defining EvalContext must resolve object Catalog's version ("2").
	objSelectedSym, ok := table.ResolveQualified(ctx, []string{"Catalog", "objSelected"})
	require.True(t, ok)

	objVerSym, ok := table.Resolve(objSelectedSym.EvalContext(), "version")
	require.True(t, ok)
	assert.Equal(t, `"2"`, symbolExprText(objVerSym))

	// Companion object's defining context must not see trait-only members.
	_, ok = table.Resolve(objSelectedSym.EvalContext(), "traitOnly")
	assert.False(t, ok)
}

func TestSymbolTableRootQualifiedPathsBypassLocalShadowing(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import _root_.catalog.Versions._
import _root_.catalog.Versions.{cats => rootedCats}
import _root_.{TopObj => RootTopObj}

object catalog {
  object Versions {
    val cats = "2"
  }
}

val TopObj = "local-shadow"
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Catalog.scala",
				Content: []byte(`
package catalog
object Versions {
  val cats = "1"
}
`),
			},
			{
				Path: "project/TopObj.scala",
				Content: []byte(`
object TopObj {
  val ver = "9.9.9"
}
`),
			},
		},
	)

	ctx := table.FileContext(parsed.SbtFiles[0])

	// Unrooted qualified lookup hits the local shadowing object catalog in build.sbt.
	localSym, ok := table.ResolveQualified(ctx, []string{"catalog", "Versions", "cats"})
	require.True(t, ok)
	assert.Equal(t, `"2"`, symbolExprText(localSym))

	// _root_-qualified lookup walks RootScope directly and resolves project/Catalog.scala ("1").
	rootedSym, ok := table.ResolveQualified(ctx, []string{"_root_", "catalog", "Versions", "cats"})
	require.True(t, ok)
	assert.Equal(t, `"1"`, symbolExprText(rootedSym))

	// Single-segment _root_ lookup resolves the default-package object in RootScope instead of local val.
	topSym, ok := table.ResolveQualified(ctx, []string{"_root_", "TopObj"})
	require.True(t, ok)
	assert.Equal(t, scala.SymbolObject, topSym.Kind)

	topVerSym, ok := table.ResolveQualified(ctx, []string{"_root_", "TopObj", "ver"})
	require.True(t, ok)
	assert.Equal(t, `"9.9.9"`, symbolExprText(topVerSym))

	// Rooted wildcard and explicit imports bypass the shadowing local object catalog.
	importedWildcard, ok := table.Resolve(ctx, "cats")
	require.True(t, ok)
	assert.Equal(t, `"1"`, symbolExprText(importedWildcard))

	importedExplicit, ok := table.Resolve(ctx, "rootedCats")
	require.True(t, ok)
	assert.Equal(t, `"1"`, symbolExprText(importedExplicit))

	// Single-segment rooted import resolves RootScope's TopObj rather than the local val shadow.
	rootTopVer, ok := table.ResolveQualified(ctx, []string{"RootTopObj", "ver"})
	require.True(t, ok)
	assert.Equal(t, `"9.9.9"`, symbolExprText(rootTopVer))
}

func TestSymbolTableDiamondInheritanceLinearization(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path:    "build.sbt",
				Content: []byte("val v = Deps.version\n"),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Diamond.scala",
				Content: []byte(`
trait Base {
  val version = "1"
  val baseOnly = "b"
}
trait Updated extends Base {
  override val version = "2"
}
trait Other extends Base {
  val otherOnly = "o"
}
object Deps extends Updated with Other

trait CycleA extends CycleB
trait CycleB extends CycleA
object CyclicDeps extends CycleA
`),
			},
		},
	)

	ctx := table.FileContext(parsed.SbtFiles[0])

	// Linearization of Deps is Deps -> Other -> Updated -> Base, so Updated's override wins over Base.
	verSym, ok := table.ResolveQualified(ctx, []string{"Deps", "version"})
	require.True(t, ok)
	assert.Equal(t, `"2"`, symbolExprText(verSym))

	otherSym, ok := table.ResolveQualified(ctx, []string{"Deps", "otherOnly"})
	require.True(t, ok)
	assert.Equal(t, `"o"`, symbolExprText(otherSym))

	baseSym, ok := table.ResolveQualified(ctx, []string{"Deps", "baseOnly"})
	require.True(t, ok)
	assert.Equal(t, `"b"`, symbolExprText(baseSym))

	// Cyclic inheritance terminates cleanly without infinite recursion.
	_, ok = table.ResolveQualified(ctx, []string{"CyclicDeps", "missing"})
	assert.False(t, ok)
}

func TestSymbolTableRenamedSbtKeysSettingAlias(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import sbt.Keys.{libraryDependencies => deps}
import sbt.Keys.dependencyOverrides as overrides
import sbt.{Keys => K}

val alias = deps
val overridesAlias = overrides
val keyPrefixed = K.libraryDependencies

val refDirect = deps
val refAlias = alias
val refOverridesDirect = overrides
val refOverridesAlias = overridesAlias
val refKeyPrefixed = keyPrefixed
val refCrossFile = KeyAliases.libDeps
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/KeyAliases.scala",
				Content: []byte(`
object KeyAliases {
  import _root_.sbt.Keys.{libraryDependencies => importedDeps}
  val libDeps = importedDeps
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
	}{
		{valName: "refDirect", wantKey: "libraryDependencies"},
		{valName: "refAlias", wantKey: "libraryDependencies"},
		{valName: "refOverridesDirect", wantKey: "dependencyOverrides"},
		{valName: "refOverridesAlias", wantKey: "dependencyOverrides"},
		{valName: "refKeyPrefixed", wantKey: "libraryDependencies"},
		{valName: "refCrossFile", wantKey: "libraryDependencies"},
	}

	for _, tt := range tests {
		t.Run(tt.valName, func(t *testing.T) {
			t.Parallel()
			key, ok := table.ResolveSettingAlias(ctx, findValExprNode(t, sbt, tt.valName))
			require.True(t, ok)
			assert.Equal(t, tt.wantKey, key)
		})
	}
}

func TestSymbolTablePackageObjectMerging(t *testing.T) {
	t.Parallel()

	depsFile := scala.SourceFile{
		Path: "project/Deps.scala",
		Content: []byte(`
package catalog
object Deps {
  val version = "1"
}
`),
	}
	baseFile := scala.SourceFile{
		Path: "project/Base.scala",
		Content: []byte(`
package shared
trait PkgBase {
  val inherited = "3"
}
object Helper {
  val fromImport = "4"
}
`),
	}
	pkgObjFile := scala.SourceFile{
		Path: "project/package.scala",
		Content: []byte(`
import shared.{Helper, PkgBase}
package object catalog extends PkgBase {
  val other = "2"
  val importedRef = Helper.fromImport
  val siblingRef = Deps.version
}
`),
	}

	orders := []struct {
		name  string
		files []scala.SourceFile
	}{
		{name: "sibling before package object", files: []scala.SourceFile{baseFile, depsFile, pkgObjFile}},
		{name: "package object before sibling", files: []scala.SourceFile{baseFile, pkgObjFile, depsFile}},
	}

	for _, tc := range orders {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, table := mustBuildTable(t,
				[]scala.SourceFile{
					{
						Path:    "build.sbt",
						Content: []byte("import catalog._\nval v = Deps.version\n"),
					},
				},
				tc.files,
			)

			ctx := table.FileContext(parsed.SbtFiles[0])

			verSym, ok := table.ResolveQualified(ctx, []string{"catalog", "Deps", "version"})
			require.True(t, ok)
			assert.Equal(t, `"1"`, symbolExprText(verSym))

			otherSym, ok := table.ResolveQualified(ctx, []string{"catalog", "other"})
			require.True(t, ok)
			assert.Equal(t, `"2"`, symbolExprText(otherSym))

			inheritedSym, ok := table.ResolveQualified(ctx, []string{"catalog", "inherited"})
			require.True(t, ok)
			assert.Equal(t, `"3"`, symbolExprText(inheritedSym))

			// Wildcard import of catalog sees both package-object members and sibling objects.
			importedOther, ok := table.Resolve(ctx, "other")
			require.True(t, ok)
			assert.Equal(t, `"2"`, symbolExprText(importedOther))

			importedDepsVer, ok := table.ResolveQualified(ctx, []string{"Deps", "version"})
			require.True(t, ok)
			assert.Equal(t, `"1"`, symbolExprText(importedDepsVer))

			// Defining EvalContext for symbols inside package object preserves file imports and sibling package visibility.
			importedRefSym, ok := table.ResolveQualified(ctx, []string{"catalog", "importedRef"})
			require.True(t, ok)
			fromImportSym, ok := table.ResolveQualified(importedRefSym.EvalContext(), []string{"Helper", "fromImport"})
			require.True(t, ok)
			assert.Equal(t, `"4"`, symbolExprText(fromImportSym))

			siblingRefSym, ok := table.ResolveQualified(ctx, []string{"catalog", "siblingRef"})
			require.True(t, ok)
			siblingDepsVer, ok := table.ResolveQualified(siblingRefSym.EvalContext(), []string{"Deps", "version"})
			require.True(t, ok)
			assert.Equal(t, `"1"`, symbolExprText(siblingDepsVer))
		})
	}
}

func TestSymbolTableManyUnindexedWildcardImportsPerformance(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import sbt._
import sbt.Keys._
import com.typesafe.sbt.SbtNativePackager._
import com.typesafe.sbt.packager.docker.DockerPlugin.autoImport._
import sbtassembly.AssemblyPlugin.autoImport._
import sbtbuildinfo.BuildInfoPlugin.autoImport._
import sbtrelease.ReleasePlugin.autoImport._
import sbtrelease.ReleaseStateTransformations._
import scalafix.sbt.ScalafixPlugin.autoImport._
import org.scalafmt.sbt.ScalafmtPlugin.autoImport._
import scoverage.ScoverageKeys._
import com.github.sbt.git.GitPlugin.autoImport._
import com.typesafe.tools.mima.plugin.MimaKeys._
import sbtcrossproject.CrossPlugin.autoImport._
import catalog.Versions
import Versions._
import com.eed3si9n.jarjarabrams.JarJarPlugin.autoImport._
import pl.project13.scala.sbt.JmhPlugin.autoImport._
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Catalog.scala",
				Content: []byte(`
package catalog
object Versions {
  val cats = "2.12.0"
}
`),
			},
		},
	)

	ctx := table.FileContext(parsed.SbtFiles[0])

	start := time.Now()
	_, ok := table.Resolve(ctx, "definitelyUnknownIdentifier")
	elapsed := time.Since(start)
	assert.False(t, ok)
	assert.Less(t, elapsed, 100*time.Millisecond, "unresolved lookup across many external wildcard imports should not blow up factorially")

	// Chained import mixed among unindexed external wildcard imports still resolves.
	catsSym, ok := table.Resolve(ctx, "cats")
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, symbolExprText(catsSym))
}

func TestSymbolTableShadowingHeadStopsRootScopeFallback(t *testing.T) {
	t.Parallel()

	t.Run("local val alias shadows root object", func(t *testing.T) {
		t.Parallel()

		parsed, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
val Versions = OtherVersions
`),
				},
			},
			[]scala.SourceFile{
				{
					Path: "project/Versions.scala",
					Content: []byte(`
object Versions {
  val cats = "1"
}
`),
				},
			},
		)

		ctx := table.FileContext(parsed.SbtFiles[0])

		// Local val Versions shadows project-level object Versions; must not fall back to RootScope.
		_, ok := table.ResolveQualified(ctx, []string{"Versions", "cats"})
		assert.False(t, ok)

		// Explicit _root_ still reaches project-level object Versions.
		rootedSym, ok := table.ResolveQualified(ctx, []string{"_root_", "Versions", "cats"})
		require.True(t, ok)
		assert.Equal(t, `"1"`, symbolExprText(rootedSym))
	})

	t.Run("local object without member shadows root object", func(t *testing.T) {
		t.Parallel()

		parsed, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
object Versions {
  val other = "2"
}
`),
				},
			},
			[]scala.SourceFile{
				{
					Path: "project/Versions.scala",
					Content: []byte(`
object Versions {
  val cats = "1"
}
`),
				},
			},
		)

		ctx := table.FileContext(parsed.SbtFiles[0])

		otherSym, ok := table.ResolveQualified(ctx, []string{"Versions", "other"})
		require.True(t, ok)
		assert.Equal(t, `"2"`, symbolExprText(otherSym))

		// Missing member on shadowing local object Versions must not fall back to RootScope's Versions.
		_, ok = table.ResolveQualified(ctx, []string{"Versions", "cats"})
		assert.False(t, ok)

		rootedSym, ok := table.ResolveQualified(ctx, []string{"_root_", "Versions", "cats"})
		require.True(t, ok)
		assert.Equal(t, `"1"`, symbolExprText(rootedSym))
	})
}

func TestSymbolTablePackageObjectSelfQualifiedSiblingLookup(t *testing.T) {
	t.Parallel()

	t.Run("top-level package object", func(t *testing.T) {
		t.Parallel()

		parsed, table := mustBuildTable(t,
			[]scala.SourceFile{
				{Path: "build.sbt", Content: []byte("val v = catalog.selected\n")},
			},
			[]scala.SourceFile{
				{
					Path: "project/Deps.scala",
					Content: []byte(`
package catalog
object Deps {
  val version = "1"
}
`),
				},
				{
					Path: "project/package.scala",
					Content: []byte(`
package object catalog {
  val other = "2"
  val selected = catalog.Deps.version
}
`),
				},
			},
		)

		ctx := table.FileContext(parsed.SbtFiles[0])
		selectedSym, ok := table.ResolveQualified(ctx, []string{"catalog", "selected"})
		require.True(t, ok)

		// Resolving catalog.Deps.version from within package object catalog's own file resolves sibling Deps.
		verSym, ok := table.ResolveQualified(selectedSym.EvalContext(), []string{"catalog", "Deps", "version"})
		require.True(t, ok)
		assert.Equal(t, `"1"`, symbolExprText(verSym))

		// Package object's own members also remain accessible via catalog.<member>.
		otherSym, ok := table.ResolveQualified(selectedSym.EvalContext(), []string{"catalog", "other"})
		require.True(t, ok)
		assert.Equal(t, `"2"`, symbolExprText(otherSym))
	})

	t.Run("nested package object", func(t *testing.T) {
		t.Parallel()

		parsed, table := mustBuildTable(t,
			[]scala.SourceFile{
				{Path: "build.sbt", Content: []byte("val v = com.example.catalog.selected\n")},
			},
			[]scala.SourceFile{
				{
					Path: "project/Deps.scala",
					Content: []byte(`
package com.example.catalog
object Deps {
  val version = "1"
}
`),
				},
				{
					Path: "project/package.scala",
					Content: []byte(`
package com.example
package object catalog {
  val selected = catalog.Deps.version
}
`),
				},
			},
		)

		ctx := table.FileContext(parsed.SbtFiles[0])
		selectedSym, ok := table.ResolveQualified(ctx, []string{"com", "example", "catalog", "selected"})
		require.True(t, ok)

		verSym, ok := table.ResolveQualified(selectedSym.EvalContext(), []string{"catalog", "Deps", "version"})
		require.True(t, ok)
		assert.Equal(t, `"1"`, symbolExprText(verSym))
	})
}
