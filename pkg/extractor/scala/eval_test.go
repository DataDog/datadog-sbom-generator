package scala_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvalStringsAndInterpolation(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
val major = "2"
val minor = "13"
val plain = "hello \"world\"\nline2\t\u0041"
val concat = major + "." + minor + ".14"
val interpSimple = s"$major.$minor.14"
val interpBlock = s"${major + "." + minor}-RC1-$$"
val interpTriple = s"""v=$major
  |m=$minor""".stripMargin
val rawStr = raw"a\nb-$major"
val tripleVerbatim = """  |line1
  |line2""".stripMargin
val customMargin = """  #one
  #two""".stripMargin('#')
val trimmed = "  2.13.14  ".trim
val unresolvedInterp = s"$major-$doesNotExist"
val unresolvedConcat = major + doesNotExist
`),
			},
		},
		nil,
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	cases := []struct {
		name   string
		want   string
		wantOK bool
	}{
		{"plain", "hello \"world\"\nline2\tA", true},
		{"concat", "2.13.14", true},
		{"interpSimple", "2.13.14", true},
		{"interpBlock", "2.13-RC1-$", true},
		{"interpTriple", "v=2\nm=13", true},
		{"rawStr", "a\\nb-2", true},
		{"tripleVerbatim", "line1\nline2", true},
		{"customMargin", "one\ntwo", true},
		{"trimmed", "2.13.14", true},
		{"unresolvedInterp", "", false},
		{"unresolvedConcat", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := eval.EvalString(ctx, findValExprNode(t, sbt, tc.name))
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestEvalDefSettingValueAndBlocks(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
val baseVer = Def.setting("2.12.0")
val taskVer = Def.task("3.0.0")
val blockSetting = Def.setting {
  val prefix = "1.4"
  val (a, b) = (".", "3")
  prefix + a + b
}
val unwrapped = baseVer.value
val unwrappedTask = taskVer.value
val unwrappedBlock = blockSetting.value
`),
			},
		},
		nil,
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	v, ok := eval.EvalString(ctx, findValExprNode(t, sbt, "unwrapped"))
	require.True(t, ok)
	assert.Equal(t, "2.12.0", v)

	v, ok = eval.EvalString(ctx, findValExprNode(t, sbt, "unwrappedTask"))
	require.True(t, ok)
	assert.Equal(t, "3.0.0", v)

	v, ok = eval.EvalString(ctx, findValExprNode(t, sbt, "unwrappedBlock"))
	require.True(t, ok)
	assert.Equal(t, "1.4.3", v)
}

func TestEvalListOpsAndMap(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import Helpers._
val emptyNil = Nil
val emptyTyped = Seq.empty[String]
val seqConcat = Seq("a", "b") ++ List("c") ++ Vector("d")
val consList = "x" :: "y" :: Nil
val prependAppend = "first" +: Seq("mid") :+ "last"
val headVal = seqConcat.head
val lastVal = seqConcat.last
val flattened = Seq(Seq("1", "2"), List("3")).flatten
val mapLambda = Seq("core", "generic").map(m => s"circe-$m")
val mapTypedLambda = Seq("core", "parser").map((m: String) => "circe-" + m)
val mapBlockLambda = Seq("a", "b").map { x => x + "!" }
val mapCaseBlock = Seq("a", "b").map { case x => "c-" + x }
val mapDefRef = Seq("core", "generic").map(prefixed)
val mapQualDefRef = Seq("core", "generic").map(Helpers.withDefault)
val mapPlaceholder = Seq("a", "b").map("pre-" + _)
val mapPlaceholderCall = Seq("core", "parser").map(prefixed(_))
val mapInfix = Seq("x", "y") map (v => v + "1")
val curriedRes = Helpers.join("org")("art")
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Helpers.scala",
				Content: []byte(`
object Helpers {
  val defaultVer = "0.14.9"
  def prefixed(name: String) = s"lib-$name"
  def withDefault(name: String, ver: String = defaultVer) = s"$name:$ver"
  def join(a: String)(b: String) = s"$a/$b"
}
`),
			},
		},
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	listCases := []struct {
		name string
		want []string
	}{
		{"emptyNil", []string{}},
		{"emptyTyped", []string{}},
		{"seqConcat", []string{"a", "b", "c", "d"}},
		{"consList", []string{"x", "y"}},
		{"prependAppend", []string{"first", "mid", "last"}},
		{"flattened", []string{"1", "2", "3"}},
		{"mapLambda", []string{"circe-core", "circe-generic"}},
		{"mapTypedLambda", []string{"circe-core", "circe-parser"}},
		{"mapBlockLambda", []string{"a!", "b!"}},
		{"mapCaseBlock", []string{"c-a", "c-b"}},
		{"mapDefRef", []string{"lib-core", "lib-generic"}},
		{"mapQualDefRef", []string{"core:0.14.9", "generic:0.14.9"}},
		{"mapPlaceholder", []string{"pre-a", "pre-b"}},
		{"mapPlaceholderCall", []string{"lib-core", "lib-parser"}},
		{"mapInfix", []string{"x1", "y1"}},
	}

	for _, tc := range listCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := eval.EvalStringList(ctx, findValExprNode(t, sbt, tc.name))
			require.True(t, ok, "expected %s to evaluate", tc.name)
			assert.Equal(t, tc.want, got)
		})
	}

	head, ok := eval.EvalString(ctx, findValExprNode(t, sbt, "headVal"))
	require.True(t, ok)
	assert.Equal(t, "a", head)

	last, ok := eval.EvalString(ctx, findValExprNode(t, sbt, "lastVal"))
	require.True(t, ok)
	assert.Equal(t, "d", last)

	curried, ok := eval.EvalString(ctx, findValExprNode(t, sbt, "curriedRes"))
	require.True(t, ok)
	assert.Equal(t, "org/art", curried)
}

func TestEvalGetOrElseDefaults(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
val g1 = sys.props.getOrElse("scala.ver", "2.13.14")
val g2 = sys.env.getOrElse("SCALA_VER", "3.3.3")
val g3 = sys.props.get("scala.ver").getOrElse("2.13.15")
val g4 = sys.env.get("SCALA_VER").getOrElse("3.3.4")
val g5 = System.getProperty("scala.ver", "2.12.19")
val g6 = None.getOrElse("fallback-none")
val g7 = Some("explicit").getOrElse("fallback-some")
val g8 = Option("present").getOrElse("fallback-opt")
val g9 = Option(null).getOrElse("fallback-null")
val g10 = Option(System.getenv("MY_VER")).getOrElse("fallback-env")
val g11 = OptCatalog.someLocal.getOrElse("fallback-cross")
val g12 = OptCatalog.envOpt.getOrElse("fallback-cross-env")
val g13 = Seq("first", "second").headOption.getOrElse("empty")
val g14 = Nil.headOption.getOrElse("empty-nil")
val u1 = sys.props("scala.ver")
val u2 = sys.env("SCALA_VER")
val u3 = System.getenv("SCALA_VER")
val u4 = System.getProperty("scala.ver")
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/OptCatalog.scala",
				Content: []byte(`
object OptCatalog {
  private val inner = "cross-val"
  val someLocal = Some(inner)
  val envOpt = sys.env.get("CROSS_VER")
}
`),
			},
		},
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	cases := []struct {
		name   string
		want   string
		wantOK bool
	}{
		{"g1", "2.13.14", true},
		{"g2", "3.3.3", true},
		{"g3", "2.13.15", true},
		{"g4", "3.3.4", true},
		{"g5", "2.12.19", true},
		{"g6", "fallback-none", true},
		{"g7", "explicit", true},
		{"g8", "present", true},
		{"g9", "fallback-null", true},
		{"g10", "fallback-env", true},
		{"g11", "cross-val", true},
		{"g12", "fallback-cross-env", true},
		{"g13", "first", true},
		{"g14", "empty-nil", true},
		{"u1", "", false},
		{"u2", "", false},
		{"u3", "", false},
		{"u4", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := eval.EvalString(ctx, findValExprNode(t, sbt, tc.name))
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestEvalScalaVersionAndCrossScalaVersions(t *testing.T) {
	t.Parallel()

	t.Run("precedence across Global, ThisBuild, root, commonSettings, and subprojects", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
Global / scalaVersion := "2.12.18"
ThisBuild / scalaVersion := "2.13.14"
ThisBuild / crossScalaVersions := Seq("2.13.14", "3.3.3")
lazy val commonSettings = Seq(
  scalaVersion := "2.13.15",
  crossScalaVersions := List("2.13.15", "3.3.4")
)
lazy val core = (project in file("core")).settings(commonSettings)
lazy val api = project.in(file("api")).settings(commonSettings).settings(
  scalaVersion := "3.4.2"
)
lazy val legacy = (project in file("legacy"))
legacy / scalaVersion := "2.12.19"
lazy val inherited = (project in file("inherited"))
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		v, ok := eval.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		v, ok = eval.ScalaVersion("core")
		require.True(t, ok)
		assert.Equal(t, "2.13.15", v)

		v, ok = eval.ScalaVersion("api")
		require.True(t, ok)
		assert.Equal(t, "3.4.2", v)

		v, ok = eval.ScalaVersion("legacy")
		require.True(t, ok)
		assert.Equal(t, "2.12.19", v)

		v, ok = eval.ScalaVersion("inherited")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		cross, ok := eval.CrossScalaVersions("")
		require.True(t, ok)
		assert.Equal(t, []string{"2.13.14", "3.3.3"}, cross)

		cross, ok = eval.CrossScalaVersions("core")
		require.True(t, ok)
		assert.Equal(t, []string{"2.13.15", "3.3.4"}, cross)
	})

	t.Run("inThisBuild, legacy in syntax, aliases, and crossScalaVersions.value.head", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
val svKey = scalaVersion
val buildSettings = Seq(crossScalaVersions := Seq("2.13.14"))
inThisBuild(buildSettings)
crossScalaVersions in ThisBuild ++= Seq("3.3.3")
ThisBuild / crossScalaVersions += "3.4.0"
svKey in ThisBuild := crossScalaVersions.value.head
scalaVersion in sub := "3.3.3"
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		cross, ok := eval.CrossScalaVersions("")
		require.True(t, ok)
		assert.Equal(t, []string{"2.13.14", "3.3.3", "3.4.0"}, cross)

		v, ok := eval.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		v, ok = eval.ScalaVersion("sub")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", v)
	})

	t.Run("root file(.) project setting applies to root but not other subprojects", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
ThisBuild / scalaVersion := "2.13.14"
lazy val root = (project in file(".")).settings(scalaVersion := "3.3.3")
lazy val worker = (project in file("worker"))
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		v, ok := eval.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", v)

		v, ok = eval.ScalaVersion("worker")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
	})
}

func TestResolveExprAndExpandSeqHandoff(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import Catalog._
val single = Def.setting(catsExpr).value
val expanded = Seq("core", "generic").map(circeExpr) ++ List(Option(null).getOrElse(catsExpr))
val mappedPlaceholder = Seq("a", "b").map("com.example" %% _ % "1.0")
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Catalog.scala",
				Content: []byte(`
object Catalog {
  val catsV = "2.12.0"
  val circeV = "0.14.9"
  val catsExpr = "org.typelevel" %% "cats-core" % catsV
  def circeExpr(mod: String) = "io.circe" %% s"circe-$mod" % circeV
}
`),
			},
		},
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	// ResolveExpr unwraps Def.setting(...).value -> catsExpr in Catalog scope.
	bound, ok := eval.ResolveExpr(ctx, findValExprNode(t, sbt, "single"))
	require.True(t, ok)
	assert.Equal(t, "project/Catalog.scala", bound.File.Path)
	assert.Equal(t, []string{"Catalog"}, bound.Scope)
	assert.Equal(t, "infix_expression", bound.Node.Kind())
	// Evaluating the right operand of `%` inside bound.Context() resolves Catalog.catsV.
	ver, vok := eval.EvalString(bound.Context(), bound.Node.ChildByFieldName("right"))
	require.True(t, vok)
	assert.Equal(t, "2.12.0", ver)

	// ExpandSeq expands .map(circeExpr) ++ List(Option(null).getOrElse(catsExpr)) with Env preserved.
	items, ok := eval.ExpandSeq(ctx, findValExprNode(t, sbt, "expanded"))
	require.True(t, ok)
	require.Len(t, items, 3)
	// Item 0: circeExpr("core") -> artifact evaluates to "circe-core", version to "0.14.9".
	left0 := items[0].Node.ChildByFieldName("left")
	art0, ok := eval.EvalString(items[0].Context(), left0.ChildByFieldName("right"))
	require.True(t, ok)
	assert.Equal(t, "circe-core", art0)
	ver0, ok := eval.EvalString(items[0].Context(), items[0].Node.ChildByFieldName("right"))
	require.True(t, ok)
	assert.Equal(t, "0.14.9", ver0)
	// Item 1: circeExpr("generic") -> "circe-generic".
	left1 := items[1].Node.ChildByFieldName("left")
	art1, ok := eval.EvalString(items[1].Context(), left1.ChildByFieldName("right"))
	require.True(t, ok)
	assert.Equal(t, "circe-generic", art1)
	// Item 2: catsExpr -> version "2.12.0".
	ver2, ok := eval.EvalString(items[2].Context(), items[2].Node.ChildByFieldName("right"))
	require.True(t, ok)
	assert.Equal(t, "2.12.0", ver2)

	// ExpandSeq with placeholder `_` binds Env["_"] for downstream evaluation.
	pItems, ok := eval.ExpandSeq(ctx, findValExprNode(t, sbt, "mappedPlaceholder"))
	require.True(t, ok)
	require.Len(t, pItems, 2)
	pArt0, ok := eval.EvalString(pItems[0].Context(), pItems[0].Node.ChildByFieldName("left").ChildByFieldName("right"))
	require.True(t, ok)
	assert.Equal(t, "a", pArt0)
	pArt1, ok := eval.EvalString(pItems[1].Context(), pItems[1].Node.ChildByFieldName("left").ChildByFieldName("right"))
	require.True(t, ok)
	assert.Equal(t, "b", pArt1)
}

func TestEvalCyclesDepthAndUnresolvedGuards(t *testing.T) {
	t.Parallel()

	// Build a deep chain exceeding maxEvalDepth (64).
	var deepBuf strings.Builder
	deepBuf.WriteString("val d0 = \"leaf\"\n")
	for i := 1; i <= 80; i++ {
		fmt.Fprintf(&deepBuf, "val d%d = d%d\n", i, i-1)
	}

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
val self = self
val mutA = mutB
val mutB = mutA
def rec(x: String): String = rec(x)
val recCall = rec("a")
def recMap(x: String): Seq[String] = Seq(x).map(recMap)
val recMapCall = recMap("a")
val dynamicCall = someRuntimeMethod("x")
ThisBuild / scalaVersion := crossScalaVersions.value.head
ThisBuild / crossScalaVersions := Seq(scalaVersion.value)
` + deepBuf.String()),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Cycles.scala",
				Content: []byte(`
trait CycleA extends CycleB
trait CycleB extends CycleA
object ImpA { import ImpB._ }
object ImpB { import ImpA._ }
`),
			},
		},
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	for _, name := range []string{"self", "mutA", "recCall", "recMapCall", "dynamicCall", "d80"} {
		v := eval.Eval(ctx, findValExprNode(t, sbt, name))
		assert.False(t, v.IsResolved(), "expected %s to be unresolved", name)
	}

	// Cycles in ResolveExpr return false cleanly.
	_, ok := eval.ResolveExpr(ctx, findValExprNode(t, sbt, "self"))
	assert.False(t, ok)
	_, ok = eval.ResolveExpr(ctx, findValExprNode(t, sbt, "mutA"))
	assert.False(t, ok)

	// Inheritance and import cycles terminate without infinite recursion.
	_, ok = table.ResolveQualified(ctx, []string{"CycleA", "missing"})
	assert.False(t, ok)
	_, ok = table.ResolveQualified(ctx, []string{"ImpA", "missing"})
	assert.False(t, ok)

	// Mutual cycle between scalaVersion and crossScalaVersions terminates gracefully.
	_, ok = eval.ScalaVersion("")
	assert.False(t, ok)
	_, ok = eval.CrossScalaVersions("")
	assert.False(t, ok)
}

func TestEvalScala3IndentedBlocks(t *testing.T) {
	t.Parallel()

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
val simple =
  "abc"

val multi =
  val prefix = "1.2"
  val suffix = ".3"
  prefix + suffix

val seqVal =
  Seq("a", "b")

def helper(m: String) =
  s"lib-$m"

val fromDef = helper("core")

val mapped = Seq("x", "y").map:
  v => s"p-$v"

val defSetting = Def.setting:
  val base = "2.13"
  base + ".14"
`),
			},
		},
		nil,
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	v, ok := eval.EvalString(ctx, findValExprNode(t, sbt, "simple"))
	require.True(t, ok)
	assert.Equal(t, "abc", v)

	v, ok = eval.EvalString(ctx, findValExprNode(t, sbt, "multi"))
	require.True(t, ok)
	assert.Equal(t, "1.2.3", v)

	list, ok := eval.EvalStringList(ctx, findValExprNode(t, sbt, "seqVal"))
	require.True(t, ok)
	assert.Equal(t, []string{"a", "b"}, list)

	items, ok := eval.ExpandSeq(ctx, findValExprNode(t, sbt, "seqVal"))
	require.True(t, ok)
	assert.Len(t, items, 2)

	v, ok = eval.EvalString(ctx, findValExprNode(t, sbt, "fromDef"))
	require.True(t, ok)
	assert.Equal(t, "lib-core", v)

	list, ok = eval.EvalStringList(ctx, findValExprNode(t, sbt, "mapped"))
	require.True(t, ok)
	assert.Equal(t, []string{"p-x", "p-y"}, list)

	v, ok = eval.EvalString(ctx, findValExprNode(t, sbt, "defSetting"))
	require.True(t, ok)
	assert.Equal(t, "2.13.14", v)
}

func TestEvalBooleansAndMaxListItemsGuard(t *testing.T) {
	t.Parallel()

	// Double a 1-element Seq 14 times -> 16384 items (> maxListItems = 10000).
	var listBuf strings.Builder
	listBuf.WriteString("val bTrue = true\n")
	listBuf.WriteString("val bFalse = false\n")
	listBuf.WriteString("val bInterp = s\"t=$bTrue,f=$bFalse\"\n")
	listBuf.WriteString("val l0 = Seq(\"a\")\n")
	for i := 1; i <= 14; i++ {
		fmt.Fprintf(&listBuf, "val l%d = l%d ++ l%d\n", i, i-1, i-1)
	}

	parsed, table := mustBuildTable(t,
		[]scala.SourceFile{{Path: "build.sbt", Content: []byte(listBuf.String())}},
		nil,
	)

	sbt := parsed.SbtFiles[0]
	ctx := table.FileContext(sbt)
	eval := scala.NewEvaluator(table)

	vt := eval.Eval(ctx, findValExprNode(t, sbt, "bTrue"))
	assert.Equal(t, scala.ValueBool, vt.Kind)
	assert.True(t, vt.Bool)

	vf := eval.Eval(ctx, findValExprNode(t, sbt, "bFalse"))
	assert.Equal(t, scala.ValueBool, vf.Kind)
	assert.False(t, vf.Bool)

	interp, ok := eval.EvalString(ctx, findValExprNode(t, sbt, "bInterp"))
	require.True(t, ok)
	assert.Equal(t, "t=true,f=false", interp)

	// l13 has 8192 items (under limit), l14 would have 16384 items (exceeds maxListItems).
	under, ok := eval.EvalStringList(ctx, findValExprNode(t, sbt, "l13"))
	require.True(t, ok)
	assert.Len(t, under, 8192)

	over := eval.Eval(ctx, findValExprNode(t, sbt, "l14"))
	assert.False(t, over.IsResolved())

	_, ok = eval.ExpandSeq(ctx, findValExprNode(t, sbt, "l14"))
	assert.False(t, ok)
}
