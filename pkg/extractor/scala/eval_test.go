package scala_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func evalValString(t *testing.T, sbtSrc string, valName string) (string, bool) {
	t.Helper()

	build := parseTestBuild(t, nil, map[string]string{"build.sbt": sbtSrc})
	st := scala.NewSymbolTable(build)
	eval := scala.NewEvaluator(st)
	sbt := build.SbtFiles[0]
	b, ok := st.Resolve(sbt, "", valName)
	require.True(t, ok, "expected val %q to be indexed", valName)

	return eval.EvalString(b.File, b.Scope, b.ValueNode)
}

func evalValStringSeq(t *testing.T, sbtSrc string, valName string) ([]string, bool) {
	t.Helper()

	build := parseTestBuild(t, nil, map[string]string{"build.sbt": sbtSrc})
	st := scala.NewSymbolTable(build)
	eval := scala.NewEvaluator(st)
	sbt := build.SbtFiles[0]
	b, ok := st.Resolve(sbt, "", valName)
	require.True(t, ok, "expected val %q to be indexed", valName)

	return eval.EvalStringSeq(b.File, b.Scope, b.ValueNode)
}

func TestEvaluator_Strings(t *testing.T) {
	t.Parallel()

	projectFiles := map[string]string{
		"Versions.scala": `
object Versions {
  val major = "2"
  val minor = "13"
  val patch = "14"
  val scala213 = s"$major.$minor.${patch}"
  val value = "literal-value-member"
}
`,
	}

	sbtSrc := `
val quoted = "hello\nworld\t\u0041\\\""
val triple = """verbatim\nline"""
val interpExpr = s"${Versions.major}.${Versions.minor}-$$-done"
val interpTriple = s"""${Versions.major}\n$$"""
val interpTripleTab = s"""a\tb"""
val seqHead = Seq("2.13.14", "3.3.3").head
val concat = "2." + Versions.minor + "." + Versions.patch
val envDefault = sys.env.getOrElse("SCALA_VER", Versions.scala213)
val envDefaultCommented = sys.env.getOrElse(
  // env var name
  "SCALA_VER",
  /* default fallback */ Versions.scala213
)
val propsDefault = scala.sys.props.getOrElse("scala.ver", "3.3.3")
val unwrapVal = (Versions.scala213: String).value
val blockVal = { Versions.scala213 }
val indentedVal =
  "2.13.14"
val memberNamedValue = Versions.value
val dag = s"${Versions.major}-${Versions.major}"
`

	tests := []struct {
		name string
		want string
	}{
		{"quoted", "hello\nworld\tA\\\""},
		{"triple", "verbatim\\nline"},
		{"interpExpr", "2.13-$-done"},
		{"interpTriple", "2\n$"},
		{"interpTripleTab", "a\tb"},
		{"seqHead", "2.13.14"},
		{"concat", "2.13.14"},
		{"envDefault", "2.13.14"},
		{"envDefaultCommented", "2.13.14"},
		{"propsDefault", "3.3.3"},
		{"unwrapVal", "2.13.14"},
		{"blockVal", "2.13.14"},
		{"indentedVal", "2.13.14"},
		{"memberNamedValue", "literal-value-member"},
		{"dag", "2-2"},
	}

	build := parseTestBuild(t, projectFiles, map[string]string{"build.sbt": sbtSrc})
	st := scala.NewSymbolTable(build)
	eval := scala.NewEvaluator(st)
	sbt := build.SbtFiles[0]

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, ok := st.Resolve(sbt, "", tt.name)
			require.True(t, ok)
			got, ok := eval.EvalString(b.File, b.Scope, b.ValueNode)
			require.True(t, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEvaluator_Sequences(t *testing.T) {
	t.Parallel()

	projectFiles := map[string]string{
		"Versions.scala": `
object Versions {
  val v212 = "2.12.20"
  val v213 = "2.13.14"
  val v3 = "3.3.3"
  val base = Seq(v212, v213)
}
`,
	}

	sbtSrc := `
val seqLit = Seq("a", "b")
val listLit = List[String]("a", "b")
val vecApply = scala.collection.immutable.Vector.apply("x", "y")
val emptyNil = Nil
val emptyTyped = Seq.empty[String]
val emptyUntyped = List.empty
val assembled = "2.11.12" +: Versions.base :+ Versions.v3
val concatenated = Versions.base ++ Vector(Versions.v3)
val varargScala2 = Seq(Versions.base: _*)
val varargScala3 = List(Versions.base*)
val unwrappedSeq = Versions.base.value
val consList = Versions.v212 :: Versions.v213 :: Nil
val commentedSeq = Seq(
  // Scala 2.13
  "2.13.14",
  /* Scala 3 */ "3.3.3"
)
`

	tests := []struct {
		name string
		want []string
	}{
		{"seqLit", []string{"a", "b"}},
		{"listLit", []string{"a", "b"}},
		{"vecApply", []string{"x", "y"}},
		{"emptyNil", []string{}},
		{"emptyTyped", []string{}},
		{"emptyUntyped", []string{}},
		{"assembled", []string{"2.11.12", "2.12.20", "2.13.14", "3.3.3"}},
		{"concatenated", []string{"2.12.20", "2.13.14", "3.3.3"}},
		{"varargScala2", []string{"2.12.20", "2.13.14"}},
		{"varargScala3", []string{"2.12.20", "2.13.14"}},
		{"unwrappedSeq", []string{"2.12.20", "2.13.14"}},
		{"consList", []string{"2.12.20", "2.13.14"}},
		{"commentedSeq", []string{"2.13.14", "3.3.3"}},
	}

	build := parseTestBuild(t, projectFiles, map[string]string{"build.sbt": sbtSrc})
	st := scala.NewSymbolTable(build)
	eval := scala.NewEvaluator(st)
	sbt := build.SbtFiles[0]

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, ok := st.Resolve(sbt, "", tt.name)
			require.True(t, ok)
			got, ok := eval.EvalStringSeq(b.File, b.Scope, b.ValueNode)
			require.True(t, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEvaluator_CyclesDepthAndDegradation(t *testing.T) {
	t.Parallel()

	t.Run("direct and indirect cycles degrade cleanly", func(t *testing.T) {
		t.Parallel()

		sbt := `
val self = self
val a = b
val b = a
val seqA = seqB ++ Seq("x")
val seqB = seqA ++ Seq("y")
`
		_, ok := evalValString(t, sbt, "self")
		assert.False(t, ok)
		_, ok = evalValString(t, sbt, "a")
		assert.False(t, ok)
		_, ok = evalValStringSeq(t, sbt, "seqA")
		assert.False(t, ok)
	})

	t.Run("deep recursion stops at depth limit", func(t *testing.T) {
		t.Parallel()

		var sb strings.Builder
		sb.WriteString("val v0 = \"end\"\n")
		for i := 1; i <= 40; i++ {
			fmt.Fprintf(&sb, "val v%d = v%d\n", i, i-1)
		}
		_, ok := evalValString(t, sb.String(), "v40")
		assert.False(t, ok)
	})

	t.Run("unsupported and dynamic expressions degrade cleanly", func(t *testing.T) {
		t.Parallel()

		sbt := `
val ifExpr = if (true) "2.13.14" else "3.3.3"
val matchExpr = "a" match { case _ => "2.13.14" }
val unknownRef = doesNotExist
val badInterp = s"$doesNotExist"
val rawInterp = raw"2.13.14"
val mapExpr = Map("k" -> "v")("k")
val multiBlock = { val tmp = "1"; tmp }
val multiIndented =
  val tmp = "1"
  tmp
val badSeq = Seq("2.13.14", doesNotExist)
`
		for _, name := range []string{"ifExpr", "matchExpr", "unknownRef", "badInterp", "rawInterp", "mapExpr", "multiBlock", "multiIndented"} {
			got, ok := evalValString(t, sbt, name)
			assert.False(t, ok, "expected %s to be unresolved", name)
			assert.Empty(t, got)
		}
		gotSeq, ok := evalValStringSeq(t, sbt, "badSeq")
		assert.False(t, ok)
		assert.Nil(t, gotSeq)
	})
}

func TestEvaluator_DefsSettingMapAndScalaContext(t *testing.T) {
	t.Parallel()

	projectFiles := map[string]string{
		"Deps.scala": `
object Deps {
  def catsVersion = "2.12.0"
  def modules(): Seq[String] = Seq("core", "kernel")
  val settingVer = Def.setting("1.5.0")
  val settingBlock = sbt.Def.setting {
    "2.0.0"
  }
  val settingSeq = Def.setting(Seq("a", "b"))
}
`,
	}
	sbtSrc := `
val fromDef = Deps.catsVersion
val fromDefCall = Deps.modules()
val fromSetting = Deps.settingVer
val fromSettingBlock = Deps.settingBlock
val fromSettingSeq = Deps.settingSeq
val mappedPlaceholder = Deps.modules().map("cats-" + _)
val mappedLambda = Seq("core", "kernel").map(m => s"cats-$m")
val mappedTypedLambda = Seq("core", "kernel").map((m: String) => "cats-" + m)
val mappedBraced = Seq("core", "kernel").map { m => "cats-" + m }
val mappedCase = Seq("core", "kernel").map { case m => "cats-" + m }
val mappedInfix = Seq("core", "kernel") map ("cats-" + _)
val mappedChained = Seq("core", "kernel").map("cats-" + _).map(_ + "-lib")
val mappedBadFn = Seq("core").map(unknownHelper)
val mappedTwoWildcards = Seq("core").map(_ + _)
val mappedGuardedCase = Seq("core").map { case m if m.nonEmpty => m }
val scalaVerVal = scalaVersion.value
val scalaBinVal = scalaBinaryVersion.value
val scalaVerInterp = s"reflect-${scalaVersion.value}"
`

	build := parseTestBuild(t, projectFiles, map[string]string{"build.sbt": sbtSrc})
	st := scala.NewSymbolTable(build)
	eval := scala.NewEvaluator(st)
	sbt := build.SbtFiles[0]

	strCases := []struct {
		name string
		want string
	}{
		{"fromDef", "2.12.0"},
		{"fromSetting", "1.5.0"},
		{"fromSettingBlock", "2.0.0"},
	}
	for _, tt := range strCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, ok := st.Resolve(sbt, "", tt.name)
			require.True(t, ok)
			got, file, node, ok := eval.EvalRefStringWithNode(scala.ExprRef{Node: b.ValueNode, File: b.File, Scope: b.Scope})
			require.True(t, ok)
			assert.Equal(t, tt.want, got)
			assert.NotNil(t, file)
			assert.NotNil(t, node)
		})
	}

	seqCases := []struct {
		name string
		want []string
	}{
		{"fromDefCall", []string{"core", "kernel"}},
		{"fromSettingSeq", []string{"a", "b"}},
		{"mappedPlaceholder", []string{"cats-core", "cats-kernel"}},
		{"mappedLambda", []string{"cats-core", "cats-kernel"}},
		{"mappedTypedLambda", []string{"cats-core", "cats-kernel"}},
		{"mappedBraced", []string{"cats-core", "cats-kernel"}},
		{"mappedCase", []string{"cats-core", "cats-kernel"}},
		{"mappedInfix", []string{"cats-core", "cats-kernel"}},
		{"mappedChained", []string{"cats-core-lib", "cats-kernel-lib"}},
	}
	for _, tt := range seqCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, ok := st.Resolve(sbt, "", tt.name)
			require.True(t, ok)
			got, ok := eval.EvalStringSeq(b.File, b.Scope, b.ValueNode)
			require.True(t, ok)
			assert.Equal(t, tt.want, got)
		})
	}

	for _, bad := range []string{"mappedBadFn", "mappedTwoWildcards", "mappedGuardedCase"} {
		t.Run(bad, func(t *testing.T) {
			t.Parallel()
			b, ok := st.Resolve(sbt, "", bad)
			require.True(t, ok)
			got, ok := eval.EvalExprSeq(b.File, b.Scope, b.ValueNode)
			assert.False(t, ok)
			assert.Nil(t, got)
		})
	}

	t.Run("scalaVersion.value and scalaBinaryVersion.value context", func(t *testing.T) {
		t.Parallel()
		evalWithScala := eval.WithScalaVersion("2.13.14")

		for _, tc := range []struct {
			name string
			want string
		}{
			{"scalaVerVal", "2.13.14"},
			{"scalaBinVal", "2.13"},
			{"scalaVerInterp", "reflect-2.13.14"},
		} {
			b, ok := st.Resolve(sbt, "", tc.name)
			require.True(t, ok)
			_, ok = eval.EvalString(b.File, b.Scope, b.ValueNode)
			assert.False(t, ok)
			got, ok := evalWithScala.EvalString(b.File, b.Scope, b.ValueNode)
			require.True(t, ok)
			assert.Equal(t, tc.want, got)
		}
	})

	t.Run("qualified ThisBuild and Global scalaVersion.value reads honor their named scope", func(t *testing.T) {
		t.Parallel()

		qBuild := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
val projVer = scalaVersion.value
val projBin = scalaBinaryVersion.value
val tbVer = (ThisBuild / scalaVersion).value
val tbBin = (ThisBuild / scalaBinaryVersion).value
val glVer = (Global / scalaVersion).value
val glBin = (Global / scalaBinaryVersion).value
`,
		})
		qST := scala.NewSymbolTable(qBuild)
		qSbt := qBuild.SbtFiles[0]
		scopedEval := scala.NewEvaluator(qST).WithScopedScalaVersions("3.3.3", "2.13.14", "2.12.20")
		projectOnlyEval := scala.NewEvaluator(qST).WithScalaVersion("3.3.3")

		for _, tc := range []struct {
			name       string
			wantScoped string
			projOnlyOK bool
		}{
			{"projVer", "3.3.3", true},
			{"projBin", "3", true},
			{"tbVer", "2.13.14", false},
			{"tbBin", "2.13", false},
			{"glVer", "2.12.20", false},
			{"glBin", "2.12", false},
		} {
			b, ok := qST.Resolve(qSbt, "", tc.name)
			require.True(t, ok)
			got, ok := scopedEval.EvalString(b.File, b.Scope, b.ValueNode)
			require.True(t, ok, "scoped eval should resolve %s", tc.name)
			assert.Equal(t, tc.wantScoped, got)

			_, ok = projectOnlyEval.EvalString(b.File, b.Scope, b.ValueNode)
			assert.Equal(t, tc.projOnlyOK, ok, "project-only eval resolution mismatch for %s", tc.name)
		}
	})
}
