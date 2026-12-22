package scala_test

import (
	"sync"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubprojectDiscovery(t *testing.T) {
	t.Parallel()

	_, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
val customDir = "modules/custom"
val customId = "custom-id"

val commonSettings = Seq(
  scalaVersion := "2.13.14"
)

val baseProject = project.settings(commonSettings)

def mkProject(id: String, dir: String) =
  Project(id, file(dir)).settings(scalaVersion := "3.3.3")

lazy val root = (project in file("."))
  .aggregate(core, api)

lazy val core = project
  .in(file("core"))
  .enablePlugins(JvmPlugin)
  .disablePlugins(OtherPlugin)
  .configs(IntegrationTest)
  .dependsOn(bare)
  .settings(commonSettings)

lazy val api = Project(customId, file(customDir))
  .settings(scalaVersion := "2.13.15")

lazy val named = Project(base = file("modules/named"), id = "named-id")

lazy val applied = sbt.Project.apply("applied-id", new java.io.File("modules/applied"))

lazy val bare = project

lazy val renamed = (project in file("modules/renamed")).withId("renamed-id")

lazy val inf = project in file("inf") settings (scalaVersion := "3.4.2")

lazy val typed: Project = project.in(new File("typed-dir"))

lazy val ` + "`my-mod`" + ` = (project in (file(".") / "my-mod"))

lazy val fromBase = baseProject.in(baseDirectory.value / "from-base")

lazy val fromFactory = mkProject("factory-id", "modules/factory")
`),
			},
		},
		nil,
	)

	cases := []struct {
		lookup   string
		wantName string
		wantID   string
		wantDir  string
	}{
		{"root", "root", "root", "."},
		{"core", "core", "core", "core"},
		{"api", "api", "custom-id", "modules/custom"},
		{"custom-id", "api", "custom-id", "modules/custom"},
		{"named", "named", "named-id", "modules/named"},
		{"named-id", "named", "named-id", "modules/named"},
		{"applied-id", "applied", "applied-id", "modules/applied"},
		{"bare", "bare", "bare", "bare"},
		{"renamed-id", "renamed", "renamed-id", "modules/renamed"},
		{"inf", "inf", "inf", "inf"},
		{"typed", "typed", "typed", "typed-dir"},
		{"my-mod", "my-mod", "my-mod", "my-mod"},
		{"fromBase", "fromBase", "fromBase", "from-base"},
		{"factory-id", "fromFactory", "factory-id", "modules/factory"},
	}

	for _, tc := range cases {
		t.Run(tc.lookup, func(t *testing.T) {
			t.Parallel()
			sp, ok := table.Subproject(tc.lookup)
			require.True(t, ok, "expected subproject %q to be indexed", tc.lookup)
			assert.Equal(t, tc.wantName, sp.Name)
			assert.Equal(t, tc.wantID, sp.ID)
			assert.Equal(t, tc.wantDir, sp.Dir)
		})
	}

	t.Run("missing subproject", func(t *testing.T) {
		t.Parallel()
		_, ok := table.Subproject("doesNotExist")
		assert.False(t, ok)
	})

	t.Run("factory parameter with same name as caller project val and nested factories", func(t *testing.T) {
		t.Parallel()

		_, factoryTable := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
lazy val base = project.settings(scalaVersion := "2.12.19")

def mk(base: Project) = base
def inner(p: Project) = p.settings(crossScalaVersions := Seq("2.13.14", "3.3.3"))
def outer(base: Project) = inner(base.settings(scalaVersion := "2.13.14"))

lazy val child = mk(base).withId("child").in(file("child"))
lazy val nested = outer(base).in(file("nested"))
`),
				},
			},
			nil,
		)

		child, ok := factoryTable.Subproject("child")
		require.True(t, ok)
		assert.Equal(t, "child", child.Name)
		assert.Equal(t, "child", child.ID)
		assert.Equal(t, "child", child.Dir)

		nested, ok := factoryTable.Subproject("nested")
		require.True(t, ok)
		assert.Equal(t, "nested", nested.Dir)

		factoryEval := scala.NewEvaluator(factoryTable)

		sv, ok := factoryEval.ScalaVersion("child")
		require.True(t, ok)
		assert.Equal(t, "2.12.19", sv)

		sv, ok = factoryEval.ScalaVersion("nested")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", sv)

		cross, ok := factoryEval.CrossScalaVersions("nested")
		require.True(t, ok)
		assert.Equal(t, []string{"2.13.14", "3.3.3"}, cross)
	})

	eval := scala.NewEvaluator(table)
	t.Run("inherited settings from project alias and factory", func(t *testing.T) {
		t.Parallel()
		sv, ok := eval.ScalaVersion("fromBase")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", sv)

		sv, ok = eval.ScalaVersion("factory-id")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", sv)

		sv, ok = eval.ScalaVersion("inf")
		require.True(t, ok)
		assert.Equal(t, "3.4.2", sv)
	})
}

func TestScopedScalaVersionAndPrecedence(t *testing.T) {
	t.Parallel()

	t.Run("subproject overrides ThisBuild overrides Global", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
Global / scalaVersion := "2.12.19"
ThisBuild / scalaVersion := "2.13.14"

lazy val inherited = (project in file("inherited"))

lazy val overridden = (project in file("overridden")).settings(
  scalaVersion := "3.3.3"
)

lazy val viaSlash = (project in file("via-slash"))
viaSlash / scalaVersion := "3.4.2"

lazy val viaIn = (project in file("via-in"))
scalaVersion in viaIn := "3.5.0"

lazy val viaLocal = Project("local-id", file("via-local"))
LocalProject("local-id") / scalaVersion := "3.5.1"

lazy val viaInSettings = (project in file("via-in-settings"))
inSettings(viaInSettings)(Seq(scalaVersion := "3.5.2"))

lazy val viaCompileAxis = (project in file("via-compile"))
viaCompileAxis / Compile / scalaVersion := "3.5.3"
viaCompileAxis / Test / scalaVersion := "2.11.12"
viaCompileAxis / IntegrationTest / scalaVersion := "2.11.12"
viaCompileAxis / Compile / doc / scalaVersion := "2.11.12"
inConfig(Test)(Seq(viaCompileAxis / scalaVersion := "2.11.12"))
inTask(doc)(Seq(viaCompileAxis / scalaVersion := "2.11.12"))
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		checks := []struct {
			project string
			want    string
		}{
			{"", "2.13.14"},
			{"inherited", "2.13.14"},
			{"overridden", "3.3.3"},
			{"viaSlash", "3.4.2"},
			{"viaIn", "3.5.0"},
			{"viaLocal", "3.5.1"},
			{"local-id", "3.5.1"},
			{"viaInSettings", "3.5.2"},
			{"viaCompileAxis", "3.5.3"},
		}
		for _, tc := range checks {
			got, ok := eval.ScalaVersion(tc.project)
			require.True(t, ok, "project=%q", tc.project)
			assert.Equal(t, tc.want, got, "project=%q", tc.project)
		}
	})

	t.Run("legacy in syntax, dotted .in(), inThisBuild, inScope, and Zero/Global", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			sbt  string
			want string
		}{
			{
				name: "scalaVersion in ThisBuild",
				sbt:  `scalaVersion in ThisBuild := "2.13.14"`,
				want: "2.13.14",
			},
			{
				name: "scalaVersion.in(ThisBuild)",
				sbt:  `scalaVersion.in(ThisBuild) := "2.13.15"`,
				want: "2.13.15",
			},
			{
				name: "inThisBuild list",
				sbt: `
inThisBuild(List(
  scalaVersion := "3.3.3"
))
`,
				want: "3.3.3",
			},
			{
				name: "inScope ThisBuild",
				sbt:  `inScope(ThisBuild)(Seq(scalaVersion := "3.4.1"))`,
				want: "3.4.1",
			},
			{
				name: "inScope ThisScope.in(ThisBuild)",
				sbt:  `inScope(ThisScope.in(ThisBuild))(Seq(scalaVersion := "3.4.2"))`,
				want: "3.4.2",
			},
			{
				name: "Zero scope fallback",
				sbt:  `Zero / scalaVersion := "2.12.20"`,
				want: "2.12.20",
			},
			{
				name: "Global scope via inScope",
				sbt:  `inScope(Global)(Seq(scalaVersion := "2.12.19"))`,
				want: "2.12.19",
			},
			{
				name: "ThisBuild / Compile axis",
				sbt:  `ThisBuild / Compile / scalaVersion := "3.3.4"`,
				want: "3.3.4",
			},
			{
				name: "scalaVersion in (ThisBuild, Compile)",
				sbt:  `scalaVersion in (ThisBuild, Compile) := "3.3.5"`,
				want: "3.3.5",
			},
			{
				name: "setting key alias and sbt.Keys prefix",
				sbt: `
val svKey = sbt.Keys.scalaVersion
ThisBuild / svKey := "3.6.2"
`,
				want: "3.6.2",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				sbt := tc.sbt + "\nlazy val sub = (project in file(\"sub\"))\n"
				_, table := mustBuildTable(t, []scala.SourceFile{{Path: "build.sbt", Content: []byte(sbt)}}, nil)
				eval := scala.NewEvaluator(table)

				rootVer, ok := eval.ScalaVersion("")
				require.True(t, ok)
				assert.Equal(t, tc.want, rootVer)

				subVer, ok := eval.ScalaVersion("sub")
				require.True(t, ok)
				assert.Equal(t, tc.want, subVer)
			})
		}
	})

	t.Run("bare root setting applies to root and root-dir project but does not leak to subprojects", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
scalaVersion := "2.13.14"

lazy val root = (project in file("."))
lazy val sub = (project in file("sub"))
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		got, ok := eval.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", got)

		got, ok = eval.ScalaVersion("root")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", got)

		_, ok = eval.ScalaVersion("sub")
		assert.False(t, ok, "bare root scalaVersion must not leak to non-root subprojects")
	})

	t.Run("root-dir subproject settings and LocalRootProject apply to root build", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
ThisBuild / scalaVersion := "2.12.19"

lazy val root = (project in file(".")).settings(
  scalaVersion := "2.13.14"
)

LocalRootProject / crossScalaVersions := Seq("2.13.14", "3.3.3")

lazy val sub = (project in file("sub"))
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		got, ok := eval.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", got)

		got, ok = eval.ScalaVersion("root")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", got)

		cross, ok := eval.CrossScalaVersions("")
		require.True(t, ok)
		assert.Equal(t, []string{"2.13.14", "3.3.3"}, cross)

		got, ok = eval.ScalaVersion("sub")
		require.True(t, ok)
		assert.Equal(t, "2.12.19", got)
	})

	t.Run("ThisBuild inside root.settings propagates to sibling subprojects and multi-file sbt override", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
lazy val root = (project in file(".")).settings(
  ThisBuild / scalaVersion := "2.13.14"
)

lazy val core = (project in file("core"))
lazy val api = (project in file("api"))
`),
				},
				{
					Path: "override.sbt",
					Content: []byte(`
api / scalaVersion := "3.3.3"
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		got, ok := eval.ScalaVersion("core")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", got)

		got, ok = eval.ScalaVersion("api")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", got)
	})
}

func TestCrossScalaVersionsAndFallback(t *testing.T) {
	t.Parallel()

	t.Run("fallback to first crossScalaVersions entry when scalaVersion is omitted", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
ThisBuild / crossScalaVersions := Seq("2.13.14", "3.3.3")

lazy val inherited = (project in file("inherited"))

lazy val scala3Only = (project in file("scala3-only")).settings(
  crossScalaVersions := Seq("3.5.0")
)

lazy val disabled = (project in file("disabled")).settings(
  crossScalaVersions := Nil
)

lazy val appended = (project in file("appended")).settings(
  crossScalaVersions += "3.5.0",
  crossScalaVersions ++= Seq("2.12.19")
)
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		rootSV, ok := eval.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", rootSV)

		rootCross, ok := eval.CrossScalaVersions("")
		require.True(t, ok)
		assert.Equal(t, []string{"2.13.14", "3.3.3"}, rootCross)

		sv, ok := eval.ScalaVersion("inherited")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", sv)

		sv, ok = eval.ScalaVersion("scala3Only")
		require.True(t, ok)
		assert.Equal(t, "3.5.0", sv)

		disabledCross, ok := eval.CrossScalaVersions("disabled")
		require.True(t, ok)
		assert.Empty(t, disabledCross)
		_, ok = eval.ScalaVersion("disabled")
		assert.False(t, ok)

		appendedCross, ok := eval.CrossScalaVersions("appended")
		require.True(t, ok)
		assert.Equal(t, []string{"2.13.14", "3.3.3", "3.5.0", "2.12.19"}, appendedCross)
	})

	t.Run("explicit ThisBuild scalaVersion wins over subproject crossScalaVersions", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
ThisBuild / scalaVersion := "2.13.14"

lazy val core = (project in file("core")).settings(
  crossScalaVersions := Seq("3.3.3", "2.13.14")
)
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)
		sv, ok := eval.ScalaVersion("core")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", sv)
	})

	t.Run("setting .value references (crossScalaVersions.value.head/last and scoped .value)", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
ThisBuild / crossScalaVersions := Seq("2.12.19", "2.13.14")
ThisBuild / scalaVersion := crossScalaVersions.value.head

lazy val lastFromBuild = (project in file("last-from-build")).settings(
  scalaVersion := (ThisBuild / crossScalaVersions).value.last
)

lazy val lastFromIn = (project in file("last-from-in")).settings(
  scalaVersion := (crossScalaVersions in ThisBuild).value.last
)

lazy val localCross = (project in file("local-cross")).settings(
  crossScalaVersions := Seq("2.13.14", "3.3.3"),
  scalaVersion := crossScalaVersions.value.last
)

lazy val buildCrossFromScala = (project in file("from-scala")).settings(
  crossScalaVersions := Seq(scalaVersion.value, "3.3.3")
)

lazy val fromThisBuildScala = (project in file("from-tb-scala")).settings(
  scalaVersion := (ThisBuild / scalaVersion).value
)
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		sv, ok := eval.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.12.19", sv)

		sv, ok = eval.ScalaVersion("lastFromBuild")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", sv)

		sv, ok = eval.ScalaVersion("lastFromIn")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", sv)

		sv, ok = eval.ScalaVersion("localCross")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", sv)

		cross, ok := eval.CrossScalaVersions("buildCrossFromScala")
		require.True(t, ok)
		assert.Equal(t, []string{"2.12.19", "3.3.3"}, cross)

		sv, ok = eval.ScalaVersion("fromThisBuildScala")
		require.True(t, ok)
		assert.Equal(t, "2.12.19", sv)
	})
}

func TestSharedCommonSettingsAndVarargs(t *testing.T) {
	t.Parallel()

	_, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import Common._

val extraVersions = Seq("2.13.14", "3.3.3")

val baseSettings = Seq(
  organization := "com.example",
  scalaVersion := "2.12.19"
)

val commonSettings = externalPluginSettings ++ baseSettings ++ Def.settings(
  scalaVersion := "2.13.14",
  crossScalaVersions := Seq("2.12.19", extraVersions: _*)
)

val scala3Cross = Seq("2.13.14", extraVersions*)

def scalaSettings(v: String) = Seq(
  scalaVersion := v,
  crossScalaVersions := Seq(v, "3.3.3")
)

lazy val modSeq = (project in file("mod-seq"))
  .settings(commonSettings)

lazy val modOverride = (project in file("mod-override"))
  .settings(commonSettings)
  .settings(scalaVersion := "3.3.3")

lazy val modVararg2 = (project in file("mod-vararg2"))
  .settings(commonSettings: _*)

lazy val modVararg3 = (project in file("mod-vararg3"))
  .settings(commonSettings*)
  .settings(crossScalaVersions := scala3Cross)

lazy val modFromScala = (project in file("mod-from-scala"))
  .settings(projectSettings)

lazy val modDef = (project in file("mod-def"))
  .settings(scalaSettings("3.4.2"))
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Common.scala",
				Content: []byte(`
object Common {
  val commonScala = "2.13.15"
  val projectSettings = Seq(
    scalaVersion := commonScala,
    crossScalaVersions := List("2.12.20", commonScala)
  )
}
`),
			},
		},
	)

	eval := scala.NewEvaluator(table)

	checks := []struct {
		project   string
		wantSV    string
		wantCross []string
	}{
		{"modSeq", "2.13.14", []string{"2.12.19", "2.13.14", "3.3.3"}},
		{"modOverride", "3.3.3", []string{"2.12.19", "2.13.14", "3.3.3"}},
		{"modVararg2", "2.13.14", []string{"2.12.19", "2.13.14", "3.3.3"}},
		{"modVararg3", "2.13.14", []string{"2.13.14", "2.13.14", "3.3.3"}},
		{"modFromScala", "2.13.15", []string{"2.12.20", "2.13.15"}},
		{"modDef", "3.4.2", []string{"3.4.2", "3.3.3"}},
	}

	for _, tc := range checks {
		t.Run(tc.project, func(t *testing.T) {
			t.Parallel()
			sv, ok := eval.ScalaVersion(tc.project)
			require.True(t, ok)
			assert.Equal(t, tc.wantSV, sv)

			cross, ok := eval.CrossScalaVersions(tc.project)
			require.True(t, ok)
			assert.Equal(t, tc.wantCross, cross)
		})
	}
}

func TestScalaVersionEvaluatorExpressions(t *testing.T) {
	t.Parallel()

	_, table := mustBuildTable(t,
		[]scala.SourceFile{
			{
				Path: "build.sbt",
				Content: []byte(`
import Versions._

val major = "2"
val minor = "13"

ThisBuild / scalaVersion := scalaVersion

lazy val fromVersions = (project in file("from-versions")).settings(
  scalaVersion := Versions.scala3
)

lazy val fromAutoPlugin = (project in file("from-plugin")).settings(
  scalaVersion := pluginDefaultScala
)

lazy val fromGetOrElse = (project in file("from-getorelse")).settings(
  scalaVersion := sys.props.getOrElse("scala.version", s"$major.$minor.14")
)

lazy val fromEnv = (project in file("from-env")).settings(
  scalaVersion := sys.env.get("SCALA_VER").getOrElse("3.3.3")
)

lazy val fromSysProp = (project in file("from-sysprop")).settings(
  scalaVersion := System.getProperty("scala.version", "2.12." + "19")
)

lazy val fromDefSetting = (project in file("from-defsetting")).settings(
  scalaVersion := Def.setting("3.5.0").value
)
`),
			},
		},
		[]scala.SourceFile{
			{
				Path: "project/Versions.scala",
				Content: []byte(`
object Versions {
  val scalaVersion = "2.13.14"
  val scala3 = "3.4.2"
}
`),
			},
			{
				Path: "project/MyPlugin.scala",
				Content: []byte(`
object MyPlugin extends AutoPlugin {
  object autoImport {
    val pluginDefaultScala = "3.3.4"
  }
}
`),
			},
		},
	)

	eval := scala.NewEvaluator(table)

	checks := []struct {
		name    string
		project string
		want    string
	}{
		{"root", "", "2.13.14"},
		{"fromVersions", "fromVersions", "3.4.2"},
		{"fromAutoPlugin", "fromAutoPlugin", "3.3.4"},
		{"fromGetOrElse", "fromGetOrElse", "2.13.14"},
		{"fromEnv", "fromEnv", "3.3.3"},
		{"fromSysProp", "fromSysProp", "2.12.19"},
		{"fromDefSetting", "fromDefSetting", "3.5.0"},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := eval.ScalaVersion(tc.project)
			require.True(t, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestScala2BracesAndScala3IndentationSyntax(t *testing.T) {
	t.Parallel()

	t.Run("Scala 2 brace blocks in project and settings", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
val shared = {
  val v = "2.13.14"
  Seq(
    scalaVersion := v,
    crossScalaVersions := Seq("2.12.19", v)
  )
}

lazy val core = {
  val dir = "modules/core"
  (project in file(dir)).settings(shared)
}
`),
				},
			},
			nil,
		)

		sp, ok := table.Subproject("core")
		require.True(t, ok)
		assert.Equal(t, "modules/core", sp.Dir)

		eval := scala.NewEvaluator(table)
		sv, ok := eval.ScalaVersion("core")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", sv)

		cross, ok := eval.CrossScalaVersions("core")
		require.True(t, ok)
		assert.Equal(t, []string{"2.12.19", "2.13.14"}, cross)
	})

	t.Run("Scala 3 and sbt 2 indentation syntax", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
inThisBuild:
  List(
    scalaVersion := "3.6.2",
    crossScalaVersions := Seq("2.13.15", "3.6.2")
  )

lazy val commonSettings =
  val v = "3.5.0"
  Seq(
    scalaVersion := v
  )

lazy val core =
  project
    .in(file("core"))
    .settings:
      scalaVersion := "3.5.2"
      crossScalaVersions := Seq("2.13.15", "3.5.2")

lazy val api =
  project
    .in(file("api"))
    .settings(commonSettings*)
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		sv, ok := eval.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "3.6.2", sv)

		sv, ok = eval.ScalaVersion("core")
		require.True(t, ok)
		assert.Equal(t, "3.5.2", sv)

		cross, ok := eval.CrossScalaVersions("core")
		require.True(t, ok)
		assert.Equal(t, []string{"2.13.15", "3.5.2"}, cross)

		sv, ok = eval.ScalaVersion("api")
		require.True(t, ok)
		assert.Equal(t, "3.5.0", sv)
	})
}

func TestProjectsResilienceAndConcurrency(t *testing.T) {
	t.Parallel()

	t.Run("nil evaluator and nil table", func(t *testing.T) {
		t.Parallel()

		var nilTable *scala.SymbolTable
		_, ok := nilTable.Subproject("core")
		assert.False(t, ok)

		var nilEval *scala.Evaluator
		_, ok = nilEval.ScalaVersion("")
		assert.False(t, ok)
		_, ok = nilEval.CrossScalaVersions("")
		assert.False(t, ok)

		emptyEval := scala.NewEvaluator(nil)
		_, ok = emptyEval.ScalaVersion("core")
		assert.False(t, ok)
		_, ok = emptyEval.CrossScalaVersions("core")
		assert.False(t, ok)
	})

	t.Run("cycles and malformed syntax terminate gracefully", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
val cycleA: Any = Seq(cycleB)
val cycleB: Any = Seq(cycleA)

lazy val selfRef = (project in file("self-ref")).settings(
  scalaVersion := scalaVersion.value
)

lazy val mutualRef = (project in file("mutual-ref")).settings(
  scalaVersion := crossScalaVersions.value.head,
  crossScalaVersions := Seq(scalaVersion.value)
)

lazy val cyclicSettings = (project in file("cyclic-settings")).settings(cycleA)

lazy val broken = (project in file(
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		_, ok := eval.ScalaVersion("selfRef")
		assert.False(t, ok)

		_, ok = eval.ScalaVersion("mutualRef")
		assert.False(t, ok)

		_, ok = eval.CrossScalaVersions("mutualRef")
		assert.False(t, ok)

		_, ok = eval.ScalaVersion("cyclicSettings")
		assert.False(t, ok)
	})

	t.Run("concurrent ScalaVersion and CrossScalaVersions calls", func(t *testing.T) {
		t.Parallel()

		_, table := mustBuildTable(t,
			[]scala.SourceFile{
				{
					Path: "build.sbt",
					Content: []byte(`
ThisBuild / crossScalaVersions := Seq("2.13.14", "3.3.3")
ThisBuild / scalaVersion := crossScalaVersions.value.head

lazy val core = (project in file("core")).settings(
  scalaVersion := "3.3.3"
)
lazy val api = (project in file("api"))
`),
				},
			},
			nil,
		)

		eval := scala.NewEvaluator(table)

		var wg sync.WaitGroup
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sv, ok := eval.ScalaVersion("")
				assert.True(t, ok)
				assert.Equal(t, "2.13.14", sv)

				sv, ok = eval.ScalaVersion("core")
				assert.True(t, ok)
				assert.Equal(t, "3.3.3", sv)

				sv, ok = eval.ScalaVersion("api")
				assert.True(t, ok)
				assert.Equal(t, "2.13.14", sv)

				cross, ok := eval.CrossScalaVersions("api")
				assert.True(t, ok)
				assert.Equal(t, []string{"2.13.14", "3.3.3"}, cross)
			}()
		}
		wg.Wait()
	})
}
