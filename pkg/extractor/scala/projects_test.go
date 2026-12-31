package scala_test

import (
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProjectIndex_DiscoveryAndSettingsExpansion(t *testing.T) {
	t.Parallel()

	build := parseTestBuild(t, map[string]string{
		"Common.scala": `
object Common {
  val scala213 = "2.13.14"
  val baseSettings = Def.settings(
    scalaVersion := scala213,
    crossScalaVersions := Seq("2.12.20", scala213)
  )
}
`,
	}, map[string]string{
		"build.sbt": `
val extraSettings = Seq(crossScalaVersions += "3.3.3")
val combined = Common.baseSettings ++ extraSettings
val cycleA = Seq(cycleB)
val cycleB = Seq(cycleA)

lazy val root = (project in file("."))
  .aggregate(core, api)

lazy val core = (project in file("modules/core"))
  .settings(Common.baseSettings)
  .settings(scalaVersion := "2.13.15")

lazy val util = project.in(file("modules") / "util")
  .enablePlugins(FooPlugin)
  .settings(combined: _*)

lazy val api = Project("api-service", file("api"))
  .settings(Common.baseSettings*)

lazy val web = Project(id = "web-ui", base = file("./web/"))
  .settings(cycleA)

lazy val cli = project.settings(scalaVersion := "3.3.3")
lazy val bare = project
lazy val chained = project.dependsOn(util)
lazy val commented = (project in file(/* module dir */ "modules/commented"))
  .settings(
    // version settings
    scalaVersion := "2.13.14",
    crossScalaVersions := Seq(
      // supported versions
      "2.13.14",
      /* Scala 3 */ "3.3.3"
    )
  )
`,
	})

	st := scala.NewSymbolTable(build)
	eval := scala.NewEvaluator(st)
	idx := scala.NewProjectIndex(build, eval)

	require.Len(t, idx.Subprojects(), 9)

	root, ok := idx.Subproject("root")
	require.True(t, ok)
	assert.Equal(t, ".", root.Dir)

	core, ok := idx.Subproject("core")
	require.True(t, ok)
	assert.Equal(t, "modules/core", core.Dir)
	v, ok := idx.ScalaVersion("core")
	require.True(t, ok)
	assert.Equal(t, "2.13.15", v)
	assert.Equal(t, []string{"2.12.20", "2.13.14"}, idx.CrossScalaVersions("core"))

	util, ok := idx.Subproject("util")
	require.True(t, ok)
	assert.Equal(t, "modules/util", util.Dir)
	assert.Equal(t, []string{"2.12.20", "2.13.14", "3.3.3"}, idx.CrossScalaVersions("util"))

	// Lookup works by both explicit Project ID and val name.
	apiByID, ok := idx.Subproject("api-service")
	require.True(t, ok)
	apiByVal, ok := idx.Subproject("api")
	require.True(t, ok)
	assert.Equal(t, apiByID.ID, apiByVal.ID)
	assert.Equal(t, "api", apiByID.Dir)
	v, ok = idx.ScalaVersion("api-service")
	require.True(t, ok)
	assert.Equal(t, "2.13.14", v)

	// Named Project arguments + cyclic settings degrade cleanly.
	web, ok := idx.Subproject("web-ui")
	require.True(t, ok)
	assert.Equal(t, "web", web.Dir)
	_, ok = idx.ScalaVersion("web-ui")
	assert.False(t, ok)

	// Bare project.settings(...), bare project, and non-settings chains.
	cli, ok := idx.Subproject("cli")
	require.True(t, ok)
	assert.Equal(t, "cli", cli.Dir)
	v, ok = idx.ScalaVersion("cli")
	require.True(t, ok)
	assert.Equal(t, "3.3.3", v)

	bare, ok := idx.Subproject("bare")
	require.True(t, ok)
	assert.Equal(t, "bare", bare.Dir)

	chained, ok := idx.Subproject("chained")
	require.True(t, ok)
	assert.Equal(t, "chained", chained.Dir)

	commented, ok := idx.Subproject("commented")
	require.True(t, ok)
	assert.Equal(t, "modules/commented", commented.Dir)
	v, ok = idx.ScalaVersion("commented")
	require.True(t, ok)
	assert.Equal(t, "2.13.14", v)
	assert.Equal(t, []string{"2.13.14", "3.3.3"}, idx.CrossScalaVersions("commented"))
}

func TestProjectIndex_LookupPrecedenceAndNestedPackages(t *testing.T) {
	t.Parallel()

	t.Run("explicit project ID takes precedence over colliding val name", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
lazy val a = Project("b", file("dir-a"))
lazy val b = Project("c", file("dir-b"))
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		sp, ok := idx.Subproject("b")
		require.True(t, ok)
		assert.Equal(t, "b", sp.ID)
		assert.Equal(t, "dir-a", sp.Dir)

		byVal, ok := idx.Subproject("a")
		require.True(t, ok)
		assert.Equal(t, "b", byVal.ID)

		other, ok := idx.Subproject("c")
		require.True(t, ok)
		assert.Equal(t, "dir-b", other.Dir)
	})

	t.Run("nested braced package preserves outer package prefix for scoped lookup", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, map[string]string{
			"Nested.scala": `
package a

package b {
  object X {
    val ver = "2.13.14"
    lazy val nestedApp = (project in file("nested")).settings(
      scalaVersion := ver
    )
  }
}
`,
		}, map[string]string{"build.sbt": ""})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		v, ok := idx.ScalaVersion("nestedApp")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
	})
}

func TestProjectIndex_ScopePrecedence(t *testing.T) {
	t.Parallel()

	t.Run("subproject overrides ThisBuild overrides Global", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
Global / scalaVersion := "2.11.12"
scalaVersion in ThisBuild := "2.12.20"
scalaVersion := "2.13.14"

lazy val root = (project in file("."))
lazy val inherited = (project in file("inherited"))
lazy val custom = (project in file("custom")).settings(scalaVersion := "3.3.3")
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))

		// Bare root setting applies to "" and Dir == "." project.
		v, ok := idx.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		v, ok = idx.ScalaVersion("root")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		// Non-root subproject skips bare root setting and inherits ThisBuild.
		v, ok = idx.ScalaVersion("inherited")
		require.True(t, ok)
		assert.Equal(t, "2.12.20", v)

		// Subproject setting overrides ThisBuild and Global.
		v, ok = idx.ScalaVersion("custom")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", v)
	})

	t.Run("Global fallback when ThisBuild and subproject are omitted", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
scalaVersion in Global := "2.13.14"
crossScalaVersions in Global := Seq("2.13.14", "3.3.3")
lazy val core = (project in file("core"))
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		v, ok := idx.ScalaVersion("core")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
		assert.Equal(t, []string{"2.13.14", "3.3.3"}, idx.CrossScalaVersions("core"))
	})

	t.Run("inThisBuild and crossScalaVersions fallback when scalaVersion omitted", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
inThisBuild(List(
  crossScalaVersions := Seq("2.13.14", "3.3.3")
))
lazy val svc = (project in file("svc")).settings(
  crossScalaVersions ++= Seq("2.12.20")
)
lazy val plain = (project in file("plain"))
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))

		v, ok := idx.ScalaVersion("plain")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
		assert.Equal(t, []string{"2.13.14", "3.3.3"}, idx.CrossScalaVersions("plain"))

		v, ok = idx.ScalaVersion("svc")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
		assert.Equal(t, []string{"2.13.14", "3.3.3", "2.12.20"}, idx.CrossScalaVersions("svc"))
	})

	t.Run("crossScalaVersions append preserves delegated versions until replacement", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / crossScalaVersions := Seq("2.13.14")
lazy val appended = (project in file("appended")).settings(
  crossScalaVersions ++= Seq("3.3.3"),
  crossScalaVersions += "3.3.4"
)
lazy val replaced = (project in file("replaced")).settings(
  crossScalaVersions := Seq("3.3.3")
)
lazy val cleared = (project in file("cleared")).settings(
  crossScalaVersions := Nil
)
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		assert.Equal(t, []string{"2.13.14", "3.3.3", "3.3.4"}, idx.CrossScalaVersions("appended"))
		assert.Equal(t, []string{"3.3.3"}, idx.CrossScalaVersions("replaced"))
		assert.Nil(t, idx.CrossScalaVersions("cleared"))
	})

	t.Run("nested ThisBuild and unresolved overrides do not retain stale constants", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / crossScalaVersions := Seq("2.13.14")
lazy val root = (project in file(".")).settings(
  ThisBuild / scalaVersion := "2.13.14"
)
lazy val dynamic = (project in file("dyn")).settings(
  scalaVersion := if (true) "3.3.3" else "2.13.14"
)
lazy val shadowedVer = (project in file("shadow-ver")).settings(
  scalaVersion := "2.12.20",
  scalaVersion := unknownFn()
)
lazy val shadowedCrossReplace = (project in file("shadow-cross-replace")).settings(
  crossScalaVersions := Seq("2.12.20"),
  crossScalaVersions := unknownSeq()
)
lazy val shadowedCrossAppend = (project in file("shadow-cross-append")).settings(
  crossScalaVersions := Seq("2.12.20"),
  crossScalaVersions += unknownFn()
)
lazy val shadowedCrossDelegated = (project in file("shadow-cross-delegated")).settings(
  crossScalaVersions ++= unknownSeq()
)
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		v, ok := idx.ScalaVersion("root")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		// Unresolved subproject overrides shadow earlier static values and inherited defaults.
		for _, name := range []string{"dynamic", "shadowedVer"} {
			v, ok = idx.ScalaVersion(name)
			assert.False(t, ok, "expected %s scalaVersion to be unresolved", name)
			assert.Empty(t, v)
		}
		for _, name := range []string{"shadowedCrossReplace", "shadowedCrossAppend", "shadowedCrossDelegated"} {
			assert.Nil(t, idx.CrossScalaVersions(name), "expected %s crossScalaVersions to be unresolved", name)
		}
	})

	t.Run("scalaVersion from crossScalaVersions.value.head and list .head", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
val scala212 = "2.12.20"
val scala213 = "2.13.14"
val supported = scala212 :: scala213 :: Nil

ThisBuild / crossScalaVersions := Seq("2.13.14", "3.3.3")
ThisBuild / scalaVersion := crossScalaVersions.value.head

lazy val inherited = project
lazy val crossOnlyOverride = (project in file("cross-only")).settings(
  crossScalaVersions := Seq("3.3.3", "2.13.14")
)
lazy val overrideCross = (project in file("override-cross")).settings(
  crossScalaVersions := Seq("3.3.3", "2.13.14"),
  scalaVersion := crossScalaVersions.value.head
)
lazy val fromThisBuildCross = (project in file("from-tb")).settings(
  crossScalaVersions := Seq("3.3.3"),
  scalaVersion := (ThisBuild / crossScalaVersions).value.head
)
lazy val fromValHead = (project in file("from-val")).settings(
  scalaVersion := supported.head
)
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))

		v, ok := idx.ScalaVersion("inherited")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		// Bare ThisBuild / scalaVersion := crossScalaVersions.value.head resolves against ThisBuild, not subproject cross overrides.
		v, ok = idx.ScalaVersion("crossOnlyOverride")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		v, ok = idx.ScalaVersion("overrideCross")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", v)

		v, ok = idx.ScalaVersion("fromThisBuildCross")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		v, ok = idx.ScalaVersion("fromValHead")
		require.True(t, ok)
		assert.Equal(t, "2.12.20", v)
	})

	t.Run("inThisBuild and Global crossScalaVersions.value.head resolve against declaring scope", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
inThisBuild(List(
  crossScalaVersions := Seq("2.13.14", "3.3.3"),
  scalaVersion := crossScalaVersions.value.head
))
lazy val app = (project in file("app")).settings(
  crossScalaVersions := Seq("3.3.3", "2.13.14")
)
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		v, ok := idx.ScalaVersion("app")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
		assert.Equal(t, []string{"3.3.3", "2.13.14"}, idx.CrossScalaVersions("app"))

		globalBuild := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
Global / crossScalaVersions := Seq("2.12.20", "2.13.14")
Global / scalaVersion := crossScalaVersions.value.head
ThisBuild / crossScalaVersions := Seq("3.3.3")
lazy val svc = project
`,
		})

		globalIdx := scala.NewProjectIndex(globalBuild, scala.NewEvaluator(scala.NewSymbolTable(globalBuild)))
		v, ok = globalIdx.ScalaVersion("svc")
		require.True(t, ok)
		assert.Equal(t, "2.12.20", v)

		rootBuild := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
scalaVersion := crossScalaVersions.value.head
lazy val root = (project in file(".")).settings(crossScalaVersions := Seq("3.3.3"))
`,
		})

		rootIdx := scala.NewProjectIndex(rootBuild, scala.NewEvaluator(scala.NewSymbolTable(rootBuild)))
		v, ok = rootIdx.ScalaVersion("root")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", v)
	})

	t.Run("top-level Seq and shared settings references in root build.sbt", func(t *testing.T) {
		t.Parallel()

		seqBuild := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
Seq(
  scalaVersion := "2.13.14",
  crossScalaVersions := Seq("2.12.20", "2.13.14")
)
`,
		})
		seqIdx := scala.NewProjectIndex(seqBuild, scala.NewEvaluator(scala.NewSymbolTable(seqBuild)))
		v, ok := seqIdx.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
		assert.Equal(t, []string{"2.12.20", "2.13.14"}, seqIdx.CrossScalaVersions(""))

		refBuild := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
val commonSettings = Seq(
  scalaVersion := "3.3.3",
  ThisBuild / crossScalaVersions := Seq("2.13.14", "3.3.3")
)
commonSettings
lazy val root = project in file(".")
lazy val sub = project in file("sub")
`,
		})
		refIdx := scala.NewProjectIndex(refBuild, scala.NewEvaluator(scala.NewSymbolTable(refBuild)))
		v, ok = refIdx.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", v)
		v, ok = refIdx.ScalaVersion("root")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", v)
		assert.Equal(t, []string{"2.13.14", "3.3.3"}, refIdx.CrossScalaVersions("sub"))
	})

	t.Run("trailing .in(file(.)) chained after .settings updates Dir and inherits root scalaVersion", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / scalaVersion := "2.12.20"
scalaVersion := "2.13.14"

lazy val root = project.settings(name := "root").in(file("."))
lazy val sub = (project.settings(name := "sub") in file("modules/sub"))
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))

		root, ok := idx.Subproject("root")
		require.True(t, ok)
		assert.Equal(t, ".", root.Dir)
		v, ok := idx.ScalaVersion("root")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)

		sub, ok := idx.Subproject("sub")
		require.True(t, ok)
		assert.Equal(t, "modules/sub", sub.Dir)
		v, ok = idx.ScalaVersion("sub")
		require.True(t, ok)
		assert.Equal(t, "2.12.20", v)
	})

	t.Run("next-line indented RHS for val, shared settings, and subproject", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
val scala213 =
  "2.13.14"

val commonSettings =
  Seq(
    scalaVersion := scala213,
    crossScalaVersions := Seq("2.12.20", scala213)
  )

lazy val root =
  (project in file("."))
    .settings(commonSettings)
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		root, ok := idx.Subproject("root")
		require.True(t, ok)
		assert.Equal(t, ".", root.Dir)

		v, ok := idx.ScalaVersion("root")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
		assert.Equal(t, []string{"2.12.20", "2.13.14"}, idx.CrossScalaVersions("root"))
	})

	t.Run("sbt 2 bare top-level settings reach non-root subprojects while sbt 1 does not", func(t *testing.T) {
		t.Parallel()

		sbtSrc := `
ThisBuild / scalaVersion := "2.12.20"
scalaVersion := "3.3.3"
crossScalaVersions := Seq("3.3.3", "2.13.14")

lazy val core = project in file("core")
`

		sbt2Build := parseTestBuild(t, nil, map[string]string{"build.sbt": sbtSrc})
		sbt2Build.Root.BuildProperties = scala.ParseBuildProperties([]byte("sbt.version=2.0.0-M3\n"))
		sbt2Idx := scala.NewProjectIndex(sbt2Build, scala.NewEvaluator(scala.NewSymbolTable(sbt2Build)))

		v, ok := sbt2Idx.ScalaVersion("core")
		require.True(t, ok)
		assert.Equal(t, "3.3.3", v)
		assert.Equal(t, []string{"3.3.3", "2.13.14"}, sbt2Idx.CrossScalaVersions("core"))

		sbt1Build := parseTestBuild(t, nil, map[string]string{"build.sbt": sbtSrc})
		sbt1Build.Root.BuildProperties = scala.ParseBuildProperties([]byte("sbt.version=1.10.7\n"))
		sbt1Idx := scala.NewProjectIndex(sbt1Build, scala.NewEvaluator(scala.NewSymbolTable(sbt1Build)))

		v, ok = sbt1Idx.ScalaVersion("core")
		require.True(t, ok)
		assert.Equal(t, "2.12.20", v)
		assert.Nil(t, sbt1Idx.CrossScalaVersions("core"))
	})

	t.Run("missing or fully dynamic versions degrade cleanly", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / scalaVersion := unknownFn()
lazy val app = (project in file("app"))
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		v, ok := idx.ScalaVersion("app")
		assert.False(t, ok)
		assert.Empty(t, v)
		assert.Nil(t, idx.CrossScalaVersions("app"))
	})
}

func TestProjectIndex_AutoScalaLibraryPlatformsAliasesAndBuckets(t *testing.T) {
	t.Parallel()

	t.Run("autoScalaLibrary precedence and boolean vals", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
val disableAuto = false
ThisBuild / scalaVersion := "2.13.14"
ThisBuild / autoScalaLibrary := disableAuto
lazy val javaOnly = project in file("java-only")
lazy val scalaApp = (project in file("scala-app")).settings(
  autoScalaLibrary := true
)
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		assert.False(t, idx.AutoScalaLibrary("javaOnly"))
		assert.True(t, idx.AutoScalaLibrary("scalaApp"))
		assert.False(t, idx.AutoScalaLibrary(""))
	})

	t.Run("platforms via enablePlugins, sbt 2 platform setting, and crossProject", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
enablePlugins(ScalaJSPlugin)
scalaVersion := "3.3.3"

lazy val web = (project in file("web")).enablePlugins(org.scalajs.sbtplugin.ScalaJSPlugin)
lazy val nat = (project in file("nat")).enablePlugins(ScalaNativePlugin)
lazy val sbt2Js = (project in file("sbt2-js")).settings(platform := Platform.js)
lazy val shared = crossProject(JSPlatform, JVMPlatform, NativePlatform)
  .crossType(CrossType.Pure)
  .in(file("shared"))
  .settings(libraryDependencies += "org.typelevel" %%% "cats-core" % "2.12.0")
  .jvmSettings(libraryDependencies += "ch.qos.logback" % "logback-classic" % "1.5.6")
  .jsSettings(libraryDependencies += "org.scala-js" %%% "scalajs-dom" % "2.8.0")
  .nativeSettings(libraryDependencies += "com.armanbilge" %%% "epollcat" % "0.1.6")
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		assert.Equal(t, []scala.Platform{scala.PlatformJS}, idx.Platforms(""))
		assert.Equal(t, []scala.Platform{scala.PlatformJS}, idx.Platforms("web"))
		assert.Equal(t, []scala.Platform{scala.PlatformNative}, idx.Platforms("nat"))
		assert.Equal(t, []scala.Platform{scala.PlatformJS}, idx.Platforms("sbt2Js"))
		assert.Equal(t, []scala.Platform{scala.PlatformJS, scala.PlatformJVM, scala.PlatformNative}, idx.Platforms("shared"))

		shared, ok := idx.Subproject("shared")
		require.True(t, ok)
		assert.Equal(t, "shared", shared.Dir)
		assert.Len(t, shared.PlatformSettings[scala.PlatformJVM], 1)
		assert.Len(t, shared.PlatformSettings[scala.PlatformJS], 1)
		assert.Len(t, shared.PlatformSettings[scala.PlatformNative], 1)
	})

	t.Run("setting aliases, zero-arg def settings, and scoped setting buckets", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, map[string]string{
			"Aliases.scala": `
object Aliases {
  val sv = scalaVersion
  def common() = Seq(ThisBuild / sv := "2.13.14")
}
`,
		}, map[string]string{
			"build.sbt": `
Global / libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
Aliases.common()
libraryDependencies += "com.google.guava" % "guava" % "33.0.0-jre"
lazy val svc = (project in file("svc")).settings(
  libraryDependencies += "org.typelevel" %% "cats-core" % "2.12.0"
)
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		v, ref, ok := idx.ScalaVersionWithRef("svc")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
		assert.NotNil(t, ref.Node)
		assert.Len(t, idx.GlobalSettings(), 1)
		assert.Len(t, idx.ThisBuildSettings(), 1)
		assert.Len(t, idx.RootSettings(), 1)
		assert.Len(t, idx.ProjectSettings("svc"), 1)
	})

	t.Run("recursive inThisBuild zero-arg def terminates safely", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
def ping = (inThisBuild(Seq(pong, selfLoop)))
def pong = { inThisBuild(Seq(ping, selfLoop)) }
def selfLoop = ({ inThisBuild(Seq(
  scalaVersion := "2.13.14",
  selfLoop,
  ping,
  pong
)) })
selfLoop
ping
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		v, ok := idx.ScalaVersion("")
		require.True(t, ok)
		assert.Equal(t, "2.13.14", v)
	})
}
