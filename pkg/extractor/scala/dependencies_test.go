package scala_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v2"
)

type recordingReporter struct {
	warnings []string
}

func (r *recordingReporter) Errorf(string, ...any)                                        {}
func (r *recordingReporter) HasErrored() bool                                             { return false }
func (r *recordingReporter) Infof(string, ...any)                                         {}
func (r *recordingReporter) Verbosef(string, ...any)                                      {}
func (r *recordingReporter) PrintResult(*cli.Context, *models.VulnerabilityResults) error { return nil }
func (r *recordingReporter) Warnf(format string, a ...any) {
	r.warnings = append(r.warnings, fmt.Sprintf(format, a...))
}

func parseTestBuildWithProps(t *testing.T, sbtVersion string, projectFiles, sbtFiles map[string]string) *scala.ParsedBuild {
	t.Helper()
	dir := t.TempDir()
	if sbtVersion != "" {
		propsPath := filepath.Join(dir, "project", "build.properties")
		require.NoError(t, os.MkdirAll(filepath.Dir(propsPath), 0o755))
		require.NoError(t, os.WriteFile(propsPath, []byte("sbt.version="+sbtVersion+"\n"), 0o600))
	}
	for rel, content := range projectFiles {
		p := filepath.Join(dir, "project", rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	}
	for rel, content := range sbtFiles {
		p := filepath.Join(dir, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	}
	root, err := scala.CollectBuildRoot(dir)
	require.NoError(t, err)
	build, err := scala.ParseBuildRoot(root)
	require.NoError(t, err)
	t.Cleanup(build.Close)

	return build
}

func findPkg(pkgs []extractor.PackageDetails, name string, isConstraint bool) (extractor.PackageDetails, bool) {
	for _, p := range pkgs {
		if p.Name == name && p.IsVersionConstraint == isConstraint {
			return p, true
		}
	}

	return extractor.PackageDetails{}, false
}

func TestExtractDependencies_SinksOperatorsAndIgnored(t *testing.T) {
	t.Parallel()

	t.Run("libraryDependencies +=, ++=, :=, ~= and dependencyOverrides", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
libraryDependencies += "com.old" % "replaced" % "0.1.0"
libraryDependencies := Seq(
  "org.typelevel" %% "cats-core" % "2.12.0"
)
libraryDependencies += "com.google.guava" % "guava" % "33.0.0-jre"
libraryDependencies ++= Seq(
  "io.circe" %% "circe-core" % "0.14.9",
  "io.circe" %% "circe-parser" % "0.14.9"
)
libraryDependencies ~= (_ :+ ("org.slf4j" % "slf4j-api" % "2.0.16"))
libraryDependencies ~= (deps => ("ch.qos.logback" % "logback-classic" % "1.5.6") :: deps)
libraryDependencies ~= (_ ++ Seq("org.scalatest" %% "scalatest" % "3.2.19" % Test))
libraryDependencies ~= (_.map(_.exclude("commons-logging", "commons-logging")))
dependencyOverrides += "com.fasterxml.jackson.core" % "jackson-databind" % "2.17.2"
dependencyOverrides ++= Seq(
  "org.typelevel" %% "cats-kernel" % "2.12.0"
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		_, replacedFound := findPkg(pkgs, "com.old:replaced", false)
		assert.False(t, replacedFound, ":= should replace earlier libraryDependencies")

		wantDirect := map[string]string{
			"org.typelevel:cats-core_2.13":   "2.12.0",
			"com.google.guava:guava":         "33.0.0-jre",
			"io.circe:circe-core_2.13":       "0.14.9",
			"io.circe:circe-parser_2.13":     "0.14.9",
			"org.slf4j:slf4j-api":            "2.0.16",
			"ch.qos.logback:logback-classic": "1.5.6",
			"org.scalatest:scalatest_2.13":   "3.2.19",
			"org.scala-lang:scala-library":   "2.13.14",
		}
		for name, ver := range wantDirect {
			p, ok := findPkg(pkgs, name, false)
			require.True(t, ok, "missing direct dep %s", name)
			assert.Equal(t, ver, p.Version)
			assert.Equal(t, models.EcosystemMaven, p.Ecosystem)
			assert.Equal(t, models.Sbt, p.PackageManager)
			assert.Equal(t, models.LocationRoleManifest, p.LocationRole)
			assert.True(t, p.IsDirect)
			assert.True(t, p.RequiresTransitiveEnrichment)
			assert.False(t, p.IsVersionConstraint)
			if name != "org.scala-lang:scala-library" {
				assert.Contains(t, p.Exclusions, "commons-logging:commons-logging", "expected ~= map exclusion on %s", name)
			}
		}

		// Check dependencyOverrides.
		for name, ver := range map[string]string{
			"com.fasterxml.jackson.core:jackson-databind": "2.17.2",
			"org.typelevel:cats-kernel_2.13":              "2.12.0",
		} {
			p, ok := findPkg(pkgs, name, true)
			require.True(t, ok, "missing override %s", name)
			assert.Equal(t, ver, p.Version)
			assert.True(t, p.IsVersionConstraint)
			assert.False(t, p.IsDirect)
			assert.False(t, p.RequiresTransitiveEnrichment)
			assert.Equal(t, models.LocationRoleManifest, p.LocationRole)
		}
	})

	t.Run("implicit scala-library, scala3-library_3, autoScalaLibrary false, and explicit declaration", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
lazy val s2 = (project in file("s2")).settings(
  scalaVersion := "2.13.14"
)
lazy val s3 = (project in file("s3")).settings(
  scalaVersion := "3.3.3"
)
lazy val javaMod = (project in file("java-mod")).settings(
  scalaVersion := "2.12.20",
  autoScalaLibrary := false,
  libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
)
lazy val explicitMatch = (project in file("explicit-match")).settings(
  scalaVersion := "2.13.15",
  libraryDependencies += "org.scala-lang" % "scala-library" % "2.13.15"
)
lazy val explicitMismatch = (project in file("explicit-mismatch")).settings(
  scalaVersion := "2.13.16",
  libraryDependencies += "org.scala-lang" % "scala-library" % "2.13.8"
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		// s2 emits 2.13.14 implicit; explicitMatch emits a single 2.13.15 (implicit suppressed);
		// explicitMismatch keeps both explicit 2.13.8 and implicit 2.13.16 (implicit NOT suppressed).
		var scalaLibVersions []string
		for _, p := range pkgs {
			if p.Name == "org.scala-lang:scala-library" {
				scalaLibVersions = append(scalaLibVersions, p.Version)
			}
		}
		assert.Equal(t, []string{"2.13.14", "2.13.15", "2.13.16", "2.13.8"}, scalaLibVersions)

		// javaMod suppressed 2.12.20.
		assert.NotContains(t, scalaLibVersions, "2.12.20")

		// s3 emits scala3-library_3.
		s3Pkg, ok := findPkg(pkgs, "org.scala-lang:scala3-library_3", false)
		require.True(t, ok)
		assert.Equal(t, "3.3.3", s3Pkg.Version)
		assert.True(t, s3Pkg.IsDirect)
		assert.True(t, s3Pkg.RequiresTransitiveEnrichment)
	})

	t.Run("ignores mimaPreviousArtifacts, root addSbtPlugin, and comments silently while extracting compiler plugins", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
mimaPreviousArtifacts := Set("com.example" %% "my-lib" % "1.0.0")
mimaPreviousArtifacts += "com.example" %% "my-lib" % "1.1.0"
addSbtPlugin("com.github.sbt" % "sbt-ci-release" % "1.5.12")
addCompilerPlugin("org.typelevel" %% "kind-projector" % "0.13.3" cross CrossVersion.full)
libraryDependencies += compilerPlugin("com.olegpy" %% "better-monadic-for" % "0.3.1")
libraryDependencies ++= Seq(
  compilerPlugin("org.typelevel" %% "kind-projector" % "0.13.3" cross CrossVersion.full),
  "org.typelevel" %% "cats-core" % "2.12.0"
)
// libraryDependencies += "com.commented" % "line-comment" % "1.0.0"
/* libraryDependencies += "com.commented" % "block-comment" % "1.0.0" */
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)
		require.Len(t, pkgs, 3)

		cats, ok := findPkg(pkgs, "org.typelevel:cats-core_2.13", false)
		require.True(t, ok)
		assert.Equal(t, "2.12.0", cats.Version)
		assert.Empty(t, cats.DepGroups)

		bmf, ok := findPkg(pkgs, "com.olegpy:better-monadic-for_2.13", false)
		require.True(t, ok)
		assert.Equal(t, "0.3.1", bmf.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, bmf.DepGroups)

		kp, ok := findPkg(pkgs, "org.typelevel:kind-projector_2.13.14", false)
		require.True(t, ok)
		assert.Equal(t, "0.13.3", kp.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, kp.DepGroups)
	})
}

func TestExtractDependencies_ExpressionIdioms(t *testing.T) {
	t.Parallel()

	build := parseTestBuild(t, map[string]string{
		"Dependencies.scala": `
object Dependencies {
  def catsVersion = "2.12.0"
  val circeVersion = Def.setting("0.14.9")
  val catsCore = "org.typelevel" %% "cats-core" % catsVersion
  val catsKernel = "org.typelevel" %% "cats-kernel" % catsVersion
  def commonDeps() = catsCore :: catsKernel :: Nil
  val libDepsAlias = libraryDependencies
  val testDepsAlias = Test / libraryDependencies
}
`,
	}, map[string]string{
		"build.sbt": `
import Dependencies._
scalaVersion := "2.13.14"
autoScalaLibrary := false

val l = libraryDependencies
l ++= commonDeps()
libDepsAlias += Def.setting("org.scala-lang" % "scala-reflect" % scalaVersion.value)
libDepsAlias ++= Seq("circe-core", "circe-generic").map("io.circe" %% _ % circeVersion)
libraryDependencies ++= Seq("http4s-dsl", "http4s-ember-server").map(m => "org.http4s" %% m % "0.23.27")
testDepsAlias += "org.scalameta" %% "munit" % "1.0.0"
libraryDependencies ++= Seq(catsCore).map(_ % Test)
`,
	})

	rep := &recordingReporter{}
	pkgs := scala.ExtractDependencies(build, rep)
	assert.Empty(t, rep.warnings)

	cases := []struct {
		name   string
		ver    string
		groups []string
	}{
		{"org.typelevel:cats-core_2.13", "2.12.0", nil}, // compile wins over test after dedup
		{"org.typelevel:cats-kernel_2.13", "2.12.0", nil},
		{"org.scala-lang:scala-reflect", "2.13.14", nil},
		{"io.circe:circe-core_2.13", "0.14.9", nil},
		{"io.circe:circe-generic_2.13", "0.14.9", nil},
		{"org.http4s:http4s-dsl_2.13", "0.23.27", nil},
		{"org.http4s:http4s-ember-server_2.13", "0.23.27", nil},
		{"org.scalameta:munit_2.13", "1.0.0", []string{"test"}},
	}
	require.Len(t, pkgs, len(cases))
	for _, tc := range cases {
		p, ok := findPkg(pkgs, tc.name, false)
		require.True(t, ok, "missing %s", tc.name)
		assert.Equal(t, tc.ver, p.Version)
		assert.Equal(t, tc.groups, p.DepGroups)
	}
}

func TestExtractDependencies_CrossVersioningAndPlatforms(t *testing.T) {
	t.Parallel()

	t.Run("%, %%, %%%, CrossVersion.*, and crossProject across platforms", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false
ThisBuild / scalaVersion := "3.3.3"

lazy val jvmMod = (project in file("jvm-mod")).settings(
  libraryDependencies ++= Seq(
    "org.slf4j" % "slf4j-api" % "2.0.16",
    "org.typelevel" %% "cats-core" % "2.12.0",
    ("org.scala-lang" % "scala-compiler" % "3.3.3").cross(CrossVersion.full),
    ("com.example" %% "legacy-lib" % "1.2.0").cross(CrossVersion.for3Use2_13),
    "com.example" %% "plain-java" % "1.0.0" cross CrossVersion.disabled
  )
)

lazy val s213Mod = (project in file("s213-mod")).settings(
  scalaVersion := "2.13.14",
  libraryDependencies += ("com.example" %% "scala3-only" % "2.0.0").cross(CrossVersion.for2_13Use3)
)

lazy val shared = crossProject(JSPlatform, JVMPlatform, NativePlatform)
  .in(file("shared"))
  .settings(libraryDependencies += "org.typelevel" %%% "kittens" % "3.3.0")
  .jsSettings(libraryDependencies += "org.scala-js" %%% "scalajs-dom" % "2.8.0")
  .nativeSettings(libraryDependencies += "com.armanbilge" %%% "epollcat" % "0.1.6")
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		want := map[string]string{
			"org.slf4j:slf4j-api":                 "2.0.16",
			"org.typelevel:cats-core_3":           "2.12.0",
			"org.scala-lang:scala-compiler_3.3.3": "3.3.3",
			"com.example:legacy-lib_2.13":         "1.2.0",
			"com.example:plain-java":              "1.0.0",
			"com.example:scala3-only_3":           "2.0.0",
			"org.typelevel:kittens_3":             "3.3.0",
			"org.typelevel:kittens_sjs1_3":        "3.3.0",
			"org.typelevel:kittens_native0.5_3":   "3.3.0",
			"org.scala-js:scalajs-dom_sjs1_3":     "2.8.0",
			"com.armanbilge:epollcat_native0.5_3": "0.1.6",
		}
		require.Len(t, pkgs, len(want))
		for name, ver := range want {
			p, ok := findPkg(pkgs, name, false)
			require.True(t, ok, "missing %s", name)
			assert.Equal(t, ver, p.Version)
		}
	})

	t.Run("sbt 2 cross-platform %% uses platform suffix", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "2.0.0-M3", nil, map[string]string{
			"build.sbt": `
ThisBuild / scalaVersion := "3.5.0"
ThisBuild / autoScalaLibrary := false

lazy val web = (project in file("web")).settings(
  platform := Platform.js,
  libraryDependencies += "org.typelevel" %% "cats-core" % "2.12.0"
)
lazy val nat = (project in file("nat")).settings(
  platform := Platform.native,
  libraryDependencies += "org.typelevel" %% "cats-core" % "2.12.0"
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		_, okJS := findPkg(pkgs, "org.typelevel:cats-core_sjs1_3", false)
		_, okNative := findPkg(pkgs, "org.typelevel:cats-core_native0.5_3", false)
		assert.True(t, okJS)
		assert.True(t, okNative)
	})
}

func TestExtractDependencies_ScopesExclusionsAndIvyRanges(t *testing.T) {
	t.Parallel()

	t.Run("scopes and custom config extend Test", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
val FunTest = config("fun") extend Test

libraryDependencies ++= Seq(
  "com.a" % "compile-default" % "1.0.0",
  "com.a" % "compile-explicit" % "1.0.0" % Compile,
  "com.a" % "test-ident" % "1.0.0" % Test,
  "com.a" % "test-str" % "1.0.0" % "test",
  "com.a" % "it-ident" % "1.0.0" % IntegrationTest,
  "com.a" % "it-str" % "1.0.0" % "it",
  "com.a" % "provided-ident" % "1.0.0" % Provided,
  "com.a" % "provided-str" % "1.0.0" % "provided",
  "com.a" % "optional-ident" % "1.0.0" % Optional,
  "com.a" % "optional-str" % "1.0.0" % "optional",
  "com.a" % "runtime-ident" % "1.0.0" % Runtime,
  "com.a" % "compound-compile" % "1.0.0" % "compile;test->test",
  "com.a" % "compound-it-test" % "1.0.0" % "it,test",
  "com.a" % "custom-fun" % "1.0.0" % FunTest
)
Test / libraryDependencies += "com.a" % "lhs-test" % "1.0.0"
libraryDependencies in Provided += "com.a" % "lhs-provided" % "1.0.0"
FunTest / libraryDependencies += "com.a" % "lhs-fun" % "1.0.0"
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		want := map[string][]string{
			"com.a:compile-default":  nil,
			"com.a:compile-explicit": nil,
			"com.a:test-ident":       {"test"},
			"com.a:test-str":         {"test"},
			"com.a:it-ident":         {"test"},
			"com.a:it-str":           {"test"},
			"com.a:provided-ident":   {"provided"},
			"com.a:provided-str":     {"provided"},
			"com.a:optional-ident":   {"optional"},
			"com.a:optional-str":     {"optional"},
			"com.a:runtime-ident":    {"runtime"},
			"com.a:compound-compile": nil,
			"com.a:compound-it-test": {"test"},
			"com.a:custom-fun":       {"test"},
			"com.a:lhs-test":         {"test"},
			"com.a:lhs-provided":     {"provided"},
			"com.a:lhs-fun":          {"test"},
		}
		require.Len(t, pkgs, len(want))
		for name, groups := range want {
			p, ok := findPkg(pkgs, name, false)
			require.True(t, ok, "missing %s", name)
			assert.Equal(t, groups, p.DepGroups, "DepGroups mismatch for %s", name)
		}
	})

	t.Run("exclusions via dotted/infix .exclude and .excludeAll(ExclusionRule(...))", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
val log4jRule = ExclusionRule(organization = "log4j")
val extraRules = Seq(ExclusionRule("org.a", "b"), ExclusionRule(name = "legacy-xml"))

libraryDependencies ++= Seq(
  ("org.apache.spark" %% "spark-core" % "3.5.1")
    .exclude("org.slf4j", "slf4j-log4j12")
    .exclude(org = "commons-logging", name = "commons-logging")
    .intransitive()
    .withSources(),
  "org.apache.kafka" %% "kafka" % "3.7.0" exclude("org.slf4j", "slf4j-reload4j") classifier "jdk15",
  ("com.example" % "all-excls" % "1.0.0").excludeAll(
    log4jRule,
    ExclusionRule("javax.jms", "jms"),
    ExclusionRule(name = "jmxri")
  ),
  "com.example" % "infix-excl-all" % "1.0.0" excludeAll ExclusionRule(organization = "com.sun.jdmk"),
  ("com.example" % "vararg-excls" % "1.0.0").excludeAll(extraRules: _*)
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		spark, ok := findPkg(pkgs, "org.apache.spark:spark-core_2.13", false)
		require.True(t, ok)
		assert.Equal(t, []string{"org.slf4j:slf4j-log4j12", "commons-logging:commons-logging"}, spark.Exclusions)

		kafka, ok := findPkg(pkgs, "org.apache.kafka:kafka_2.13", false)
		require.True(t, ok)
		assert.Equal(t, []string{"org.slf4j:slf4j-reload4j"}, kafka.Exclusions)

		allExcls, ok := findPkg(pkgs, "com.example:all-excls", false)
		require.True(t, ok)
		assert.Equal(t, []string{"log4j:*", "javax.jms:jms", "*:jmxri"}, allExcls.Exclusions)

		infixExcl, ok := findPkg(pkgs, "com.example:infix-excl-all", false)
		require.True(t, ok)
		assert.Equal(t, []string{"com.sun.jdmk:*"}, infixExcl.Exclusions)

		varargExcl, ok := findPkg(pkgs, "com.example:vararg-excls", false)
		require.True(t, ok)
		assert.Equal(t, []string{"org.a:b", "*:legacy-xml"}, varargExcl.Exclusions)
	})

	t.Run("merging duplicate dependencies across projects intersects exclusions", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false
ThisBuild / scalaVersion := "2.13.14"

lazy val modA = (project in file("mod-a")).settings(
  libraryDependencies ++= Seq(
    ("com.example" % "only-a-excludes" % "1.0.0").exclude("commons-logging", "commons-logging"),
    ("com.example" % "partial-overlap" % "1.0.0").exclude("a", "b").exclude("c", "d"),
    ("com.example" % "wildcard-exact" % "1.0.0").excludeAll(
      ExclusionRule(organization = "log4j"),
      ExclusionRule(name = "slf4j-api")
    ),
    ("com.example" % "cross-wildcard" % "1.0.0").excludeAll(ExclusionRule(organization = "log4j")),
    ("com.example" % "full-wildcard" % "1.0.0").excludeAll(ExclusionRule("*", "*"))
  )
)

lazy val modB = (project in file("mod-b")).settings(
  libraryDependencies ++= Seq(
    "com.example" % "only-a-excludes" % "1.0.0",
    ("com.example" % "partial-overlap" % "1.0.0").exclude("c", "d").exclude("e", "f"),
    ("com.example" % "wildcard-exact" % "1.0.0")
      .exclude("log4j", "log4j")
      .exclude("org.slf4j", "slf4j-api"),
    ("com.example" % "cross-wildcard" % "1.0.0").excludeAll(ExclusionRule(name = "log4j")),
    ("com.example" % "full-wildcard" % "1.0.0").exclude("a", "b")
  )
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		onlyA, ok := findPkg(pkgs, "com.example:only-a-excludes", false)
		require.True(t, ok)
		assert.Empty(t, onlyA.Exclusions)

		overlap, ok := findPkg(pkgs, "com.example:partial-overlap", false)
		require.True(t, ok)
		assert.Equal(t, []string{"c:d"}, overlap.Exclusions)

		wildcardExact, ok := findPkg(pkgs, "com.example:wildcard-exact", false)
		require.True(t, ok)
		assert.Equal(t, []string{"log4j:log4j", "org.slf4j:slf4j-api"}, wildcardExact.Exclusions)

		crossWildcard, ok := findPkg(pkgs, "com.example:cross-wildcard", false)
		require.True(t, ok)
		assert.Equal(t, []string{"log4j:log4j"}, crossWildcard.Exclusions)

		fullWildcard, ok := findPkg(pkgs, "com.example:full-wildcard", false)
		require.True(t, ok)
		assert.Equal(t, []string{"a:b"}, fullWildcard.Exclusions)
	})

	t.Run("intransitive and notTransitive disable transitive enrichment unless merged with a transitive occurrence", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false
ThisBuild / scalaVersion := "2.13.14"

lazy val modA = (project in file("mod-a")).settings(
  libraryDependencies ++= Seq(
    ("com.example" % "single-intransitive" % "1.0.0").intransitive(),
    ("com.example" % "single-not-transitive" % "1.0.0").notTransitive(),
    ("com.example" % "mixed-transitivity" % "1.0.0").intransitive(),
    ("com.example" % "both-intransitive" % "1.0.0").intransitive()
  )
)

lazy val modB = (project in file("mod-b")).settings(
  libraryDependencies ++= Seq(
    "com.example" % "mixed-transitivity" % "1.0.0",
    ("com.example" % "both-intransitive" % "1.0.0").notTransitive()
  )
)

lazy val modC = (project in file("mod-c")).settings(
  libraryDependencies += "com.example" % "mapped-intransitive" % "1.0.0",
  libraryDependencies ~= (_.map(_.intransitive()))
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		singleIntrans, ok := findPkg(pkgs, "com.example:single-intransitive", false)
		require.True(t, ok)
		assert.False(t, singleIntrans.RequiresTransitiveEnrichment)

		singleNotTrans, ok := findPkg(pkgs, "com.example:single-not-transitive", false)
		require.True(t, ok)
		assert.False(t, singleNotTrans.RequiresTransitiveEnrichment)

		mixed, ok := findPkg(pkgs, "com.example:mixed-transitivity", false)
		require.True(t, ok)
		assert.True(t, mixed.RequiresTransitiveEnrichment)

		both, ok := findPkg(pkgs, "com.example:both-intransitive", false)
		require.True(t, ok)
		assert.False(t, both.RequiresTransitiveEnrichment)

		mapped, ok := findPkg(pkgs, "com.example:mapped-intransitive", false)
		require.True(t, ok)
		assert.False(t, mapped.RequiresTransitiveEnrichment)
	})

	t.Run("config-scoped autoScalaLibrary does not suppress unscoped production scala-library", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
Test / autoScalaLibrary := false
autoScalaLibrary in IntegrationTest := false
`,
		})

		idx := scala.NewProjectIndex(build, scala.NewEvaluator(scala.NewSymbolTable(build)))
		assert.True(t, idx.AutoScalaLibrary(""))

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		scalaLib, ok := findPkg(pkgs, "org.scala-lang:scala-library", false)
		require.True(t, ok)
		assert.Equal(t, "2.13.14", scalaLib.Version)
	})

	t.Run("unresolvable := preserves prior dependencies and warns", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
autoScalaLibrary := false
libraryDependencies += "com.example" % "kept" % "1.0.0"
libraryDependencies := libraryDependencies.value ++ Seq("com.example" % "dynamic" % "2.0.0")
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		require.Len(t, rep.warnings, 1)
		require.Len(t, pkgs, 1)
		assert.Equal(t, "com.example:kept", pkgs[0].Name)
	})

	t.Run("harmless pomOnly/jar/branch, postfix modifiers, excludeAll shorthand/partial warning, and hidden config scope", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
autoScalaLibrary := false
val CompileOnly = config("compile-only").hide
libraryDependencies ++= Seq(
  ("com.example" % "pom-dep" % "1.0.0").pomOnly(),
  ("com.example" % "jar-dep" % "1.0.0").jar().branch("main"),
  ("com.example" % "postfix-intrans" % "1.0.0" intransitive),
  ("com.example" % "postfix-sources" % "1.0.0" withSources),
  ("com.example" % "shorthand-excl" % "1.0.0").excludeAll("org.slf4j" % "slf4j-log4j12", "log4j"),
  ("com.example" % "partial-excl" % "1.0.0").excludeAll(unknownRule(), "commons-logging"),
  "com.example" % "hidden-cfg" % "1.0.0" % CompileOnly
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		require.Len(t, rep.warnings, 1)

		pomDep, ok := findPkg(pkgs, "com.example:pom-dep", false)
		require.True(t, ok)
		assert.True(t, pomDep.RequiresTransitiveEnrichment)

		jarDep, ok := findPkg(pkgs, "com.example:jar-dep", false)
		require.True(t, ok)
		assert.True(t, jarDep.RequiresTransitiveEnrichment)

		postfixIntrans, ok := findPkg(pkgs, "com.example:postfix-intrans", false)
		require.True(t, ok)
		assert.False(t, postfixIntrans.RequiresTransitiveEnrichment)

		postfixSources, ok := findPkg(pkgs, "com.example:postfix-sources", false)
		require.True(t, ok)
		assert.True(t, postfixSources.RequiresTransitiveEnrichment)

		shorthandExcl, ok := findPkg(pkgs, "com.example:shorthand-excl", false)
		require.True(t, ok)
		assert.Equal(t, []string{"org.slf4j:slf4j-log4j12", "log4j:*"}, shorthandExcl.Exclusions)

		partialExcl, ok := findPkg(pkgs, "com.example:partial-excl", false)
		require.True(t, ok)
		assert.Equal(t, []string{"commons-logging:*"}, partialExcl.Exclusions)

		hiddenCfg, ok := findPkg(pkgs, "com.example:hidden-cfg", false)
		require.True(t, ok)
		assert.Equal(t, []string{"compile-only"}, hiddenCfg.DepGroups)
	})

	t.Run("sbt 2 bare root settings propagate to non-root subprojects on different Scala versions", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "2.0.0-M3", nil, map[string]string{
			"build.sbt": `
autoScalaLibrary := false
scalaVersion := "3.3.3"
libraryDependencies += "org.typelevel" %% "cats-core" % "2.12.0"

lazy val legacy = (project in file("legacy")).settings(
  scalaVersion := "2.13.14"
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		cats3, ok := findPkg(pkgs, "org.typelevel:cats-core_3", false)
		require.True(t, ok)
		assert.Equal(t, "2.12.0", cats3.Version)

		cats213, ok := findPkg(pkgs, "org.typelevel:cats-core_2.13", false)
		require.True(t, ok)
		assert.Equal(t, "2.12.0", cats213.Version)
	})

	t.Run("intransitive duplicate does not erase exclusions from transitive occurrence in either order", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false

lazy val modA = (project in file("mod-a")).settings(
  libraryDependencies ++= Seq(
    ("com.example" % "trans-first" % "1.0.0").exclude("org.slf4j", "slf4j-log4j12"),
    ("com.example" % "intrans-first" % "1.0.0").intransitive()
  )
)

lazy val modB = (project in file("mod-b")).settings(
  libraryDependencies ++= Seq(
    ("com.example" % "trans-first" % "1.0.0").intransitive(),
    ("com.example" % "intrans-first" % "1.0.0").exclude("org.slf4j", "slf4j-log4j12")
  )
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		transFirst, ok := findPkg(pkgs, "com.example:trans-first", false)
		require.True(t, ok)
		assert.True(t, transFirst.RequiresTransitiveEnrichment)
		assert.Equal(t, []string{"org.slf4j:slf4j-log4j12"}, transFirst.Exclusions)

		intransFirst, ok := findPkg(pkgs, "com.example:intrans-first", false)
		require.True(t, ok)
		assert.True(t, intransFirst.RequiresTransitiveEnrichment)
		assert.Equal(t, []string{"org.slf4j:slf4j-log4j12"}, intransFirst.Exclusions)
	})

	t.Run("left-hand-side hidden custom configuration scopes libraryDependencies", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
autoScalaLibrary := false
val Hidden = config("compile-only").hide
val HiddenPostfix = (config("extra-test") extend Test hide)
Hidden / libraryDependencies += "com.example" % "lhs-hidden" % "1.0.0"
HiddenPostfix / libraryDependencies += "com.example" % "lhs-hidden-postfix" % "1.0.0"
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		lhsHidden, ok := findPkg(pkgs, "com.example:lhs-hidden", false)
		require.True(t, ok)
		assert.Equal(t, []string{"compile-only"}, lhsHidden.DepGroups)

		lhsHiddenPostfix, ok := findPkg(pkgs, "com.example:lhs-hidden-postfix", false)
		require.True(t, ok)
		assert.Equal(t, []string{"test"}, lhsHiddenPostfix.DepGroups)
	})

	t.Run("project-axis scoped dependency settings attribute to subproject and warn when unresolved", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false
ThisBuild / scalaVersion := "3.3.3"

lazy val core = (project in file("core")).settings(
  scalaVersion := "2.13.14"
)

core / libraryDependencies += "org.typelevel" %% "cats-core" % "2.10.0"
LocalProject("core") / Test / libraryDependencies += "org.scalatest" %% "scalatest" % "3.2.19"
unknownProj / libraryDependencies += "com.example" % "dropped" % "1.0.0"
LocalProject("missing") / Test / dependencyOverrides += "com.example" % "missing-override" % "1.0.0"
unknownProj / scalacOptions += "-deprecation"
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)

		// Both unresolvable dependency sinks warn; non-dependency unknownProj/scalacOptions is silent.
		require.Len(t, rep.warnings, 2)
		assert.Contains(t, rep.warnings[0], "unresolvable scope")
		assert.Contains(t, rep.warnings[1], "unresolvable scope")

		// Attributed to core, so %% resolves against core's 2.13.14 rather than ThisBuild 3.3.3.
		cats, ok := findPkg(pkgs, "org.typelevel:cats-core_2.13", false)
		require.True(t, ok)
		assert.Equal(t, "2.10.0", cats.Version)
		assert.Empty(t, cats.DepGroups)

		scalatest, ok := findPkg(pkgs, "org.scalatest:scalatest_2.13", false)
		require.True(t, ok)
		assert.Equal(t, "3.2.19", scalatest.Version)
		assert.Equal(t, []string{"test"}, scalatest.DepGroups)

		_, ok = findPkg(pkgs, "com.example:dropped", false)
		assert.False(t, ok)
	})

	t.Run("Ivy dynamic ranges route to VersionRange with empty Version", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
autoScalaLibrary := false
libraryDependencies ++= Seq(
  "com.ex" % "plus-range" % "1.0.+",
  "com.ex" % "bracket-range" % "[1.0,2.0)",
  "com.ex" % "ivy-open" % "]1.0,2.0[",
  "com.ex" % "latest-rel" % "latest.release",
  "com.ex" % "semver-meta" % "1.0.0+build.1"
)
dependencyOverrides += "com.ex" % "override-range" % "[2.0,3.0)"
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		for name, wantRange := range map[string]string{
			"com.ex:plus-range":    "1.0.+",
			"com.ex:bracket-range": "[1.0,2.0)",
			"com.ex:ivy-open":      "]1.0,2.0[",
			"com.ex:latest-rel":    "latest.release",
		} {
			p, ok := findPkg(pkgs, name, false)
			require.True(t, ok, "missing %s", name)
			assert.Empty(t, p.Version)
			assert.Equal(t, wantRange, p.VersionRange)
		}

		semver, ok := findPkg(pkgs, "com.ex:semver-meta", false)
		require.True(t, ok)
		assert.Equal(t, "1.0.0+build.1", semver.Version)
		assert.Empty(t, semver.VersionRange)

		ov, ok := findPkg(pkgs, "com.ex:override-range", true)
		require.True(t, ok)
		assert.Empty(t, ov.Version)
		assert.Equal(t, "[2.0,3.0)", ov.VersionRange)
	})
}

func TestExtractDependencies_PositionsAndGracefulDegradation(t *testing.T) {
	t.Parallel()

	t.Run("exact 1-indexed file positions across build.sbt and project/*.scala", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, map[string]string{
			"Versions.scala": "object Versions {\n  val cats = \"2.12.0\"\n}\n",
		}, map[string]string{
			"build.sbt": "scalaVersion := \"2.13.14\"\nlibraryDependencies += \"org.typelevel\" %% \"cats-core\" % Versions.cats\n",
		})

		pkgs := scala.ExtractDependencies(build, nil)
		require.Len(t, pkgs, 2)

		scalaLib, ok := findPkg(pkgs, "org.scala-lang:scala-library", false)
		require.True(t, ok)
		assert.Equal(t, models.Position{Start: 1, End: 1}, scalaLib.BlockLocation.Line)
		assert.Equal(t, models.Position{Start: 17, End: 26}, scalaLib.BlockLocation.Column)
		require.NotNil(t, scalaLib.VersionLocation)
		assert.Equal(t, scalaLib.BlockLocation, *scalaLib.VersionLocation)

		cats, ok := findPkg(pkgs, "org.typelevel:cats-core_2.13", false)
		require.True(t, ok)
		assert.Equal(t, models.Position{Start: 2, End: 2}, cats.BlockLocation.Line)
		assert.Equal(t, models.Position{Start: 24, End: 70}, cats.BlockLocation.Column)
		assert.Equal(t, "build.sbt", filepath.Base(cats.BlockLocation.Filename))

		require.NotNil(t, cats.NamespaceLocation)
		assert.Equal(t, models.Position{Start: 2, End: 2}, cats.NamespaceLocation.Line)
		assert.Equal(t, models.Position{Start: 24, End: 39}, cats.NamespaceLocation.Column)

		require.NotNil(t, cats.NameLocation)
		assert.Equal(t, models.Position{Start: 2, End: 2}, cats.NameLocation.Line)
		assert.Equal(t, models.Position{Start: 43, End: 54}, cats.NameLocation.Column)

		require.NotNil(t, cats.VersionLocation)
		assert.Equal(t, models.Position{Start: 2, End: 2}, cats.VersionLocation.Line)
		assert.Equal(t, models.Position{Start: 14, End: 22}, cats.VersionLocation.Column)
		assert.Equal(t, "Versions.scala", filepath.Base(cats.VersionLocation.Filename))
	})

	t.Run("skips dynamic expressions and missing scalaVersion with warnings without crashing", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
libraryDependencies ++= Seq(
  guice,
  "com.ex" % "from-env-no-default" % sys.env("LIB_VERSION"),
  "com.ex" % "from-env-default" % sys.env.getOrElse("LIB_VERSION", "1.2.3"),
  "com.ex" % "os-interp" % s"1.0-${sys.props("os.name")}",
  "org.typelevel" %% "needs-scala-version" % "2.12.0",
  "org.slf4j" % "slf4j-api" % "2.0.16"
)
libraryDependencies ~= (_.filterNot(_.name == "foo"))
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)

		require.Len(t, pkgs, 2)
		_, okEnvDefault := findPkg(pkgs, "com.ex:from-env-default", false)
		_, okSlf4j := findPkg(pkgs, "org.slf4j:slf4j-api", false)
		assert.True(t, okEnvDefault)
		assert.True(t, okSlf4j)

		// Warnings for guice, sys.env without default, os-interp, missing scalaVersion, and unrecognized ~=.
		assert.Len(t, rep.warnings, 5)
	})

	t.Run("multi-module with ThisBuild, shared commonSettings, and Scala 3 indentation syntax", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, map[string]string{
			"Shared.scala": `
object Shared:
  def commonSettings =
    Seq(
      libraryDependencies += "org.typelevel" %% "cats-core" % "2.12.0"
    )
`,
		}, map[string]string{
			"build.sbt": `
inThisBuild(Seq(
  autoScalaLibrary := false,
  libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
))

lazy val mod213 = (project in file("m213")).settings(
  scalaVersion := "2.13.14",
  Shared.commonSettings
)
lazy val mod3 = (project in file("m3")).settings(
  scalaVersion := "3.3.3",
  Shared.commonSettings
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		require.Len(t, pkgs, 3)
		_, okSlf4j := findPkg(pkgs, "org.slf4j:slf4j-api", false)
		_, okCats213 := findPkg(pkgs, "org.typelevel:cats-core_2.13", false)
		_, okCats3 := findPkg(pkgs, "org.typelevel:cats-core_3", false)
		assert.True(t, okSlf4j)
		assert.True(t, okCats213)
		assert.True(t, okCats3)
	})

	t.Run("recursive parenthesized/braced inThisBuild zero-arg def terminates safely during extraction", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
def loopA = ({ inThisBuild(Seq(
  autoScalaLibrary := false,
  libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16",
  loopA,
  loopB,
  loopA
)) })
def loopB = { inThisBuild(Seq(loopA, loopB)) }
loopA
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)
		require.Len(t, pkgs, 1)
		assert.Equal(t, "org.slf4j:slf4j-api", pkgs[0].Name)
	})

	t.Run("ThisBuild and Global dependencies inside platform settings are retained", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false
ThisBuild / scalaVersion := "2.13.14"

lazy val shared = crossProject(JSPlatform, JVMPlatform)
  .in(file("shared"))
  .jsSettings(
    ThisBuild / libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16",
    Global / libraryDependencies += "com.google.guava" % "guava" % "33.0.0-jre"
  )
  .jvmSettings(
    libraryDependencies += "ch.qos.logback" % "logback-classic" % "1.5.6"
  )
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)
		require.Len(t, pkgs, 3)
		_, okSlf4j := findPkg(pkgs, "org.slf4j:slf4j-api", false)
		_, okGuava := findPkg(pkgs, "com.google.guava:guava", false)
		_, okLogback := findPkg(pkgs, "ch.qos.logback:logback-classic", false)
		assert.True(t, okSlf4j)
		assert.True(t, okGuava)
		assert.True(t, okLogback)
	})

	t.Run("preserves first surviving declaration location across configuration buckets", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": "autoScalaLibrary := false\n" +
				"libraryDependencies += \"com.ex\" % \"unrelated\" % \"1.0.0\"\n" +
				"Test / libraryDependencies += \"com.ex\" % \"shared\" % \"1.0.0\"\n" +
				"libraryDependencies += \"com.ex\" % \"shared\" % \"1.0.0\"\n",
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		shared, ok := findPkg(pkgs, "com.ex:shared", false)
		require.True(t, ok)
		assert.Nil(t, shared.DepGroups)
		assert.Equal(t, 3, shared.BlockLocation.Line.Start)
	})

	t.Run(":= and ~= stay isolated to their configuration bucket", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
autoScalaLibrary := false
Test / libraryDependencies += "com.test" % "kept-across-unscoped-reset" % "1.0.0"
IntegrationTest / libraryDependencies += "com.it" % "kept-it" % "1.0.0"
libraryDependencies += "com.compile" % "dropped-by-reset" % "1.0.0"
libraryDependencies := Seq("com.compile" % "active-compile" % "2.0.0")
Test / libraryDependencies ~= (_.map(_.exclude("org.testonly", "excl")))
libraryDependencies ~= (_.map(_.exclude("org.compileonly", "excl")))
Test / dependencyOverrides += "com.ov" % "test-ov" % "1.0.0"
dependencyOverrides := Seq("com.ov" % "compile-ov" % "2.0.0")
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		_, droppedFound := findPkg(pkgs, "com.compile:dropped-by-reset", false)
		assert.False(t, droppedFound)

		compilePkg, ok := findPkg(pkgs, "com.compile:active-compile", false)
		require.True(t, ok)
		assert.Equal(t, []string{"org.compileonly:excl"}, compilePkg.Exclusions)

		testPkg, ok := findPkg(pkgs, "com.test:kept-across-unscoped-reset", false)
		require.True(t, ok)
		assert.Equal(t, []string{"test"}, testPkg.DepGroups)
		assert.Equal(t, []string{"org.testonly:excl"}, testPkg.Exclusions)

		itPkg, ok := findPkg(pkgs, "com.it:kept-it", false)
		require.True(t, ok)
		assert.Equal(t, []string{"test"}, itPkg.DepGroups)
		assert.Empty(t, itPkg.Exclusions)

		_, testOvFound := findPkg(pkgs, "com.ov:test-ov", true)
		_, compileOvFound := findPkg(pkgs, "com.ov:compile-ov", true)
		assert.True(t, testOvFound)
		assert.True(t, compileOvFound)
	})

	t.Run("crossProject preserves interleaved setting order and shadows unresolved platform scalaVersion", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false
ThisBuild / scalaVersion := "2.13.14"

lazy val interleaved = crossProject(JSPlatform, JVMPlatform)
  .in(file("interleaved"))
  .settings(libraryDependencies += "com.ord" %%% "before-js-reset" % "1.0.0")
  .jsSettings(libraryDependencies := Seq("com.ord" %%% "js-only" % "1.0.0"))
  .settings(libraryDependencies += "com.ord" %%% "after-js-reset" % "1.0.0")

lazy val versionOrder = crossProject(JSPlatform, JVMPlatform)
  .in(file("version-order"))
  .jsSettings(scalaVersion := "3.3.3")
  .settings(
    scalaVersion := "2.13.14",
    libraryDependencies += "com.ver" %%% "ordered-lib" % "1.0.0"
  )

lazy val shadowedJS = crossProject(JSPlatform)
  .in(file("shadowed"))
  .settings(
    autoScalaLibrary := true,
    scalaVersion := "2.13.11"
  )
  .jsSettings(
    scalaVersion := sys.env("JS_SCALA"),
    libraryDependencies += "com.shadow" %%% "js-dynamic-sv" % "1.0.0"
  )
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)

		// interleaved: JVM keeps before-js-reset and after-js-reset; JS drops before-js-reset and keeps js-only + after-js-reset.
		_, okBeforeJVM := findPkg(pkgs, "com.ord:before-js-reset_2.13", false)
		_, okBeforeJS := findPkg(pkgs, "com.ord:before-js-reset_sjs1_2.13", false)
		_, okJSOnly := findPkg(pkgs, "com.ord:js-only_sjs1_2.13", false)
		_, okAfterJVM := findPkg(pkgs, "com.ord:after-js-reset_2.13", false)
		_, okAfterJS := findPkg(pkgs, "com.ord:after-js-reset_sjs1_2.13", false)
		assert.True(t, okBeforeJVM)
		assert.False(t, okBeforeJS)
		assert.True(t, okJSOnly)
		assert.True(t, okAfterJVM)
		assert.True(t, okAfterJS)

		// versionOrder: later .settings(scalaVersion := "2.13.14") wins over earlier .jsSettings(scalaVersion := "3.3.3").
		_, okOrdJVM := findPkg(pkgs, "com.ver:ordered-lib_2.13", false)
		_, okOrdJS213 := findPkg(pkgs, "com.ver:ordered-lib_sjs1_2.13", false)
		_, okOrdJS3 := findPkg(pkgs, "com.ver:ordered-lib_sjs1_3", false)
		assert.True(t, okOrdJVM)
		assert.True(t, okOrdJS213)
		assert.False(t, okOrdJS3)

		// shadowedJS: unresolved platform scalaVersion shadows parent 2.13.11, skips dep with warning, and omits implicit scala-library.
		_, okShadowed := findPkg(pkgs, "com.shadow:js-dynamic-sv_sjs1_2.13", false)
		_, okShadowedScala := findPkg(pkgs, "org.scala-lang:scala-library", false)
		assert.False(t, okShadowed)
		assert.False(t, okShadowedScala)
		assert.Len(t, rep.warnings, 1)
	})

	t.Run("qualified ThisBuild and Global scalaVersion.value reads use their named scope", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuild(t, nil, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false
ThisBuild / scalaVersion := "2.13.14"

lazy val mod = (project in file("mod")).settings(
  scalaVersion := "3.3.3",
  libraryDependencies ++= Seq(
    "com.ex" % "from-proj" % scalaVersion.value,
    "com.ex" % "from-thisbuild" % (ThisBuild / scalaVersion).value,
    "com.ex" % "from-thisbuild-bin" % (ThisBuild / scalaBinaryVersion).value,
    "com.ex" % "from-unset-global" % (Global / scalaVersion).value
  )
)
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)

		pProj, ok := findPkg(pkgs, "com.ex:from-proj", false)
		require.True(t, ok)
		assert.Equal(t, "3.3.3", pProj.Version)

		pTB, ok := findPkg(pkgs, "com.ex:from-thisbuild", false)
		require.True(t, ok)
		assert.Equal(t, "2.13.14", pTB.Version)

		pTBBin, ok := findPkg(pkgs, "com.ex:from-thisbuild-bin", false)
		require.True(t, ok)
		assert.Equal(t, "2.13", pTBBin.Version)

		// Global / scalaVersion is not set, so it must warn and skip instead of returning project 3.3.3.
		_, okGlobal := findPkg(pkgs, "com.ex:from-unset-global", false)
		assert.False(t, okGlobal)
		assert.Len(t, rep.warnings, 1)
	})

	t.Run("nil build returns nil safely", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, scala.ExtractDependencies(nil, nil))
	})
}

func TestExtractDependencies_BuildAndCompilerPlugins(t *testing.T) {
	t.Parallel()

	t.Run("sbt plugin cross-version suffixes for 1.x, 0.13, 2.x, and absent build.properties", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name           string
			sbtVersion     string
			wantPluginName string
			wantHelperName string
			wantWarnings   int
		}{
			{
				name:           "sbt 1.x uses _2.12_1.0 and Scala 2.12",
				sbtVersion:     "1.10.7",
				wantPluginName: "com.eed3si9n:sbt-assembly_2.12_1.0",
				wantHelperName: "com.example:meta-helper_2.12",
				wantWarnings:   0,
			},
			{
				name:           "sbt 0.13 uses _2.10_0.13 and Scala 2.10",
				sbtVersion:     "0.13.18",
				wantPluginName: "com.eed3si9n:sbt-assembly_2.10_0.13",
				wantHelperName: "com.example:meta-helper_2.10",
				wantWarnings:   0,
			},
			{
				name:           "sbt 2.x uses _sbt2_3 and Scala 3",
				sbtVersion:     "2.0.0-M3",
				wantPluginName: "com.eed3si9n:sbt-assembly_sbt2_3",
				wantHelperName: "com.example:meta-helper_3",
				wantWarnings:   0,
			},
			{
				name:           "absent build.properties warns once and defaults to _2.12_1.0",
				sbtVersion:     "",
				wantPluginName: "com.eed3si9n:sbt-assembly_2.12_1.0",
				wantHelperName: "com.example:meta-helper_2.12",
				wantWarnings:   1,
			},
			{
				name:           "unrecognized sbt.version warns once and defaults to _2.12_1.0",
				sbtVersion:     "0.12.4",
				wantPluginName: "com.eed3si9n:sbt-assembly_2.12_1.0",
				wantHelperName: "com.example:meta-helper_2.12",
				wantWarnings:   1,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				build := parseTestBuildWithProps(t, tt.sbtVersion, map[string]string{
					"plugins.sbt": `
addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0")
addSbtPlugin("org.scalameta" % "sbt-scalafmt" % "2.5.2")
libraryDependencies += "com.example" %% "meta-helper" % "1.0.0"
`,
				}, map[string]string{
					"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
`,
				})

				rep := &recordingReporter{}
				pkgs := scala.ExtractDependencies(build, rep)
				assert.Len(t, rep.warnings, tt.wantWarnings)

				pluginPkg, ok := findPkg(pkgs, tt.wantPluginName, false)
				require.True(t, ok, "missing %s", tt.wantPluginName)
				assert.Equal(t, "2.3.0", pluginPkg.Version)
				assert.Equal(t, []string{string(models.DepGroupBuild)}, pluginPkg.DepGroups)
				assert.True(t, models.EcosystemMaven.IsDevGroup(pluginPkg.DepGroups))
				assert.True(t, pluginPkg.IsDirect)
				assert.True(t, pluginPkg.RequiresTransitiveEnrichment)
				assert.Equal(t, models.LocationRoleManifest, pluginPkg.LocationRole)

				helperPkg, ok := findPkg(pkgs, tt.wantHelperName, false)
				require.True(t, ok, "missing %s", tt.wantHelperName)
				assert.Equal(t, "1.0.0", helperPkg.Version)
				assert.Equal(t, []string{string(models.DepGroupBuild)}, helperPkg.DepGroups)
				assert.True(t, models.EcosystemMaven.IsDevGroup(helperPkg.DepGroups))
			})
		}
	})

	t.Run("project/*.sbt resolves val and zero-arg def constants, exclusions, intransitive, and build-time libraryDependencies", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "1.10.7", map[string]string{
			"PluginVersions.scala": `
object PluginVersions {
  val ciRelease = "1.5.12"
  def nativePackagerVersion = "1.10.4"
}
`,
			"plugins.sbt": `
val assemblyVersion = "2.3.0"
def scalafmtVersion() = "2.5.2"

addSbtPlugin(("com.eed3si9n" % "sbt-assembly" % assemblyVersion).exclude("commons-logging", "commons-logging"))
addSbtPlugin(("org.scalameta" % "sbt-scalafmt" % scalafmtVersion()).excludeAll(ExclusionRule(organization = "org.bad")))
addSbtPlugin(("com.github.sbt" % "sbt-ci-release" % PluginVersions.ciRelease).intransitive())
inThisBuild(Seq(
  addSbtPlugin("com.github.sbt" % "sbt-native-packager" % PluginVersions.nativePackagerVersion)
))
addSbtPlugin(unknownPlugin)
`,
			"build.sbt": `
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16" % Compile
dependencyOverrides += "com.fasterxml.jackson.core" % "jackson-databind" % "2.17.2"
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Len(t, rep.warnings, 1)

		assembly, ok := findPkg(pkgs, "com.eed3si9n:sbt-assembly_2.12_1.0", false)
		require.True(t, ok)
		assert.Equal(t, "2.3.0", assembly.Version)
		assert.Equal(t, []string{"commons-logging:commons-logging"}, assembly.Exclusions)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, assembly.DepGroups)
		assert.True(t, assembly.RequiresTransitiveEnrichment)
		assert.Equal(t, models.LocationRoleManifest, assembly.LocationRole)
		assert.Equal(t, 5, assembly.BlockLocation.Line.Start)
		assert.GreaterOrEqual(t, assembly.BlockLocation.Column.Start, 1)
		require.NotNil(t, assembly.NamespaceLocation)
		require.NotNil(t, assembly.NameLocation)
		require.NotNil(t, assembly.VersionLocation)
		assert.Equal(t, 2, assembly.VersionLocation.Line.Start)

		scalafmt, ok := findPkg(pkgs, "org.scalameta:sbt-scalafmt_2.12_1.0", false)
		require.True(t, ok)
		assert.Equal(t, "2.5.2", scalafmt.Version)
		assert.Equal(t, []string{"org.bad:*"}, scalafmt.Exclusions)

		ciRelease, ok := findPkg(pkgs, "com.github.sbt:sbt-ci-release_2.12_1.0", false)
		require.True(t, ok)
		assert.Equal(t, "1.5.12", ciRelease.Version)
		assert.False(t, ciRelease.RequiresTransitiveEnrichment)
		require.NotNil(t, ciRelease.VersionLocation)
		assert.Equal(t, filepath.FromSlash("PluginVersions.scala"), filepath.Base(ciRelease.VersionLocation.Filename))

		nativePackager, ok := findPkg(pkgs, "com.github.sbt:sbt-native-packager_2.12_1.0", false)
		require.True(t, ok)
		assert.Equal(t, "1.10.4", nativePackager.Version)

		slf4j, ok := findPkg(pkgs, "org.slf4j:slf4j-api", false)
		require.True(t, ok)
		assert.Equal(t, "2.0.16", slf4j.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, slf4j.DepGroups)

		// dependencyOverrides in project/*.sbt must not leak into project constraints.
		_, hasMetaOverride := findPkg(pkgs, "com.fasterxml.jackson.core:jackson-databind", true)
		assert.False(t, hasMetaOverride)
	})

	t.Run("compilerPlugin and addCompilerPlugin in build.sbt and project/*.scala including CrossVersion.full and sbt 2 JS", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "2.0.0-M3", map[string]string{
			"CompilerPlugins.scala": `
object CompilerPlugins {
  val kindProjector = compilerPlugin("org.typelevel" %% "kind-projector" % "0.13.3").cross(CrossVersion.full)
  val sharedSettings = Seq(
    addCompilerPlugin("com.olegpy" %% "better-monadic-for" % "0.3.1"),
    addCompilerPlugin("org.example" % "plain-compiler-plugin" % "1.2.3")
  )
}
`,
		}, map[string]string{
			"build.sbt": `
ThisBuild / autoScalaLibrary := false
ThisBuild / scalaVersion := "2.13.14"

lazy val web = (project in file("web"))
  .enablePlugins(ScalaJSPlugin)
  .settings(
    CompilerPlugins.sharedSettings,
    libraryDependencies += CompilerPlugins.kindProjector,
    libraryDependencies += "org.scala-js" %%% "scalajs-dom" % "2.8.0"
  )
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		// Compiler plugins always resolve on JVM (no _sjs1_ suffix even on sbt 2 JS subprojects).
		kp, ok := findPkg(pkgs, "org.typelevel:kind-projector_2.13.14", false)
		require.True(t, ok)
		assert.Equal(t, "0.13.3", kp.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, kp.DepGroups)
		assert.True(t, models.EcosystemMaven.IsDevGroup(kp.DepGroups))
		assert.True(t, kp.IsDirect)
		assert.True(t, kp.RequiresTransitiveEnrichment)
		assert.Equal(t, models.LocationRoleManifest, kp.LocationRole)

		bmf, ok := findPkg(pkgs, "com.olegpy:better-monadic-for_2.13", false)
		require.True(t, ok)
		assert.Equal(t, "0.3.1", bmf.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, bmf.DepGroups)

		plain, ok := findPkg(pkgs, "org.example:plain-compiler-plugin", false)
		require.True(t, ok)
		assert.Equal(t, "1.2.3", plain.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, plain.DepGroups)

		// Regular JS dependency still gets _sjs1_ suffix.
		_, okDom := findPkg(pkgs, "org.scala-js:scalajs-dom_sjs1_2.13", false)
		assert.True(t, okDom)
	})

	t.Run("deduplication prefers prod dependency over build dependency at same version while preserving distinct versions", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "1.10.7", map[string]string{
			"plugins.sbt": `
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
libraryDependencies += "com.google.guava" % "guava" % "32.1.3-jre"
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
libraryDependencies += "com.google.guava" % "guava" % "33.0.0-jre"
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		// Same name+version in both build.sbt and project/plugins.sbt: prod scope & build.sbt location win.
		slf4jCount := 0
		var guavaByVer = make(map[string]extractor.PackageDetails)
		for _, p := range pkgs {
			switch p.Name {
			case "org.slf4j:slf4j-api":
				slf4jCount++
				assert.Empty(t, p.DepGroups)
				assert.False(t, models.EcosystemMaven.IsDevGroup(p.DepGroups))
				assert.Equal(t, "build.sbt", filepath.Base(p.BlockLocation.Filename))
			case "com.google.guava:guava":
				guavaByVer[p.Version] = p
			}
		}
		assert.Equal(t, 1, slf4jCount)
		require.Len(t, guavaByVer, 2)
		assert.Empty(t, guavaByVer["33.0.0-jre"].DepGroups)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, guavaByVer["32.1.3-jre"].DepGroups)
	})

	t.Run("deduplication preserves regular project declaration unchanged regardless of build-only declaration order", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "1.10.7", map[string]string{
			"plugins.sbt": `
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
addCompilerPlugin("org.typelevel" %% "kind-projector" % "0.13.3" cross CrossVersion.full)
libraryDependencies += ("org.typelevel" %% "kind-projector" % "0.13.3" cross CrossVersion.full).exclude("org.example", "excluded").intransitive()
libraryDependencies += ("org.slf4j" % "slf4j-api" % "2.0.16" % Test).exclude("org.example", "slf4j-excl").intransitive()
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		// Compiler plugin declared BEFORE the matching .intransitive() project dependency:
		// the project dependency's location, scope, intransitivity, and exclusions must win unchanged.
		kp, ok := findPkg(pkgs, "org.typelevel:kind-projector_2.13.14", false)
		require.True(t, ok)
		assert.Empty(t, kp.DepGroups)
		assert.Equal(t, 5, kp.BlockLocation.Line.Start)
		assert.False(t, kp.RequiresTransitiveEnrichment)
		assert.Equal(t, []string{"org.example:excluded"}, kp.Exclusions)

		// Project % Test .intransitive() dependency declared BEFORE matching project/plugins.sbt dep:
		// the build-only entry must not alter DepGroups, RequiresTransitiveEnrichment, or Exclusions.
		slf4j, ok := findPkg(pkgs, "org.slf4j:slf4j-api", false)
		require.True(t, ok)
		assert.Equal(t, []string{"test"}, slf4j.DepGroups)
		assert.Equal(t, 6, slf4j.BlockLocation.Line.Start)
		assert.False(t, slf4j.RequiresTransitiveEnrichment)
		assert.Equal(t, []string{"org.example:slf4j-excl"}, slf4j.Exclusions)
	})

	t.Run("project plugins.sbt resolves binary version but warns and skips full scalaVersion usages", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "1.10.7", map[string]string{
			"plugins.sbt": `
libraryDependencies += "com.lihaoyi" %% "os-lib" % "0.10.7"
libraryDependencies += "org.example" % s"helper_${scalaBinaryVersion.value}" % "1.0.0"
libraryDependencies += "org.scala-lang" % "scala-reflect" % scalaVersion.value
libraryDependencies += ("org.example" % "full-lib" % "1.0.0" cross CrossVersion.full)
libraryDependencies += ("org.example" % "patch-lib" % "2.0.0" cross CrossVersion.patch)
addCompilerPlugin("org.typelevel" %% "kind-projector" % "0.13.3" cross CrossVersion.full)
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)

		// %% and scalaBinaryVersion.value still resolve to the meta-build binary version (2.12).
		osLib, ok := findPkg(pkgs, "com.lihaoyi:os-lib_2.12", false)
		require.True(t, ok)
		assert.Equal(t, "0.10.7", osLib.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, osLib.DepGroups)

		helper, ok := findPkg(pkgs, "org.example:helper_2.12", false)
		require.True(t, ok)
		assert.Equal(t, "1.0.0", helper.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, helper.DepGroups)

		// Full scalaVersion.value, CrossVersion.full, and CrossVersion.patch must not emit bogus 2.12 coordinates.
		assert.Len(t, pkgs, 2)
		assert.Len(t, rep.warnings, 4)
		for _, w := range rep.warnings {
			assert.Contains(t, w, "skipping")
		}
	})

	t.Run("root build.sbt and project plugins.sbt isolate colliding object names", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "1.10.7", map[string]string{
			"plugins.sbt": `
object Versions {
  val shared = "2.3.0"
}
addSbtPlugin("com.eed3si9n" % "sbt-assembly" % Versions.shared)
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
object Versions {
  val shared = "2.12.0"
}
libraryDependencies += "org.typelevel" %% "cats-core" % Versions.shared
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)
		assert.Empty(t, rep.warnings)

		cats, ok := findPkg(pkgs, "org.typelevel:cats-core_2.13", false)
		require.True(t, ok)
		assert.Equal(t, "2.12.0", cats.Version)
		assert.Empty(t, cats.DepGroups)

		assembly, ok := findPkg(pkgs, "com.eed3si9n:sbt-assembly_2.12_1.0", false)
		require.True(t, ok)
		assert.Equal(t, "2.3.0", assembly.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, assembly.DepGroups)
	})

	t.Run("~= cross-version transform warns and omits entries when full scalaVersion is unknown", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "1.10.7", map[string]string{
			"plugins.sbt": `
libraryDependencies += "com.lihaoyi" %% "os-lib" % "0.10.7"
libraryDependencies ~= (_.map(_.cross(CrossVersion.full)))
libraryDependencies += "org.example" %% "after-transform" % "1.0.0"
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)

		// os-lib must be omitted with a warning rather than silently kept as _2.12.
		_, okOS := findPkg(pkgs, "com.lihaoyi:os-lib_2.12", false)
		assert.False(t, okOS)
		assert.Len(t, rep.warnings, 1)
		assert.Contains(t, rep.warnings[0], "skipping cross-versioned dependency com.lihaoyi:os-lib")

		// Subsequent dependencies remain intact.
		after, okAfter := findPkg(pkgs, "org.example:after-transform_2.12", false)
		require.True(t, okAfter)
		assert.Equal(t, "1.0.0", after.Version)
		assert.Equal(t, []string{string(models.DepGroupBuild)}, after.DepGroups)
	})

	t.Run("addSbtPlugin 2-arg and 3-arg overloads follow sbt Defaults.scala semantics", func(t *testing.T) {
		t.Parallel()

		// Running sbt 1.x meta-build (running scalaBinaryVersion = "2.12"):
		//   - 2-arg defaults scalaVersion from the running meta-build ("2.12"), not the explicit sbtVersion.
		//   - 3-arg overrides scalaVersion for sbt 0.13 / 1.x, while sbt 2 uses _sbt2_<runningScalaBinary>.
		sbt1Build := parseTestBuildWithProps(t, "1.10.7", map[string]string{
			"PluginVersions.scala": `
object PluginVersions {
  val sbt1 = "1.10.7"
  val scala212 = "2.12.20"
}
`,
			"plugins.sbt": `
val sbt2Ver = "2.0.0-M3"

addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0", "1.0")
addSbtPlugin("com.typesafe.sbt" % "sbt-native-packager" % "1.3.25", "0.13.18")
addSbtPlugin("org.scalameta" % "sbt-scalafmt" % "2.5.4", sbt2Ver)
addSbtPlugin("com.github.sbt" % "sbt-pgp" % "2.3.1", "1.0", "2.12")
addSbtPlugin("com.github.sbt" % "sbt-ci-release" % "1.9.3", PluginVersions.sbt1, PluginVersions.scala212)
addSbtPlugin("io.spray" % "sbt-revolver" % "0.9.1", "0.13", "2.10.7")
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
`,
		})

		rep1 := &recordingReporter{}
		pkgs1 := scala.ExtractDependencies(sbt1Build, rep1)
		assert.Empty(t, rep1.warnings)

		wantSbt1 := map[string]string{
			"com.eed3si9n:sbt-assembly_2.12_1.0":             "2.3.0",
			"com.typesafe.sbt:sbt-native-packager_2.12_0.13": "1.3.25",
			"org.scalameta:sbt-scalafmt_sbt2_2.12":           "2.5.4",
			"com.github.sbt:sbt-pgp_2.12_1.0":                "2.3.1",
			"com.github.sbt:sbt-ci-release_2.12_1.0":         "1.9.3",
			"io.spray:sbt-revolver_2.10_0.13":                "0.9.1",
		}
		assert.Len(t, pkgs1, len(wantSbt1))
		for name, version := range wantSbt1 {
			pkg, ok := findPkg(pkgs1, name, false)
			require.True(t, ok, "expected %s", name)
			assert.Equal(t, version, pkg.Version)
			assert.Equal(t, []string{string(models.DepGroupBuild)}, pkg.DepGroups)
			assert.True(t, pkg.IsDirect)
			assert.True(t, pkg.RequiresTransitiveEnrichment)
			assert.Equal(t, models.LocationRoleManifest, pkg.LocationRole)
		}

		// Running sbt 2.x meta-build (running scalaBinaryVersion = "3"):
		//   - 2-arg with sbt "1.0" uses running Scala "3" -> _3_1.0.
		//   - 3-arg with sbt "2.0" and explicit "2.12" ignores the 3rd arg -> _sbt2_3.
		//   - 3-arg with sbt "1.0" and explicit "2.12.20" uses explicit "2.12" -> _2.12_1.0.
		sbt2Build := parseTestBuildWithProps(t, "2.0.0-M3", map[string]string{
			"plugins.sbt": `
addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0", "1.0")
addSbtPlugin("ch.epfl.scala" % "sbt-scalafix" % "0.14.0", "2.0", "2.12")
addSbtPlugin("com.github.sbt" % "sbt-pgp" % "2.3.1", "1.0", "2.12.20")
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "3.3.4"
autoScalaLibrary := false
`,
		})

		rep2 := &recordingReporter{}
		pkgs2 := scala.ExtractDependencies(sbt2Build, rep2)
		assert.Empty(t, rep2.warnings)

		wantSbt2 := map[string]string{
			"com.eed3si9n:sbt-assembly_3_1.0":   "2.3.0",
			"ch.epfl.scala:sbt-scalafix_sbt2_3": "0.14.0",
			"com.github.sbt:sbt-pgp_2.12_1.0":   "2.3.1",
		}
		assert.Len(t, pkgs2, len(wantSbt2))
		for name, version := range wantSbt2 {
			pkg, ok := findPkg(pkgs2, name, false)
			require.True(t, ok, "expected %s", name)
			assert.Equal(t, version, pkg.Version)
		}

		// Missing build.properties: 3-arg sbt 0.13/1.x needs no fallback warning;
		// 2-arg relies on running scalaBinaryVersion so it warns once and falls back to 2.12.
		noProps3Arg := parseTestBuildWithProps(t, "", map[string]string{
			"plugins.sbt": `
addSbtPlugin("com.github.sbt" % "sbt-pgp" % "2.3.1", "1.0", "2.12")
addSbtPlugin("io.spray" % "sbt-revolver" % "0.9.1", "0.13", "2.10.7")
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
`,
		})
		rep3 := &recordingReporter{}
		pkgs3 := scala.ExtractDependencies(noProps3Arg, rep3)
		assert.Empty(t, rep3.warnings)
		assert.Len(t, pkgs3, 2)

		noProps2Arg := parseTestBuildWithProps(t, "", map[string]string{
			"plugins.sbt": `
addSbtPlugin("com.typesafe.sbt" % "sbt-native-packager" % "1.3.25", "0.13.18")
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
`,
		})
		rep4 := &recordingReporter{}
		pkgs4 := scala.ExtractDependencies(noProps2Arg, rep4)
		require.Len(t, pkgs4, 1)
		assert.Equal(t, "com.typesafe.sbt:sbt-native-packager_2.12_0.13", pkgs4[0].Name)
		assert.Len(t, rep4.warnings, 1)
		assert.Contains(t, rep4.warnings[0], "missing project/build.properties")
	})

	t.Run("addSbtPlugin with unresolvable or invalid explicit version arguments warns and skips", func(t *testing.T) {
		t.Parallel()

		build := parseTestBuildWithProps(t, "1.10.7", map[string]string{
			"plugins.sbt": `
addSbtPlugin("com.example" % "unknown-sbt" % "1.0.0", unknownSbtVersion)
addSbtPlugin("com.example" % "unrecognized-sbt" % "1.0.0", "0.12.4")
addSbtPlugin("com.example" % "unknown-scala" % "1.0.0", "1.0", unknownScalaVersion)
addSbtPlugin("com.example" % "empty-scala" % "1.0.0", "1.0", "")
addSbtPlugin("com.example" % "too-many-args" % "1.0.0", "1.0", "2.12", "extra")
addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0", "1.0", "2.12")
`,
		}, map[string]string{
			"build.sbt": `
scalaVersion := "2.13.14"
autoScalaLibrary := false
`,
		})

		rep := &recordingReporter{}
		pkgs := scala.ExtractDependencies(build, rep)

		require.Len(t, pkgs, 1)
		assert.Equal(t, "com.eed3si9n:sbt-assembly_2.12_1.0", pkgs[0].Name)
		assert.Len(t, rep.warnings, 5)
		for _, w := range rep.warnings {
			assert.Contains(t, w, "skipping unresolvable addSbtPlugin expression")
		}
	})
}
