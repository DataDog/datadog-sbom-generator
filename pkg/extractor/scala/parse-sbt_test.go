package scala_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/internal/testutility"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/internal/testutil"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSbtExtractor_Contract(t *testing.T) {
	t.Parallel()

	ext := scala.SbtExtractor{}
	assert.True(t, ext.IsOfficiallySupported())
	assert.Equal(t, models.Sbt, ext.PackageManager())

	// SbtExtractor must be enabled by default (not gated behind --manifest-parsers).
	_, isManifestOnly := any(ext).(extractor.ManifestExtractor)
	assert.False(t, isManifestOnly)

	tests := []struct {
		path string
		want bool
	}{
		{path: "build.sbt", want: true},
		{path: "services/api/build.sbt", want: true},
		{path: "project/build.properties", want: true},
		{path: "services/api/project/build.properties", want: true},
		{path: "build.properties", want: false},
		{path: "deps.sbt", want: false},
		{path: "project/plugins.sbt", want: false},
		{path: "pom.xml", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ext.ShouldExtract(filepath.FromSlash(tt.path)))
		})
	}
}

func TestSbtExtractor_TriggerFiltering(t *testing.T) {
	t.Parallel()

	t.Run("skips project/build.properties when sibling build.sbt exists", func(t *testing.T) {
		t.Parallel()

		path := filepath.FromSlash("../fixtures/sbt/scala2/project/build.properties")
		pkgs, err := scala.ParseSbt(path)
		require.NoError(t, err)
		assert.Empty(t, pkgs)
	})

	t.Run("skips project/build.properties without sbt.version", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		propsPath := filepath.Join(dir, "project", "build.properties")
		require.NoError(t, os.MkdirAll(filepath.Dir(propsPath), 0o755))
		require.NoError(t, os.WriteFile(propsPath, []byte("# no sbt.version here\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "deps.sbt"), []byte("scalaVersion := \"2.13.14\"\nlibraryDependencies += \"org.slf4j\" % \"slf4j-api\" % \"2.0.16\"\n"), 0o600))

		pkgs, err := scala.ParseSbt(propsPath)
		require.NoError(t, err)
		assert.Empty(t, pkgs)
	})

	t.Run("skips nested meta-build inside project directory when RootDir encloses build root", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "build.sbt"), []byte("scalaVersion := \"2.13.14\"\n"), 0o600))
		metaPath := filepath.Join(dir, "project", "build.sbt")
		require.NoError(t, os.MkdirAll(filepath.Dir(metaPath), 0o755))
		require.NoError(t, os.WriteFile(metaPath, []byte("libraryDependencies += \"org.slf4j\" % \"slf4j-api\" % \"2.0.16\"\n"), 0o600))

		f, err := extractor.OpenLocalDepFile(metaPath)
		require.NoError(t, err)
		defer f.Close()

		ctx := testutil.GetTestContext()
		ctx.RootDir = dir

		pkgs, err := scala.SbtExtractor{}.Extract(f, ctx)
		require.NoError(t, err)
		assert.Empty(t, pkgs)
	})

	t.Run("autoScalaLibrary false suppresses implicit scala3-library_3", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		buildPath := filepath.Join(dir, "build.sbt")
		require.NoError(t, os.WriteFile(buildPath, []byte(`
scalaVersion := "3.3.3"
autoScalaLibrary := false
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
`), 0o600))

		pkgs, err := scala.ParseSbt(buildPath)
		require.NoError(t, err)
		require.Len(t, pkgs, 1)
		assert.Equal(t, "org.slf4j:slf4j-api", pkgs[0].Name)
		_, hasScala3 := findPkg(pkgs, "org.scala-lang:scala3-library_3", false)
		assert.False(t, hasScala3)
	})

	t.Run("IsPathExcluded excludes auxiliary project sbt files", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "project"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "project", "build.properties"), []byte("sbt.version=1.10.7\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "project", "plugins.sbt"), []byte(`addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0")`+"\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "project", "extra.sbt"), []byte(`libraryDependencies += "com.meta" % "meta-helper" % "1.0.0"`+"\n"), 0o600))
		buildPath := filepath.Join(dir, "build.sbt")
		require.NoError(t, os.WriteFile(buildPath, []byte(`
scalaVersion := "2.13.14"
autoScalaLibrary := false
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
`), 0o600))

		f, err := extractor.OpenLocalDepFile(buildPath)
		require.NoError(t, err)
		defer f.Close()

		ctx := testutil.GetTestContext()
		ctx.RootDir = dir
		ctx.IsPathExcluded = func(path string) bool {
			return filepath.Base(path) == "plugins.sbt"
		}
		pkgs, err := scala.SbtExtractor{}.Extract(f, ctx)
		require.NoError(t, err)
		_, hasPlugin := findPkg(pkgs, "com.eed3si9n:sbt-assembly_2.12_1.0", false)
		assert.False(t, hasPlugin)
		_, hasHelper := findPkg(pkgs, "com.meta:meta-helper", false)
		assert.True(t, hasHelper)
		_, hasSlf4j := findPkg(pkgs, "org.slf4j:slf4j-api", false)
		assert.True(t, hasSlf4j)
	})

	t.Run("excluded project/plugins.sbt with sbt-pom-reader does not suppress included build.sbt", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "project"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "project", "plugins.sbt"), []byte(`addSbtPlugin("com.typesafe.sbt" % "sbt-pom-reader" % "2.4.0")`+"\n"), 0o600))
		buildPath := filepath.Join(dir, "build.sbt")
		require.NoError(t, os.WriteFile(buildPath, []byte(`
scalaVersion := "2.13.14"
autoScalaLibrary := false
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
`), 0o600))

		f, err := extractor.OpenLocalDepFile(buildPath)
		require.NoError(t, err)
		defer f.Close()

		// Without exclusion, PomBuild still suppresses build.sbt.
		ctxIncluded := testutil.GetTestContext()
		ctxIncluded.RootDir = dir
		pkgsIncluded, err := scala.SbtExtractor{}.Extract(f, ctxIncluded)
		require.NoError(t, err)
		assert.Empty(t, pkgsIncluded)
		_, artifactErr := scala.SbtExtractor{}.GetArtifact(f, ctxIncluded)
		require.ErrorIs(t, artifactErr, extractor.ErrSkipArtifact)

		// When project/plugins.sbt is excluded, build.sbt is scanned normally.
		ctxExcluded := testutil.GetTestContext()
		ctxExcluded.RootDir = dir
		ctxExcluded.IsPathExcluded = func(path string) bool {
			return filepath.Base(path) == "plugins.sbt"
		}
		pkgsExcluded, err := scala.SbtExtractor{}.Extract(f, ctxExcluded)
		require.NoError(t, err)
		require.Len(t, pkgsExcluded, 1)
		assert.Equal(t, "org.slf4j:slf4j-api", pkgsExcluded[0].Name)
		_, artifactErr = scala.SbtExtractor{}.GetArtifact(f, ctxExcluded)
		require.NoError(t, artifactErr)
	})
}

func TestSbtExtractor_GetArtifact(t *testing.T) {
	t.Parallel()

	enabled := map[string]bool{models.SbtBuildFilePath.String(): true}

	t.Run("emits bare artifact for active build.sbt with no direct package occurrences", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		depsPath := filepath.Join(dir, "project", "Dependencies.scala")
		require.NoError(t, os.MkdirAll(filepath.Dir(depsPath), 0o755))
		require.NoError(t, os.WriteFile(depsPath, []byte(`
object Dependencies {
  val coreDeps = Seq("org.typelevel" %% "cats-core" % "2.12.0")
}
`), 0o600))
		buildPath := filepath.Join(dir, "build.sbt")
		require.NoError(t, os.WriteFile(buildPath, []byte(`
scalaVersion := "2.13.14"
autoScalaLibrary := false
libraryDependencies ++= Dependencies.coreDeps
`), 0o600))

		f, err := extractor.OpenLocalDepFile(buildPath)
		require.NoError(t, err)
		defer f.Close()

		ctx := testutil.GetTestContext()
		ctx.EnabledParsers = enabled
		ctx.RootDir = dir
		ctx.ExtractArtifactIds = true

		artifact, err := scala.SbtExtractor{}.GetArtifact(f, ctx)
		require.NoError(t, err)
		assert.Nil(t, artifact)

		lockfile, err := extractor.ExtractDeps(f, ctx)
		require.NoError(t, err)
		require.NotNil(t, lockfile.Artifact)
		assert.Equal(t, f.Path(), lockfile.Artifact.Filename)
	})

	t.Run("emits bare artifact for empty build.sbt", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		buildPath := filepath.Join(dir, "build.sbt")
		require.NoError(t, os.WriteFile(buildPath, []byte(""), 0o600))

		f, err := extractor.OpenLocalDepFile(buildPath)
		require.NoError(t, err)
		defer f.Close()

		ctx := testutil.GetTestContext()
		ctx.EnabledParsers = enabled
		ctx.RootDir = dir
		ctx.ExtractArtifactIds = true

		lockfile, err := extractor.ExtractDeps(f, ctx)
		require.NoError(t, err)
		assert.Empty(t, lockfile.Packages)
		require.NotNil(t, lockfile.Artifact)
		assert.Equal(t, f.Path(), lockfile.Artifact.Filename)
	})

	t.Run("skips artifact for project/build.properties", func(t *testing.T) {
		t.Parallel()

		for _, fixture := range []string{
			"../fixtures/sbt/scala2/project/build.properties",
			"../fixtures/sbt/props-only/project/build.properties",
		} {
			f, err := extractor.OpenLocalDepFile(filepath.FromSlash(fixture))
			require.NoError(t, err)
			defer f.Close()

			ctx := testutil.GetTestContext()
			ctx.EnabledParsers = enabled
			ctx.ExtractArtifactIds = true

			artifact, err := scala.SbtExtractor{}.GetArtifact(f, ctx)
			require.ErrorIs(t, err, extractor.ErrSkipArtifact)
			assert.Nil(t, artifact)

			lockfile, err := extractor.ExtractDeps(f, ctx)
			require.NoError(t, err)
			assert.Nil(t, lockfile.Artifact)
		}
	})

	t.Run("skips artifact for nested meta-build project/build.sbt", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "build.sbt"), []byte("scalaVersion := \"2.13.14\"\n"), 0o600))
		metaPath := filepath.Join(dir, "project", "build.sbt")
		require.NoError(t, os.MkdirAll(filepath.Dir(metaPath), 0o755))
		require.NoError(t, os.WriteFile(metaPath, []byte(""), 0o600))

		f, err := extractor.OpenLocalDepFile(metaPath)
		require.NoError(t, err)
		defer f.Close()

		ctx := testutil.GetTestContext()
		ctx.EnabledParsers = enabled
		ctx.RootDir = dir
		ctx.ExtractArtifactIds = true

		artifact, err := scala.SbtExtractor{}.GetArtifact(f, ctx)
		require.ErrorIs(t, err, extractor.ErrSkipArtifact)
		assert.Nil(t, artifact)

		lockfile, err := extractor.ExtractDeps(f, ctx)
		require.NoError(t, err)
		assert.Nil(t, lockfile.Artifact)
	})

	t.Run("skips artifact for PomBuild root", func(t *testing.T) {
		t.Parallel()

		f, err := extractor.OpenLocalDepFile(filepath.FromSlash("../fixtures/sbt/pom-build/build.sbt"))
		require.NoError(t, err)
		defer f.Close()

		ctx := testutil.GetTestContext()
		ctx.EnabledParsers = enabled
		ctx.ExtractArtifactIds = true

		artifact, err := scala.SbtExtractor{}.GetArtifact(f, ctx)
		require.ErrorIs(t, err, extractor.ErrSkipArtifact)
		assert.Nil(t, artifact)

		lockfile, err := extractor.ExtractDeps(f, ctx)
		require.NoError(t, err)
		assert.Nil(t, lockfile.Artifact)
	})
}

func TestSbtExtractor_IsPathExcludedFiltersCompanions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	projectDir := filepath.Join(dir, "project")
	require.NoError(t, os.MkdirAll(projectDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(projectDir, "Dependencies.scala"), []byte(`
object Dependencies {
  val catsCore = "org.typelevel" %% "cats-core" % "2.12.0"
}
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(projectDir, "ExcludedDeps.scala"), []byte(`
object ExcludedDeps {
  val hidden = "com.hidden" % "hidden-dep" % "1.0.0"
}
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "build.sbt"), []byte(`
scalaVersion := "2.13.14"
libraryDependencies ++= Seq(Dependencies.catsCore, ExcludedDeps.hidden)
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "included.sbt"), []byte(`
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "excluded.sbt"), []byte(`
libraryDependencies += "com.excluded" % "excluded-sbt-dep" % "1.0.0"
`), 0o600))

	ctx := testutil.GetTestContext()
	ctx.RootDir = dir
	ctx.IsPathExcluded = func(path string) bool {
		base := filepath.Base(path)
		return base == "excluded.sbt" || base == "ExcludedDeps.scala"
	}

	pkgs, err := extractor.ExtractFromFileWithContext(filepath.Join(dir, "build.sbt"), scala.SbtExtractor{}, ctx)
	require.NoError(t, err)

	names := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		names = append(names, pkg.Name)
	}
	assert.Contains(t, names, "org.typelevel:cats-core_2.13")
	assert.Contains(t, names, "org.slf4j:slf4j-api")
	assert.NotContains(t, names, "com.excluded:excluded-sbt-dep")
	assert.NotContains(t, names, "com.hidden:hidden-dep")
}

func TestParseSbt_Snapshots(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fixture string
		verify  func(t *testing.T, pkgs []extractor.PackageDetails)
	}{
		{
			name:    "scala2 cross-version scopes exclusions overrides and mima ignored",
			fixture: "../fixtures/sbt/scala2/build.sbt",
			verify: func(t *testing.T, pkgs []extractor.PackageDetails) {
				t.Helper()
				for _, p := range pkgs {
					assert.Equal(t, models.LocationRoleManifest, p.LocationRole, "pkg %s", p.Name)
				}

				// Implicit scala-library for Scala 2.13
				scalaLib, ok := findPkg(pkgs, "org.scala-lang:scala-library", false)
				require.True(t, ok)
				assert.Equal(t, "2.13.14", scalaLib.Version)

				// %, %%, CrossVersion.full
				_, ok = findPkg(pkgs, "com.google.guava:guava", false)
				assert.True(t, ok)
				_, ok = findPkg(pkgs, "org.typelevel:cats-core_2.13", false)
				assert.True(t, ok)
				_, ok = findPkg(pkgs, "org.scalameta:semanticdb-scalac_2.13.14", false)
				assert.True(t, ok)

				// Scopes
				for name, wantGroups := range map[string][]string{
					"org.scalatest:scalatest_2.13":        {"test"},
					"jakarta.servlet:jakarta.servlet-api": {"provided"},
					"ch.qos.logback:logback-classic":      {"runtime"},
					"org.slf4j:slf4j-api":                 {"optional"},
				} {
					p, found := findPkg(pkgs, name, false)
					require.True(t, found, "missing %s", name)
					assert.Equal(t, wantGroups, p.DepGroups)
				}

				// Exclusions
				httpClient, ok := findPkg(pkgs, "org.apache.httpcomponents:httpclient", false)
				require.True(t, ok)
				assert.Equal(t, []string{"commons-logging:commons-logging", "log4j:*"}, httpClient.Exclusions)

				// dependencyOverrides emitted as version constraint
				overridePkg, ok := findPkg(pkgs, "com.fasterxml.jackson.core:jackson-databind", true)
				require.True(t, ok)
				assert.Equal(t, "2.17.2", overridePkg.Version)
				assert.False(t, overridePkg.IsDirect)

				// mimaPreviousArtifacts must NOT be emitted
				_, hasMima := findPkg(pkgs, "com.example:scala2-sample_2.13", false)
				assert.False(t, hasMima)
			},
		},
		{
			name:    "scala3 and sbt2 indentation syntax cross-platform and autoScalaLibrary false",
			fixture: "../fixtures/sbt/scala3-sbt2/build.sbt",
			verify: func(t *testing.T, pkgs []extractor.PackageDetails) {
				t.Helper()
				// Implicit scala3-library_3 emitted; scala-library suppressed by autoScalaLibrary := false
				scala3Lib, ok := findPkg(pkgs, "org.scala-lang:scala3-library_3", false)
				require.True(t, ok)
				assert.Equal(t, "3.3.3", scala3Lib.Version)
				_, hasScala2 := findPkg(pkgs, "org.scala-lang:scala-library", false)
				assert.False(t, hasScala2)

				for _, name := range []string{
					"io.circe:circe-core_3",
					"com.example:legacy-lib_2.13",
					"org.slf4j:slf4j-api",
					"org.typelevel:kittens_3",
					"org.typelevel:kittens_sjs1_3",
					"org.scala-js:scalajs-dom_sjs1_3",
				} {
					_, found := findPkg(pkgs, name, false)
					assert.True(t, found, "missing %s", name)
				}
			},
		},
		{
			name:    "multi-project with Dependencies.scala catalog",
			fixture: "../fixtures/sbt/multi-project/build.sbt",
			verify: func(t *testing.T, pkgs []extractor.PackageDetails) {
				t.Helper()
				for _, name := range []string{
					"org.typelevel:cats-core_2.13",
					"org.http4s:http4s-dsl_2.13",
					"org.http4s:http4s-ember-server_2.13",
					"org.scalatest:scalatest_2.13",
					"org.scala-lang:scala-library",
				} {
					_, found := findPkg(pkgs, name, false)
					assert.True(t, found, "missing %s", name)
				}
			},
		},
		{
			name:    "props-only build root without build.sbt",
			fixture: "../fixtures/sbt/props-only/project/build.properties",
			verify: func(t *testing.T, pkgs []extractor.PackageDetails) {
				t.Helper()
				_, found := findPkg(pkgs, "org.typelevel:cats-effect_2.13", false)
				assert.True(t, found)
			},
		},
		{
			name:    "pom-build skipped by sbt-pom-reader guard",
			fixture: "../fixtures/sbt/pom-build/build.sbt",
			verify: func(t *testing.T, pkgs []extractor.PackageDetails) {
				t.Helper()
				assert.Empty(t, pkgs)
			},
		},
		{
			name:    "malformed sbt and scala files degrade gracefully",
			fixture: "../fixtures/sbt/malformed/build.sbt",
			verify: func(t *testing.T, pkgs []extractor.PackageDetails) {
				t.Helper()
				p, found := findPkg(pkgs, "org.slf4j:slf4j-api", false)
				require.True(t, found)
				assert.Equal(t, "2.0.16", p.Version)
			},
		},
		{
			name:    "build plugins and compiler plugins reported in build dev group",
			fixture: "../fixtures/sbt/plugins/build.sbt",
			verify: func(t *testing.T, pkgs []extractor.PackageDetails) {
				t.Helper()
				for _, p := range pkgs {
					assert.Equal(t, models.LocationRoleManifest, p.LocationRole, "pkg %s", p.Name)
				}

				for _, name := range []string{
					"com.eed3si9n:sbt-assembly_2.12_1.0",
					"com.github.sbt:sbt-ci-release_2.12_1.0",
					"com.github.sbt:sbt-native-packager_2.12_1.0",
					"org.slf4j:slf4j-api",
					"org.typelevel:kind-projector_2.13.14",
					"com.olegpy:better-monadic-for_2.13",
				} {
					p, found := findPkg(pkgs, name, false)
					require.True(t, found, "missing %s", name)
					assert.Equal(t, []string{string(models.DepGroupBuild)}, p.DepGroups, "pkg %s", name)
					assert.True(t, models.EcosystemMaven.IsDevGroup(p.DepGroups), "pkg %s", name)
					assert.True(t, p.IsDirect, "pkg %s", name)
					assert.True(t, p.RequiresTransitiveEnrichment, "pkg %s", name)
				}

				assembly, ok := findPkg(pkgs, "com.eed3si9n:sbt-assembly_2.12_1.0", false)
				require.True(t, ok)
				assert.Equal(t, []string{"commons-logging:commons-logging"}, assembly.Exclusions)

				// Regular project dependency stays non-dev.
				cats, ok := findPkg(pkgs, "org.typelevel:cats-core_2.13", false)
				require.True(t, ok)
				assert.Empty(t, cats.DepGroups)

				// Meta-meta build (project/project/plugins.sbt) must be excluded.
				_, hasMetaMeta := findPkg(pkgs, "com.example:meta-meta-plugin_2.12_1.0", false)
				assert.False(t, hasMetaMeta)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pkgs, err := scala.ParseSbt(filepath.FromSlash(tt.fixture))
			require.NoError(t, err)
			tt.verify(t, pkgs)

			testutility.NewSnapshot().WithJSONNormalization().MatchJSON(t, pkgs)
		})
	}
}
