package scala_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseScala(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		src       string
		wantError bool
	}{
		{
			name: "Scala 2 brace syntax",
			src: `object Dependencies {
  val catsVersion = "2.12.0"
  val cats = "org.typelevel" %% "cats-core" % catsVersion
}
`,
		},
		{
			name: "Scala 3 / sbt 2 indentation syntax",
			src: `object Dependencies:
  val catsVersion = "2.12.0"
  val cats = "org.typelevel" %% "cats-core" % catsVersion
`,
		},
		{
			name: "sbt build with backticks, comments, and string interpolation",
			src: "// line comment\n" +
				"/* block comment */\n" +
				"val ver = \"1.2.3\"\n" +
				"val `my-lib` = \"com.example\" %% s\"lib-$ver\" % ver\n" +
				"libraryDependencies += `my-lib`\n",
		},
		{
			name: "empty source",
			src:  "",
		},
		{
			name:      "malformed input returns partial tree without panicking",
			src:       "object Broken { val = ",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tree, err := scala.ParseScala([]byte(tt.src))
			require.NoError(t, err)
			require.NotNil(t, tree)
			defer tree.Close()

			root := tree.RootNode()
			require.NotNil(t, root)
			assert.Equal(t, "compilation_unit", root.Kind())
			assert.Equal(t, tt.wantError, root.HasError())
		})
	}
}

func TestParseBuildRoot(t *testing.T) {
	t.Parallel()

	t.Run("parses root sbt and project scala files and skips meta-build exclusions", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFile := func(rel, content string) string {
			full := filepath.Join(dir, filepath.FromSlash(rel))
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
			require.NoError(t, os.WriteFile(full, []byte(content), 0o600))

			return full
		}

		buildSbt := writeFile("build.sbt", `scalaVersion := "2.13.14"
`)
		extraSbt := writeFile("version.sbt", `ThisBuild / version := "1.0.0"
`)
		depsScala := writeFile("project/Dependencies.scala", `object Dependencies { val v = "1.0" }
`)
		pluginsSbt := writeFile("project/plugins.sbt", `addSbtPlugin("org.scalameta" % "sbt-scalafmt" % "2.5.2")
`)
		metaPluginsSbt := writeFile("project/project/plugins.sbt", `addSbtPlugin("com.example" % "meta" % "1.0.0")
`)
		metaScala := writeFile("project/project/Meta.scala", `object Meta { val x = "skip" }
`)

		root := scala.BuildRoot{
			Dir:               dir,
			TriggerFile:       buildSbt,
			SbtFiles:          []string{buildSbt, extraSbt, pluginsSbt},
			ProjectScalaFiles: []string{depsScala, metaScala},
			ProjectSbtFiles:   []string{pluginsSbt, metaPluginsSbt},
		}

		parsed, err := scala.ParseBuildRoot(root)
		require.NoError(t, err)
		require.NotNil(t, parsed)
		defer parsed.Close()

		require.Len(t, parsed.ProjectFiles, 1)
		assert.Equal(t, depsScala, parsed.ProjectFiles[0].Path)
		assert.False(t, parsed.ProjectFiles[0].IsSbt)
		assert.NotNil(t, parsed.ProjectFiles[0].RootNode())

		require.Len(t, parsed.ProjectSbtFiles, 1)
		assert.Equal(t, pluginsSbt, parsed.ProjectSbtFiles[0].Path)
		assert.True(t, parsed.ProjectSbtFiles[0].IsSbt)
		assert.NotNil(t, parsed.ProjectSbtFiles[0].RootNode())

		require.Len(t, parsed.SbtFiles, 2)
		assert.Equal(t, buildSbt, parsed.SbtFiles[0].Path)
		assert.Equal(t, extraSbt, parsed.SbtFiles[1].Path)
		assert.True(t, parsed.SbtFiles[0].IsSbt)
		assert.True(t, parsed.SbtFiles[1].IsSbt)

		// Close is idempotent and nil-safe.
		parsed.Close()
		parsed.Close()
		assert.Nil(t, parsed.ProjectFiles[0].RootNode())
		assert.Nil(t, parsed.ProjectSbtFiles[0].RootNode())

		var nilBuild *scala.ParsedBuild
		nilBuild.Close()
	})

	t.Run("malformed file yields partial AST without failing", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		broken := filepath.Join(dir, "build.sbt")
		require.NoError(t, os.WriteFile(broken, []byte("val x = "), 0o600))

		parsed, err := scala.ParseBuildRoot(scala.BuildRoot{
			Dir:      dir,
			SbtFiles: []string{broken},
		})
		require.NoError(t, err)
		defer parsed.Close()

		require.Len(t, parsed.SbtFiles, 1)
		assert.True(t, parsed.SbtFiles[0].RootNode().HasError())
	})

	t.Run("does not skip build root located under an enclosing project/project directory", func(t *testing.T) {
		t.Parallel()

		rootDir := filepath.Join(t.TempDir(), "project", "project", "repo")
		writeFile := func(rel, content string) string {
			full := filepath.Join(rootDir, filepath.FromSlash(rel))
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
			require.NoError(t, os.WriteFile(full, []byte(content), 0o600))

			return full
		}

		buildSbt := writeFile("build.sbt", `scalaVersion := "2.13.14"\n`)
		depsScala := writeFile("project/Deps.scala", `object Deps { val v = "1.0" }\n`)
		pluginsSbt := writeFile("project/plugins.sbt", `addSbtPlugin("a" % "b" % "1.0")\n`)
		metaScala := writeFile("project/project/Meta.scala", `object Meta { val x = "skip" }\n`)

		parsed, err := scala.ParseBuildRoot(scala.BuildRoot{
			Dir:               rootDir,
			TriggerFile:       buildSbt,
			SbtFiles:          []string{buildSbt, pluginsSbt},
			ProjectScalaFiles: []string{depsScala, metaScala},
		})
		require.NoError(t, err)
		defer parsed.Close()

		require.Len(t, parsed.SbtFiles, 1)
		assert.Equal(t, buildSbt, parsed.SbtFiles[0].Path)
		require.Len(t, parsed.ProjectFiles, 1)
		assert.Equal(t, depsScala, parsed.ProjectFiles[0].Path)
	})

	t.Run("missing file returns error and cleans up earlier trees", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		good := filepath.Join(dir, "project", "Deps.scala")
		require.NoError(t, os.MkdirAll(filepath.Dir(good), 0o755))
		require.NoError(t, os.WriteFile(good, []byte(`object Deps { val v = "1.0" }
`), 0o600))

		parsed, err := scala.ParseBuildRoot(scala.BuildRoot{
			Dir:               dir,
			ProjectScalaFiles: []string{good},
			SbtFiles:          []string{filepath.Join(dir, "missing.sbt")},
		})
		require.Error(t, err)
		assert.Nil(t, parsed)
	})
}
