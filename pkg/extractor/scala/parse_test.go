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
			name: "sbt build with backticks, comments, triple-quoted strings, and interpolation",
			src: "// line comment\n" +
				"/* block comment */\n" +
				"val ver = \"1.2.3\"\n" +
				"val multi = \"\"\"hello\n  |world\"\"\"\n" +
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

	dir := t.TempDir()
	projectDir := filepath.Join(dir, "project")
	require.NoError(t, os.MkdirAll(projectDir, 0o750))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "build.sbt"), []byte(`
import Dependencies._
ThisBuild / scalaVersion := "2.13.14"
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "versions.sbt"), []byte(`
val extraVer = "1.0.0"
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(projectDir, "Dependencies.scala"), []byte(`
object Dependencies:
  val cats = "2.12.0"
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(projectDir, "build.properties"), []byte("sbt.version=2.0.0-M3\n"), 0o600))

	root, err := scala.CollectBuildRoot(dir)
	require.NoError(t, err)

	parsed, err := scala.ParseBuildRoot(root)
	require.NoError(t, err)
	require.NotNil(t, parsed)
	defer parsed.Close()

	assert.Len(t, parsed.SbtFiles, 2)
	assert.Len(t, parsed.ProjectScalaFiles, 1)
	for _, f := range parsed.SbtFiles {
		assert.True(t, f.IsSbt)
		require.NotNil(t, f.Tree)
		assert.False(t, f.Tree.RootNode().HasError())
	}
	for _, f := range parsed.ProjectScalaFiles {
		assert.False(t, f.IsSbt)
		require.NotNil(t, f.Tree)
		assert.False(t, f.Tree.RootNode().HasError())
	}

	// Close should be safe to call multiple times.
	parsed.Close()
	parsed.Close()
}

func TestParseBuildRootMissingFile(t *testing.T) {
	t.Parallel()

	root := scala.BuildRoot{
		Dir:      t.TempDir(),
		SbtFiles: []string{filepath.Join(t.TempDir(), "does-not-exist.sbt")},
	}

	parsed, err := scala.ParseBuildRoot(root)
	require.Error(t, err)
	assert.Nil(t, parsed)
}
