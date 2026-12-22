package scala_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTestFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()

	for relPath, content := range files {
		fullPath := filepath.Join(root, filepath.FromSlash(relPath))
		require.NoError(t, os.MkdirAll(filepath.Dir(fullPath), 0755))
		require.NoError(t, os.WriteFile(fullPath, []byte(content), 0600))
	}
}

func TestDiscoverBuildRoots(t *testing.T) {
	t.Parallel()

	t.Run("build.sbt only root", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFiles(t, dir, map[string]string{
			"build.sbt": `name := "demo"`,
		})

		roots, err := scala.DiscoverBuildRoots(dir)
		require.NoError(t, err)
		require.Len(t, roots, 1)
		assert.Equal(t, dir, roots[0].Dir)
		assert.Equal(t, filepath.Join(dir, "build.sbt"), roots[0].TriggerFile)
		assert.Equal(t, []string{filepath.Join(dir, "build.sbt")}, roots[0].SbtFiles)
		assert.Empty(t, roots[0].ProjectScalaFiles)
		assert.False(t, roots[0].BuildProperties.HasSbtVersion())
	})

	t.Run("project/build.properties only root without build.sbt", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFiles(t, dir, map[string]string{
			"project/build.properties": "sbt.version=2.0.0-M3\n",
			"project/Build.scala":      "object Build {}\n",
		})

		roots, err := scala.DiscoverBuildRoots(dir)
		require.NoError(t, err)
		require.Len(t, roots, 1)
		assert.Equal(t, dir, roots[0].Dir)
		assert.Equal(t, filepath.Join(dir, filepath.FromSlash("project/build.properties")), roots[0].TriggerFile)
		assert.Empty(t, roots[0].SbtFiles)
		assert.Equal(t, []string{filepath.Join(dir, filepath.FromSlash("project/Build.scala"))}, roots[0].ProjectScalaFiles)
		assert.True(t, roots[0].BuildProperties.IsSbt2())
	})

	t.Run("ignores non-sbt project folders", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFiles(t, dir, map[string]string{
			"scala-cli/project/project.scala":      "//> using scala 3.3.4\n",
			"commented/project/build.properties":   "# sbt.version=1.10.7\n! sbt.version=2.0.0\n",
			"empty-ver/project/build.properties":   "sbt.version=\n",
			"other-props/project/build.properties": "java.version=21\n",
		})

		roots, err := scala.DiscoverBuildRoots(dir)
		require.NoError(t, err)
		assert.Empty(t, roots)
	})

	t.Run("collects root *.sbt and project/*.scala while skipping project/project and plugins.sbt", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFiles(t, dir, map[string]string{
			"build.sbt":                        `name := "app"`,
			"extra.sbt":                        `version := "0.1.0"`,
			"build.sbt.lock":                   "not-an-sbt-file",
			"project/build.properties":         "sbt.version=1.10.7\n",
			"project/Build.scala":              "object Build {}\n",
			"project/Dependencies.scala":       "object Dependencies {}\n",
			"project/plugins.sbt":              `addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0")`,
			"project/build.sbt":                `scalacOptions += "-deprecation"`,
			"project/project/build.properties": "sbt.version=1.10.7\n",
			"project/project/plugins.sbt":      `addSbtPlugin("com.example" % "meta" % "1.0.0")`,
			"project/project/Meta.scala":       "object Meta {}\n",
		})
		// Directories ending in .sbt must not be treated as files.
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "ignored.sbt"), 0755))

		roots, err := scala.DiscoverBuildRoots(dir)
		require.NoError(t, err)
		require.Len(t, roots, 1)

		root := roots[0]
		assert.Equal(t, filepath.Join(dir, "build.sbt"), root.TriggerFile)
		assert.Equal(t, []string{
			filepath.Join(dir, "build.sbt"),
			filepath.Join(dir, "extra.sbt"),
		}, root.SbtFiles)
		assert.Equal(t, []string{
			filepath.Join(dir, filepath.FromSlash("project/Build.scala")),
			filepath.Join(dir, filepath.FromSlash("project/Dependencies.scala")),
		}, root.ProjectScalaFiles)
		assert.Equal(t, "1.10.7", root.BuildProperties.SbtVersion)
		assert.False(t, root.BuildProperties.IsSbt2())
	})

	t.Run("discovers nested independent build roots separately", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFiles(t, dir, map[string]string{
			"build.sbt":                                    `name := "root"`,
			"project/build.properties":                     "sbt.version=1.10.7\n",
			"samples/hello/build.sbt":                      `name := "hello"`,
			"documentation/guide/project/build.properties": "sbt.version=2.0.0\n",
			"documentation/guide/project/Guide.scala":      "object Guide:\n  val v = 1\n",
		})

		roots, err := scala.DiscoverBuildRoots(dir)
		require.NoError(t, err)
		require.Len(t, roots, 3)

		gotDirs := []string{roots[0].Dir, roots[1].Dir, roots[2].Dir}
		assert.Equal(t, []string{
			dir,
			filepath.Join(dir, filepath.FromSlash("documentation/guide")),
			filepath.Join(dir, filepath.FromSlash("samples/hello")),
		}, gotDirs)
		assert.True(t, roots[1].BuildProperties.IsSbt2())
	})

	t.Run("skips PomBuild roots while still discovering independent nested sbt roots", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFiles(t, dir, map[string]string{
			"pom.xml":                      "<project/>",
			"build.sbt":                    `name := "spark"`,
			"project/build.properties":     "sbt.version=1.10.7\n",
			"project/SparkBuild.scala":     "import com.typesafe.sbt.pom.PomBuild\nobject SparkBuild extends PomBuild {}\n",
			"project/build.sbt":            `scalacOptions += "-feature"`,
			"samples/standalone/build.sbt": `name := "standalone"`,
		})

		roots, err := scala.DiscoverBuildRoots(dir)
		require.NoError(t, err)
		require.Len(t, roots, 1)
		assert.Equal(t, filepath.Join(dir, filepath.FromSlash("samples/standalone")), roots[0].Dir)
	})

	t.Run("rejects meta-build when traversal starts inside enclosing project/ subtree", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFiles(t, dir, map[string]string{
			"repo/build.sbt":                        `name := "root"`,
			"repo/project/build.sbt":                `name := "meta"`,
			"repo/project/project/build.properties": "sbt.version=1.10.7\n",
			"standalone/project/build.sbt":          `name := "repo-literally-named-project"`,
		})

		metaRoots, err := scala.DiscoverBuildRoots(filepath.Join(dir, filepath.FromSlash("repo/project")))
		require.NoError(t, err)
		assert.Empty(t, metaRoots)

		metaMetaRoots, err := scala.DiscoverBuildRoots(filepath.Join(dir, filepath.FromSlash("repo/project/project")))
		require.NoError(t, err)
		assert.Empty(t, metaMetaRoots)

		standaloneDir := filepath.Join(dir, filepath.FromSlash("standalone/project"))
		standaloneRoots, err := scala.DiscoverBuildRoots(standaloneDir)
		require.NoError(t, err)
		require.Len(t, standaloneRoots, 1)
		assert.Equal(t, standaloneDir, standaloneRoots[0].Dir)
	})
}

func TestIsBuildRootTrigger(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"both/build.sbt":                              `name := "both"`,
		"both/extra.sbt":                              `version := "1.0"`,
		"both/project/build.properties":               "sbt.version=1.10.7\n",
		"both/project/build.sbt":                      `name := "meta"`,
		"both/project/project/build.sbt":              `name := "meta-meta"`,
		"both/project/project/build.properties":       "sbt.version=1.10.7\n",
		"props-only/project/build.properties":         "sbt.version=1.10.7\n",
		"props-only/project/build.sbt":                `name := "meta"`,
		"props-only/project/project/build.properties": "sbt.version=1.10.7\n",
		"non-sbt/project/build.properties":            "# sbt.version=1.10.7\n",
		"stray/build.properties":                      "sbt.version=1.10.7\n",
		"named-project/project/build.sbt":             `name := "repo-literally-named-project"`,
	})

	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "root build.sbt", path: "both/build.sbt", want: true},
		{name: "extra *.sbt is not a trigger", path: "both/extra.sbt", want: false},
		{name: "build.properties suppressed when build.sbt exists", path: "both/project/build.properties", want: false},
		{name: "meta-build project/build.sbt rejected", path: "both/project/build.sbt", want: false},
		{name: "meta-meta project/project/build.sbt rejected", path: "both/project/project/build.sbt", want: false},
		{name: "meta-meta project/project/build.properties rejected", path: "both/project/project/build.properties", want: false},
		{name: "build.properties-only root triggers", path: "props-only/project/build.properties", want: true},
		{name: "meta-build under build.properties-only root rejected", path: "props-only/project/build.sbt", want: false},
		{name: "meta-meta under build.properties-only root rejected", path: "props-only/project/project/build.properties", want: false},
		{name: "commented build.properties rejected", path: "non-sbt/project/build.properties", want: false},
		{name: "build.properties outside project/ rejected", path: "stray/build.properties", want: false},
		{name: "repo literally named project/ with no enclosing root triggers", path: "named-project/project/build.sbt", want: true},
		{name: "missing file rejected", path: "missing/build.sbt", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := scala.IsBuildRootTrigger(filepath.Join(dir, filepath.FromSlash(tt.path)))
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsPomBuild(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{
			name: "PomBuild in project/*.scala",
			files: map[string]string{
				"build.sbt":                `name := "spark"`,
				"project/SparkBuild.scala": "import com.typesafe.sbt.pom.PomBuild\nobject SparkBuild extends PomBuild {}\n",
			},
			want: true,
		},
		{
			name: "sbt-pom-reader plugin in project/plugins.sbt",
			files: map[string]string{
				"build.sbt":           `name := "hybrid"`,
				"project/plugins.sbt": `addSbtPlugin("org.spark-project" % "sbt-pom-reader" % "1.0.0")`,
			},
			want: true,
		},
		{
			name: "PomBuild referenced in root build.sbt",
			files: map[string]string{
				"build.sbt": `lazy val root = (project in file(".")).enablePlugins(PomBuild)`,
			},
			want: true,
		},
		{
			name: "commented out PomBuild and sbt-pom-reader are ignored",
			files: map[string]string{
				"build.sbt":           "// object Foo extends PomBuild\nname := \"normal\"\n",
				"project/plugins.sbt": "/* addSbtPlugin(\"com.typesafe.sbt\" % \"sbt-pom-reader\" % \"1.0.0\") */\n",
				"project/Build.scala": "object Build { /* PomBuild */ }\n",
			},
			want: false,
		},
		{
			name: "pom.xml alongside normal sbt build is not a PomBuild",
			files: map[string]string{
				"pom.xml":             "<project/>",
				"build.sbt":           `name := "dual-build"`,
				"project/plugins.sbt": `addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0")`,
			},
			want: false,
		},
		{
			name: "sbt-pom-reader via libraryDependencies in project/plugins.sbt",
			files: map[string]string{
				"build.sbt":           `name := "hybrid"`,
				"project/plugins.sbt": `libraryDependencies += "com.typesafe.sbt" % "sbt-pom-reader" % "2.1.0"`,
			},
			want: true,
		},
		{
			name: "sbt-pom-reader module ID assigned to val in project/*.scala",
			files: map[string]string{
				"project/Plugins.scala": "object Plugins { val pomReader = \"com.typesafe.sbt\" % \"sbt-pom-reader\" % \"2.1.0\" }\n",
			},
			want: true,
		},
		{
			name: "benign sbt-pom-reader strings in root build.sbt are ignored",
			files: map[string]string{
				"build.sbt": "name := \"sbt-pom-reader-example\"\ndescription := \"Migrated from sbt-pom-reader\"\n",
			},
			want: false,
		},
		{
			name: "benign non-plugin sbt-pom-reader strings in project/plugins.sbt are ignored",
			files: map[string]string{
				"project/plugins.sbt": "val note = \"sbt-pom-reader-example\"\nval exact = \"sbt-pom-reader\"\naddSbtPlugin(\"com.example\" % \"sbt-pom-reader-example\" % \"1.0.0\")\n",
			},
			want: false,
		},
		{
			name: "unrelated % infix expression in project/*.scala is ignored",
			files: map[string]string{
				"project/Build.scala": "object Build { val x = new Modded % \"sbt-pom-reader\"\n val y = new Modded % \"sbt-pom-reader\" % \"1.0\"\n val z = \"org\" % \"sbt-pom-reader\" }\n",
			},
			want: false,
		},
		{
			name: "unrelated identifier containing PomBuild substring is ignored",
			files: map[string]string{
				"project/Build.scala": "object MyPomBuilder { val label = \"PomBuild\" }\n",
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			writeTestFiles(t, dir, tt.files)

			assert.Equal(t, tt.want, scala.IsPomBuild(dir))
		})
	}
}
