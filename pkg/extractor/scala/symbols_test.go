package scala_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parseTestBuild(t *testing.T, projectFiles map[string]string, sbtFiles map[string]string) *scala.ParsedBuild {
	t.Helper()

	dir := t.TempDir()
	root := scala.BuildRoot{Dir: dir}

	for rel, content := range projectFiles {
		full := filepath.Join(dir, "project", filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
		root.ProjectScalaFiles = append(root.ProjectScalaFiles, full)
	}
	for rel, content := range sbtFiles {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
		root.SbtFiles = append(root.SbtFiles, full)
	}

	build, err := scala.ParseBuildRoot(root)
	require.NoError(t, err)
	t.Cleanup(build.Close)

	return build
}

func bindingText(b *scala.Binding) string {
	if b == nil || b.ValueNode == nil || b.File == nil {
		return ""
	}

	return b.ValueNode.Utf8Text(b.File.Source)
}

func TestSymbolTable_ValsAndContainers(t *testing.T) {
	t.Parallel()

	build := parseTestBuild(t, map[string]string{
		"Deps.scala": `
object Versions {
  val cats = "2.12.0"
  lazy val circe = "0.14.9"
  final val http4s = "0.23.28"
  val a, b = "shared"
  val (d1, d2) = ("skip1", "skip2")
  var mutable = "ignored"
  def computed = "2.12.0"
  def commonDeps(): Seq[String] = Seq("a")
  def withArg(x: String) = x
  def withTypeParam[A] = "ignored"
  def multiParam()() = "ignored"
  def withUsing(using s: String) = s
  def abstractDef: String
` + "  val `backtick-ver` = \"9.9.9\"\n" + `

  object Nested {
    val inner = cats
  }
}

package object helpers {
  val helperVer = "1.2.3"
}
`,
		"Scala3.scala": `
object Scala3Deps:
  val zio = "2.1.6"
  object Sub:
    val json = "0.7.3"
`,
	}, map[string]string{
		"build.sbt": `
val localVer = "0.1.0"
`,
	})

	st := scala.NewSymbolTable(build)
	sbt := build.SbtFiles[0]

	// Root project/*.scala objects and package objects are visible in *.sbt without imports.
	b, ok := st.ResolveQualified(sbt, "", []string{"Versions", "cats"})
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, bindingText(b))

	b, ok = st.ResolveQualified(sbt, "", []string{"Versions", "circe"})
	require.True(t, ok)
	assert.Equal(t, `"0.14.9"`, bindingText(b))

	b, ok = st.ResolveQualified(sbt, "", []string{"Versions", "http4s"})
	require.True(t, ok)
	assert.Equal(t, `"0.23.28"`, bindingText(b))

	// Multi-identifier val binding.
	b, ok = st.ResolveQualified(sbt, "", []string{"Versions", "b"})
	require.True(t, ok)
	assert.Equal(t, `"shared"`, bindingText(b))

	// Backtick-quoted identifier.
	b, ok = st.ResolveQualified(sbt, "", []string{"Versions", "backtick-ver"})
	require.True(t, ok)
	assert.Equal(t, `"9.9.9"`, bindingText(b))

	// Nested object (Scala 2 and Scala 3) + enclosing scope lookup.
	b, ok = st.ResolveQualified(sbt, "", []string{"Versions", "Nested", "inner"})
	require.True(t, ok)
	assert.Equal(t, "Versions.Nested", b.Scope)
	parentBinding, ok := st.Resolve(b.File, b.Scope, "cats")
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, bindingText(parentBinding))

	b, ok = st.ResolveQualified(sbt, "", []string{"Scala3Deps", "Sub", "json"})
	require.True(t, ok)
	assert.Equal(t, `"0.7.3"`, bindingText(b))

	// Package object visible from *.sbt.
	b, ok = st.ResolveQualified(sbt, "", []string{"helpers", "helperVer"})
	require.True(t, ok)
	assert.Equal(t, `"1.2.3"`, bindingText(b))

	// File-local val in build.sbt.
	b, ok = st.Resolve(sbt, "", "localVer")
	require.True(t, ok)
	assert.Equal(t, `"0.1.0"`, bindingText(b))

	// Zero-arg def bindings (parameterless and empty-paren) are indexed.
	b, ok = st.ResolveQualified(sbt, "", []string{"Versions", "computed"})
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, bindingText(b))

	b, ok = st.ResolveQualified(sbt, "", []string{"Versions", "commonDeps"})
	require.True(t, ok)
	assert.Equal(t, `Seq("a")`, bindingText(b))

	// Destructuring, var, parameterized/generic/multi-paren/abstract defs are not indexed.
	for _, skipped := range []string{"d1", "mutable", "withArg", "withTypeParam", "multiParam", "withUsing", "abstractDef"} {
		_, ok = st.ResolveQualified(sbt, "", []string{"Versions", skipped})
		assert.False(t, ok, "expected %s not to be indexed", skipped)
	}
}

func TestSymbolTable_ImportsAndPackages(t *testing.T) {
	t.Parallel()

	build := parseTestBuild(t, map[string]string{
		"Pkg.scala": `
package com.example.build

object Versions {
  val cats = "2.12.0"
  val fs2 = "3.11.0"
  val hidden = "0.0.0"
}

object Direct {
  val ok = Versions.cats
}
`,
		"Braced.scala": `
package org.acme {
  object Libs {
    val tapir = "1.11.4"
    val shared = Shared.version
  }
}
package org.other {
  object OtherLibs {
    val shared = Shared.version
  }
}
`,
		"AcmeShared.scala": `
package org.acme

object Shared {
  val version = "2.13.14"
}
`,
		"OtherShared.scala": `
package org.other

object Shared {
  val version = "3.3.3"
}
`,
	}, map[string]string{
		"build.sbt": `
import com.example.build.Versions.{cats, fs2 => fs2Ver, hidden => _}
import org.acme.Libs.*
import com.example.build.Versions as V
`,
	})

	st := scala.NewSymbolTable(build)
	sbt := build.SbtFiles[0]

	b, ok := st.Resolve(sbt, "", "cats")
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, bindingText(b))

	b, ok = st.Resolve(sbt, "", "fs2Ver")
	require.True(t, ok)
	assert.Equal(t, `"3.11.0"`, bindingText(b))

	// Wildcard import (Scala 3 * syntax) from braced package.
	b, ok = st.Resolve(sbt, "", "tapir")
	require.True(t, ok)
	assert.Equal(t, `"1.11.4"`, bindingText(b))

	// Scala 3 aliased object import.
	b, ok = st.ResolveQualified(sbt, "", []string{"V", "cats"})
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, bindingText(b))

	// Hidden import is not bound.
	_, ok = st.Resolve(sbt, "", "hidden")
	assert.False(t, ok)

	// Same-package lookup across containers in project/*.scala (unbraced and braced packages).
	for _, pf := range build.ProjectFiles {
		switch filepath.Base(pf.Path) {
		case "Pkg.scala":
			b, ok = st.ResolveQualified(pf, "com.example.build.Direct", []string{"Versions", "cats"})
			require.True(t, ok)
			assert.Equal(t, `"2.12.0"`, bindingText(b))
		case "Braced.scala":
			b, ok = st.ResolveQualified(pf, "org.acme.Libs", []string{"Shared", "version"})
			require.True(t, ok)
			assert.Equal(t, `"2.13.14"`, bindingText(b))

			b, ok = st.ResolveQualified(pf, "org.other.OtherLibs", []string{"Shared", "version"})
			require.True(t, ok)
			assert.Equal(t, `"3.3.3"`, bindingText(b))
		}
	}
}

func TestSymbolTable_ExtendsAndCycles(t *testing.T) {
	t.Parallel()

	build := parseTestBuild(t, map[string]string{
		"Traits.scala": `
trait BaseVersions {
  val cats = "2.10.0"
  val logback = "1.5.6"
}

trait ExtraVersions extends BaseVersions {
  val cats = "2.12.0"
  val slf4j = "2.0.16"
}

object Dependencies extends ExtraVersions {
  val local = "1.0.0"
}

trait CycleA extends CycleB {
  val a = "a"
}

trait CycleB extends CycleA {
  val b = "b"
}

object CyclicObj extends CycleA
`,
	}, map[string]string{
		"build.sbt": "import Dependencies._\n",
	})

	st := scala.NewSymbolTable(build)
	sbt := build.SbtFiles[0]

	// Inherited and overridden bindings through trait extends chain.
	b, ok := st.Resolve(sbt, "", "cats")
	require.True(t, ok)
	assert.Equal(t, `"2.12.0"`, bindingText(b))

	b, ok = st.Resolve(sbt, "", "logback")
	require.True(t, ok)
	assert.Equal(t, `"1.5.6"`, bindingText(b))

	b, ok = st.ResolveQualified(sbt, "", []string{"Dependencies", "slf4j"})
	require.True(t, ok)
	assert.Equal(t, `"2.0.16"`, bindingText(b))

	// Cyclic extends terminates cleanly and resolves existing members.
	b, ok = st.ResolveQualified(sbt, "", []string{"CyclicObj", "b"})
	require.True(t, ok)
	assert.Equal(t, `"b"`, bindingText(b))

	_, ok = st.ResolveQualified(sbt, "", []string{"CyclicObj", "missing"})
	assert.False(t, ok)
}
