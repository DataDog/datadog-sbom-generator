package scala

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestScalaBinaryVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		version string
		want    string
	}{
		{"3.3.3", "3"},
		{"3.5.0-RC1", "3"},
		{"3.0.0", "3"},
		{"3.0.0-M3", "3.0.0-M3"},
		{"3.0.0-RC2", "3.0.0-RC2"},
		{"2.13.14", "2.13"},
		{"2.12.20", "2.12"},
		{"2.11.12", "2.11"},
		{"2.10.7", "2.10"},
		{"2.13.0-M5", "2.13.0-M5"},
		{"2.13.0-RC2", "2.13.0-RC2"},
		{"2.13.0-bin-abcd123", "2.13"},
		{"2.13.1-M1", "2.13"},
		{"2.9.3", "2.9.3"},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, scalaBinaryVersion(tt.version))
		})
	}
}

func TestResolveArtifactName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		artifact     string
		operator     string
		cv           crossVersionKind
		scalaVersion string
		platform     Platform
		isSbt2       bool
		want         string
		wantOK       bool
	}{
		{"plain %", "guava", "%", crossVersionDefault, "", PlatformJVM, false, "guava", true},
		{"%% scala 2.13", "cats-core", "%%", crossVersionDefault, "2.13.14", PlatformJVM, false, "cats-core_2.13", true},
		{"%% scala 3", "cats-core", "%%", crossVersionDefault, "3.3.3", PlatformJVM, false, "cats-core_3", true},
		{"%% missing scalaVersion", "cats-core", "%%", crossVersionDefault, "", PlatformJVM, false, "", false},
		{"%% sbt 1 on JS has no platform suffix", "cats-core", "%%", crossVersionDefault, "2.13.14", PlatformJS, false, "cats-core_2.13", true},
		{"%% sbt 2 on JS includes sjs1", "cats-core", "%%", crossVersionDefault, "3.3.3", PlatformJS, true, "cats-core_sjs1_3", true},
		{"%% sbt 2 on Native includes native0.5", "cats-core", "%%", crossVersionDefault, "3.3.3", PlatformNative, true, "cats-core_native0.5_3", true},
		{"%%% on JVM", "cats-core", "%%%", crossVersionDefault, "2.13.14", PlatformJVM, false, "cats-core_2.13", true},
		{"%%% on JS", "scalajs-dom", "%%%", crossVersionDefault, "2.13.14", PlatformJS, false, "scalajs-dom_sjs1_2.13", true},
		{"%%% on Native", "epollcat", "%%%", crossVersionDefault, "3.3.3", PlatformNative, false, "epollcat_native0.5_3", true},
		{"CrossVersion.full", "paradise", "%", crossVersionFull, "2.13.14", PlatformJVM, false, "paradise_2.13.14", true},
		{"CrossVersion.patch strips -bin-", "compiler", "%", crossVersionPatch, "2.13.14-bin-123", PlatformJVM, false, "compiler_2.13.14", true},
		{"CrossVersion.disabled overrides %%", "foo", "%%", crossVersionDisabled, "2.13.14", PlatformJVM, false, "foo", true},
		{"CrossVersion.binary on %", "foo", "%", crossVersionBinary, "3.3.3", PlatformJVM, false, "foo_3", true},
		{"CrossVersion.for3Use2_13 on Scala 3", "cats-core", "%%", crossVersionFor3Use2_13, "3.3.3", PlatformJVM, false, "cats-core_2.13", true},
		{"CrossVersion.for3Use2_13 on Scala 2.12", "cats-core", "%%", crossVersionFor3Use2_13, "2.12.20", PlatformJVM, false, "cats-core_2.12", true},
		{"CrossVersion.for3Use2_13 on unknown", "cats-core", "%%", crossVersionFor3Use2_13, "", PlatformJVM, false, "cats-core_2.13", true},
		{"CrossVersion.for3Use2_13 on JS %%%", "cats-core", "%%%", crossVersionFor3Use2_13, "3.3.3", PlatformJS, false, "cats-core_sjs1_2.13", true},
		{"CrossVersion.for2_13Use3 on Scala 2.13", "cats-core", "%%", crossVersionFor2_13Use3, "2.13.14", PlatformJVM, false, "cats-core_3", true},
		{"CrossVersion.for2_13Use3 on Scala 2.12", "cats-core", "%%", crossVersionFor2_13Use3, "2.12.20", PlatformJVM, false, "cats-core_2.12", true},
		{"CrossVersion.for2_13Use3 on unknown", "cats-core", "%%", crossVersionFor2_13Use3, "", PlatformJVM, false, "cats-core_3", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := resolveArtifactName(tt.artifact, tt.operator, tt.cv, tt.scalaVersion, tt.platform, tt.isSbt2)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsIvyDynamicVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		version string
		want    bool
	}{
		{"1.0.+", true},
		{"1.+", true},
		{"+", true},
		{"[1.0,2.0)", true},
		{"[1.0,2.0]", true},
		{"(1.0,2.0]", true},
		{"]1.0,2.0[", true},
		{"[1.0,)", true},
		{"(,2.0]", true},
		{"latest.release", true},
		{"latest.integration", true},
		{"latest.milestone", true},
		{"*", true},
		{"1.*", true},
		{">=1.0,<2.0", true},
		{"2.12.0", false},
		{"33.0.0-jre", false},
		{"1.0.0-RC1", false},
		{"1.0.0-SNAPSHOT", false},
		{"1.0.0+build.1", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isIvyDynamicVersion(tt.version))
		})
	}
}

func TestMapScopeToDepGroups(t *testing.T) {
	t.Parallel()

	tests := []struct {
		scope string
		want  []string
	}{
		{"", nil},
		{"Compile", nil},
		{"compile", nil},
		{"default", nil},
		{"Test", []string{"test"}},
		{"test", []string{"test"}},
		{"IntegrationTest", []string{"test"}},
		{"it", []string{"test"}},
		{"Provided", []string{"provided"}},
		{"provided", []string{"provided"}},
		{"Optional", []string{"optional"}},
		{"optional", []string{"optional"}},
		{"Runtime", []string{"runtime"}},
		{"runtime", []string{"runtime"}},
		{"compile;test->test", nil},
		{"compile->compile;test->test", nil},
		{"it,test", []string{"test"}},
		{"test->compile", []string{"test"}},
		{"provided;test->test", []string{"provided", "test"}},
	}

	for _, tt := range tests {
		t.Run(tt.scope, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, mapScopeToDepGroups(tt.scope))
		})
	}
}
