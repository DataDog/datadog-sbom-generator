package scala_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBuildProperties(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		content     string
		wantVersion string
		wantMajor   int
		wantHas     bool
		wantSbt2    bool
	}{
		{
			name:        "standard sbt 1.x",
			content:     "sbt.version=1.10.7\n",
			wantVersion: "1.10.7",
			wantMajor:   1,
			wantHas:     true,
			wantSbt2:    false,
		},
		{
			name:        "sbt 1.x release candidate",
			content:     "sbt.version=1.10.0-RC1\n",
			wantVersion: "1.10.0-RC1",
			wantMajor:   1,
			wantHas:     true,
			wantSbt2:    false,
		},
		{
			name:        "sbt 2.0 milestone with whitespace and comments",
			content:     "# comment\n  ! bang comment\nother.key=foo\n  sbt.version = 2.0.0-M3  \n",
			wantVersion: "2.0.0-M3",
			wantMajor:   2,
			wantHas:     true,
			wantSbt2:    true,
		},
		{
			name:        "sbt 2.1.0 with CRLF and UTF-8 BOM",
			content:     "\ufeff# header\r\nsbt.version=2.1.0\r\n",
			wantVersion: "2.1.0",
			wantMajor:   2,
			wantHas:     true,
			wantSbt2:    true,
		},
		{
			name:        "sbt 0.13.x",
			content:     "sbt.version=0.13.18\n",
			wantVersion: "0.13.18",
			wantMajor:   0,
			wantHas:     true,
			wantSbt2:    false,
		},
		{
			name:        "last entry wins",
			content:     "sbt.version=1.9.9\nsbt.version=2.0.0\n",
			wantVersion: "2.0.0",
			wantMajor:   2,
			wantHas:     true,
			wantSbt2:    true,
		},
		{
			name:    "commented out with hash and bang",
			content: "# sbt.version=1.10.7\n! sbt.version=2.0.0\n",
			wantHas: false,
		},
		{
			name:        "colon separator",
			content:     "sbt.version: 1.9.7\n",
			wantVersion: "1.9.7",
			wantMajor:   1,
			wantHas:     true,
			wantSbt2:    false,
		},
		{
			name:        "colon separator with leading whitespace",
			content:     "  \tsbt.version : 2.0.0-M3  \n",
			wantVersion: "2.0.0-M3",
			wantMajor:   2,
			wantHas:     true,
			wantSbt2:    true,
		},
		{
			name:        "space separator",
			content:     "sbt.version 1.9.7\n",
			wantVersion: "1.9.7",
			wantMajor:   1,
			wantHas:     true,
			wantSbt2:    false,
		},
		{
			name:        "tab separator",
			content:     "sbt.version\t1.9.7\n",
			wantVersion: "1.9.7",
			wantMajor:   1,
			wantHas:     true,
			wantSbt2:    false,
		},
		{
			name:    "empty sbt.version value with equals",
			content: "sbt.version=   \n",
			wantHas: false,
		},
		{
			name:    "empty sbt.version value with colon",
			content: "sbt.version:   \n",
			wantHas: false,
		},
		{
			name:    "bare sbt.version key with no value",
			content: "sbt.version\n",
			wantHas: false,
		},
		{
			name:    "unrelated keys only",
			content: "project.name=demo\nscala.version=3.3.4\n",
			wantHas: false,
		},
		{
			name:        "non-numeric version falls back to major 0",
			content:     "sbt.version=snapshot\n",
			wantVersion: "snapshot",
			wantMajor:   0,
			wantHas:     true,
			wantSbt2:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := scala.ParseBuildProperties([]byte(tt.content))
			assert.Equal(t, tt.wantVersion, got.SbtVersion)
			assert.Equal(t, tt.wantMajor, got.MajorVersion)
			assert.Equal(t, tt.wantHas, got.HasSbtVersion())
			assert.Equal(t, tt.wantSbt2, got.IsSbt2())
		})
	}
}

func TestReadBuildProperties(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	propsPath := filepath.Join(dir, "build.properties")
	require.NoError(t, os.WriteFile(propsPath, []byte("sbt.version=1.10.7\n"), 0600))

	props, err := scala.ReadBuildProperties(propsPath)
	require.NoError(t, err)
	assert.Equal(t, "1.10.7", props.SbtVersion)
	assert.Equal(t, 1, props.MajorVersion)
	assert.True(t, props.HasSbtVersion())
	assert.False(t, props.IsSbt2())

	_, err = scala.ReadBuildProperties(filepath.Join(dir, "missing.properties"))
	require.Error(t, err)
}

func TestBuildProperties_PluginCrossSuffix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		props      scala.BuildProperties
		wantSuffix string
		wantScala  string
		wantKnown  bool
	}{
		{
			name:       "sbt 1.x",
			props:      scala.ParseBuildProperties([]byte("sbt.version=1.10.7\n")),
			wantSuffix: "_2.12_1.0",
			wantScala:  "2.12",
			wantKnown:  true,
		},
		{
			name:       "sbt 0.13.x",
			props:      scala.ParseBuildProperties([]byte("sbt.version=0.13.18\n")),
			wantSuffix: "_2.10_0.13",
			wantScala:  "2.10",
			wantKnown:  true,
		},
		{
			name:       "sbt 0.13 prerelease",
			props:      scala.ParseBuildProperties([]byte("sbt.version=0.13-M1\n")),
			wantSuffix: "_2.10_0.13",
			wantScala:  "2.10",
			wantKnown:  true,
		},
		{
			name:       "sbt 2.x milestone",
			props:      scala.ParseBuildProperties([]byte("sbt.version=2.0.0-M3\n")),
			wantSuffix: "_sbt2_3",
			wantScala:  "3",
			wantKnown:  true,
		},
		{
			name:       "sbt 2.x stable",
			props:      scala.ParseBuildProperties([]byte("sbt.version=2.1.0\n")),
			wantSuffix: "_sbt2_3",
			wantScala:  "3",
			wantKnown:  true,
		},
		{
			name:       "missing build.properties falls back to sbt 1.x",
			props:      scala.BuildProperties{},
			wantSuffix: "_2.12_1.0",
			wantScala:  "2.12",
			wantKnown:  false,
		},
		{
			name:       "unrecognized older sbt 0.12 falls back to sbt 1.x",
			props:      scala.ParseBuildProperties([]byte("sbt.version=0.12.4\n")),
			wantSuffix: "_2.12_1.0",
			wantScala:  "2.12",
			wantKnown:  false,
		},
		{
			name:       "unrecognized non-numeric sbt.version falls back to sbt 1.x",
			props:      scala.ParseBuildProperties([]byte("sbt.version=snapshot\n")),
			wantSuffix: "_2.12_1.0",
			wantScala:  "2.12",
			wantKnown:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			suffix, metaScala, known := tt.props.PluginCrossSuffix()
			assert.Equal(t, tt.wantSuffix, suffix)
			assert.Equal(t, tt.wantScala, metaScala)
			assert.Equal(t, tt.wantKnown, known)
		})
	}
}
