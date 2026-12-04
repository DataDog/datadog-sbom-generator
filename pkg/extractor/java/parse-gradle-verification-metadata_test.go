package java_test

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/java"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/internal/testutil"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGradleVerificationMetadataExtractor_ShouldExtract(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		path string
		want bool
	}{
		{
			name: "",
			path: "",
			want: false,
		},
		{
			name: "",
			path: "verification-metadata.xml",
			want: false,
		},
		{
			name: "",
			path: "gradle/verification-metadata.xml",
			want: true,
		},
		{
			name: "",
			path: "path/to/my/verification-metadata.xml",
			want: false,
		},
		{
			name: "",
			path: "path/to/my/verification-metadata.xml/file",
			want: false,
		},
		{
			name: "",
			path: "path/to/my/verification-metadata.xml.file",
			want: false,
		},
		{
			name: "",
			path: "path.to.my.verification-metadata.xml",
			want: false,
		},
		{
			name: "",
			path: "path/to/my/gradle/verification-metadata.xml",
			want: true,
		},
		{
			name: "",
			path: "path/to/my/gradle/verification-metadata.xml/file",
			want: false,
		},
		{
			name: "",
			path: "path/to/my/gradle/verification-metadata.xml.file",
			want: false,
		},
		{
			name: "",
			path: "path.to.my.gradle.verification-metadata.xml",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := java.GradleVerificationMetadataExtractor{}
			got := e.ShouldExtract(tt.path)
			if got != tt.want {
				t.Errorf("Extract() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseGradleVerificationMetadata_FileDoesNotExist(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/does-not-exist")

	testutil.ExpectErrIs(t, err, fs.ErrNotExist)
	testutil.ExpectPackages(t, packages, []extractor.PackageDetails{})
}

func TestParseGradleVerificationMetadata_InvalidXml(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/not-xml.txt")

	testutil.ExpectErrContaining(t, err, "could not extract from")
	testutil.ExpectPackages(t, packages, []extractor.PackageDetails{})
}

func TestParseGradleVerificationMetadata_NoPackages(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/empty.xml")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackages(t, packages, []extractor.PackageDetails{})
}

func TestParseGradleVerificationMetadata_OnePackage(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/one-package.xml")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.apache.pdfbox:pdfbox",
			Version:        "2.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})
}

// Built here because other tests in this package swap java.GradleVerificationExtractor.Matchers for mocks.
var gradleVerificationExtractor = java.GradleVerificationMetadataExtractor{
	WithMatcher: extractor.WithMatcher{Matchers: []extractor.Matcher{&java.BuildGradleMatcher{WholeBuild: true}}},
}

func TestParseGradleVerificationMetadata_SkippedWhenBuildHasLockfile(t *testing.T) {
	t.Parallel()

	// Only the :app subproject has a gradle.lockfile.
	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/locked-build/gradle/verification-metadata.xml")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackages(t, packages, []extractor.PackageDetails{})
}

func TestParseGradleVerificationMetadata_ReadWhenBuildHasNoLockfile(t *testing.T) {
	t.Parallel()

	packages, err := extractor.ExtractFromFile("../fixtures/gradle-verification-metadata/unlocked-build/gradle/verification-metadata.xml", gradleVerificationExtractor)

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.apache.pdfbox:pdfbox",
			Version:        "2.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
			IsDirect:       true,
		},
	})
}

func TestParseGradleVerificationMetadata_ReadWhenOnlyNestedBuildHasLockfile(t *testing.T) {
	t.Parallel()

	// samples/demo has its own settings file: it's a separate build, and its gradle.lockfile doesn't cover this one.
	packages, err := extractor.ExtractFromFile("../fixtures/gradle-verification-metadata/nested-locked-build/gradle/verification-metadata.xml", gradleVerificationExtractor)

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.apache.pdfbox:pdfbox",
			Version:        "2.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
			IsDirect:       true,
		},
	})
}

func TestParseGradleVerificationMetadata_ReadWhenOnlyBuildSrcHasLockfile(t *testing.T) {
	t.Parallel()

	// buildSrc is a separate build even without a settings file, and its gradle.lockfile only covers build logic.
	packages, err := extractor.ExtractFromFile("../fixtures/gradle-verification-metadata/buildsrc-locked-build/gradle/verification-metadata.xml", gradleVerificationExtractor)

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.apache.pdfbox:pdfbox",
			Version:        "2.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
			IsDirect:       true,
		},
	})
}

func TestParseGradleVerificationMetadata_ReadWhenLockfileParserDisabled(t *testing.T) {
	t.Parallel()

	// The build has a gradle.lockfile, but it won't be scanned, so this file is still read.
	context := testutil.GetTestContext()
	context.EnabledParsers = map[string]bool{models.GradleVerificationFilePath.String(): true}

	packages, err := extractor.ExtractFromFileWithContext("../fixtures/gradle-verification-metadata/locked-build/gradle/verification-metadata.xml", gradleVerificationExtractor, context)

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.apache.pdfbox:pdfbox",
			Version:        "2.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
			IsDirect:       true,
		},
	})
}

//nolint:paralleltest
func TestParseGradleVerificationMetadata_OnePackage_MatcherFailed(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	stderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}
	os.Stderr = w

	// Mock buildGradleMatcher to fail
	matcherError := errors.New("buildGradleMatcher failed")
	java.GradleVerificationExtractor.Matchers = []extractor.Matcher{testutil.FailingMatcher{Error: matcherError}}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/gradle-verification-metadata/one-package.xml"))
	packages, err := java.ParseGradleVerificationMetadata(path)
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	// Capture stderr
	_ = w.Close()
	os.Stderr = stderr
	var buffer bytes.Buffer
	_, err = io.Copy(&buffer, r)
	if err != nil {
		t.Errorf("failed to copy stderr output: %v", err)
	}
	_ = r.Close()

	assert.Contains(t, buffer.String(), matcherError.Error())
	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.apache.pdfbox:pdfbox",
			Version:        "2.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})

	// Reset buildGradleMatcher mock
	testutil.MockAllMatchers()
}

func TestParseGradleVerificationMetadata_TwoPackages(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/two-packages.xml")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.apache.pdfbox:pdfbox",
			Version:        "2.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.github.javaparser:javaparser-core",
			Version:        "3.6.11",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})
}

func TestParseGradleVerificationMetadata_MultipleVersions(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/multiple-versions.xml")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "androidx.activity:activity",
			Version:        "1.2.1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity",
			Version:        "1.2.3",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity",
			Version:        "1.5.1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity",
			Version:        "1.6.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity",
			Version:        "1.7.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity",
			Version:        "1.7.2",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity-compose",
			Version:        "1.5.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity-compose",
			Version:        "1.7.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity-compose",
			Version:        "1.7.2",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity-ktx",
			Version:        "1.5.1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity-ktx",
			Version:        "1.7.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "androidx.activity:activity-ktx",
			Version:        "1.7.2",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "io.ktor:ktor-serialization-jvm",
			Version:        "2.0.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "io.ktor:ktor-serialization-jvm",
			Version:        "2.0.0-beta-1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "io.ktor:ktor-serialization-jvm",
			Version:        "2.0.3",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.auto.service:auto-service",
			Version:        "1.0-rc4",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.auto.service:auto-service",
			Version:        "1.0.1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.auto.service:auto-service",
			Version:        "1.1.1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})
}

func TestParseGradleVerificationMetadata_Complex(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/complex.xml")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "com.google:google",
			Version:        "1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.errorprone:javac",
			Version:        "9+181-r4173-1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools:sdklib",
			Version:        "31.3.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.build:aapt2",
			Version:        "8.3.0-10880808",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.build:aapt2-proto",
			Version:        "8.3.0-10880808",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.build:transform-api",
			Version:        "2.0.0-deprecated-use-gradle-api",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.build.jetifier:jetifier-core",
			Version:        "1.0.0-beta10",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.build.jetifier:jetifier-processor",
			Version:        "1.0.0-beta10",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.emulator:proto",
			Version:        "31.3.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.external.com-intellij:intellij-core",
			Version:        "31.3.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.external.com-intellij:kotlin-compiler",
			Version:        "31.3.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.android.tools.external.org-jetbrains:uast",
			Version:        "31.3.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.facebook:ktfmt",
			Version:        "0.47",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.github.ben-manes:gradle-versions-plugin",
			Version:        "0.51.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.github.spullara.mustache.java:compiler",
			Version:        "0.9.6",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.android:annotations",
			Version:        "4.1.1.4",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.apis:google-api-services-androidpublisher",
			Version:        "v3-rev20231115-2.0.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.devtools.ksp:symbol-processing",
			Version:        "1.9.22-1.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.devtools.ksp:symbol-processing-api",
			Version:        "1.9.22-1.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.devtools.ksp:symbol-processing-gradle-plugin",
			Version:        "1.9.22-1.0.17",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.googlejavaformat:google-java-format",
			Version:        "1.8",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.guava:guava",
			Version:        "32.0.0-jre",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.guava:guava",
			Version:        "32.0.1-jre",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.guava:guava",
			Version:        "32.1.3-jre",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.guava:listenablefuture",
			Version:        "1.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.guava:listenablefuture",
			Version:        "9999.0-empty-to-avoid-conflict-with-guava",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.j2objc:j2objc-annotations",
			Version:        "2.8",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.jimfs:jimfs",
			Version:        "1.1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.testing.platform:core",
			Version:        "0.0.9-alpha02",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.testing.platform:core-proto",
			Version:        "0.0.9-alpha02",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.google.testing.platform:launcher",
			Version:        "0.0.9-alpha02",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.h2database:h2",
			Version:        "2.1.214",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.hankcs:aho-corasick-double-array-trie",
			Version:        "1.2.3",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.jakewharton.android.repackaged:dalvik-dx",
			Version:        "9.0.0_r3",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.samskivert:jmustache",
			Version:        "1.15",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.squareup.curtains:curtains",
			Version:        "1.2.4",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.vaadin.external.google:android-json",
			Version:        "0.0.20131108.vaadin1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "commons-logging:commons-logging",
			Version:        "1.2",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "commons-logging:commons-logging",
			Version:        "1.3.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "commons-validator:commons-validator",
			Version:        "1.7",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "commons-validator:commons-validator",
			Version:        "1.8.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "de.mannodermaus.gradle.plugins:android-junit5",
			Version:        "1.10.0.0",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "io.netty:netty-codec-http",
			Version:        "4.1.93.Final",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "io.netty:netty-codec-http2",
			Version:        "4.1.93.Final",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "javax.inject:javax.inject",
			Version:        "1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.jetbrains.intellij.deps:trove4j",
			Version:        "1.0.20200330",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.sonatype.ossindex:ossindex-service-client",
			Version:        "1.8.2",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.tensorflow:tensorflow-lite-metadata",
			Version:        "0.1.0-rc2",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.tukaani:xz",
			Version:        "1.9",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.whitesource:pecoff4j",
			Version:        "0.0.2.1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.yaml:snakeyaml",
			Version:        "2.2",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "us.springett:cpe-parser",
			Version:        "2.0.3",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.json:json",
			Version:        "20180813",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.json:json",
			Version:        "20211205",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.json:json",
			Version:        "20220320",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "junit:junit",
			Version:        "4.12",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "junit:junit",
			Version:        "4.13",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "junit:junit",
			Version:        "4.13.1",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "junit:junit",
			Version:        "4.13.2",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.almworks.sqlite4java:sqlite4java",
			Version:        "0.282",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "com.almworks.sqlite4java:sqlite4java",
			Version:        "1.0.392",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.apache:apache",
			Version:        "13",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.apache:apache",
			Version:        "15",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.apache:apache",
			Version:        "16",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.apache:apache",
			Version:        "5",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.apache:apache",
			Version:        "9",
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})
}

func TestParseGradleVerificationMetadata_TwoPackages_BlockLocation(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleVerificationMetadata("../fixtures/gradle-verification-metadata/two-packages.xml")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	packagesByName := make(map[string]extractor.PackageDetails)
	for _, pkg := range packages {
		packagesByName[pkg.Name] = pkg
	}

	absoluteLockfilePath, err := filepath.Abs("../fixtures/gradle-verification-metadata/two-packages.xml")
	if err != nil {
		t.Fatalf("Could not get absolute path: %v", err)
	}

	// pdfbox: <component> on line 10, </component> on line 17
	pdfboxPkg := packagesByName["org.apache.pdfbox:pdfbox"]
	assert.Equal(t, absoluteLockfilePath, pdfboxPkg.BlockLocation.Filename)
	assert.Equal(t, 10, pdfboxPkg.BlockLocation.Line.Start)
	assert.Equal(t, 17, pdfboxPkg.BlockLocation.Line.End)

	// javaparser-core: <component> on line 18, </component> on line 22
	javaparserPkg := packagesByName["com.github.javaparser:javaparser-core"]
	assert.Equal(t, absoluteLockfilePath, javaparserPkg.BlockLocation.Filename)
	assert.Equal(t, 18, javaparserPkg.BlockLocation.Line.Start)
	assert.Equal(t, 22, javaparserPkg.BlockLocation.Line.End)
}

// Compile-time check: GradleVerificationMetadataExtractor must satisfy ArtifactExtractor.
var _ extractor.ArtifactExtractor = java.GradleVerificationMetadataExtractor{}

func TestGradleVerificationMetadataExtractor_GetArtifact_ReturnsBuildGradle(t *testing.T) {
	t.Parallel()

	// verification-metadata.xml lives at <root>/gradle/verification-metadata.xml
	// so the build file is at <root>/build.gradle.kts (one level up).
	rootDir := t.TempDir()
	gradleDir := filepath.Join(rootDir, "gradle")
	require.NoError(t, os.Mkdir(gradleDir, 0700))

	metadataPath := filepath.Join(gradleDir, "verification-metadata.xml")
	buildFilePath := filepath.Join(rootDir, "build.gradle.kts")

	require.NoError(t, os.WriteFile(metadataPath, []byte("<verification-metadata/>"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte(""), 0600))

	f, err := extractor.OpenLocalDepFile(metadataPath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleVerificationMetadataExtractor{}.GetArtifact(f, extractor.ScanContext{})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Equal(t, buildFilePath, artifact.Filename)
}

func TestGradleVerificationMetadataExtractor_GetArtifact_UsesSettingsGradleName(t *testing.T) {
	t.Parallel()

	rootDir := t.TempDir()
	gradleDir := filepath.Join(rootDir, "gradle")
	require.NoError(t, os.Mkdir(gradleDir, 0700))

	metadataPath := filepath.Join(gradleDir, "verification-metadata.xml")
	buildFilePath := filepath.Join(rootDir, "build.gradle")
	settingsPath := filepath.Join(rootDir, "settings.gradle")

	require.NoError(t, os.WriteFile(metadataPath, []byte("<verification-metadata/>"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte("group = 'com.example'\n"), 0600))
	require.NoError(t, os.WriteFile(settingsPath, []byte("rootProject.name = 'my-app'\n"), 0600))

	f, err := extractor.OpenLocalDepFile(metadataPath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleVerificationMetadataExtractor{}.GetArtifact(f, extractor.ScanContext{RootDir: rootDir})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Equal(t, "com.example:my-app", artifact.Name)
}

func TestGradleVerificationMetadataExtractor_GetArtifact_ReturnsNilWhenNoBuildFile(t *testing.T) {
	t.Parallel()

	rootDir := t.TempDir()
	gradleDir := filepath.Join(rootDir, "gradle")
	require.NoError(t, os.Mkdir(gradleDir, 0700))

	metadataPath := filepath.Join(gradleDir, "verification-metadata.xml")
	require.NoError(t, os.WriteFile(metadataPath, []byte("<verification-metadata/>"), 0600))

	f, err := extractor.OpenLocalDepFile(metadataPath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleVerificationMetadataExtractor{}.GetArtifact(f, extractor.ScanContext{})

	require.NoError(t, err)
	assert.Nil(t, artifact)
}

func TestGradleVerificationMetadataExtractor_GetArtifact_InheritsGroupFromRootBuildFile(t *testing.T) {
	t.Parallel()

	// Simulates the common pattern where only the root build.gradle declares group
	// (via allprojects { group = '...' }) and the project inherits it.
	// verification-metadata.xml lives at <root>/gradle/verification-metadata.xml,
	// so the project dir is two levels up (the root itself in this case).
	rootDir := t.TempDir()
	gradleDir := filepath.Join(rootDir, "gradle")
	require.NoError(t, os.Mkdir(gradleDir, 0700))

	metadataPath := filepath.Join(gradleDir, "verification-metadata.xml")
	buildFilePath := filepath.Join(rootDir, "build.gradle")
	settingsPath := filepath.Join(rootDir, "settings.gradle")

	require.NoError(t, os.WriteFile(metadataPath, []byte("<verification-metadata/>"), 0600))
	// Root build.gradle declares group via allprojects — not redeclared in project build file.
	require.NoError(t, os.WriteFile(buildFilePath, []byte("allprojects {\n  group = 'com.datadoghq'\n}\n"), 0600))
	require.NoError(t, os.WriteFile(settingsPath, []byte("rootProject.name = 'dd-trace-java'\n"), 0600))

	f, err := extractor.OpenLocalDepFile(metadataPath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleVerificationMetadataExtractor{}.GetArtifact(f, extractor.ScanContext{RootDir: rootDir})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Equal(t, "com.datadoghq:dd-trace-java", artifact.Name)
	assert.Equal(t, buildFilePath, artifact.Filename)
}
