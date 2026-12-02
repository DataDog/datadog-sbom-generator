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

func TestGradleLockExtractor_ShouldExtract(t *testing.T) {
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
			path: "buildscript-gradle.lockfile",
			want: true,
		},
		{
			name: "",
			path: "path/to/my/buildscript-gradle.lockfile",
			want: true,
		},
		{
			name: "",
			path: "path/to/my/buildscript-gradle.lockfile/file",
			want: false,
		},
		{
			name: "",
			path: "path/to/my/buildscript-gradle.extractor.file",
			want: false,
		},
		{
			name: "",
			path: "path.to.my.buildscript-gradle.lockfile",
			want: false,
		},
		{
			name: "",
			path: "gradle.lockfile",
			want: true,
		},
		{
			name: "",
			path: "path/to/my/gradle.lockfile",
			want: true,
		},
		{
			name: "",
			path: "path/to/my/gradle.lockfile/file",
			want: false,
		},
		{
			name: "",
			path: "path/to/my/gradle.extractor.file",
			want: false,
		},
		{
			name: "",
			path: "path.to.my.gradle.lockfile",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := java.GradleLockExtractor{}
			got := e.ShouldExtract(tt.path)
			if got != tt.want {
				t.Errorf("Extract() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseGradleLock_FileDoesNotExist(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleLock("../fixtures/gradle-lockfile/does-not-exist")

	testutil.ExpectErrIs(t, err, fs.ErrNotExist)
	testutil.ExpectPackages(t, packages, []extractor.PackageDetails{})
}

func TestParseGradleLock_OnlyComments(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleLock("../fixtures/gradle-lockfile/only-comments")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackages(t, packages, []extractor.PackageDetails{})
}

func TestParseGradleLock_EmptyStatement(t *testing.T) {
	t.Parallel()

	packages, err := java.ParseGradleLock("../fixtures/gradle-lockfile/only-empty")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackages(t, packages, []extractor.PackageDetails{})
}

func TestParseGradleLock_OnePackage(t *testing.T) {
	t.Parallel()
	dir, err := os.Getwd()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/gradle-lockfile/one-pkg"))
	packages, err := java.ParseGradleLock(path)
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.springframework.security:spring-security-crypto",
			Version:        "5.7.3",
			DepGroups:      []string{"compileClasspath", "productionRuntimeClasspath", "runtimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})
}

func TestParseGradleLock_OnePackage_BlockLocation(t *testing.T) {
	t.Parallel()
	dir, err := os.Getwd()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/gradle-lockfile/one-pkg"))
	packages, err := java.ParseGradleLock(path)
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	for _, pkg := range packages {
		assert.Positive(t, pkg.BlockLocation.Line.Start,
			"package %s@%s should have BlockLocation.Line.Start > 0", pkg.Name, pkg.Version)
		assert.Positive(t, pkg.BlockLocation.Line.End,
			"package %s@%s should have BlockLocation.Line.End > 0", pkg.Name, pkg.Version)
		assert.Positive(t, pkg.BlockLocation.Column.Start,
			"package %s@%s should have BlockLocation.Column.Start > 0", pkg.Name, pkg.Version)
		assert.Positive(t, pkg.BlockLocation.Column.End,
			"package %s@%s should have BlockLocation.Column.End > 0", pkg.Name, pkg.Version)
		assert.NotEmpty(t, pkg.BlockLocation.Filename,
			"package %s@%s should have BlockLocation.Filename set", pkg.Name, pkg.Version)
	}
}

//nolint:paralleltest
func TestParseGradleLock_OnePackage_MatcherFailed(t *testing.T) {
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
	java.GradleExtractor.Matchers = []extractor.Matcher{testutil.FailingMatcher{Error: matcherError}}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/gradle-lockfile/one-pkg"))
	packages, err := java.ParseGradleLock(path)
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
			Name:           "org.springframework.security:spring-security-crypto",
			Version:        "5.7.3",
			DepGroups:      []string{"compileClasspath", "productionRuntimeClasspath", "runtimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})

	// Reset buildGradleMatcher mock
	testutil.MockAllMatchers()
}

func TestParseGradleLock_MultiplePackage(t *testing.T) {
	t.Parallel()
	dir, err := os.Getwd()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/gradle-lockfile/5-pkg"))
	packages, err := java.ParseGradleLock(path)
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.springframework.boot:spring-boot-autoconfigure",
			Version:        "2.7.4",
			DepGroups:      []string{"compileClasspath", "developmentOnly", "productionRuntimeClasspath", "runtimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.springframework.boot:spring-boot-configuration-processor",
			Version:        "2.7.5",
			DepGroups:      []string{"annotationProcessor", "compileClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.springframework.boot:spring-boot-devtools",
			Version:        "2.7.6",
			DepGroups:      []string{"developmentOnly", "runtimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.springframework.boot:spring-boot-starter-aop",
			Version:        "2.7.7",
			DepGroups:      []string{"compileClasspath", "productionRuntimeClasspath", "runtimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.springframework.boot:spring-boot-starter-data-jpa",
			Version:        "2.7.8",
			DepGroups:      []string{"compileClasspath", "productionRuntimeClasspath", "runtimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})
}

func TestParseGradleLock_WithInvalidLines(t *testing.T) {
	t.Parallel()
	dir, err := os.Getwd()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/gradle-lockfile/with-bad-pkg"))
	packages, err := java.ParseGradleLock(path)
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "org.springframework.boot:spring-boot-autoconfigure",
			Version:        "2.7.4",
			DepGroups:      []string{"compileClasspath", "developmentOnly", "productionRuntimeClasspath", "runtimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
		{
			Name:           "org.springframework.boot:spring-boot-configuration-processor",
			Version:        "2.7.5",
			DepGroups:      []string{"compileClasspath", "developmentOnly", "productionRuntimeClasspath", "runtimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
		},
	})
}

// Compile-time check: GradleLockExtractor must satisfy ArtifactExtractor.
var _ extractor.ArtifactExtractor = java.GradleLockExtractor{}

func TestGradleLockExtractor_GetArtifact_ReturnsBuildGradleKts(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	lockfilePath := filepath.Join(dir, "gradle.lockfile")
	buildFilePath := filepath.Join(dir, "build.gradle.kts")

	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte(""), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Equal(t, buildFilePath, artifact.Filename)
}

func TestGradleLockExtractor_GetArtifact_ReturnsBuildGradle(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	lockfilePath := filepath.Join(dir, "gradle.lockfile")
	buildFilePath := filepath.Join(dir, "build.gradle")

	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte(""), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Equal(t, buildFilePath, artifact.Filename)
}

func TestGradleLockExtractor_GetArtifact_ReturnsNilWhenNoBuildFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	lockfilePath := filepath.Join(dir, "gradle.lockfile")
	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{})

	require.NoError(t, err)
	assert.Nil(t, artifact)
}

func TestGradleLockExtractor_GetArtifact_SetsGroupArtifactName(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	lockfilePath := filepath.Join(dir, "gradle.lockfile")
	buildFilePath := filepath.Join(dir, "build.gradle")

	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte("group = 'com.example'\n"), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	// Name = "group:projectDirName" where projectDirName = basename of the lockfile's parent dir.
	assert.Equal(t, "com.example:"+filepath.Base(dir), artifact.Name)
	assert.Equal(t, buildFilePath, artifact.Filename)
}

func TestGradleLockExtractor_GetArtifact_UsesSettingsGradleName(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	lockfilePath := filepath.Join(root, "gradle.lockfile")
	buildFilePath := filepath.Join(root, "build.gradle")
	settingsPath := filepath.Join(root, "settings.gradle")

	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte("group = 'com.example'\n"), 0600))
	require.NoError(t, os.WriteFile(settingsPath, []byte("rootProject.name = 'my-app'\n"), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{RootDir: root})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Equal(t, "com.example:my-app", artifact.Name)
}

func TestGradleLockExtractor_GetArtifact_UsesSettingsGradleSubprojectName(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	subDir := filepath.Join(root, "subA")
	require.NoError(t, os.Mkdir(subDir, 0700))

	lockfilePath := filepath.Join(subDir, "gradle.lockfile")
	buildFilePath := filepath.Join(subDir, "build.gradle")
	settingsPath := filepath.Join(root, "settings.gradle")

	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte("group = 'com.example'\n"), 0600))
	require.NoError(t, os.WriteFile(settingsPath, []byte("include ':subA'\nproject(':subA').name = 'renamed'\n"), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{RootDir: root})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Equal(t, "com.example:renamed", artifact.Name)
}

func TestGradleLockExtractor_GetArtifact_ExtractsProjectDeps(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	moduleDir := filepath.Join(root, "app")
	require.NoError(t, os.Mkdir(moduleDir, 0700))

	libDir := filepath.Join(root, "lib")
	require.NoError(t, os.Mkdir(libDir, 0700))

	lockfilePath := filepath.Join(moduleDir, "gradle.lockfile")
	buildFilePath := filepath.Join(moduleDir, "build.gradle")
	libBuildFile := filepath.Join(libDir, "build.gradle")

	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte("implementation project(':lib')\n"), 0600))
	require.NoError(t, os.WriteFile(libBuildFile, []byte(""), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{RootDir: root})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	require.Len(t, artifact.ProjectDeps, 1)
	assert.Equal(t, libBuildFile, artifact.ProjectDeps[0].Filename)
}

func TestGradleLockExtractor_GetArtifact_SkipsNonExistentProjectDeps(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	moduleDir := filepath.Join(root, "app")
	require.NoError(t, os.Mkdir(moduleDir, 0700))

	lockfilePath := filepath.Join(moduleDir, "gradle.lockfile")
	buildFilePath := filepath.Join(moduleDir, "build.gradle")

	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))
	// references :nonexistent which has no build.gradle
	require.NoError(t, os.WriteFile(buildFilePath, []byte("implementation project(':nonexistent')\n"), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{RootDir: root})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Empty(t, artifact.ProjectDeps)
}

func TestGradleLockExtractor_GetArtifact_InheritsGroupFromRootBuildFile(t *testing.T) {
	t.Parallel()

	// Simulates the common pattern where only the root build.gradle declares group
	// (via allprojects { group = '...' }) and subprojects inherit it.
	root := t.TempDir()
	moduleDir := filepath.Join(root, "communication")
	require.NoError(t, os.Mkdir(moduleDir, 0700))

	rootBuild := filepath.Join(root, "build.gradle")
	lockfilePath := filepath.Join(moduleDir, "gradle.lockfile")
	buildFilePath := filepath.Join(moduleDir, "build.gradle")
	settingsPath := filepath.Join(root, "settings.gradle")

	require.NoError(t, os.WriteFile(rootBuild, []byte("allprojects {\n  group = 'com.datadoghq'\n}\n"), 0600))
	require.NoError(t, os.WriteFile(lockfilePath, []byte("empty=0\n"), 0600))
	require.NoError(t, os.WriteFile(buildFilePath, []byte("// no group declaration — inherited from root\n"), 0600))
	require.NoError(t, os.WriteFile(settingsPath, []byte("include ':communication'\n"), 0600))

	f, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	defer f.Close()

	artifact, err := java.GradleLockExtractor{}.GetArtifact(f, extractor.ScanContext{RootDir: root})

	require.NoError(t, err)
	require.NotNil(t, artifact)
	assert.Equal(t, "com.datadoghq:communication", artifact.Name)
	assert.Equal(t, buildFilePath, artifact.Filename)
}

func TestParseGradleLock_MultiModule_OwnBuildFileOnly(t *testing.T) {
	t.Parallel()

	// Built here because other tests in this package swap java.GradleExtractor.Matchers for mocks.
	gradleExtractor := java.GradleLockExtractor{
		WithMatcher: extractor.WithMatcher{Matchers: []extractor.Matcher{&java.BuildGradleMatcher{}}},
	}
	lockfilePath := "../fixtures/build-gradle/multi-module-lockfile/gradle.lockfile"
	packages, err := extractor.ExtractFromFile(lockfilePath, gradleExtractor)
	require.NoError(t, err)

	lockfile, err := extractor.OpenLocalDepFile(lockfilePath)
	require.NoError(t, err)
	buildFile, err := extractor.OpenLocalDepFile("../fixtures/build-gradle/multi-module-lockfile/build.gradle")
	require.NoError(t, err)

	// spring-security-crypto comes through module-a's api dependency. Only module-a/build.gradle declares it,
	// so it keeps its lockfile location instead of pointing to another project's build file.
	testutil.ExpectPackages(t, packages, []extractor.PackageDetails{
		{
			Name:           "com.fasterxml.jackson.core:jackson-databind",
			Version:        "2.15.0",
			DepGroups:      []string{"compileClasspath", "runtimeClasspath", "testCompileClasspath", "testRuntimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
			IsDirect:       true,
			BlockLocation: models.FilePosition{
				Line:     models.Position{Start: 11, End: 11},
				Column:   models.Position{Start: 3, End: 70},
				Filename: buildFile.Path(),
			},
			NameLocation: &models.FilePosition{
				Line:     models.Position{Start: 11, End: 11},
				Column:   models.Position{Start: 46, End: 62},
				Filename: buildFile.Path(),
			},
			VersionLocation: &models.FilePosition{
				Line:     models.Position{Start: 11, End: 11},
				Column:   models.Position{Start: 63, End: 69},
				Filename: buildFile.Path(),
			},
			LocationRole: models.LocationRoleManifest,
		},
		{
			Name:           "org.springframework.security:spring-security-crypto",
			Version:        "5.7.3",
			DepGroups:      []string{"compileClasspath", "runtimeClasspath", "testCompileClasspath", "testRuntimeClasspath"},
			PackageManager: models.Gradle,
			Ecosystem:      models.EcosystemMaven,
			BlockLocation: models.FilePosition{
				Line:     models.Position{Start: 5, End: 5},
				Column:   models.Position{Start: 1, End: 134},
				Filename: lockfile.Path(),
			},
			LocationRole: models.LocationRoleLockfile,
		},
	})
}
