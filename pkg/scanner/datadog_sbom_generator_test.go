package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
	"github.com/DataDog/datadog-sbom-generator/pkg/reporter"
	"github.com/go-git/go-git/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const packageJSONLock = `
{
  "name": "example",
  "version": "1.0.0",
  "lockfileVersion": 2,
  "dependencies": {
    "lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-v2kDEf3Q8XQ..."
    }
  }
}
`

const yarnLock = `
# yarn lockfile v1
lodash@^4.17.21:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"
  integrity sha512-v2kDEf3Q8XQ...
`

const packageJSONLockTwoPackages = `
{
  "name": "example",
  "version": "1.0.0",
  "lockfileVersion": 2,
  "dependencies": {
    "lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-v2kDEf3Q8XQ..."
    },
    "express": {
      "version": "4.18.0",
      "resolved": "https://registry.npmjs.org/express/-/express-4.18.0.tgz",
      "integrity": "sha512-v2kDEf3Q8XQ..."
    }
  }
}
`

func Test_scanDir(t *testing.T) {
	t.Parallel()

	// Setup temporary directory
	tempDir := t.TempDir()

	// Create test files and directories
	_ = os.WriteFile(filepath.Join(tempDir, "package-lock.json"), []byte(packageJSONLock), 0600)
	_ = os.WriteFile(filepath.Join(tempDir, "yarn.lock"), []byte(yarnLock), 0600)
	_ = os.Mkdir(filepath.Join(tempDir, "subdir"), 0755)
	_ = os.WriteFile(filepath.Join(tempDir, "subdir", "package-lock.json"), []byte(packageJSONLock), 0600)

	// Mock reporter
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockReporter := reporter.NewMockReporter(ctrl)
	mockReporter.EXPECT().Infof(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Verbosef(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Warnf(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Errorf(gomock.Any(), gomock.Any()).AnyTimes()

	// Call scanDir without exclusion
	var excludedGlobs []string
	var configExcludedGlobs []string
	enabledParsers := initializeEnabledParsers([]string{}, mockReporter)
	packages, artifacts, err := scanDir(mockReporter, tempDir, tempDir, true, false, enabledParsers, excludedGlobs, configExcludedGlobs, nil, false, false)

	// Validate results
	require.NoError(t, err)
	assert.Len(t, packages, 3) // matched 3 files, at all locations, no exclusion
	assert.Empty(t, artifacts)

	// Exclude all files in the subdir
	excludedGlobs = []string{filepath.Join("subdir", "*")}
	packages, artifacts, err = scanDir(mockReporter, tempDir, tempDir, true, false, enabledParsers, excludedGlobs, configExcludedGlobs, nil, false, false)

	require.NoError(t, err)
	assert.Len(t, packages, 2) // Only package-lock.json and yarn.lock should be scanned (subdir/package-lock.json is excluded)
	assert.Empty(t, artifacts)

	// Exclude all files in the subdir and yarn.lock (precisely one file)
	excludedGlobs = []string{filepath.Join("subdir", "*"), "yarn.lock"}
	packages, artifacts, err = scanDir(mockReporter, tempDir, tempDir, true, false, enabledParsers, excludedGlobs, configExcludedGlobs, nil, false, false)

	require.NoError(t, err)
	assert.Len(t, packages, 1) // Only package-lock.json should be scanned (yarn.lock and subdir/package-lock.json is excluded)
	assert.Empty(t, artifacts)
}

func Test_scanDir_EcosystemExclusion(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()

	_ = os.WriteFile(filepath.Join(tempDir, "package-lock.json"), []byte(packageJSONLock), 0600)
	_ = os.WriteFile(filepath.Join(tempDir, "yarn.lock"), []byte(yarnLock), 0600)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockReporter := reporter.NewMockReporter(ctrl)
	mockReporter.EXPECT().Infof(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Verbosef(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Warnf(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Errorf(gomock.Any(), gomock.Any()).AnyTimes()

	enabledParsers := initializeEnabledParsers([]string{}, mockReporter)

	// Excluding an unrelated ecosystem leaves npm files alone.
	packages, _, err := scanDir(mockReporter, tempDir, tempDir, true, false, enabledParsers, nil, nil, []string{"Go"}, false, false)
	require.NoError(t, err)
	assert.Len(t, packages, 2)

	// Excluding "npm" skips both package-lock.json and yarn.lock before parsing.
	packages, _, err = scanDir(mockReporter, tempDir, tempDir, true, false, enabledParsers, nil, nil, []string{"npm"}, false, false)
	require.NoError(t, err)
	assert.Empty(t, packages)
}

func Test_scanDir_ConfigExclusionsUseRepositoryRoot(t *testing.T) {
	t.Parallel()

	repoRoot := t.TempDir()
	scanDirPath := filepath.Join(repoRoot, "subdir")

	require.NoError(t, os.Mkdir(scanDirPath, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repoRoot, "package-lock.json"), []byte(packageJSONLock), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(scanDirPath, "package-lock.json"), []byte(packageJSONLock), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(scanDirPath, "yarn.lock"), []byte(yarnLock), 0o600))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockReporter := reporter.NewMockReporter(ctrl)
	mockReporter.EXPECT().Infof(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Verbosef(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Warnf(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Errorf(gomock.Any(), gomock.Any()).AnyTimes()

	enabledParsers := initializeEnabledParsers([]string{}, mockReporter)
	packages, artifacts, err := scanDir(mockReporter, scanDirPath, repoRoot, true, false, enabledParsers, nil, []string{"subdir/*"}, nil, false, false)

	require.NoError(t, err)
	assert.Empty(t, packages)
	assert.Empty(t, artifacts)
}

func Test_scanDir_ConfigExclusionsSupportPrefixAndDoublestarMatching(t *testing.T) {
	t.Parallel()

	repoRoot := t.TempDir()
	scanDirPath := filepath.Join(repoRoot, "subdir")

	require.NoError(t, os.MkdirAll(filepath.Join(scanDirPath, "dist"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(scanDirPath, "distribution"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(scanDirPath, "nested"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(scanDirPath, "dist", "package-lock.json"), []byte(packageJSONLock), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(scanDirPath, "distribution", "package-lock.json"), []byte(packageJSONLock), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(scanDirPath, "nested", "yarn.lock"), []byte(yarnLock), 0o600))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockReporter := reporter.NewMockReporter(ctrl)
	mockReporter.EXPECT().Infof(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Verbosef(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Warnf(gomock.Any(), gomock.Any()).AnyTimes()
	mockReporter.EXPECT().Errorf(gomock.Any(), gomock.Any()).AnyTimes()

	enabledParsers := initializeEnabledParsers([]string{}, mockReporter)
	packages, artifacts, err := scanDir(
		mockReporter,
		scanDirPath,
		repoRoot,
		true,
		false,
		enabledParsers,
		nil,
		[]string{"subdir/dist", "subdir/**/*.lock"},
		nil,
		false,
		false,
	)

	require.NoError(t, err)
	assert.Len(t, packages, 1)
	assert.Equal(t, "package-lock.json", filepath.Base(packages[0].Source.Path))
	assert.Contains(t, packages[0].Source.Path, filepath.Join("distribution", "package-lock.json"))
	assert.Empty(t, artifacts)
}

func Test_getDirectPackagePurls(t *testing.T) {
	t.Parallel()

	scannedPackages := []extractor.PackageDetails{
		{
			PURL:     "pkg:maven/org.example/pkg1@1.0.0",
			IsDirect: true,
		},
		{
			PURL:     "pkg:maven/org.example/pkg2@2.0.0",
			IsDirect: true,
		},
		{
			// duplicate of pkg2 to test uniqueness
			PURL:     "pkg:maven/org.example/pkg2@2.0.0",
			IsDirect: true,
		},
		{
			PURL:     "pkg:maven/org.example/pkg3@3.0.0",
			IsDirect: false,
		},
	}

	directPurls := getDirectPackagePurls(scannedPackages)

	assert.Len(t, directPurls, 2)
	assert.Contains(t, directPurls, "pkg:maven/org.example/pkg1@1.0.0")
	assert.Contains(t, directPurls, "pkg:maven/org.example/pkg2@2.0.0")
	assert.NotContains(t, directPurls, "pkg:maven/org.example/pkg3@3.0.0")
}

const (
	ValidVersion          = "1.0.0"
	InvalidRangedVersion1 = "<0.27.6"
	InvalidRangedVersion2 = ">=0.27.6"
	InvalidRangedVersion3 = ">=0.15.0,<0.16.0"
)

func Test_packageHasRangedVersion(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		version       string
		includesRange bool
	}{
		{
			name:          "no ranged version",
			version:       ValidVersion,
			includesRange: false,
		},
		{
			name:          "contains <",
			version:       InvalidRangedVersion1,
			includesRange: true,
		},
		{
			name:          "contains >",
			version:       InvalidRangedVersion2,
			includesRange: true,
		},
		{
			name:          "contains all",
			version:       InvalidRangedVersion3,
			includesRange: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.includesRange, packageHasRangedVersion(extractor.PackageDetails{Version: tc.version}))
		})
	}
}

func Test_sanitizeScannedPackages_Empty(t *testing.T) {
	t.Parallel()

	scannedPackages := []extractor.PackageDetails{}
	sanitizedPackages, errors := sanitizeScannedPackages(scannedPackages)

	assert.Empty(t, sanitizedPackages)
	assert.Empty(t, errors)
}

func Test_sanitizeScannedPackages_RangedVersionAreFiltered(t *testing.T) {
	t.Parallel()

	scannedPackages := []extractor.PackageDetails{
		{Version: InvalidRangedVersion1},
		{Version: InvalidRangedVersion2},
		{Version: InvalidRangedVersion3},
	}

	sanitizedPackages, errors := sanitizeScannedPackages(scannedPackages)

	assert.Empty(t, sanitizedPackages)
	assert.Len(t, errors, 3)
}

func Test_sanitizeScannedPackages_VersionRangesAreAllowed(t *testing.T) {
	t.Parallel()

	scannedPackages := []extractor.PackageDetails{
		{
			Name:         "requests",
			VersionRange: ">=2.0,<3.0",
			Ecosystem:    models.EcosystemPyPI,
			IsDirect:     true,
		},
	}

	sanitizedPackages, errors := sanitizeScannedPackages(scannedPackages)

	assert.Empty(t, errors)
	require.Len(t, sanitizedPackages, 1)
	assert.Empty(t, sanitizedPackages[0].Version)
	assert.Equal(t, ">=2.0,<3.0", sanitizedPackages[0].VersionRange)
	assert.Equal(t, "pkg:pypi/requests", sanitizedPackages[0].PURL)
}

func Test_DoScan_ExcludeEcosystemAndExcludePackageFlags(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "package-lock.json"), []byte(packageJSONLock), 0600))

	baseActions := ScannerActions{
		DirectoryPaths: []string{tempDir},
		Recursive:      true,
	}

	// No exclusions: the lodash package from package-lock.json is found.
	results, err := DoScan(baseActions, &reporter.VoidReporter{})
	require.NoError(t, err)
	require.Len(t, results.Results, 1)
	require.Len(t, results.Results[0].Packages, 1)
	assert.Equal(t, "lodash", results.Results[0].Packages[0].Package.Name)

	// --exclude-ecosystem drops every npm package, leaving nothing to scan.
	ecosystemExcludedActions := baseActions
	ecosystemExcludedActions.ExcludeEcosystems = []string{"npm"}
	_, err = DoScan(ecosystemExcludedActions, &reporter.VoidReporter{})
	require.ErrorIs(t, err, NoPackagesFoundErr)

	// --exclude-package drops the single lodash package, leaving nothing to scan.
	packageExcludedActions := baseActions
	packageExcludedActions.ExcludePackages = []string{"npm:lodash"}
	_, err = DoScan(packageExcludedActions, &reporter.VoidReporter{})
	require.ErrorIs(t, err, NoPackagesFoundErr)
}

// Test_DoScan_UnionsConfigFileAndCLIFlagExclusions proves that sca.ignore-packages entries
// from a repo's code-security.datadog.yaml and --exclude-package CLI flags are unioned, not
// mutually exclusive: each source excludes its own package independently of the other.
func Test_DoScan_UnionsConfigFileAndCLIFlagExclusions(t *testing.T) {
	t.Setenv("DD_API_KEY", "")
	t.Setenv("DD_APP_KEY", "")
	t.Setenv("DD_JWT_TOKEN", "")
	t.Setenv("DATADOG_API_KEY", "")
	t.Setenv("DATADOG_APP_KEY", "")
	t.Setenv("DATADOG_JWT_TOKEN", "")

	tempDir := t.TempDir()
	_, err := git.PlainInit(tempDir, false)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "package-lock.json"), []byte(packageJSONLockTwoPackages), 0600))
	require.NoError(t, os.WriteFile(
		filepath.Join(tempDir, "code-security.datadog.yaml"),
		[]byte("schema-version: v1.7\nsca:\n  ignore-packages:\n    - npm:lodash\n"),
		0600,
	))

	baseActions := ScannerActions{
		DirectoryPaths: []string{tempDir},
		Recursive:      true,
	}

	// Config file alone excludes lodash, leaving express.
	results, err := DoScan(baseActions, &reporter.VoidReporter{})
	require.NoError(t, err)
	require.Len(t, results.Results, 1)
	require.Len(t, results.Results[0].Packages, 1)
	assert.Equal(t, "express", results.Results[0].Packages[0].Package.Name)

	// --exclude-package alone excludes express, leaving lodash.
	cliOnlyActions := baseActions
	cliOnlyActions.ExcludePackages = []string{"npm:express"}
	require.NoError(t, os.Remove(filepath.Join(tempDir, "code-security.datadog.yaml")))
	results, err = DoScan(cliOnlyActions, &reporter.VoidReporter{})
	require.NoError(t, err)
	require.Len(t, results.Results, 1)
	require.Len(t, results.Results[0].Packages, 1)
	assert.Equal(t, "lodash", results.Results[0].Packages[0].Package.Name)

	// Both sources together exclude both packages, leaving nothing to scan.
	require.NoError(t, os.WriteFile(
		filepath.Join(tempDir, "code-security.datadog.yaml"),
		[]byte("schema-version: v1.7\nsca:\n  ignore-packages:\n    - npm:lodash\n"),
		0600,
	))
	unionActions := baseActions
	unionActions.ExcludePackages = []string{"npm:express"}
	_, err = DoScan(unionActions, &reporter.VoidReporter{})
	require.ErrorIs(t, err, NoPackagesFoundErr)
}

func Test_DoScan_SbtBuildRoots(t *testing.T) {
	t.Setenv("DD_API_KEY", "")
	t.Setenv("DD_APP_KEY", "")
	t.Setenv("DD_JWT_TOKEN", "")
	t.Setenv("DATADOG_API_KEY", "")
	t.Setenv("DATADOG_APP_KEY", "")
	t.Setenv("DATADOG_JWT_TOKEN", "")

	tempDir := t.TempDir()
	_, err := git.PlainInit(tempDir, false)
	require.NoError(t, err)

	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(tempDir, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
	}

	writeFile(".gitignore", "ignored-app/\n")

	// Main sbt build root (build.sbt + project/build.properties + project/Dependencies.scala + meta-build + meta-meta build).
	writeFile("project/build.properties", "sbt.version=1.10.7\n")
	writeFile("project/Dependencies.scala", `
object Dependencies {
  val catsCore = "org.typelevel" %% "cats-core" % "2.12.0"
}
`)
	writeFile("project/plugins.sbt", `
addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0")
`)
	writeFile("project/build.sbt", `
libraryDependencies += "com.meta" % "meta-only-dep" % "1.0.0"
`)
	writeFile("project/project/build.sbt", `
libraryDependencies += "com.metameta" % "meta-meta-dep" % "1.0.0"
`)
	writeFile("build.sbt", `
scalaVersion := "2.13.14"
libraryDependencies += Dependencies.catsCore
dependencyOverrides += "com.fasterxml.jackson.core" % "jackson-databind" % "2.17.2"
`)

	// PomBuild sub-root (must be skipped).
	writeFile("pom-delegated/project/plugins.sbt", `addSbtPlugin("com.typesafe.sbt" % "sbt-pom-reader" % "2.4.0")`+"\n")
	writeFile("pom-delegated/build.sbt", `
scalaVersion := "2.13.14"
libraryDependencies += "com.pom" % "pom-only-dep" % "1.0.0"
`)

	// .gitignore'd sub-root (must be skipped).
	writeFile("ignored-app/build.sbt", `
scalaVersion := "2.13.14"
libraryDependencies += "com.ignored" % "ignored-dep" % "1.0.0"
`)

	// --exclude'd sub-root (must be skipped).
	writeFile("excluded-app/build.sbt", `
scalaVersion := "2.13.14"
libraryDependencies += "com.excluded" % "excluded-dep" % "1.0.0"
`)

	// Default scan: ManifestParsers is false (sbt must be enabled by default).
	results, err := DoScan(ScannerActions{
		DirectoryPaths: []string{tempDir},
		Recursive:      true,
		ExcludePaths:   []string{"excluded-app/**"},
	}, &reporter.VoidReporter{})
	require.NoError(t, err)
	require.Len(t, results.Results, 1)
	assert.Equal(t, "build.sbt", results.Results[0].Source.Path)

	got := make(map[string]models.PackageVulns, len(results.Results[0].Packages))
	for _, pkg := range results.Results[0].Packages {
		got[pkg.Package.Name] = pkg
		require.NotEmpty(t, pkg.Locations, "expected locations for %s", pkg.Package.Name)
		for _, loc := range pkg.Locations {
			assert.Equal(t, string(models.LocationRoleManifest), loc.Block.Role, "pkg %s", pkg.Package.Name)
		}
	}

	assert.Contains(t, got, "org.typelevel:cats-core_2.13")
	assert.Contains(t, got, "org.scala-lang:scala-library")
	// dependencyOverrides must survive java.ScopeVersionConstraints during DoScan.
	overridePkg, ok := got["com.fasterxml.jackson.core:jackson-databind"]
	require.True(t, ok, "expected sbt dependencyOverride to survive DoScan")
	assert.Equal(t, "2.17.2", overridePkg.Package.Version)
	assert.Equal(t, "true", overridePkg.Metadata[models.VersionConstraintMetadata])

	// Meta-build plugins and build-time libraryDependencies are reported under root build.sbt as dev dependencies.
	assemblyPkg, ok := got["com.eed3si9n:sbt-assembly_2.12_1.0"]
	require.True(t, ok, "expected sbt build plugin from project/plugins.sbt")
	assert.Equal(t, "2.3.0", assemblyPkg.Package.Version)
	assert.Equal(t, "true", assemblyPkg.Metadata[models.IsDevDependencyMetadata])
	assert.Equal(t, "true", assemblyPkg.Metadata[models.IsDirectDependencyMetadata])
	assert.Equal(t, "true", assemblyPkg.Metadata[models.RequiresTransitiveEnrichmentMetadata])
	assert.Equal(t, "project/plugins.sbt", assemblyPkg.Locations[0].Block.Filename)

	metaPkg, ok := got["com.meta:meta-only-dep"]
	require.True(t, ok, "expected build-time libraryDependency from project/build.sbt")
	assert.Equal(t, "1.0.0", metaPkg.Package.Version)
	assert.Equal(t, "true", metaPkg.Metadata[models.IsDevDependencyMetadata])
	assert.Equal(t, "project/build.sbt", metaPkg.Locations[0].Block.Filename)

	// Meta-meta builds (project/project/), PomBuild, gitignored, and --exclude'd sub-roots must not be emitted.
	assert.NotContains(t, got, "com.metameta:meta-meta-dep")
	assert.NotContains(t, got, "com.pom:pom-only-dep")
	assert.NotContains(t, got, "com.ignored:ignored-dep")
	assert.NotContains(t, got, "com.excluded:excluded-dep")
}

func Test_DoScan_SbtCompanionExclusions(t *testing.T) {
	t.Setenv("DD_API_KEY", "")
	t.Setenv("DD_APP_KEY", "")
	t.Setenv("DD_JWT_TOKEN", "")
	t.Setenv("DATADOG_API_KEY", "")
	t.Setenv("DATADOG_APP_KEY", "")
	t.Setenv("DATADOG_JWT_TOKEN", "")

	tempDir := t.TempDir()
	_, err := git.PlainInit(tempDir, false)
	require.NoError(t, err)

	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(tempDir, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
	}

	writeFile(".gitignore", "local.sbt\nproject/LocalDeps.scala\nignored-project/project/\n")

	// Root build with included companions plus gitignored and --exclude'd companions.
	writeFile("project/Dependencies.scala", `
object Dependencies {
  val catsCore = "org.typelevel" %% "cats-core" % "2.12.0"
}
`)
	writeFile("project/LocalDeps.scala", `
object LocalDeps {
  val secret = "com.gitignored" % "scala-dep" % "1.0.0"
}
`)
	writeFile("project/ExcludedDeps.scala", `
object ExcludedDeps {
  val excluded = "com.excluded" % "scala-dep" % "1.0.0"
}
`)
	writeFile("build.sbt", `
scalaVersion := "2.13.14"
libraryDependencies ++= Seq(Dependencies.catsCore, LocalDeps.secret, ExcludedDeps.excluded)
`)
	writeFile("shared.sbt", `
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
`)
	writeFile("local.sbt", `
libraryDependencies += "com.gitignored" % "sbt-dep" % "1.0.0"
`)
	writeFile("extra.sbt", `
libraryDependencies += "com.excluded" % "sbt-dep" % "1.0.0"
`)

	// Sub-root whose entire project/ directory is gitignored (trailing-slash rule).
	writeFile("ignored-project/project/Catalog.scala", `
object Catalog {
  val dirIgnored = "com.dirignored" % "scala-dep" % "1.0.0"
}
`)
	writeFile("ignored-project/build.sbt", `
scalaVersion := "2.13.14"
libraryDependencies ++= Seq("com.keep" % "keep-dep" % "1.0.0", Catalog.dirIgnored)
`)

	results, err := DoScan(ScannerActions{
		DirectoryPaths: []string{tempDir},
		Recursive:      true,
		ExcludePaths:   []string{"extra.sbt", "project/ExcludedDeps.scala"},
	}, &reporter.VoidReporter{})
	require.NoError(t, err)

	got := make(map[string]bool)
	for _, source := range results.Results {
		for _, pkg := range source.Packages {
			got[pkg.Package.Name] = true
		}
	}

	assert.True(t, got["org.typelevel:cats-core_2.13"], "expected included project/Dependencies.scala dep")
	assert.True(t, got["org.slf4j:slf4j-api"], "expected included sibling shared.sbt dep")
	assert.True(t, got["com.keep:keep-dep"], "expected included ignored-project/build.sbt dep")

	assert.False(t, got["com.gitignored:sbt-dep"], "gitignored sibling .sbt must be excluded")
	assert.False(t, got["com.excluded:sbt-dep"], "--exclude'd sibling .sbt must be excluded")
	assert.False(t, got["com.gitignored:scala-dep"], "gitignored project/*.scala must be excluded")
	assert.False(t, got["com.excluded:scala-dep"], "--exclude'd project/*.scala must be excluded")
	assert.False(t, got["com.dirignored:scala-dep"], "project/*.scala under gitignored project/ dir must be excluded")
}

func Test_filterIgnoredPackages_NoConfigReturnsAllPackages(t *testing.T) {
	t.Parallel()

	scannedPackages := []extractor.PackageDetails{
		{Name: "lodash", Ecosystem: models.EcosystemNPM},
	}

	filtered := filterIgnoredPackages(&reporter.VoidReporter{}, scannedPackages, nil)

	assert.Equal(t, scannedPackages, filtered)
}

func Test_filterIgnoredPackages_DropsMatchingPackagesRegardlessOfVersion(t *testing.T) {
	t.Parallel()

	scannedPackages := []extractor.PackageDetails{
		{Name: "lodash", Version: "4.17.21", Ecosystem: models.EcosystemNPM},
		{Name: "lodash", Version: "3.0.0", Ecosystem: models.EcosystemNPM},
		{Name: "express", Version: "4.18.0", Ecosystem: models.EcosystemNPM},
		{Name: "lodash", Version: "1.0.0", Ecosystem: models.EcosystemGo},
	}

	filtered := filterIgnoredPackages(&reporter.VoidReporter{}, scannedPackages, []string{"npm:lodash"})

	require.Len(t, filtered, 2)
	assert.Equal(t, "express", filtered[0].Name)
	assert.Equal(t, models.EcosystemGo, filtered[1].Ecosystem)
}

//nolint:paralleltest // uses t.Setenv
func Test_DoScan_SbtPluginExclusions(t *testing.T) {
	t.Setenv("DD_API_KEY", "")
	t.Setenv("DD_APP_KEY", "")
	t.Setenv("DD_JWT_TOKEN", "")
	t.Setenv("DATADOG_API_KEY", "")
	t.Setenv("DATADOG_APP_KEY", "")
	t.Setenv("DATADOG_JWT_TOKEN", "")

	tests := []struct {
		name         string
		gitignore    string
		excludePaths []string
		wantPresent  []string
		wantAbsent   []string
	}{
		{
			name:        "gitignore excludes project/plugins.sbt while keeping other project sbt files",
			gitignore:   "project/plugins.sbt\n",
			wantPresent: []string{"org.slf4j:slf4j-api", "com.meta:extra-helper"},
			wantAbsent:  []string{"com.eed3si9n:sbt-assembly_2.12_1.0"},
		},
		{
			name:        "gitignore excludes project directory",
			gitignore:   "project/\n",
			wantPresent: []string{"org.slf4j:slf4j-api"},
			wantAbsent:  []string{"com.eed3si9n:sbt-assembly_2.12_1.0", "com.meta:extra-helper"},
		},
		{
			name:         "CLI exclude excludes project/plugins.sbt",
			excludePaths: []string{"project/plugins.sbt"},
			wantPresent:  []string{"org.slf4j:slf4j-api", "com.meta:extra-helper"},
			wantAbsent:   []string{"com.eed3si9n:sbt-assembly_2.12_1.0"},
		},
		{
			name:         "CLI exclude excludes project glob",
			excludePaths: []string{"project/**"},
			wantPresent:  []string{"org.slf4j:slf4j-api"},
			wantAbsent:   []string{"com.eed3si9n:sbt-assembly_2.12_1.0", "com.meta:extra-helper"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tempDir := t.TempDir()
			_, err := git.PlainInit(tempDir, false)
			require.NoError(t, err)

			writeFile := func(rel, content string) {
				t.Helper()
				full := filepath.Join(tempDir, filepath.FromSlash(rel))
				require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
				require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
			}

			if tt.gitignore != "" {
				writeFile(".gitignore", tt.gitignore)
			}
			writeFile("project/build.properties", "sbt.version=1.10.7\n")
			writeFile("project/plugins.sbt", `addSbtPlugin("com.eed3si9n" % "sbt-assembly" % "2.3.0")`+"\n")
			writeFile("project/extra.sbt", `libraryDependencies += "com.meta" % "extra-helper" % "1.0.0"`+"\n")
			writeFile("build.sbt", `
scalaVersion := "2.13.14"
autoScalaLibrary := false
libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
`)

			results, err := DoScan(ScannerActions{
				DirectoryPaths: []string{tempDir},
				Recursive:      true,
				ExcludePaths:   tt.excludePaths,
			}, &reporter.VoidReporter{})
			require.NoError(t, err)
			require.Len(t, results.Results, 1)

			got := make(map[string]struct{}, len(results.Results[0].Packages))
			for _, pkg := range results.Results[0].Packages {
				got[pkg.Package.Name] = struct{}{}
			}
			for _, name := range tt.wantPresent {
				assert.Contains(t, got, name)
			}
			for _, name := range tt.wantAbsent {
				assert.NotContains(t, got, name)
			}
		})
	}
}
