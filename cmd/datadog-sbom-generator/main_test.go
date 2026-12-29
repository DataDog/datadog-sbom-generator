// main cannot be accessed directly, so cannot use main_test
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-sbom-generator/internal/cachedregexp"
	"github.com/DataDog/datadog-sbom-generator/internal/testutility"
	"github.com/urfave/cli/v2"
)

type cliTestCase struct {
	name string
	args []string
	exit int
}

type locationTestCase struct {
	name          string
	args          []string
	wantExitCode  int
	wantFilePaths []string
}

type encodingTestCase struct {
	encoding string
}

// Attempts to normalize any file paths in the given `output` so that they can
// be compared reliably regardless of the file path separator being used.
//
// Namely, escaped forward slashes are replaced with backslashes.
func normalizeFilePaths(t *testing.T, output string) string {
	t.Helper()

	return strings.ReplaceAll(strings.ReplaceAll(output, "\\\\", "/"), "\\", "/")
}

// normalizeRootDirectory attempts to replace references to the current working
// directory with "<rootdir>", in order to reduce the noise of the cmp diff
func normalizeRootDirectory(t *testing.T, str string) string {
	t.Helper()

	cwd, err := os.Getwd()
	if err != nil {
		t.Errorf("could not get cwd (%v) - results and diff might be inaccurate!", err)
	}

	cwd = normalizeFilePaths(t, cwd)

	// file uris with Windows end up with three slashes, so we normalize that too
	str = strings.ReplaceAll(str, "file:///"+cwd, "file://<rootdir>")

	return strings.ReplaceAll(str, cwd, "<rootdir>")
}

// normalizeUserCacheDirectory attempts to replace references to the current working
// directory with "<tempdir>", in order to reduce the noise of the cmp diff
func normalizeUserCacheDirectory(t *testing.T, str string) string {
	t.Helper()

	cacheDir, err := os.UserCacheDir()
	if err != nil {
		t.Errorf("could not get user cache (%v) - results and diff might be inaccurate!", err)
	}

	cacheDir = normalizeFilePaths(t, cacheDir)

	// file uris with Windows end up with three slashes, so we normalize that too
	str = strings.ReplaceAll(str, "file:///"+cacheDir, "file://<tempdir>")

	return strings.ReplaceAll(str, cacheDir, "<tempdir>")
}

// normalizeTempDirectory attempts to replace references to the temp directory
// with "<tempdir>", to ensure tests pass across different OSs
func normalizeTempDirectory(t *testing.T, str string) string {
	t.Helper()

	//nolint:gocritic // ensure that the directory doesn't end with a trailing slash
	tempDir := normalizeFilePaths(t, filepath.Join(os.TempDir()))
	re := cachedregexp.MustCompile(tempDir + `/datadog-sbom-generator-test-\d+`)

	return re.ReplaceAllString(str, "<tempdir>")
}

// normalizeErrors attempts to replace error messages on alternative OSs with their
// known linux equivalents, to ensure tests pass across different OSs
func normalizeErrors(t *testing.T, str string) string {
	t.Helper()

	str = strings.ReplaceAll(str, "The filename, directory name, or volume label syntax is incorrect.", "no such file or directory")
	str = strings.ReplaceAll(str, "The system cannot find the path specified.", "no such file or directory")
	str = strings.ReplaceAll(str, "The system cannot find the file specified.", "no such file or directory")

	return str
}

// normalizeStdStream applies a series of normalizes to the buffer from a std stream like stdout and stderr
func normalizeStdStream(t *testing.T, std *bytes.Buffer) string {
	t.Helper()

	str := std.String()

	for _, normalizer := range []func(t *testing.T, str string) string{
		normalizeFilePaths,
		normalizeRootDirectory,
		normalizeTempDirectory,
		normalizeUserCacheDirectory,
		normalizeErrors,
	} {
		str = normalizer(t, str)
	}

	return str
}

func runCli(t *testing.T, tc cliTestCase) (string, string) {
	t.Helper()

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	ec := run(tc.args, stdout, stderr)

	if ec != tc.exit {
		t.Errorf("cli exited with code %d, not %d", ec, tc.exit)
	}

	return normalizeStdStream(t, stdout), normalizeStdStream(t, stderr)
}

func testCli(t *testing.T, tc cliTestCase) {
	t.Helper()

	stdout, stderr := runCli(t, tc)

	testutility.NewSnapshot().MatchText(t, stdout)
	testutility.NewSnapshot().MatchText(t, stderr)
}

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []cliTestCase{
		{
			name: "",
			args: []string{""},
			exit: 127,
		},
		{
			name: "not lockfile",
			args: []string{"", "--pretty", "./fixtures/no-lockfile.txt"},
			exit: 0,
		},
		{
			name: "not lockfile and not formatter",
			args: []string{"", "./fixtures/no-lockfile.txt"},
			exit: 0,
		},
		{
			name: "",
			args: []string{"", "--version"},
			exit: 0,
		},
		// one specific supported lockfile
		{
			name: "one specific supported lockfile",
			args: []string{"", "--pretty", "./fixtures/locks-many/composer.lock"},
			exit: 0,
		},
		// one specific unsupported lockfile
		{
			name: "",
			args: []string{"", "--pretty", "./fixtures/locks-many/not-a-lockfile.toml"},
			exit: 0,
		},
		// all supported lockfiles in the directory should be checked
		{
			name: "Scan locks-many",
			args: []string{"", "--pretty", "./fixtures/locks-many"},
			exit: 0,
		},
		// all supported lockfiles in the directory should be checked
		{
			name: "all supported lockfiles in the directory should be checked",
			args: []string{"", "--pretty", "./fixtures/locks-many-with-invalid"},
			exit: 0,
		},
		// only the files in the given directories are checked when --not-recursive is passed
		{
			name: "only the files in the given directories are checked when --not-recursive is passed",
			args: []string{"", "--pretty", "--not-recursive", "./fixtures/locks-one-with-nested"},
			exit: 0,
		},
		// nested directories are checked by default
		{
			name: "nested directories are checked by default",
			args: []string{"", "--pretty", "./fixtures/locks-one-with-nested"},
			exit: 0,
		},
		// requirements files are referencing each other
		{
			name: "nested requirements files",
			args: []string{"", "--pretty", "./fixtures/locks-requirements"},
			exit: 0,
		},
		// .gitignored files
		{
			name: "",
			args: []string{"", "--pretty", "./fixtures/locks-gitignore"},
			exit: 0,
		},
		// ignoring .gitignore
		{
			name: "",
			args: []string{"", "--pretty", "--no-ignore", "./fixtures/locks-gitignore"},
			exit: 0,
		},
		{
			name: "json output 2",
			args: []string{"", "--pretty", "--format", "json", "--pretty", "./fixtures/locks-many/composer.lock"},
			exit: 0,
		},
		// output format: unsupported
		{
			name: "",
			args: []string{"", "--format", "unknown", "./fixtures/locks-many/composer.lock"},
			exit: 127,
		},
		// one specific supported lockfile with ignore
		{
			name: "one specific supported lockfile with ignore",
			args: []string{"", "--pretty", "./fixtures/locks-test-ignore/package-lock.json"},
			exit: 0,
		},
		{
			name: "invalid --verbosity value",
			args: []string{"", "--pretty", "--verbosity", "unknown", "./fixtures/locks-many/composer.lock"},
			exit: 127,
		},
		{
			name: "verbosity level = error",
			args: []string{"", "--pretty", "--verbosity", "error", "./fixtures/locks-many/composer.lock"},
			exit: 0,
		},
		{
			name: "verbosity level = verbose",
			args: []string{"", "--pretty", "--verbosity", "verbose", "./fixtures/locks-many/composer.lock"},
			exit: 0,
		},
		{
			name: "Scan locks-many with exclusion",
			args: []string{"", "--pretty", "--verbosity", "verbose", "--exclude", "*composer.lock,*yarn.lock,*package-lock.json", "./fixtures/locks-many"},
			exit: 0,
		},
		{
			name: "Scan integration-test-locks with ** exclusion matching pom.xml at any depth",
			args: []string{"", "--pretty", "--verbosity", "verbose", "--exclude", "**/pom.xml", "./fixtures/integration-test-locks"},
			exit: 0,
		},
		{
			name: "Scan locks-many with --exclude-ecosystem",
			args: []string{"", "--pretty", "--verbosity", "verbose", "--exclude-ecosystem", "npm", "./fixtures/locks-many"},
			exit: 0,
		},
		{
			name: "Scan locks-many with --exclude-package",
			args: []string{"", "--pretty", "--verbosity", "verbose", "--exclude-package", "Packagist:sentry/sdk", "./fixtures/locks-many"},
			exit: 0,
		},
		{
			name: "Scan locks-many with --exclude-ecosystem and --exclude-package combined",
			args: []string{"", "--pretty", "--verbosity", "verbose", "--exclude-ecosystem", "npm", "--exclude-package", "Packagist:sentry/sdk", "./fixtures/locks-many"},
			exit: 0,
		},
		{
			name: "Scan npm with workspace support",
			args: []string{"", "--pretty", "--verbosity", "verbose", "./fixtures/integration-npm/with-workspace"},
			exit: 0,
		},
		{
			name: "Scan yarn with workspace support",
			args: []string{"", "--pretty", "--verbosity", "verbose", "./fixtures/integration-npm/with-workspace/yarn.lock"},
			exit: 0,
		},
		{
			name: "Scan bun with ranged package.json dependencies",
			args: []string{"", "--pretty", "--verbosity", "verbose", "./fixtures/integration-bun/ranges"},
			exit: 0,
		},
		{
			name: "Scan csproj project",
			args: []string{"", "--pretty", "--verbosity", "verbose", "./fixtures/integration-nuget/csproj-sample-app"},
			exit: 0,
		},
		{
			name: "Scan csproj project with lockfile",
			args: []string{"", "--pretty", "--verbosity", "verbose", "./fixtures/integration-nuget/multiple-versions-with-lockfile"},
			exit: 0,
		},
		{
			name: "Scan csproj project with central version management",
			args: []string{"", "--pretty", "--verbosity", "verbose", "./fixtures/integration-nuget/csproj-sample-app-manage-versions-centrally"},
			exit: 0,
		},
		{
			name: "Scan cargo project with multiple dependency types",
			args: []string{"", "--pretty", "--verbosity", "verbose", "./fixtures/integration-cargo"},
			exit: 0,
		},
		{
			name: "Scan JAR with pom.properties (opaque property)",
			args: []string{"", "--pretty", "--verbosity", "verbose", "--enable-parsers=jar", "./fixtures/integration-jar"},
			exit: 0,
		},
		{
			name: "Scan pyproject.toml without lock file",
			args: []string{"", "--pretty", "--verbosity", "verbose", "--manifest-parsers", "./fixtures/integration-pyproject"},
			exit: 0,
		},
		{
			name: "Scan package.json without lock file",
			args: []string{"", "--pretty", "--verbosity", "verbose", "--manifest-parsers", "./fixtures/integration-package-json"},
			exit: 0,
		},
		{
			name: "Scan maven_install.json (lockfile role)",
			args: []string{"", "--format=cyclonedx-1-5", "--pretty", "./fixtures/integration-maven-install"},
			exit: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			testCli(t, tt)
		})
	}
}

func TestRun_WithoutHostPathInformation(t *testing.T) {
	t.Parallel()
	tests := []locationTestCase{
		// one specific supported lockfile
		{
			name:          "one specific supported lockfile (relative path)",
			args:          []string{"", "--format=cyclonedx-1-5", "--pretty", "./fixtures/locks-many/yarn.lock"},
			wantExitCode:  0,
			wantFilePaths: []string{"package.json"},
		},
		{
			name:         "Multiple lockfiles (relative path)",
			args:         []string{"", "--format=cyclonedx-1-5", "--pretty", "./fixtures/locks-many"},
			wantExitCode: 0,
			wantFilePaths: []string{
				"package.json",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tc := tt
			stdoutBuffer := &bytes.Buffer{}
			stderrBuffer := &bytes.Buffer{}

			ec := run(tc.args, stdoutBuffer, stderrBuffer)

			stdout := stdoutBuffer.String()
			bom := cyclonedx.BOM{}
			err := json.NewDecoder(strings.NewReader(stdout)).Decode(&bom)
			require.NoError(t, err)

			if ec != tc.wantExitCode {
				t.Errorf("cli exited with code %d, not %d", ec, tc.wantExitCode)
			}
			filepaths := gatherFilepath(bom)
			for _, expectedLocation := range tc.wantFilePaths {
				assert.Contains(t, filepaths, expectedLocation)
			}
		})
	}
}

func TestRun_WithCycloneDX15(t *testing.T) {
	t.Parallel()
	args := []string{
		"",
		"--format=cyclonedx-1-5",
		"--pretty",
		"./fixtures/integration-test-locks",
	}

	testCli(t, cliTestCase{
		name: "WithCycloneDX15",
		args: args,
		exit: 0,
	})
}

func TestRun_WithEmptyCycloneDX15(t *testing.T) {
	t.Parallel()
	args := []string{
		"",
		"--format=cyclonedx-1-5",
		"--pretty",
		"./fixtures/locks-empty",
	}

	testCli(t, cliTestCase{
		name: "WithEmptyCycloneDX15",
		args: args,
		exit: 0,
	})
}

func TestRun_WithExplicitParsers(t *testing.T) {
	t.Parallel()
	args := []string{
		"",
		"--format=cyclonedx-1-5",
		"--pretty",
		"--enable-parsers=pom.xml",
		"./fixtures/integration-test-locks",
	}

	testCli(t, cliTestCase{
		name: "WithExplicitParsers",
		args: args,
		exit: 0,
	})
}

func TestRun_WithLanguageParsers(t *testing.T) {
	t.Parallel()
	args := []string{
		"",
		"--format=cyclonedx-1-5",
		"--pretty",
		"--enable-parsers=ruby,php",
		"./fixtures/locks-many",
	}

	testCli(t, cliTestCase{
		name: "WithLanguageParsers",
		args: args,
		exit: 0,
	})
}

func TestRun_YarnPackageOnly(t *testing.T) {
	t.Parallel()
	testCases := []string{
		"v1.22.0",
		"v3.8.7",
		"v4.6.0",
	}

	for _, tt := range testCases {
		t.Run(tt, func(t *testing.T) {
			t.Parallel()
			args := []string{
				"",
				"--format=cyclonedx-1-5",
				"--pretty",
				"./fixtures/integration-yarn/" + tt,
			}
			testCli(t, cliTestCase{
				name: "YarnPackageOnly " + tt,
				args: args,
				exit: 0,
			})
		})
	}
}

func TestRun_NpmPackageOnly(t *testing.T) {
	t.Parallel()
	testCases := []string{
		"v6.14.18",
		"v7.24.2",
		"v8.19.4",
		"v9.9.4",
		"v10.9.0",
	}

	for _, tt := range testCases {
		t.Run(tt, func(t *testing.T) {
			t.Parallel()
			args := []string{
				"",
				"--format=cyclonedx-1-5",
				"--pretty",
				"./fixtures/integration-npm/" + tt,
			}
			testCli(t, cliTestCase{
				name: "Npm package only " + tt,
				args: args,
				exit: 0,
			})
		})
	}
}

func TestRun_WithEncodedLockfile(t *testing.T) {
	t.Parallel()
	testCases := []encodingTestCase{
		{encoding: "UTF-8"},
		{encoding: "UTF-16"},
		{encoding: "Windows-1252"},
	}

	for _, tt := range testCases {
		t.Run(tt.encoding, func(t *testing.T) {
			t.Parallel()
			args := []string{
				"",
				"--format=cyclonedx-1-5",
				"--pretty",
				"./fixtures/encoding-integration-test-locks/" + tt.encoding,
			}

			testCli(t, cliTestCase{
				name: tt.encoding,
				args: args,
				exit: 0,
			})
		})
	}
}

func gatherFilepath(bom cyclonedx.BOM) []string {
	locations := make([]string, 0)
	for _, component := range *bom.Components {
		if component.Type != "library" || component.Evidence == nil {
			continue
		}
		for _, location := range *component.Evidence.Occurrences {
			jsonLocation := make(map[string]map[string]interface{})
			_ = json.NewDecoder(strings.NewReader(location.Location)).Decode(&jsonLocation)
			blockLocation := jsonLocation["block"]
			locations = append(locations, blockLocation["file_name"].(string))
		}
	}

	return locations
}

func TestRun_OCIImage(t *testing.T) {
	t.Parallel()
	t.Skip("Skipping until image scanning is reenabled")

	testutility.SkipIfNotAcceptanceTesting(t, "Not consistent on MacOS/Windows")

	tests := []cliTestCase{
		{
			name: "Invalid path",
			args: []string{"", "--experimental-oci-image", "./fixtures/oci-image/no-file-here.tar"},
			exit: 127,
		},
		{
			name: "Alpine 3.10 image tar with 3.18 version file",
			args: []string{"", "--experimental-oci-image", "../../internal/image/fixtures/test-alpine.tar"},
			exit: 0,
		},
		{
			name: "scanning node_modules using npm with no packages",
			args: []string{"", "--experimental-oci-image", "../../internal/image/fixtures/test-node_modules-npm-empty.tar"},
			exit: 0,
		},
		{
			name: "scanning node_modules using npm with some packages",
			args: []string{"", "--experimental-oci-image", "../../internal/image/fixtures/test-node_modules-npm-full.tar"},
			exit: 0,
		},
		{
			name: "scanning node_modules using yarn with no packages",
			args: []string{"", "--experimental-oci-image", "../../internal/image/fixtures/test-node_modules-yarn-empty.tar"},
			exit: 0,
		},
		{
			name: "scanning node_modules using yarn with some packages",
			args: []string{"", "--experimental-oci-image", "../../internal/image/fixtures/test-node_modules-yarn-full.tar"},
			exit: 0,
		},
		{
			name: "scanning node_modules using pnpm with no packages",
			args: []string{"", "--experimental-oci-image", "../../internal/image/fixtures/test-node_modules-pnpm-empty.tar"},
			exit: 0,
		},
		{
			name: "scanning node_modules using pnpm with some packages",
			args: []string{"", "--experimental-oci-image", "../../internal/image/fixtures/test-node_modules-pnpm-full.tar"},
			exit: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// point out that we need the images to be built and saved separately
			for _, arg := range tt.args {
				if strings.HasPrefix(arg, "../../internal/image/fixtures/") && strings.HasSuffix(arg, ".tar") {
					if _, err := os.Stat(arg); errors.Is(err, os.ErrNotExist) {
						t.Fatalf("%s does not exist - have you run scripts/build_test_images.sh?", arg)
					}
				}
			}

			testCli(t, tt)
		})
	}
}

// Tests all subcommands here.
func TestRun_SubCommands(t *testing.T) {
	t.Parallel()
	tests := []cliTestCase{
		// without subcommands
		{
			name: "with no subcommand",
			args: []string{"", "--pretty", "./fixtures/locks-many/composer.lock"},
			exit: 0,
		},
		// with scan subcommand
		{
			name: "with scan subcommand",
			args: []string{"", "scan", "--pretty", "./fixtures/locks-many/composer.lock"},
			exit: 0,
		},
		// scan with a flag
		{
			name: "scan with a flag",
			args: []string{"", "scan", "--pretty", "./fixtures/locks-one-with-nested"},
			exit: 0,
		},
		// TODO: add tests for other future subcommands
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			testCli(t, tt)
		})
	}
}

func TestRun_InsertDefaultCommand(t *testing.T) {
	t.Parallel()
	commands := []*cli.Command{
		{Name: "default"},
		{Name: "scan"},
	}
	defaultCommand := "default"

	tests := []struct {
		originalArgs []string
		wantArgs     []string
	}{
		// test when default command is specified
		{
			originalArgs: []string{"", "default", "file"},
			wantArgs:     []string{"", "default", "file"},
		},
		// test when command is not specified
		{
			originalArgs: []string{"", "file"},
			wantArgs:     []string{"", "default", "file"},
		},
		// test when command is also a filename
		{
			originalArgs: []string{"", "scan"}, // `scan` exists as a file on filesystem (`./cmd/datadog-sbom-generator/scan`)
			wantArgs:     []string{"", "scan"},
		},
		// test when command is not valid
		{
			originalArgs: []string{"", "invalid"},
			wantArgs:     []string{"", "default", "invalid"},
		},
		// test when command is a built-in option
		{
			originalArgs: []string{"", "--version"},
			wantArgs:     []string{"", "--version"},
		},
		{
			originalArgs: []string{"", "-h"},
			wantArgs:     []string{"", "-h"},
		},
		{
			originalArgs: []string{"", "help"},
			wantArgs:     []string{"", "help"},
		},
	}

	for _, tt := range tests {
		stdout := &bytes.Buffer{}
		stderr := &bytes.Buffer{}
		argsActual := insertDefaultCommand(tt.originalArgs, commands, defaultCommand, stdout, stderr)
		if !reflect.DeepEqual(argsActual, tt.wantArgs) {
			t.Errorf("Test Failed. Details:\n"+
				"Args (Got):  %s\n"+
				"Args (Want): %s\n", argsActual, tt.wantArgs)
		}
		testutility.NewSnapshot().MatchText(t, normalizeStdStream(t, stdout))
		testutility.NewSnapshot().MatchText(t, normalizeStdStream(t, stderr))
	}
}

func TestRun_ParsersList(t *testing.T) {
	t.Parallel()
	testCli(t, cliTestCase{
		name: "parsers list",
		args: []string{"", "parsers", "list"},
		exit: 0,
	})
}

func decodeCycloneDXBOM(t *testing.T, stdout string) cyclonedx.BOM {
	t.Helper()

	var bom cyclonedx.BOM
	require.NoError(t, json.NewDecoder(strings.NewReader(stdout)).Decode(&bom))
	assert.Equal(t, cyclonedx.SpecVersion1_5, bom.SpecVersion)

	return bom
}

func libraryComponentsByBOMRef(bom cyclonedx.BOM) map[string]cyclonedx.Component {
	components := make(map[string]cyclonedx.Component)
	if bom.Components == nil {
		return components
	}
	for _, comp := range *bom.Components {
		if comp.Type == cyclonedx.ComponentTypeLibrary {
			components[comp.BOMRef] = comp
		}
	}

	return components
}

func componentPropertyValues(comp cyclonedx.Component, name string) []string {
	var values []string
	if comp.Properties == nil {
		return values
	}
	for _, prop := range *comp.Properties {
		if prop.Name == name {
			values = append(values, prop.Value)
		}
	}

	return values
}

func componentLocations(t *testing.T, comp cyclonedx.Component) []map[string]map[string]any {
	t.Helper()

	if comp.Evidence == nil || comp.Evidence.Occurrences == nil {
		return nil
	}
	locs := make([]map[string]map[string]any, 0, len(*comp.Evidence.Occurrences))
	for _, occ := range *comp.Evidence.Occurrences {
		var parsed map[string]map[string]any
		require.NoError(t, json.Unmarshal([]byte(occ.Location), &parsed))
		locs = append(locs, parsed)
	}

	return locs
}

func assertSbtLibraryComponent(t *testing.T, comps map[string]cyclonedx.Component, bomRef, wantFile string, wantDev bool) cyclonedx.Component {
	t.Helper()

	comp, ok := comps[bomRef]
	require.True(t, ok, "expected component %s", bomRef)
	assert.True(t, strings.HasPrefix(comp.PackageURL, "pkg:maven/"), "expected pkg:maven PURL for %s, got %s", bomRef, comp.PackageURL)
	assert.Equal(t, []string{"Sbt"}, componentPropertyValues(comp, "datadog:package-manager"))

	if wantDev {
		assert.Equal(t, []string{"true"}, componentPropertyValues(comp, "datadog:is-dev"), "expected %s to be dev", bomRef)
	} else {
		assert.Empty(t, componentPropertyValues(comp, "datadog:is-dev"), "expected %s not to be dev", bomRef)
	}

	locs := componentLocations(t, comp)
	require.NotEmpty(t, locs, "expected evidence location for %s", bomRef)
	assert.Equal(t, wantFile, locs[0]["block"]["file_name"])
	assert.Equal(t, "manifest", locs[0]["block"]["role"])

	return comp
}

func TestRun_Sbt(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		args   []string
		verify func(t *testing.T, bom cyclonedx.BOM)
	}{
		{
			name: "single-module",
			args: []string{"", "--format=cyclonedx-1-5", "--pretty", "./fixtures/integration-sbt/single-module"},
			verify: func(t *testing.T, bom cyclonedx.BOM) {
				t.Helper()

				comps := libraryComponentsByBOMRef(bom)
				assert.Len(t, comps, 11)

				scalaLib := assertSbtLibraryComponent(t, comps, "pkg:maven/org.scala-lang/scala-library@2.13.14", "build.sbt", false)
				assert.Equal(t, []string{"true"}, componentPropertyValues(scalaLib, "datadog:is-direct"))

				assertSbtLibraryComponent(t, comps, "pkg:maven/com.google.guava/guava@33.0.0-jre", "build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/org.typelevel/cats-core_2.13@2.12.0", "build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/org.scalatest/scalatest_2.13@3.2.19", "build.sbt", true)
				assertSbtLibraryComponent(t, comps, "pkg:maven/ch.qos.logback/logback-classic@1.5.6", "build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/jakarta.servlet/jakarta.servlet-api@6.0.0", "build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/org.typelevel/kind-projector_2.13.14@0.13.3", "build.sbt", true)

				httpClient := assertSbtLibraryComponent(t, comps, "pkg:maven/org.apache.httpcomponents/httpclient@4.5.14", "build.sbt", false)
				assert.Equal(t, []string{"commons-logging:commons-logging", "log4j:*"}, componentPropertyValues(httpClient, "datadog:exclusion"))

				assembly := assertSbtLibraryComponent(t, comps, "pkg:maven/com.eed3si9n/sbt-assembly_2.12_1.0@2.3.0", "project/plugins.sbt", true)
				assert.Equal(t, []string{"commons-logging:commons-logging"}, componentPropertyValues(assembly, "datadog:exclusion"))
				assert.Equal(t, []string{"build.sbt"}, componentPropertyValues(assembly, "datadog:sbt-build-root"))

				metaSlf4j := assertSbtLibraryComponent(t, comps, "pkg:maven/org.slf4j/slf4j-api@2.0.16", "project/plugins.sbt", true)
				assert.Equal(t, []string{"build.sbt"}, componentPropertyValues(metaSlf4j, "datadog:sbt-build-root"))

				overrideComp := assertSbtLibraryComponent(t, comps, "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.2#version-constraint", "build.sbt", false)
				assert.Equal(t, "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.2", overrideComp.PackageURL)
				assert.Equal(t, []string{"true"}, componentPropertyValues(overrideComp, "datadog:version-constraint"))
				assert.Empty(t, componentPropertyValues(overrideComp, "datadog:is-direct"))
			},
		},
		{
			name: "multi-module",
			args: []string{"", "--format=cyclonedx-1-5", "--pretty", "./fixtures/integration-sbt/multi-module"},
			verify: func(t *testing.T, bom cyclonedx.BOM) {
				t.Helper()

				comps := libraryComponentsByBOMRef(bom)
				assert.Len(t, comps, 5)

				assertSbtLibraryComponent(t, comps, "pkg:maven/org.scala-lang/scala-library@2.13.14", "build.sbt", false)

				cats := assertSbtLibraryComponent(t, comps, "pkg:maven/org.typelevel/cats-core_2.13@2.12.0", "build.sbt", false)
				catsLocs := componentLocations(t, cats)
				assert.Equal(t, "project/Dependencies.scala", catsLocs[0]["name"]["file_name"])
				assert.Equal(t, "project/Dependencies.scala", catsLocs[0]["version"]["file_name"])

				http4sDsl := assertSbtLibraryComponent(t, comps, "pkg:maven/org.http4s/http4s-dsl_2.13@0.23.27", "project/Dependencies.scala", false)
				assert.Equal(t, []string{"build.sbt"}, componentPropertyValues(http4sDsl, "datadog:sbt-build-root"))

				assertSbtLibraryComponent(t, comps, "pkg:maven/org.http4s/http4s-ember-server_2.13@0.23.27", "project/Dependencies.scala", false)

				scalatest := assertSbtLibraryComponent(t, comps, "pkg:maven/org.scalatest/scalatest_2.13@3.2.19", "build.sbt", true)
				scalatestLocs := componentLocations(t, scalatest)
				assert.Equal(t, "project/Dependencies.scala", scalatestLocs[0]["name"]["file_name"])
			},
		},
		{
			name: "scala3-sbt2",
			args: []string{"", "--format=cyclonedx-1-5", "--pretty", "./fixtures/integration-sbt/scala3-sbt2"},
			verify: func(t *testing.T, bom cyclonedx.BOM) {
				t.Helper()

				comps := libraryComponentsByBOMRef(bom)
				assert.Len(t, comps, 7)

				assertSbtLibraryComponent(t, comps, "pkg:maven/org.scala-lang/scala3-library_3@3.3.3", "build.sbt", false)

				circe := assertSbtLibraryComponent(t, comps, "pkg:maven/io.circe/circe-core_3@0.14.9", "project/Shared.scala", false)
				assert.Equal(t, []string{"build.sbt"}, componentPropertyValues(circe, "datadog:sbt-build-root"))

				assertSbtLibraryComponent(t, comps, "pkg:maven/com.example/legacy-lib_2.13@1.2.0", "build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/org.scalameta/munit_3@1.0.0", "build.sbt", true)
				assertSbtLibraryComponent(t, comps, "pkg:maven/org.typelevel/kittens_3@3.3.0", "build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/org.typelevel/kittens_sjs1_3@3.3.0", "build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/com.eed3si9n/sbt-assembly_sbt2_3@2.3.0", "project/plugins.sbt", true)
			},
		},
		{
			name: "hybrid-java-scala",
			args: []string{"", "--format=cyclonedx-1-5", "--pretty", "./fixtures/integration-sbt/hybrid-java-scala"},
			verify: func(t *testing.T, bom cyclonedx.BOM) {
				t.Helper()

				comps := libraryComponentsByBOMRef(bom)
				assert.Len(t, comps, 4)

				assertSbtLibraryComponent(t, comps, "pkg:maven/org.typelevel/cats-core_2.13@2.12.0", "scala-service/build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/org.scala-lang/scala-library@2.13.14", "scala-service/build.sbt", false)

				for ref, wantFile := range map[string]string{
					"pkg:maven/org.apache.commons/commons-lang3@3.14.0": "maven-service/pom.xml",
					"pkg:maven/com.google.guava/guava@33.0.0-jre":       "pom-delegated/pom.xml",
				} {
					comp, ok := comps[ref]
					require.True(t, ok, "expected Maven component %s", ref)
					assert.Equal(t, []string{"Maven"}, componentPropertyValues(comp, "datadog:package-manager"))
					locs := componentLocations(t, comp)
					require.NotEmpty(t, locs)
					assert.Equal(t, wantFile, locs[0]["block"]["file_name"])
				}

				assert.NotContains(t, comps, "pkg:maven/com.example/skipped-by-pom-build_2.13@1.0.0")
			},
		},
		{
			name: "hybrid-java-scala filtered by scala language",
			args: []string{"", "--format=cyclonedx-1-5", "--pretty", "--enable-parsers=scala", "./fixtures/integration-sbt/hybrid-java-scala"},
			verify: func(t *testing.T, bom cyclonedx.BOM) {
				t.Helper()

				comps := libraryComponentsByBOMRef(bom)
				assert.Len(t, comps, 2)

				assertSbtLibraryComponent(t, comps, "pkg:maven/org.typelevel/cats-core_2.13@2.12.0", "scala-service/build.sbt", false)
				assertSbtLibraryComponent(t, comps, "pkg:maven/org.scala-lang/scala-library@2.13.14", "scala-service/build.sbt", false)
				assert.NotContains(t, comps, "pkg:maven/org.apache.commons/commons-lang3@3.14.0")
				assert.NotContains(t, comps, "pkg:maven/com.google.guava/guava@33.0.0-jre")
				assert.NotContains(t, comps, "pkg:maven/com.example/skipped-by-pom-build_2.13@1.0.0")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stdoutBuf := &bytes.Buffer{}
			stderrBuf := &bytes.Buffer{}
			ec := run(tt.args, stdoutBuf, stderrBuf)
			require.Equal(t, 0, ec, "cli exited with code %d, stderr: %s", ec, stderrBuf.String())

			testutility.NewSnapshot().MatchText(t, normalizeStdStream(t, stdoutBuf))
			testutility.NewSnapshot().MatchText(t, normalizeStdStream(t, stderrBuf))

			bom := decodeCycloneDXBOM(t, stdoutBuf.String())
			tt.verify(t, bom)
		})
	}
}
