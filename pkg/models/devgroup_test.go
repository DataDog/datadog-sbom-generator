package models_test

import (
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/models"

	"github.com/stretchr/testify/assert"
)

type devGroupTestCase struct {
	name       string
	scopes     []string
	isDevGroup bool
}

func TestIsDevGroup_Maven(t *testing.T) {
	t.Parallel()
	testCases := []devGroupTestCase{
		{name: "compile", scopes: []string{"compile"}, isDevGroup: false},
		{name: "provided", scopes: []string{"provided"}, isDevGroup: false},
		{name: "runtime", scopes: []string{"runtime"}, isDevGroup: false},
		{name: "test", scopes: []string{"test"}, isDevGroup: true},
		{name: "system", scopes: []string{"system"}, isDevGroup: false},
		// Build plugins, extensions and plugin dependencies
		{name: "build", scopes: []string{"build"}, isDevGroup: true},
		{name: "build and runtime", scopes: []string{"build", "runtime"}, isDevGroup: false},
	}

	runTestCases(t, models.EcosystemMaven, testCases)
}

func TestIsDevGroup_Gradle(t *testing.T) {
	t.Parallel()
	testCases := []devGroupTestCase{
		{name: "annotation", scopes: []string{"annotationProcessor"}, isDevGroup: false},
		{name: "api", scopes: []string{"compileClasspath", "testRuntimeClasspath", "annotationProcessor"}, isDevGroup: false},
		{name: "compileOnly", scopes: []string{"compileClasspath"}, isDevGroup: false},
		{name: "compileOnlyApi", scopes: []string{"compileClasspath", "testCompileClasspath"}, isDevGroup: false},
		{name: "implementation", scopes: []string{"compileClasspath", "testCompileClasspath", "testRuntimeClasspath"}, isDevGroup: false},
		// We create a fake scope when matching locations whenever we see a runtimeOnly instruction as it does not appear in the lockfile
		{name: "runtimeOnly", scopes: []string{"testRuntimeClasspath", "runtimeClasspath"}, isDevGroup: false},
		{name: "testCompileOnly", scopes: []string{"testCompileClasspath"}, isDevGroup: true},
		{name: "testImplementation", scopes: []string{"testCompileClasspath", "testRuntimeClasspath"}, isDevGroup: true},
		{name: "testRuntimeOnly", scopes: []string{"testRuntimeClasspath"}, isDevGroup: true},
		// buildscript-gradle.lockfile puts build script plugins and libraries in the classpath configuration
		{name: "buildscript classpath", scopes: []string{"classpath"}, isDevGroup: true},
		{name: "buildscript classpath and runtime", scopes: []string{"classpath", "runtimeClasspath"}, isDevGroup: false},
	}

	runTestCases(t, models.EcosystemMaven, testCases)
}

func TestIsDevGroup_PyPI(t *testing.T) {
	t.Parallel()
	testCases := []devGroupTestCase{
		{name: "prod", scopes: []string{"prod"}, isDevGroup: false},
		{name: "dev", scopes: []string{"dev"}, isDevGroup: true},
		{name: "build", scopes: []string{"build"}, isDevGroup: true},
		{name: "build and dev", scopes: []string{"build", "dev"}, isDevGroup: true},
		{name: "build and prod", scopes: []string{"prod", "build"}, isDevGroup: false},
		{name: "none", scopes: []string{}, isDevGroup: false},
	}

	runTestCases(t, models.EcosystemPyPI, testCases)
}

func TestIsDevGroup_CratesIO(t *testing.T) {
	t.Parallel()
	testCases := []devGroupTestCase{
		{name: "dependencies", scopes: []string{"prod"}, isDevGroup: false},
		{name: "dev-dependencies", scopes: []string{"dev"}, isDevGroup: true},
		{name: "build-dependencies", scopes: []string{"build"}, isDevGroup: true},
		{name: "build and normal dependencies", scopes: []string{"build", "prod"}, isDevGroup: false},
	}

	runTestCases(t, models.EcosystemCratesIO, testCases)
}

func TestIsDevGroup_Packagist(t *testing.T) {
	t.Parallel()
	testCases := []devGroupTestCase{
		{name: "dev", scopes: []string{"dev"}, isDevGroup: true},
		{name: "build is not a composer group", scopes: []string{"build"}, isDevGroup: false},
	}

	runTestCases(t, models.EcosystemPackagist, testCases)
}

func runTestCases(t *testing.T, ecosystem models.Ecosystem, testCases []devGroupTestCase) {
	t.Helper()
	for _, testCase := range testCases {
		tt := testCase
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := ecosystem.IsDevGroup(tt.scopes)
			assert.Equal(t, tt.isDevGroup, result)
		})
	}
}
