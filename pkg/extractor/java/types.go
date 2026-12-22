package java

import (
	"encoding/xml"
	"io"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
)

// ============================================================================
// Package Metadata Constants
// ============================================================================

const (
	gradlePackageManager      = models.Gradle
	gradleOfficiallySupported = true

	gradleVerificationPackageManager      = models.Gradle
	gradleVerificationOfficiallySupported = true

	mavenPackageManager      = models.Maven
	mavenOfficiallySupported = true

	mavenInstallPackageManager      = models.Maven
	mavenInstallOfficiallySupported = true
)

// ============================================================================
// File Name Constants
// ============================================================================

const (
	buildGradleFilename    = "build.gradle"
	buildGradleKtsFilename = "build.gradle.kts"
)

// ============================================================================
// Gradle Lock File Constants
// ============================================================================

const (
	gradleLockFileCommentPrefix = "#"
	gradleLockFileEmptyPrefix   = "empty="
)

// ============================================================================
// Gradle Lock Types
// ============================================================================

type GradleLockExtractor struct {
	extractor.WithMatcher
}

// ============================================================================
// Gradle Verification Metadata Types
// ============================================================================

type GradleVerificationMetadataFile struct {
	XMLName    xml.Name `xml:"verification-metadata"`
	Components []struct {
		Group   string `xml:"group,attr"`
		Name    string `xml:"name,attr"`
		Version string `xml:"version,attr"`
	} `xml:"components>component"`
}

type GradleVerificationMetadataExtractor struct {
	extractor.WithMatcher
}

// ============================================================================
// Maven Constants
// ============================================================================

// MavenCentral is Google's mirror of Maven Central, used because Maven Central rate limits remote pom downloads.
// It is a var, not a const, so tests can redirect it to a mock server.
var MavenCentral = "https://maven-central.storage-download.googleapis.com/maven2"

// ============================================================================
// Maven Types
// ============================================================================

type MavenRegistryProject struct {
	io.ReadCloser
	path string
}

type MavenLockDependency struct {
	XMLName    xml.Name                  `xml:"dependency"`
	GroupID    models.StringWithPosition `xml:"groupId"`
	ArtifactID models.StringWithPosition `xml:"artifactId"`
	Version    models.StringWithPosition `xml:"version"`
	Scope      string                    `xml:"scope"`
	Type       string                    `xml:"type"`
	Classifier string                    `xml:"classifier"`
	Exclusions []MavenLockExclusion      `xml:"exclusions>exclusion"`
	SourceFile string
	// InheritanceDepth is 0 for an entry of the decoded pom, 1 for one of its parent, and so on.
	InheritanceDepth int
	models.FilePosition
}

type MavenLockParent struct {
	XMLName      xml.Name `xml:"parent"`
	RelativePath string   `xml:"relativePath"`
	GroupID      string   `xml:"groupId"`
	ArtifactID   string   `xml:"artifactId"`
	Version      string   `xml:"version"`
}

type MavenLockExclusion struct {
	XMLName    xml.Name                  `xml:"exclusion"`
	GroupID    models.StringWithPosition `xml:"groupId"`
	ArtifactID models.StringWithPosition `xml:"artifactId"`
}

type MavenLockDependencyHolder struct {
	Dependencies []MavenLockDependency `xml:"dependency"`
}

// MavenLockPlugin is a <plugin> of <build><plugins> or <build><pluginManagement>, or an <extension> of
// <build><extensions>, with the libraries it adds to the plugin classpath.
type MavenLockPlugin struct {
	GroupID      models.StringWithPosition `xml:"groupId"`
	ArtifactID   models.StringWithPosition `xml:"artifactId"`
	Version      models.StringWithPosition `xml:"version"`
	Inherited    string                    `xml:"inherited"`
	Dependencies MavenLockDependencyHolder `xml:"dependencies"`
}

// MavenLockBuildPlugin is a plugin or an extension as a dependency with its block position, with the <dependencies> it
// declares. NotInherited is set by <inherited>false</inherited>: the plugin then only applies to the pom declaring it.
type MavenLockBuildPlugin struct {
	Plugin       MavenLockDependency
	Dependencies []MavenLockDependency
	NotInherited bool
}

// MavenLockPluginHolder holds the plugins or extensions of a <build> section.
type MavenLockPluginHolder struct {
	Plugins []MavenLockBuildPlugin
}

type MavenLockFile struct {
	XMLName                  xml.Name                  `xml:"project"`
	Parent                   MavenLockParent           `xml:"parent"`
	Version                  models.StringWithPosition `xml:"version"`
	ModelVersion             models.StringWithPosition `xml:"modelVersion"`
	GroupID                  models.StringWithPosition `xml:"groupId"`
	ArtifactID               models.StringWithPosition `xml:"artifactId"`
	Properties               MavenLockProperties       `xml:"properties"`
	Dependencies             MavenLockDependencyHolder `xml:"dependencies"`
	ManagedDependencies      MavenLockDependencyHolder `xml:"dependencyManagement>dependencies"`
	BuildPlugins             MavenLockPluginHolder     `xml:"build>plugins"`
	ManagedBuildPlugins      MavenLockPluginHolder     `xml:"build>pluginManagement>plugins"`
	BuildExtensions          MavenLockPluginHolder     `xml:"build>extensions"`
	MainSourceFile           string
	ProjectVersionSourceFile string
	// RemoteParentBlock is the <parent> element, in the repository, declaring the first parent downloaded from Maven central.
	RemoteParentBlock models.FilePosition
}

type MavenLockProperty struct {
	Property   models.StringWithPosition
	SourceFile string
}

type MavenLockProperties struct {
	m map[string]MavenLockProperty
}

type MavenLockExtractor struct {
	extractor.ArtifactExtractor
}

// ============================================================================
// Maven Install Types
// ============================================================================
//
// maven_install.json is the lockfile for Bazel's rules_jvm_external.
// Two lockfile formats exist:
//
// "Dependency tree" format (rules_jvm_external < 5.1, March 2023):
//   Artifacts under dependency_tree.dependencies[] with "coord" strings.
//   https://github.com/bazel-contrib/rules_jvm_external/blob/master/private/rules/v1_lock_file.bzl
//
// "Artifacts map" format (rules_jvm_external >= 5.1):
//   Artifacts under a top-level "artifacts" map keyed by coordinate.
//   https://github.com/bazel-contrib/rules_jvm_external/blob/master/private/rules/v3_lock_file.bzl

// mavenInstallLockfile represents the "artifacts map" format (rules_jvm_external >= 5.1).
type mavenInstallLockfile struct {
	Artifacts map[string]*mavenInstallArtifact `json:"artifacts"`
}

type mavenInstallArtifact struct {
	Version string `json:"version"`
	models.FilePosition
}

// mavenInstallDepTreeLockfile represents the "dependency tree" format (rules_jvm_external < 5.1).
type mavenInstallDepTreeLockfile struct {
	DependencyTree struct {
		Dependencies []mavenInstallDepTreeArtifact `json:"dependencies"`
	} `json:"dependency_tree"`
}

type mavenInstallDepTreeArtifact struct {
	Coord string `json:"coord"`
}

type MavenInstallExtractor struct{}

// ============================================================================
// Matcher Types
// ============================================================================

// WholeBuild is for verification-metadata.xml, which covers every project of the build:
// it also reads ../build.gradle(.kts) and every build file below it. Lockfiles are per project.
type BuildGradleMatcher struct {
	WholeBuild bool
}
