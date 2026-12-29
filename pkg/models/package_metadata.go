package models

import "fmt"

type PackageMetadataType string

const (
	PackageManagerMetadata               PackageMetadataType = "package-manager"
	IsDirectDependencyMetadata           PackageMetadataType = "is-direct"
	VersionRangeMetadata                 PackageMetadataType = "version-range"
	RequiresTransitiveEnrichmentMetadata PackageMetadataType = "requires-transitive-enrichment"
	IsDevDependencyMetadata              PackageMetadataType = "is-dev"
	ExclusionMetadata                    PackageMetadataType = "exclusion"
	OpaqueMetadata                       PackageMetadataType = "opaque"
	VersionConstraintMetadata            PackageMetadataType = "version-constraint"
)

// VersionConstraintRefSuffix keeps a version-constraint component's grouping key and bom-ref apart from a regular
// dependency with the same purl.
const VersionConstraintRefSuffix = "#" + string(VersionConstraintMetadata)

type PackageMetadata map[PackageMetadataType]string

func (metadata PackageMetadata) Merge(other PackageMetadata) PackageMetadata {
	if other == nil {
		return metadata
	}
	_, isDevDependency := metadata[IsDevDependencyMetadata]
	_, otherIsDevDependency := other[IsDevDependencyMetadata]

	for key, value := range other {
		if _, exists := metadata[key]; !exists {
			// If the metadata does not exist, then we merge the one from PackageMetadata
			metadata[key] = value
		}
	}

	// For dev dependency, if one of the two is not tagged with it, we prefer to keep the prod priority
	if !isDevDependency || !otherIsDevDependency {
		delete(metadata, IsDevDependencyMetadata)
	}

	return metadata
}

type packageMetadataTypeMulti string

const (
	ReachableSymbolLocationMetadata packageMetadataTypeMulti = "reachable-symbol-location"
	TargetFrameworkMetadata         packageMetadataTypeMulti = "target-framework"
	SbtBuildRootMetadata            packageMetadataTypeMulti = "sbt-build-root"
)

// WithValue returns a PackageMetadataType by appending the given value to the key.
// For example: ReachableSymbolLocationMetadata.WithValue("foo") -> "reachable-symbol-location:foo"
func (key packageMetadataTypeMulti) WithValue(value string) PackageMetadataType {
	return PackageMetadataType(fmt.Sprintf("%s:%s", key, value))
}
