package sbom

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/DataDog/datadog-sbom-generator/internal/utility/purl"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
)

type PackageProcessingHook = func(component *cyclonedx.Component, details models.PackageVulns)

type Tool struct {
	Name    string
	Version string
}

func BuildCycloneDXBom(tool Tool, uniquePackages map[string]models.PackageVulns, artifacts []models.ScannedArtifact) *cyclonedx.BOM {
	bom := cyclonedx.NewBOM()
	bom.JSONSchema = cycloneDx15Schema
	bom.SpecVersion = cyclonedx.SpecVersion1_5

	components := make([]cyclonedx.Component, 0)
	bomVulnerabilities := make([]cyclonedx.Vulnerability, 0)
	vulnerabilities := make(map[string]cyclonedx.Vulnerability)
	uniqueAdvisoryIdsAndUniquePurls := make(map[string]map[string]struct{})

	fileComponents, dependsOn := addFileDependencies(artifacts)
	for packageURL, packageDetail := range uniquePackages {
		libraryComponent := createLibraryComponent(packageURL, packageDetail)
		artifact := findArtifact(packageDetail.Package.Name, packageDetail.Package.Version, artifacts)
		createFileComponents(packageDetail, artifact, dependsOn)

		addLocations(&libraryComponent, packageDetail)
		addVulnerabilities(vulnerabilities, packageDetail)
		addToUniqueAdvisoryAndPurls(uniqueAdvisoryIdsAndUniquePurls, packageDetail)

		components = append(components, libraryComponent)
	}
	components = slices.AppendSeq(components, maps.Values(fileComponents))
	slices.SortFunc(components, func(a, b cyclonedx.Component) int {
		return strings.Compare(a.BOMRef, b.BOMRef)
	})

	combineReachableVulnerability(vulnerabilities, uniqueAdvisoryIdsAndUniquePurls)

	for _, vulnerability := range vulnerabilities {
		bomVulnerabilities = append(bomVulnerabilities, vulnerability)
	}

	slices.SortFunc(bomVulnerabilities, func(a, b cyclonedx.Vulnerability) int {
		return strings.Compare(a.ID, b.ID)
	})

	dependencies := slices.Collect(maps.Values(dependsOn))
	slices.SortFunc(dependencies, func(a, b cyclonedx.Dependency) int {
		return strings.Compare(a.Ref, b.Ref)
	})

	metadata := buildMetadataComponent(tool)

	bom.Metadata = metadata
	bom.Components = &components
	bom.Dependencies = &dependencies
	bom.Vulnerabilities = &bomVulnerabilities

	return bom
}

func addLocations(component *cyclonedx.Component, details models.PackageVulns) {
	occurrences := make([]cyclonedx.EvidenceOccurrence, 0)

	// Track unique jsonLocation values
	// If lock files are self referencing each other,
	// we might have been traversing the same file more than once.
	// Causing multiple identical locations to be reported.
	seenLocations := make(map[string]struct{})

	for _, packageLocations := range details.Locations {
		cleanedLocation := packageLocations.Clean()

		if cleanedLocation == nil {
			continue
		}
		jsonLocation, err := packageLocations.MarshalToJSONString()

		if err != nil {
			continue
		}
		if _, exists := seenLocations[jsonLocation]; exists {
			continue // Skip duplicate jsonLocation
		}
		occurrence := cyclonedx.EvidenceOccurrence{
			Location: jsonLocation,
		}
		occurrences = append(occurrences, occurrence)
		seenLocations[jsonLocation] = struct{}{}
	}
	if len(occurrences) > 0 {
		slices.SortFunc(occurrences, func(a, b cyclonedx.EvidenceOccurrence) int {
			return strings.Compare(a.Location, b.Location)
		})
		component.Evidence = &cyclonedx.Evidence{Occurrences: &occurrences}
	}
}

func buildMetadataComponent(tool Tool) *cyclonedx.Metadata {
	return &cyclonedx.Metadata{
		Tools: &cyclonedx.ToolsChoice{
			Components: &[]cyclonedx.Component{
				{
					Type:    cyclonedx.ComponentTypeApplication,
					Group:   "datadog",
					Name:    tool.Name,
					Version: tool.Version,
				},
			},
		},
	}
}

func buildProperties(metadatas models.PackageMetadata) []cyclonedx.Property {
	properties := make([]cyclonedx.Property, 0)

	for metadataType, value := range metadatas {
		if len(value) == 0 {
			continue
		}

		metadataKey := string(metadataType)
		if strings.HasPrefix(metadataKey, string(models.TargetFrameworkMetadata)) {
			properties = append(properties, buildDatadogProperty(string(models.TargetFrameworkMetadata), value))
		} else if strings.HasPrefix(metadataKey, string(models.SbtBuildRootMetadata)+":") {
			properties = append(properties, buildDatadogProperty(string(models.SbtBuildRootMetadata), value))
		} else if metadataType == models.ExclusionMetadata {
			props := strings.Split(value, ",")
			for _, prop := range props {
				properties = append(properties, buildDatadogProperty(metadataKey, prop))
			}
		} else {
			properties = append(properties, buildDatadogProperty(metadataKey, value))
		}
	}

	// We do not only sort the properties by their attribute name, but also by their value.
	// This is to ensure that the properties are in a deterministic order.
	slices.SortFunc(properties, func(a, b cyclonedx.Property) int {
		if comparison := strings.Compare(a.Name, b.Name); comparison != 0 {
			return comparison
		}

		return strings.Compare(a.Value, b.Value)
	})

	return properties
}

func buildDatadogProperty(metadataKey string, value string) cyclonedx.Property {
	return cyclonedx.Property{
		Name:  datadogPrefix + ":" + metadataKey,
		Value: value,
	}
}

func findArtifact(name string, version string, artifacts []models.ScannedArtifact) *models.ScannedArtifact {
	for _, artifact := range artifacts {
		if artifact.Name == name && (version == "" || artifact.Version == "" || artifact.Version == version) {
			return &artifact
		}
	}

	return nil
}

func createFileComponents(packageDetail models.PackageVulns, artifact *models.ScannedArtifact, dependsOn map[string]cyclonedx.Dependency) {
	// A version constraint pins a version without declaring a usage, so it is never a module edge.
	if _, ok := packageDetail.Metadata[models.VersionConstraintMetadata]; ok {
		return
	}

	for _, location := range packageDetail.Locations {
		if artifact != nil {
			// The current component is a repository artifact, meaning it is an internal dependency, we should report a dependsOn on the location
			if dependency, ok := dependsOn[location.Block.Filename]; !ok {
				dependencies := make([]string, 1)
				dependencies[0] = artifact.Filename
				dependsOn[location.Block.Filename] = cyclonedx.Dependency{
					Ref:          location.Block.Filename,
					Dependencies: &dependencies,
				}
			} else {
				dependencies := append(*dependency.Dependencies, artifact.Filename)
				slices.Sort(dependencies)
				dependency.Dependencies = &dependencies
				dependsOn[location.Block.Filename] = dependency
			}
		}
	}
}

func createLibraryComponent(packageURL string, packageDetail models.PackageVulns) cyclonedx.Component {
	component := cyclonedx.Component{}

	component.Type = libraryComponentType
	// BOMRef keeps the grouping key's disambiguation suffix so a version-constraint
	// component never shares a bom-ref with a regular dependency of the same purl;
	// PackageURL strips it to stay a spec-valid purl.
	component.BOMRef = packageURL
	component.PackageURL = strings.TrimSuffix(packageURL, models.VersionConstraintRefSuffix)
	component.Name = packageDetail.Package.Name
	component.Version = packageDetail.Package.Version

	properties := buildProperties(packageDetail.Metadata)
	component.Properties = &properties

	return component
}

func addVulnerabilities(vulnerabilities map[string]cyclonedx.Vulnerability, packageDetail models.PackageVulns) {
	for _, vulnerability := range packageDetail.Vulnerabilities {
		if _, exists := vulnerabilities[vulnerability.ID]; exists {
			continue
		}

		// It doesn't exists yet, lets add it
		vulnerabilities[vulnerability.ID] = cyclonedx.Vulnerability{
			ID:          vulnerability.ID,
			Updated:     formatDateIfExists(vulnerability.Modified),
			Published:   formatDateIfExists(vulnerability.Published),
			Rejected:    formatDateIfExists(vulnerability.Withdrawn),
			References:  buildReferences(vulnerability),
			Description: vulnerability.Summary,
			Detail:      vulnerability.Details,
			Affects:     buildAffectedPackages(vulnerability),
			Ratings:     buildRatings(vulnerability),
			Advisories:  buildAdvisories(vulnerability),
			Credits:     buildCredits(vulnerability),
		}
	}
}

// addToUniqueAdvisoryAndPurls is used to continuously add unique advisory IDs and their affected PURLs
func addToUniqueAdvisoryAndPurls(uniqueAdvisoryIdsAndUniquePurls map[string]map[string]struct{}, packageDetail models.PackageVulns) {
	for _, advisoryID := range packageDetail.AdvisoriesForReachability {
		if _, ok := uniqueAdvisoryIdsAndUniquePurls[advisoryID]; !ok {
			uniqueAdvisoryIdsAndUniquePurls[advisoryID] = make(map[string]struct{})
		}

		if _, exists := packageDetail.Metadata[models.ReachableSymbolLocationMetadata.WithValue(advisoryID)]; exists {
			uniqueAdvisoryIdsAndUniquePurls[advisoryID][packageDetail.Package.Purl] = struct{}{}
		}
	}
}

// combineReachableVulnerability converts a map of unique advisory IDs and their affected PURLs into a map of vulnerabilities
func combineReachableVulnerability(vulnerabilities map[string]cyclonedx.Vulnerability, uniqueAdvisoriesToPurls map[string]map[string]struct{}) {
	for advisoryID, purlsMap := range uniqueAdvisoriesToPurls {
		if len(purlsMap) == 0 {
			vulnerabilities[advisoryID] = cyclonedx.Vulnerability{
				ID:     advisoryID,
				BOMRef: advisoryID,
			}

			continue
		}

		affects := make([]cyclonedx.Affects, 0, len(purlsMap))
		for uniquePurl := range purlsMap {
			affects = append(affects, cyclonedx.Affects{
				Ref: uniquePurl,
			})
		}

		vulnerabilities[advisoryID] = cyclonedx.Vulnerability{
			ID:      advisoryID,
			BOMRef:  advisoryID,
			Affects: &affects,
		}
	}
}

func addFileDependencies(artifacts []models.ScannedArtifact) (map[string]cyclonedx.Component, map[string]cyclonedx.Dependency) {
	components := make(map[string]cyclonedx.Component)
	dependsOn := make(map[string]cyclonedx.Dependency)

	for _, artifact := range artifacts {
		component := cyclonedx.Component{}
		component.Name = artifact.Filename
		component.BOMRef = artifact.Filename
		component.Type = fileComponentType

		var properties []cyclonedx.Property
		// PackageName takes precedence over Name for the mavenPackageProperty purl;
		// Name is reserved for findArtifact cross-project matching.
		pkgName := artifact.PackageName
		if pkgName == "" {
			pkgName = artifact.Name
		}
		if pkgName != "" {
			artifactPURL, err := purl.From(models.PackageInfo{
				Name:      pkgName,
				Version:   artifact.Version,
				Ecosystem: string(artifact.Ecosystem),
			})
			if err == nil {
				properties = append(properties, cyclonedx.Property{
					Name:  mavenPackageProperty,
					Value: artifactPURL.String(),
				})
			}
		}
		// Computing parent dependency
		if artifact.DependsOn != nil {
			// Record the parent POM as an explicit property so consumers can
			// unambiguously identify the <parent> relationship without confusing
			// it with ordinary module-dependency edges added by createFileComponents.
			properties = append(properties, cyclonedx.Property{
				Name:  mavenParentPomProperty,
				Value: artifact.DependsOn.Filename,
			})

			if dependency, ok := dependsOn[artifact.Filename]; ok {
				dependencies := append(*dependency.Dependencies, artifact.DependsOn.Filename)
				slices.Sort(dependencies)

				dependency.Dependencies = &dependencies
				dependsOn[artifact.Filename] = dependency
			} else {
				dependsOn[artifact.Filename] = cyclonedx.Dependency{
					Ref: component.BOMRef,
					Dependencies: &[]string{
						artifact.DependsOn.Filename,
					},
				}
			}
		}

		// Direct project-level build file dependencies (e.g. Gradle project(':...') refs).
		// These produce build-file → build-file edges that GetBuildFileTrees can traverse.
		for _, dep := range artifact.ProjectDeps {
			// Ensure the target build file has a file component so GetBuildFileTrees
			// can traverse the edge. A subproject with no lockfile of its own won't
			// appear in artifacts, so we create a stub component here.
			if _, exists := components[dep.Filename]; !exists {
				stub := cyclonedx.Component{
					Name:   dep.Filename,
					BOMRef: dep.Filename,
					Type:   fileComponentType,
				}
				if dep.Name != "" {
					depPURL, err := purl.From(models.PackageInfo{
						Name:      dep.Name,
						Version:   dep.Version,
						Ecosystem: string(dep.Ecosystem),
					})
					if err == nil {
						stub.Properties = &[]cyclonedx.Property{{
							Name:  mavenPackageProperty,
							Value: depPURL.String(),
						}}
					}
				}
				components[dep.Filename] = stub
			}
			if dependency, ok := dependsOn[artifact.Filename]; ok {
				dependencies := append(*dependency.Dependencies, dep.Filename)
				slices.Sort(dependencies)
				dependency.Dependencies = &dependencies
				dependsOn[artifact.Filename] = dependency
			} else {
				dependsOn[artifact.Filename] = cyclonedx.Dependency{
					Ref:          artifact.Filename,
					Dependencies: &[]string{dep.Filename},
				}
			}
		}

		if len(properties) > 0 {
			component.Properties = &properties
		}
		components[component.BOMRef] = component
	}

	return components, dependsOn
}

func formatDateIfExists(date time.Time) string {
	if date.IsZero() {
		return ""
	}

	return date.Format(time.RFC3339)
}

func buildCredits(vulnerability models.Vulnerability) *cyclonedx.Credits {
	organizations := make([]cyclonedx.OrganizationalEntity, len(vulnerability.Credits))

	for index, credit := range vulnerability.Credits {
		organizations[index] = cyclonedx.OrganizationalEntity{
			Name: credit.Name,
			URL:  &vulnerability.Credits[index].Contact,
		}
	}

	return &cyclonedx.Credits{
		Organizations: &organizations,
	}
}

func buildAffectedPackages(vulnerability models.Vulnerability) *[]cyclonedx.Affects {
	affectedPackages := make([]cyclonedx.Affects, len(vulnerability.Affected))

	for index, affected := range vulnerability.Affected {
		affectedPackages[index] = cyclonedx.Affects{
			Ref: affected.Package.Purl,
		}
	}

	return &affectedPackages
}

func buildRatings(vulnerability models.Vulnerability) *[]cyclonedx.VulnerabilityRating {
	ratings := make([]cyclonedx.VulnerabilityRating, len(vulnerability.Severity))
	for index, severity := range vulnerability.Severity {
		ratings[index] = cyclonedx.VulnerabilityRating{
			Method: SeverityMapper[severity.Type],
			Vector: severity.Score,
		}
	}

	return &ratings
}

func buildReferences(vulnerability models.Vulnerability) *[]cyclonedx.VulnerabilityReference {
	references := make([]cyclonedx.VulnerabilityReference, len(vulnerability.Aliases))

	for index, alias := range vulnerability.Aliases {
		references[index] = cyclonedx.VulnerabilityReference{
			ID:     alias,
			Source: &cyclonedx.Source{},
		}
	}

	return &references
}

func buildAdvisories(vulnerability models.Vulnerability) *[]cyclonedx.Advisory {
	advisories := make([]cyclonedx.Advisory, 0)
	for _, reference := range vulnerability.References {
		if reference.Type != models.ReferenceAdvisory {
			continue
		}
		advisories = append(advisories, cyclonedx.Advisory{
			URL: reference.URL,
		})
	}

	return &advisories
}
