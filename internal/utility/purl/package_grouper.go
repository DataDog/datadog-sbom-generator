package purl

import (
	"cmp"
	"slices"

	"github.com/DataDog/datadog-sbom-generator/pkg/models"
)

// Group takes a list of packages, and group them in a map using their PURL
// as key It is a way to have only one instance of each package, even if some has
// been detected multiple times. If the function fails to create a PURL from a
// package, it generates an error, continue to group the other packages and
// reports both grouped packages and all generated errors.
func Group(packageSources []models.PackageSource) (map[string]models.PackageVulns, []error) {
	uniquePackages := make(map[string]models.PackageVulns)
	errors := make([]error, 0)

	for _, packageSource := range packageSources {
		for _, pkg := range packageSource.Packages {
			packageURL, err := From(pkg.Package)
			if err != nil {
				errors = append(errors, err)
				continue
			}

			key := packageURL.ToString()
			if _, ok := pkg.Metadata[models.VersionConstraintMetadata]; ok {
				key += models.VersionConstraintRefSuffix
			}

			packageVulns, packageExists := uniquePackages[key]
			if packageExists {
				// Entry already exists, we need to merge slices which are not expected to be the exact same
				packageVulns.DepGroups = append(packageVulns.DepGroups, pkg.DepGroups...)
				packageVulns.Locations = appendLocations(packageVulns.Locations, pkg.Locations)
				if packageVulns.Metadata == nil {
					packageVulns.Metadata = pkg.Metadata
				} else {
					packageVulns.Metadata = packageVulns.Metadata.Merge(pkg.Metadata)
				}
				packageVulns.AdvisoriesForReachability = append(packageVulns.AdvisoriesForReachability, pkg.AdvisoriesForReachability...)

				uniquePackages[key] = packageVulns
			} else {
				// Entry does not exists yet, lets create it
				newPackageVuln := models.PackageVulns{
					Package:                   pkg.Package,
					Locations:                 appendLocations(nil, pkg.Locations),
					DepGroups:                 slices.Clone(pkg.DepGroups),
					Vulnerabilities:           slices.Clone(pkg.Vulnerabilities),
					Metadata:                  pkg.Metadata,
					AdvisoriesForReachability: pkg.AdvisoriesForReachability,
				}
				uniquePackages[key] = newPackageVuln
			}
		}
	}

	return uniquePackages, errors
}

// appendLocations appends locations to existing, merging each one into an existing location
// that it complements: two extractors may locate the same declaration with different detail,
// such as a uv workspace member's pyproject.toml, read on its own with its version position and
// from uv.lock without it. Locations with the same block but another position stay apart, such
// as a Maven dependencyManagement entry whose version each module sets.
func appendLocations(existing []models.PackageLocations, locations []models.PackageLocations) []models.PackageLocations {
	for _, location := range locations {
		i := slices.IndexFunc(existing, func(l models.PackageLocations) bool { return complements(l, location) })
		if i < 0 {
			existing = append(existing, location)
			continue
		}

		merged := &existing[i]
		merged.Namespace = cmp.Or(merged.Namespace, location.Namespace)
		merged.Name = cmp.Or(merged.Name, location.Name)
		merged.Version = cmp.Or(merged.Version, location.Version)
		merged.Codeowners = cmp.Or(merged.Codeowners, location.Codeowners)
	}

	return existing
}

// complements tells whether a and b locate the same declaration: they have the same block, and
// every other position that both have is the same.
func complements(a models.PackageLocations, b models.PackageLocations) bool {
	samePosition := func(x, y *models.PackageLocation) bool { return x == nil || y == nil || *x == *y }

	return a.Block == b.Block &&
		samePosition(a.Namespace, b.Namespace) &&
		samePosition(a.Name, b.Name) &&
		samePosition(a.Version, b.Version) &&
		(a.Codeowners == nil || b.Codeowners == nil || slices.Equal(*a.Codeowners, *b.Codeowners))
}
