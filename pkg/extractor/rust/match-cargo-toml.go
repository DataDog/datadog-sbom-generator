package rust

import (
	"io"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/DataDog/datadog-sbom-generator/internal/utility/fileposition"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
	"github.com/Masterminds/semver/v3"
)

// CargoToml represents the structure of a Cargo.toml file
type CargoToml struct {
	Dependencies map[string]interface{} `toml:"dependencies"`
	DevDeps      map[string]interface{} `toml:"dev-dependencies"`
	BuildDeps    map[string]interface{} `toml:"build-dependencies"`
	// Target is keyed by target, e.g. 'cfg(unix)' for [target.'cfg(unix)'.dependencies].
	Target map[string]CargoTomlTarget `toml:"target"`
}

// CargoTomlTarget represents the dependencies of a [target.<cfg>] section of a Cargo.toml file.
type CargoTomlTarget struct {
	Dependencies map[string]interface{} `toml:"dependencies"`
}

func (m CargoTomlMatcher) GetSourceFile(depFile extractor.DepFile) (extractor.DepFile, error) {
	return depFile.Open("Cargo.toml")
}

func (m CargoTomlMatcher) Match(sourceFile extractor.DepFile, packages []extractor.PackageDetails, context extractor.ScanContext) error {
	content, err := io.ReadAll(sourceFile)
	if err != nil {
		return err
	}

	// Parse the TOML structure to understand what dependencies exist
	var parsed CargoToml
	if err := toml.Unmarshal(content, &parsed); err != nil {
		return err
	}

	lines := fileposition.BytesToLines(content)

	// Process each dependency section
	processDependencySection(parsed.Dependencies, packages, lines, sourceFile.Path(), "")
	processDependencySection(parsed.DevDeps, packages, lines, sourceFile.Path(), string(models.DepGroupDev))
	processDependencySection(parsed.BuildDeps, packages, lines, sourceFile.Path(), string(models.DepGroupBuild))

	// A crate declared in [dependencies], or in the dependencies of a target such as [target.'cfg(unix)'.dependencies],
	// ships with the crate, and so does every crate they depend on in Cargo.lock. Such a crate that is also in
	// [dev-dependencies] or [build-dependencies] must not be reported as a dev dependency. The runtime declarations are
	// taken from the parsed Cargo.toml, so that a table such as [dependencies.serde] counts even when its position
	// can't be found. Target dependencies are not matched otherwise: they only take part in this check.
	runtimeDeps := dependencyRequirements(parsed.Dependencies)
	for _, target := range parsed.Target {
		for name, requirements := range dependencyRequirements(target.Dependencies) {
			runtimeDeps[name] = append(runtimeDeps[name], requirements...)
		}
	}
	var runtimeRoots []string
	for key := range packages {
		if matchesAnyRequirement(packages[key], runtimeDeps) {
			runtimeRoots = append(runtimeRoots, cargoPackageID(packages[key].Name, packages[key].Version))
		}
	}
	runtime := runtimeReachable(sourceFile, runtimeRoots)
	for key := range packages {
		if !runtime[cargoPackageID(packages[key].Name, packages[key].Version)] {
			continue
		}
		if len(packages[key].DepGroups) > 0 && !slices.Contains(packages[key].DepGroups, string(models.DepGroupProd)) {
			packages[key].DepGroups = append([]string{string(models.DepGroupProd)}, packages[key].DepGroups...)
		}
	}

	return nil
}

// cargoLockGraph is the part of Cargo.lock that links each package to the packages it depends on.
type cargoLockGraph struct {
	Packages []struct {
		Name         string   `toml:"name"`
		Version      string   `toml:"version"`
		Dependencies []string `toml:"dependencies"`
	} `toml:"package"`
}

func cargoPackageID(name, version string) string {
	return name + "@" + version
}

// runtimeReachable returns the IDs of the roots and of every package they depend on, directly or not, in the Cargo.lock
// next to the Cargo.toml. Cargo.lock doesn't tell build dependencies from normal ones, so the build dependencies of a
// runtime crate are included too. Without a readable Cargo.lock, it returns the roots only.
func runtimeReachable(sourceFile extractor.DepFile, roots []string) map[string]bool {
	reachable := map[string]bool{}
	for _, root := range roots {
		reachable[root] = true
	}

	lockFile, err := sourceFile.Open("Cargo.lock")
	if err != nil {
		return reachable
	}
	defer lockFile.Close()
	var graph cargoLockGraph
	if _, err := toml.NewDecoder(lockFile).Decode(&graph); err != nil {
		return reachable
	}

	versions := map[string][]string{}
	for _, pkg := range graph.Packages {
		versions[pkg.Name] = append(versions[pkg.Name], pkg.Version)
	}
	edges := map[string][]string{}
	for _, pkg := range graph.Packages {
		id := cargoPackageID(pkg.Name, pkg.Version)
		for _, dependency := range pkg.Dependencies {
			// An entry is "name" when Cargo.lock has a single version of the package, else "name version" with an
			// optional "(source)".
			fields := strings.Fields(dependency)
			if len(fields) == 0 {
				continue
			}
			if len(fields) > 1 {
				edges[id] = append(edges[id], cargoPackageID(fields[0], fields[1]))
			} else if len(versions[fields[0]]) == 1 {
				edges[id] = append(edges[id], cargoPackageID(fields[0], versions[fields[0]][0]))
			}
		}
	}

	queue := slices.Clone(roots)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, next := range edges[id] {
			if !reachable[next] {
				reachable[next] = true
				queue = append(queue, next)
			}
		}
	}

	return reachable
}

// dependencyRequirements returns the version requirements of the crates declared in a dependency section, keyed by
// lowercase crate name, using the package key of a renamed dependency. A requirement is empty when the declaration has
// no version.
func dependencyRequirements(deps map[string]interface{}) map[string][]string {
	requirements := map[string][]string{}
	for depName, depValue := range deps {
		if table, ok := depValue.(map[string]interface{}); ok {
			if packageName, ok := table["package"].(string); ok {
				depName = packageName
			}
		}
		name := strings.ToLower(depName)
		requirements[name] = append(requirements[name], extractVersionRequirement(depValue))
	}

	return requirements
}

// matchesAnyRequirement reports whether the locked package satisfies one of the version requirements declared for its
// name, the same way processDependencySection matches a declaration.
func matchesAnyRequirement(pkg extractor.PackageDetails, requirements map[string][]string) bool {
	for _, requirement := range requirements[strings.ToLower(pkg.Name)] {
		if requirement == "" || pkg.Version == "" || versionMatches(pkg.Version, requirement) {
			return true
		}
	}

	return false
}

// processDependencySection cross-references a dependency section from Cargo.toml with the full
// package list from Cargo.lock to add metadata to matching packages.
//
// For each dependency declared in the Cargo.toml section (e.g., [dependencies], [dev-dependencies]),
// it searches through all packages and enriches matching ones with:
//   - IsDirect = true (distinguishes from transitive dependencies)
//   - File positions (BlockLocation, NameLocation, VersionLocation) for the declaration
//   - Dependency group tag (e.g., "dev", "build")
func processDependencySection(deps map[string]interface{}, packages []extractor.PackageDetails, lines []string, filePath string, depGroup string) {
	if deps == nil {
		return
	}

	// For each dependency in the TOML structure
	for depName, depValue := range deps {
		// Extract version requirement from the dependency value
		versionReq := extractVersionRequirement(depValue)

		// Find matching package from Cargo.lock by name AND version
		// (Cargo.lock can have multiple versions of the same package)
		for key, pkg := range packages {
			if !strings.EqualFold(pkg.Name, depName) {
				continue
			}

			// If we have a version requirement AND package version, check if they match
			if versionReq != "" && pkg.Version != "" && !versionMatches(pkg.Version, versionReq) {
				continue
			}

			// Search for this package name and version in the raw content to get positions
			if found := findPackagePositions(&packages[key], depName, versionReq, lines, filePath); found {
				packages[key].IsDirect = true

				// Set dependency group if specified
				if depGroup != "" {
					packages[key].DepGroups = append(packages[key].DepGroups, depGroup)
				}
			}

			break
		}
	}
}

// extractVersionRequirement extracts the version requirement from a Cargo.toml dependency value.
// The value can be either a string (e.g., "1.0") or a table (e.g., { version = "1.0", features = [...] }).
func extractVersionRequirement(depValue interface{}) string {
	switch v := depValue.(type) {
	case string:
		// Simple form: serde = "1.0"
		return v
	case map[string]interface{}:
		// Table form: serde = { version = "1.0", features = [...] }
		if version, ok := v["version"].(string); ok {
			return version
		}
	}

	return ""
}

// versionMatches checks if a resolved version from Cargo.lock matches a version requirement from Cargo.toml.
// Uses proper semver matching following Cargo's rules. https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html
func versionMatches(resolvedVersion, requirement string) bool {
	// Parse the resolved version from Cargo.lock
	version, err := semver.NewVersion(resolvedVersion)
	if err != nil {
		// If parsing fails, fall back to simple string comparison
		return resolvedVersion == requirement
	}

	// Cargo treats bare versions like "1.2" as "^1.2" (caret requirement)
	constraintStr := requirement
	if len(requirement) == 0 || strings.IndexByte("^~=><", requirement[0]) == -1 {
		constraintStr = "^" + requirement
	}

	// Parse the constraint from Cargo.toml
	constraint, err := semver.NewConstraint(constraintStr)
	if err != nil {
		// If constraint parsing fails, try exact match as fallback
		return resolvedVersion == requirement
	}

	// Check if the version satisfies the constraint
	return constraint.Check(version)
}

// findPackagePositions searches for a package name in the lines and extracts position information.
// If versionReq is provided, it ensures the line contains that specific version requirement.
func findPackagePositions(pkg *extractor.PackageDetails, depName string, versionReq string, lines []string, filePath string) bool {
	lowerDepName := strings.ToLower(depName)

	for index, line := range lines {
		lineNumber := index + 1
		lowerLine := strings.ToLower(line)
		trimmedLine := strings.TrimSpace(lowerLine)

		// Check if this line contains the dependency declaration
		// Must be exact match: package name followed by whitespace and =
		if strings.HasPrefix(trimmedLine, lowerDepName+" =") || strings.HasPrefix(trimmedLine, lowerDepName+"=") {
			// If we have a version requirement, check that this line contains it
			if versionReq != "" && !strings.Contains(line, "\""+versionReq+"\"") {
				// This line has the package name but different version requirement, keep searching
				continue
			}

			startColumn := fileposition.GetFirstNonEmptyCharacterIndexInLine(lowerLine)
			endColumn := fileposition.GetLastNonEmptyCharacterIndexInLine(lowerLine)

			pkg.LocationRole = models.LocationRoleManifest
			pkg.BlockLocation = models.FilePosition{
				Line:     models.Position{Start: lineNumber, End: lineNumber},
				Column:   models.Position{Start: startColumn, End: endColumn},
				Filename: filePath,
			}

			nameLocation := fileposition.ExtractStringPositionInBlock([]string{lowerLine}, lowerDepName, lineNumber)
			if nameLocation != nil {
				nameLocation.Filename = filePath
				pkg.NameLocation = nameLocation
			}

			// Try to extract version location
			// Handles both: serde = "1.0" and serde = { version = "1.0" }
			versionLocation := extractCargoVersion([]string{lowerLine}, lineNumber)
			if versionLocation != nil {
				versionLocation.Filename = filePath
				pkg.VersionLocation = versionLocation
			}

			return true
		}
	}

	return false
}

// extractCargoVersion extracts the version string position from a Cargo.toml line
// Handles both formats:
//   - serde = "1.0"
//   - serde = { version = "1.0", features = ["derive"] }
func extractCargoVersion(lines []string, lineNumber int) *models.FilePosition {
	if len(lines) == 0 {
		return nil
	}

	// Try simple format first: serde = "1.0"
	simpleVersionLocation := fileposition.ExtractDelimitedRegexpPositionInBlock(lines, "[^\"]+", lineNumber, "=\\s*\"", "\"")
	if simpleVersionLocation != nil {
		return simpleVersionLocation
	}

	// Try table format: serde = { version = "1.0" }
	tableVersionLocation := fileposition.ExtractDelimitedRegexpPositionInBlock(lines, "[^\"]+", lineNumber, "version\\s*=\\s*\"", "\"")
	if tableVersionLocation != nil {
		return tableVersionLocation
	}

	return nil
}

var _ extractor.Matcher = CargoTomlMatcher{}
