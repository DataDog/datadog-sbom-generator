package javascript

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/datadog-sbom-generator/internal/utility/fileposition"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
	"github.com/tidwall/jsonc"
)

func (e BunLockExtractor) ShouldExtract(path string) bool {
	if filepath.Base(path) != models.BunFilePath.String() {
		return false
	}
	// Skip lockfiles nested in node_modules — they belong to a dependency, not the project.
	dir := filepath.ToSlash(filepath.Dir(path))

	return !strings.Contains("/"+dir+"/", "/node_modules/")
}

func (e BunLockExtractor) IsOfficiallySupported() bool {
	return bunOfficiallySupported
}

func (e BunLockExtractor) PackageManager() models.PackageManager {
	return bunPackageManager
}

// Adapted from github.com/google/osv-scalibr@ec4239d (Apache-2.0).
// https://github.com/google/osv-scalibr/blob/ec4239d68fb9375123197cf1e37de296061b9e57/extractor/filesystem/language/javascript/bunlock/bunlock.go
func structureBunPackageDetails(tuple []json.RawMessage) (string, string, string, error) {
	if len(tuple) == 0 {
		return "", "", "", errors.New("empty package tuple")
	}

	var str string
	if err := json.Unmarshal(tuple[0], &str); err != nil {
		return "", "", "", errors.New("first element of package tuple is not a string")
	}

	str, isScoped := strings.CutPrefix(str, "@")
	name, version, _ := strings.Cut(str, "@")
	if isScoped {
		name = "@" + name
	}

	version, commit, _ := strings.Cut(version, "#")
	if commit != "" {
		version = ""
	}
	if strings.HasPrefix(version, "file:") {
		version = ""
	}

	return name, version, commit, nil
}

// collectBunDeclarations returns the dependencies each workspace declares, root included, indexed by the key of the
// "packages" entry they resolve to.
func collectBunDeclarations(lockfile BunLockfile) map[string][]bunDeclaration {
	declarations := make(map[string][]bunDeclaration)

	for _, workspacePath := range slices.Sorted(maps.Keys(lockfile.Workspaces)) {
		workspace := lockfile.Workspaces[workspacePath]

		names := make(map[string]bool)
		for _, section := range []map[string]string{workspace.Dependencies, workspace.OptionalDependencies, workspace.DevDependencies} {
			for name := range section {
				names[name] = true
			}
		}

		for name := range names {
			seen := make(map[string]bool)
			targetVersions := make([]string, 0)
			targetVersions = appendBunTargetVersion(targetVersions, seen, workspace.Dependencies[name])
			targetVersions = appendBunTargetVersion(targetVersions, seen, workspace.OptionalDependencies[name])
			targetVersions = appendBunTargetVersion(targetVersions, seen, workspace.DevDependencies[name])
			slices.Sort(targetVersions)

			packageKey := bunPackageKey(lockfile, workspacePath, name)
			declarations[packageKey] = append(declarations[packageKey], bunDeclaration{
				name:           name,
				workspacePath:  workspacePath,
				targetVersions: targetVersions,
			})
		}
	}

	return declarations
}

// bunPackageKey returns the key of the "packages" entry a workspace's dependency resolves to. Bun hoists packages under
// "<dependency>", and only adds "<workspace name>/<dependency>" when a workspace needs another version.
func bunPackageKey(lockfile BunLockfile, workspacePath string, name string) string {
	if workspacePath != "" {
		nestedKey := lockfile.Workspaces[workspacePath].Name + "/" + name
		if _, ok := lockfile.Packages[nestedKey]; ok {
			return nestedKey
		}
	}

	return name
}

func appendBunTargetVersion(targetVersions []string, seen map[string]bool, version string) []string {
	if version == "" || seen[version] {
		return targetVersions
	}

	seen[version] = true

	return append(targetVersions, version)
}

func (e BunLockExtractor) Extract(f extractor.DepFile, context extractor.ScanContext) ([]extractor.PackageDetails, error) {
	content, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("could not read bun.lock: %w", err)
	}

	// Normalize CRLF to LF and JSONC-sanitize once, then reuse the same buffer for
	// both unmarshalling and position scanning so byte/line offsets stay internally
	// consistent. jsonc.ToJSONInPlace is length- and line-preserving (it blanks
	// comments and trailing commas to spaces).
	normalized := bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n"))
	sanitized := jsonc.ToJSONInPlace(normalized)

	var parsed BunLockfile
	if err := json.Unmarshal(sanitized, &parsed); err != nil {
		return nil, fmt.Errorf("could not parse bun.lock: %w", err)
	}

	positions := fileposition.InBunLockPackages(sanitized)
	declarations := collectBunDeclarations(parsed)

	packages := make([]extractor.PackageDetails, 0, len(parsed.Packages))
	for packageKey, tuple := range parsed.Packages {
		name, version, commit, err := structureBunPackageDetails(tuple)
		if err != nil || name == "" {
			continue
		}
		if strings.HasPrefix(version, "workspace:") {
			continue
		}

		blockLocation := positions[packageKey]
		blockLocation.Filename = f.Path()

		basePackage := extractor.PackageDetails{
			Name:           name,
			Version:        version,
			Commit:         commit,
			TargetVersions: []string{},
			Ecosystem:      models.EcosystemNPM,
			PackageManager: bunPackageManager,
			BlockLocation:  blockLocation,
			LocationRole:   models.LocationRoleLockfile,
		}

		// Create one package per declaring workspace, so that each gets the location of its own package.json.
		// They are merged before creating the SBOM.
		isDeclared := false
		for _, declaration := range declarations[packageKey] {
			// An aliased dependency is declared under another name than the package it resolves to
			if declaration.name != name {
				continue
			}
			isDeclared = true

			declaredPackage := basePackage
			declaredPackage.TargetVersions = declaration.targetVersions
			if declaration.workspacePath != "" {
				declaredPackage.NameLocation = &models.FilePosition{Filename: declaration.workspacePath}
			}
			packages = append(packages, declaredPackage)
		}
		if !isDeclared {
			packages = append(packages, basePackage)
		}
	}

	return packages, nil
}

var BunExtractor = BunLockExtractor{
	extractor.WithMatcher{Matchers: []extractor.Matcher{&PackageJSONMatcher{}}},
}

func ParseBunLock(pathToLockfile string) ([]extractor.PackageDetails, error) {
	return extractor.ExtractFromFile(pathToLockfile, BunExtractor)
}

//nolint:gochecknoinits
func init() {
	extractor.RegisterExtractor(models.BunFilePath, BunExtractor)
}
