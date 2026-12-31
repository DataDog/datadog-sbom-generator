package python

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/datadog-sbom-generator/internal/utility/fileposition"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"

	"github.com/BurntSushi/toml"
)

func (e UvLockExtractor) ShouldExtract(path string) bool {
	return filepath.Base(path) == models.UvFilePath.String()
}

func (e UvLockExtractor) IsOfficiallySupported() bool {
	return uvOfficiallySupported
}

func (e UvLockExtractor) PackageManager() models.PackageManager {
	return uvPackageManager
}

func extractNames(deps []uvDependency) map[string]struct{} {
	names := make(map[string]struct{}, len(deps))
	for _, dep := range deps {
		names[dep.Name] = struct{}{}
	}

	return names
}

// This link shows how roots are defined
// https://docs.astral.sh/uv/reference/settings/#build-backend_module-root
func isRoot(pkg *UvLockPackage) bool {
	return pkg.Source.Editable == "." || pkg.Source.Virtual == "."
}

func findRootPackage(allPackages []*UvLockPackage) (*UvLockPackage, error) {
	var rootPackage []*UvLockPackage
	for _, pkg := range allPackages {
		if isRoot(pkg) {
			rootPackage = append(rootPackage, pkg)
		}
	}

	// Lock file must have one root
	// https://github.com/astral-sh/uv/blob/f80ddf10b63c3e7b421ca4658e63f97db1e0378c/crates/uv/src/commands/project/lock.rs#L933-L936
	if len(rootPackage) == 0 {
		return nil, errors.New("no root package found in uv lockfile")
	}
	if len(rootPackage) > 1 {
		return nil, errors.New("uv lockfile cannot have more than one root")
	}

	return rootPackage[0], nil
}

func (e UvLockExtractor) Extract(f extractor.DepFile, context extractor.ScanContext) ([]extractor.PackageDetails, error) {
	var parsedLockfile *UvLockFile

	content, err := io.ReadAll(f)
	if err != nil {
		return []extractor.PackageDetails{}, fmt.Errorf("could not read %s: %w", f.Path(), err)
	}

	_, err = toml.NewDecoder(bytes.NewReader(content)).Decode(&parsedLockfile)
	if err != nil {
		return []extractor.PackageDetails{}, fmt.Errorf("could not extract from %s: %w", f.Path(), err)
	}

	rootPackage, err := findRootPackage(parsedLockfile.Packages)
	if err != nil {
		return []extractor.PackageDetails{}, errors.New("error getting root package")
	}

	// Compute BlockLocation for ALL toml packages (including root) using InTOML
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	allPositions := make([]models.FilePosition, len(parsedLockfile.Packages))
	positionPtrs := make([]*models.FilePosition, len(parsedLockfile.Packages))
	for i := range allPositions {
		positionPtrs[i] = &allPositions[i]
	}

	fileposition.InTOML("[[package]]", "", positionPtrs, lines)

	// This will hold packages we will return
	packages := make([]extractor.PackageDetails, 0, len(parsedLockfile.Packages))
	if rootPackage != nil {
		directDependencies := extractNames(rootPackage.Dependencies)

		devDependencies := make(map[string]struct{})
		for _, deps := range rootPackage.DevDependencies {
			for _, dep := range deps {
				devDependencies[dep.Name] = struct{}{}
			}
		}

		rootDeclarations := declaredDependencies(rootPackage)
		members := workspaceMembers(parsedLockfile)
		atRuntime := runtimeDependencies(parsedLockfile, rootPackage, members)

		for i, lockPackage := range parsedLockfile.Packages {
			// Skip root package because root files describe what it depends on, but isn't itself a dependency
			// https://docs.astral.sh/uv/concepts/projects/layout/
			if isRoot(lockPackage) {
				continue
			}
			// Other workspace members are part of the project too, not dependencies
			if slices.ContainsFunc(members, func(member uvWorkspaceMember) bool { return member.pkg == lockPackage }) {
				continue
			}

			_, commit, _ := strings.Cut(lockPackage.Source.Git, "#")
			_, isDirect := directDependencies[lockPackage.Name]
			_, isDevDependency := devDependencies[lockPackage.Name]

			depGroups := []string{}
			if isDevDependency {
				depGroups = append(depGroups, "dev")
			}

			blockLocation := allPositions[i]
			blockLocation.Filename = f.Path()

			pkgDetails := extractor.PackageDetails{
				Name:           lockPackage.Name,
				Version:        lockPackage.Version,
				Commit:         commit,
				PackageManager: uvPackageManager,
				Ecosystem:      models.EcosystemPyPI,
				IsDirect:       isDirect || isDevDependency,
				BlockLocation:  blockLocation,
				LocationRole:   models.LocationRoleLockfile,
			}

			if len(depGroups) > 0 {
				pkgDetails.DepGroups = depGroups
			}

			memberPackages := membersDeclaring(members, pkgDetails)
			// A package that only workspace members declare is reported once per member that
			// declares it, like it is for the root otherwise. It stays in uv.lock too when the
			// members only declare it as a dev dependency while the workspace needs it at runtime,
			// so that it isn't reported as a dev dependency only.
			declaredByRoot, _ := rootDeclarations.declare(lockPackage.Name, lockPackage.Version)
			declaredForRuntime := slices.ContainsFunc(memberPackages, func(pkg extractor.PackageDetails) bool { return len(pkg.DepGroups) == 0 })
			if declaredByRoot || len(memberPackages) == 0 || (atRuntime[lockPackage] && !declaredForRuntime) {
				packages = append(packages, pkgDetails)
			}
			packages = append(packages, memberPackages...)
		}
	}

	return packages, nil
}

// uvWorkspaceMember is a workspace member other than the root, with the dependencies it declares.
type uvWorkspaceMember struct {
	pkg          *UvLockPackage
	path         string
	declarations uvDeclarations
}

// workspaceMembers returns the workspace members of the lockfile other than the root, sorted by
// path. A member is listed in [manifest] members and its source is its directory.
func workspaceMembers(lockfile *UvLockFile) []uvWorkspaceMember {
	members := make([]uvWorkspaceMember, 0, len(lockfile.Manifest.Members))
	for _, pkg := range lockfile.Packages {
		if isRoot(pkg) || !slices.Contains(lockfile.Manifest.Members, pkg.Name) {
			continue
		}

		path := cmp.Or(pkg.Source.Editable, pkg.Source.Virtual)
		if path == "" {
			continue
		}

		members = append(members, uvWorkspaceMember{pkg: pkg, path: filepath.FromSlash(path), declarations: declaredDependencies(pkg)})
	}

	slices.SortFunc(members, func(a, b uvWorkspaceMember) int { return strings.Compare(a.path, b.path) })

	return members
}

// uvDeclaration is a dependency a workspace package declares: on one version when the lockfile
// resolves several, and whether it is only a dev dependency.
type uvDeclaration struct {
	version string
	devOnly bool
}

// uvDeclarations are the dependencies a workspace package declares, by name.
type uvDeclarations map[string][]uvDeclaration

// declaredDependencies returns the dependencies pkg declares.
func declaredDependencies(pkg *UvLockPackage) uvDeclarations {
	declarations := uvDeclarations{}
	add := func(deps []uvDependency, devOnly bool) {
		for _, dep := range deps {
			declarations[dep.Name] = append(declarations[dep.Name], uvDeclaration{version: dep.Version, devOnly: devOnly})
		}
	}
	add(pkg.Dependencies, false)
	for _, deps := range pkg.OptionalDependencies {
		add(deps, false)
	}
	for _, deps := range pkg.DevDependencies {
		add(deps, true)
	}

	return declarations
}

// declare tells whether the declarations include name at version, and whether only as a dev
// dependency. A declaration without a version is on the only version the lockfile resolves.
func (declarations uvDeclarations) declare(name string, version string) (declared bool, devOnly bool) {
	devOnly = true
	for _, declaration := range declarations[name] {
		if declaration.version != "" && declaration.version != version {
			continue
		}
		declared = true
		devOnly = devOnly && declaration.devOnly
	}

	return declared, declared && devOnly
}

// runtimeDependencies returns the packages that the runtime and optional dependencies of the
// root and the workspace members need, directly or transitively.
func runtimeDependencies(lockfile *UvLockFile, root *UvLockPackage, members []uvWorkspaceMember) map[*UvLockPackage]bool {
	byName := map[string][]*UvLockPackage{}
	for _, pkg := range lockfile.Packages {
		byName[pkg.Name] = append(byName[pkg.Name], pkg)
	}

	needed := map[*UvLockPackage]bool{}
	var need func(pkg *UvLockPackage)
	need = func(pkg *UvLockPackage) {
		deps := slices.Clone(pkg.Dependencies)
		for _, optional := range pkg.OptionalDependencies {
			deps = append(deps, optional...)
		}
		for _, dep := range deps {
			for _, candidate := range byName[dep.Name] {
				if needed[candidate] || (dep.Version != "" && candidate.Version != dep.Version) {
					continue
				}
				needed[candidate] = true
				need(candidate)
			}
		}
	}

	need(root)
	for _, member := range members {
		need(member.pkg)
	}

	return needed
}

// membersDeclaring returns a copy of pkg for each workspace member that declares it. Its name
// location holds the member's directory, for the pyproject.toml matcher to match it against
// that member's pyproject.toml.
func membersDeclaring(members []uvWorkspaceMember, pkg extractor.PackageDetails) []extractor.PackageDetails {
	packages := make([]extractor.PackageDetails, 0, len(members))
	for _, member := range members {
		declared, devOnly := member.declarations.declare(pkg.Name, pkg.Version)
		if !declared {
			continue
		}

		memberPackage := pkg
		memberPackage.IsDirect = true
		memberPackage.DepGroups = nil
		if devOnly {
			memberPackage.DepGroups = []string{"dev"}
		}
		memberPackage.NameLocation = &models.FilePosition{Filename: member.path}
		packages = append(packages, memberPackage)
	}

	return packages
}

var UvExtractor = UvLockExtractor{
	extractor.WithMatcher{Matchers: []extractor.Matcher{&PyprojectTOMLMatcher{}}},
}

func ParseUvLock(pathToLockfile string) ([]extractor.PackageDetails, error) {
	return extractor.ExtractFromFile(pathToLockfile, UvExtractor)
}

//nolint:gochecknoinits
func init() {
	extractor.RegisterExtractor(models.UvFilePath, UvExtractor)
}
