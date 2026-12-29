package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-sbom-generator/internal/config"
	"github.com/DataDog/datadog-sbom-generator/internal/customgitignore"
	"github.com/DataDog/datadog-sbom-generator/internal/output"
	"github.com/DataDog/datadog-sbom-generator/internal/utility/fileposition"
	"github.com/DataDog/datadog-sbom-generator/internal/utility/purl"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"

	// Import all language-specific lockfile packages to register their extractors
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/cpp"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/dart"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/dotnet"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/elixir"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/githubactions"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/golang"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/java"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/javascript"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/php"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/python"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/renv"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/ruby"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/rust"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/swift"
	_ "github.com/DataDog/datadog-sbom-generator/pkg/extractor/system"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
	"github.com/DataDog/datadog-sbom-generator/pkg/reachability"
	"github.com/DataDog/datadog-sbom-generator/pkg/reporter"

	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
)

type ScannerActions struct {
	DirectoryPaths      []string
	ExcludePaths        []string
	ExcludeEcosystems   []string
	ExcludePackages     []string
	Recursive           bool
	NoIgnore            bool
	Reachability        bool
	Debug               bool
	EnableParsers       []string
	ManifestParsers     bool
	ResolveCodeowners   bool
	DDEnvVars           DDEnvVars
	ExitOnConfigFailure bool
	// ExtractArtifactIds controls whether build file artifact IDs and dependency
	// relationships are extracted and included in the SBOM. When true, extractors
	// that implement ArtifactExtractor produce ScannedArtifact entries.
	// When false, ScannedArtifact entries are never produced.
	ExtractArtifactIds bool
	// MavenExpandBOMs resolves Maven versions from downloaded parents and every imported BOM, as Maven's effective POM.
	MavenExpandBOMs bool
}

type DDEnvVars struct {
	BaseURL  string
	JwtToken string
}

// NoDirectoryPathsFoundErr for when no directory paths are provided to scan.
//
//nolint:errname,stylecheck // Would require version major bump to change
var NoDirectoryPathsFoundErr = errors.New("no directory paths provided to scan")

// NoPackagesFoundErr for when no packages are found during a scan.
//
//nolint:errname,stylecheck // Would require version major bump to change
var NoPackagesFoundErr = errors.New("no packages found in scan")

// VulnerabilitiesFoundErr includes both vulnerabilities being found or license violations being found,
// however, will not be raised if only uncalled vulnerabilities are found.
//
//nolint:errname,stylecheck // Would require version major bump to change
var VulnerabilitiesFoundErr = errors.New("vulnerabilities found")

// ErrAPIFailed is kept in scanner for compatibility; the canonical sentinel
// lives in models.
var ErrAPIFailed = models.ErrAPIFailed

// scanDir walks through the given directory to try to find any relevant files
// These include:
//   - Any lockfiles with scanLockfile
func scanDir(r reporter.Reporter, dir string, repoRoot string, recursive bool, useGitIgnore bool, enabledParsers map[string]bool, cliExcludePaths []string, configExcludePaths []string, configExcludeEcosystems []string, extractArtifacts bool, mavenExpandBOMs bool) ([]extractor.PackageDetails, []models.ScannedArtifact, error) {
	scanRoot := dir
	// Normalize the scan root once before exclusion matching.
	if absPath, err := filepath.Abs(dir); err == nil {
		scanRoot = absPath
	}

	var ignoreMatcher *gitIgnoreMatcher
	if useGitIgnore {
		var err error
		ignoreMatcher, err = parseGitIgnores(dir, recursive)
		if err != nil {
			r.Errorf("Unable to parse git ignores: %v\n", err)
			useGitIgnore = false
		}
	}

	root := true

	isPathExcluded := func(p string) bool {
		absPath, err := filepath.Abs(p)
		if err != nil {
			return false
		}

		if useGitIgnore {
			if match, err := ignoreMatcher.match(absPath, false); err == nil && match {
				return true
			}
			for parent := filepath.Dir(absPath); parent != absPath; parent = filepath.Dir(parent) {
				rel, relErr := filepath.Rel(ignoreMatcher.repoPath, parent)
				if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					break
				}
				if match, err := ignoreMatcher.match(parent, true); err == nil && match {
					return true
				}
			}
		}

		match, err := matchExclusion(r, scanRoot, repoRoot, absPath, cliExcludePaths, configExcludePaths)
		if err != nil {
			r.Warnf("Failed exclusion of path %s: %v\n", absPath, err)
		}

		return match != nil
	}

	var scannedPackages []extractor.PackageDetails
	var scannedArtifacts []models.ScannedArtifact

	return scannedPackages, scannedArtifacts, filepath.WalkDir(dir, func(rawPath string, info os.DirEntry, err error) error {
		if err != nil {
			r.Infof("Failed to walk %s: %v\n", rawPath, err)
			return err
		}

		path, err := filepath.Abs(rawPath)

		if err != nil {
			r.Errorf("Failed to walk path %s\n", err)
			return err
		}

		if useGitIgnore {
			match, err := ignoreMatcher.match(path, info.IsDir())
			if err != nil {
				r.Infof("Failed to resolve gitignore for %s: %v\n", path, err)
				// Don't skip if we can't parse now - potentially noisy for directories with lots of items
			} else if match {
				if root { // Don't silently skip if the argument file was ignored.
					r.Errorf("%s was not scanned because it is excluded by a .gitignore file. Use --no-ignore to scan it.\n", path)
				}
				if info.IsDir() {
					return filepath.SkipDir
				}

				return nil
			}
		}

		if info.IsDir() && info.Name() == ".git" {
			return filepath.SkipDir
		}

		if !info.IsDir() {
			if ext, _ := extractor.FindExtractor(path, enabledParsers); ext != nil {
				if excluded, eco := matchEcosystemExclusion(ext, configExcludeEcosystems); excluded {
					r.Infof("Skipping %s with config ecosystem exclusion rule: %s\n", path, eco)
					return nil
				}

				match, err := matchExclusion(r, scanRoot, repoRoot, path, cliExcludePaths, configExcludePaths)
				if err != nil {
					r.Warnf("Failed exclusion of path %s: %v\n", path, err)
				}
				if match != nil {
					if match.source == exclusionSourceConfig {
						r.Infof("Skipping %s with config exclusion rule: %s\n", path, match.pattern)
					} else {
						r.Infof("Skipping %s with exclusion rule: %s\n", path, match.pattern)
					}

					return nil
				}

				context := extractor.ScanContext{EnabledParsers: enabledParsers, RootDir: dir, Reporter: r, ExtractArtifactIds: extractArtifacts, MavenExpandBOMs: mavenExpandBOMs, IsPathExcluded: isPathExcluded}
				pkgs, artifact, err := scanLockfile(path, context)
				if err != nil {
					r.Warnf("Attempted to scan lockfile but failed: %s (%v)\n", path, err.Error())
				}
				scannedPackages = append(scannedPackages, pkgs...)
				if artifact != nil {
					scannedArtifacts = append(scannedArtifacts, *artifact)
				}
			}
		}

		if !root && !recursive && info.IsDir() {
			return filepath.SkipDir
		}
		root = false

		return nil
	})
}

type gitIgnoreMatcher struct {
	matcher  gitignore.Matcher
	repoPath string
}

func parseGitIgnores(path string, recursive bool) (*gitIgnoreMatcher, error) {
	patterns, repoRootPath, err := customgitignore.ParseGitIgnores(path, recursive)
	if err != nil {
		return nil, err
	}

	matcher := gitignore.NewMatcher(patterns)

	return &gitIgnoreMatcher{matcher: matcher, repoPath: repoRootPath}, nil
}

// gitIgnoreMatcher.match will return true if the file/directory matches a gitignore entry
// i.e. true if it should be ignored
func (m *gitIgnoreMatcher) match(absPath string, isDir bool) (bool, error) {
	pathInGit, err := filepath.Rel(m.repoPath, absPath)
	if err != nil {
		return false, err
	}
	// must prepend "." to paths because of how gitignore.ReadPatterns interprets paths
	pathInGitSep := []string{"."}
	if pathInGit != "." { // don't make the path "./."
		pathInGitSep = append(pathInGitSep, strings.Split(pathInGit, string(filepath.Separator))...)
	}

	return m.matcher.Match(pathInGitSep, isDir), nil
}

// scanLockfile will load, identify, and parse the lockfile path passed in, and add the dependencies specified
// within to `query`
func scanLockfile(path string, context extractor.ScanContext) (extractor.Packages, *models.ScannedArtifact, error) {
	var err error
	var parsedLockfile extractor.Lockfile

	file, err := extractor.OpenLocalDepFile(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	parsedLockfile, err = extractor.ExtractDeps(file, context)
	if err != nil {
		return nil, nil, err
	}

	context.Reporter.Verbosef(
		"Scanned %s file and found %d %s\n",
		path,
		len(parsedLockfile.Packages),
		output.Form(len(parsedLockfile.Packages), "package", "packages"),
	)

	for i := range parsedLockfile.Packages {
		parsedLockfile.Packages[i].Source = models.SourceInfo{
			Path: path,
		}
	}

	return parsedLockfile.Packages, parsedLockfile.Artifact, nil
}

func initializeEnabledParsers(enabledParsers []string, r reporter.Reporter) map[string]bool {
	result := make(map[string]bool)

	if len(enabledParsers) == 0 {
		// If the list is empty, it means the flag is not set on the CLI, everything should be enabled
		for _, parser := range extractor.ListExtractorNames() {
			result[parser] = true
		}
	} else {
		// We allow users to pass languages to bulk enable parsers for that language
		// If a parser is directly passed (do not match a language, we pass it as it)
		expandedParsers := extractor.ExpandLanguagesAndPackageManagersToExtractors(enabledParsers)
		for _, parser := range expandedParsers {
			if extractor.IsSupportedExtractor(parser) {
				result[parser] = true
				r.Verbosef("[parser] Enabling: %s\n", parser)
			} else {
				r.Warnf("[parser] '%s' is not supported, ignoring\n", parser)
			}
		}
	}

	return result
}

// DoScan Perform datadog-sbom-generator scan action, with optional reporter to output information
func DoScan(actions ScannerActions, r reporter.Reporter) (models.VulnerabilityResults, error) {
	if len(actions.DirectoryPaths) == 0 {
		return models.VulnerabilityResults{}, NoDirectoryPathsFoundErr
	}

	enabledParsers := initializeEnabledParsers(actions.EnableParsers, r)
	if actions.ManifestParsers && len(actions.EnableParsers) == 0 {
		for _, name := range extractor.ListManifestExtractorNames() {
			enabledParsers[name] = true
		}
	}

	if r == nil {
		r = &reporter.VoidReporter{}
	}

	exclusions, repoRoot, err := config.FetchExclusions(actions.DirectoryPaths[0], actions.DDEnvVars.BaseURL, actions.DDEnvVars.JwtToken, actions.ExitOnConfigFailure, r)
	if err != nil {
		if errors.Is(err, models.ErrAPIFailed) {
			return models.VulnerabilityResults{}, ErrAPIFailed
		}
		r.Warnf("[config] Failed to resolve exclusions: %v\n", err)
	}

	config.ValidateEcosystemExclusions("cli", "--exclude-ecosystem", actions.ExcludeEcosystems, r)
	config.ValidatePackageExclusions("cli", "--exclude-package", actions.ExcludePackages, r)

	excludeEcosystems := append(append([]string{}, exclusions.Ecosystems...), actions.ExcludeEcosystems...)
	excludePackages := append(append([]string{}, exclusions.Packages...), actions.ExcludePackages...)

	var scannedPackages []extractor.PackageDetails
	var scannedArtifacts []models.ScannedArtifact

	if actions.Debug {
		os.Setenv("debug", "true")
	}

	for _, dir := range actions.DirectoryPaths {
		absolutePath := dir
		if absPath, err := filepath.Abs(dir); err == nil {
			absolutePath = absPath
		}
		r.Infof("Scanning directory '%s', resolved absolute path '%s'\n", dir, absolutePath)
		pkgs, artifacts, err := scanDir(r, dir, repoRoot, actions.Recursive, !actions.NoIgnore, enabledParsers, actions.ExcludePaths, exclusions.Paths, excludeEcosystems, actions.ExtractArtifactIds, actions.MavenExpandBOMs)
		if err != nil {
			return models.VulnerabilityResults{}, err
		}
		pkgs = java.ScopeVersionConstraints(r, pkgs)

		var owners *repositoryCodeowners
		if actions.ResolveCodeowners {
			owners, err = loadRepositoryCodeowners(dir)
			if err != nil {
				reporter.AlwaysWarnf(r, "[codeowners] Ownership unavailable for %s: %v\n", dir, err)
			}
		}

		// Transforming any path into a relative path to the scanned directory path
		for index, pkg := range pkgs {
			if owners != nil {
				pkgs[index].Codeowners, err = owners.teamsForFile(pkg.BlockLocation.Filename)
				if err != nil {
					reporter.AlwaysWarnf(r, "[codeowners] Ownership unavailable for %s: %v\n", pkg.BlockLocation.Filename, err)
				}
			}
			pkgs[index].Source.Path = fileposition.ToRelativePath(dir, pkg.Source.Path)
			pkgs[index].BlockLocation.Filename = fileposition.ToRelativePath(dir, pkg.BlockLocation.Filename)

			if pkgs[index].NameLocation != nil {
				pkgs[index].NameLocation.Filename = fileposition.ToRelativePath(dir, pkg.NameLocation.Filename)
			}

			if pkgs[index].VersionLocation != nil {
				pkgs[index].VersionLocation.Filename = fileposition.ToRelativePath(dir, pkg.VersionLocation.Filename)
			}

			if pkgs[index].NamespaceLocation != nil {
				pkgs[index].NamespaceLocation.Filename = fileposition.ToRelativePath(dir, pkg.NamespaceLocation.Filename)
			}
		}
		for index, artifact := range artifacts {
			artifacts[index].Filename = fileposition.ToRelativePath(dir, artifact.Filename)
			if artifact.DependsOn != nil {
				artifacts[index].DependsOn.Filename = fileposition.ToRelativePath(dir, artifact.DependsOn.Filename)
			}
			for i, dep := range artifact.ProjectDeps {
				artifacts[index].ProjectDeps[i].Filename = fileposition.ToRelativePath(dir, dep.Filename)
			}
		}
		scannedPackages = append(scannedPackages, pkgs...)
		scannedArtifacts = append(scannedArtifacts, artifacts...)
	}

	if len(scannedPackages) == 0 {
		return models.VulnerabilityResults{}, NoPackagesFoundErr
	}

	scannedPackages, droppedReasons := sanitizeScannedPackages(scannedPackages)
	if len(droppedReasons) > 0 {
		r.Warnf("Note that some scanned packages were dropped:")
		for _, reason := range droppedReasons {
			r.Warnf(" - %s", reason)
		}
	}

	scannedPackages = filterIgnoredPackages(r, scannedPackages, excludePackages)
	if len(scannedPackages) == 0 {
		return models.VulnerabilityResults{}, NoPackagesFoundErr
	}

	purlsForDirectPackages := getDirectPackagePurls(scannedPackages)

	var reachabilityAnalysis models.ReachabilityAnalysis
	if actions.Reachability {
		reachabilityAnalysis = reachability.PerformReachabilityAnalysis(r, purlsForDirectPackages, actions.DirectoryPaths, actions.ExcludePaths, repoRoot, exclusions.Paths, actions.DDEnvVars.BaseURL, actions.DDEnvVars.JwtToken, !actions.NoIgnore, actions.Recursive)
	} else {
		r.Infof("[reachability] Reachability analysis is disabled")
	}

	vulnerabilityResults := groupBySource(r, scannedPackages, scannedArtifacts, reachabilityAnalysis)

	return vulnerabilityResults, nil
}

// packageHasRangedVersion checks if the package version is a ranged version
// which we do not support for now.
func packageHasRangedVersion(scannedPackage extractor.PackageDetails) bool {
	return strings.ContainsAny(scannedPackage.Version, ",><")
}

// sanitizeScannedPackages is used to sanitize scanned packages.
// 1. filters out packages that have a ranged value in Version
// 2. creates a PURL for each package and drops the package if it cannot be created
// Packages with VersionRange are allowed through with an empty Version so that
// downstream services can resolve them.
func sanitizeScannedPackages(scannedPackages []extractor.PackageDetails) ([]extractor.PackageDetails, []string) {
	finalPackages := make([]extractor.PackageDetails, 0, len(scannedPackages))
	droppedReasons := make([]string, 0, len(scannedPackages))

	for _, pkg := range scannedPackages {
		if packageHasRangedVersion(pkg) {
			droppedReasons = append(droppedReasons, fmt.Sprintf("package %s has a ranged version %s", pkg.Name, pkg.Version))
			continue
		}
		packageURL, err := purl.FromNameVersionEcosystem(pkg.Name, pkg.Version, string(pkg.Ecosystem))
		if err != nil {
			droppedReasons = append(droppedReasons, fmt.Sprintf("failed to create PURL for %s: %v", pkg.Name, err))
			continue
		}
		pkg.PURL = packageURL.ToString()

		finalPackages = append(finalPackages, pkg)
	}

	return finalPackages, droppedReasons
}

// filterIgnoredPackages drops scanned packages matching a sca.ignore-packages entry
// ("<ecosystem>:<name>") before they reach the generated SBOM.
func filterIgnoredPackages(r reporter.Reporter, scannedPackages []extractor.PackageDetails, configExcludePackages []string) []extractor.PackageDetails {
	if len(configExcludePackages) == 0 {
		return scannedPackages
	}

	finalPackages := make([]extractor.PackageDetails, 0, len(scannedPackages))
	for _, pkg := range scannedPackages {
		if matchPackageExclusion(pkg, configExcludePackages) {
			r.Infof("Skipping %s:%s with config package exclusion rule\n", pkg.Ecosystem, pkg.Name)
			continue
		}

		finalPackages = append(finalPackages, pkg)
	}

	return finalPackages
}

// getDirectPackagePurls returns a list of PURLs for packages that are directly imported.
func getDirectPackagePurls(scannedPackages []extractor.PackageDetails) []string {
	uniquePurls := make(map[string]struct{})
	for _, scannedPackage := range scannedPackages {
		if scannedPackage.IsDirect {
			uniquePurls[scannedPackage.PURL] = struct{}{}
		}
	}

	purls := make([]string, 0, len(uniquePurls))
	for uniquePurl := range uniquePurls {
		purls = append(purls, uniquePurl)
	}

	return purls
}
