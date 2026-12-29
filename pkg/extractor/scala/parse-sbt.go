package scala

import (
	"fmt"
	"path/filepath"
	"slices"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
)

type SbtExtractor struct{}

func (e SbtExtractor) ShouldExtract(path string) bool {
	_, ok := candidateBuildRootDir(filepath.Clean(path))

	return ok
}

func (e SbtExtractor) IsOfficiallySupported() bool {
	return true
}

func (e SbtExtractor) PackageManager() models.PackageManager {
	return models.Sbt
}

func (e SbtExtractor) Extract(f extractor.DepFile, context extractor.ScanContext) ([]extractor.PackageDetails, error) {
	cleanPath := filepath.Clean(f.Path())
	rootDir, ok := candidateBuildRootDir(cleanPath)
	if !ok || !isBuildRootTrigger(cleanPath, context.RootDir, context.IsPathExcluded) {
		return []extractor.PackageDetails{}, nil
	}

	root, err := collectBuildRoot(rootDir, context.IsPathExcluded)
	if err != nil {
		return []extractor.PackageDetails{}, fmt.Errorf("could not extract from %s: %w", f.Path(), err)
	}

	if context.IsPathExcluded != nil {
		root.SbtFiles = slices.DeleteFunc(root.SbtFiles, context.IsPathExcluded)
		root.ProjectScalaFiles = slices.DeleteFunc(root.ProjectScalaFiles, context.IsPathExcluded)
	}

	build, err := ParseBuildRoot(root)
	if err != nil {
		return []extractor.PackageDetails{}, fmt.Errorf("could not extract from %s: %w", f.Path(), err)
	}
	defer build.Close()

	pkgs := ExtractDependencies(build, context.Reporter)
	if pkgs == nil {
		return []extractor.PackageDetails{}, nil
	}

	return pkgs, nil
}

// GetArtifact implements extractor.ArtifactExtractor so active build.sbt roots
// appear as file-type SBOM components in GetBuildFileTrees even when no package
// occurrence is located directly in build.sbt.
func (e SbtExtractor) GetArtifact(f extractor.DepFile, context extractor.ScanContext) (*models.ScannedArtifact, error) {
	cleanPath := filepath.Clean(f.Path())
	if filepath.Base(cleanPath) != models.SbtBuildFilePath.String() || !IsBuildRootTrigger(cleanPath, context.RootDir) {
		return nil, extractor.ErrSkipArtifact
	}

	return nil, nil
}

var _ extractor.Extractor = SbtExtractor{}
var _ extractor.ArtifactExtractor = SbtExtractor{}

//nolint:gochecknoinits
func init() {
	extractor.RegisterExtractor(models.SbtBuildFilePath, SbtExtractor{})
}

func ParseSbt(pathToLockfile string) ([]extractor.PackageDetails, error) {
	return extractor.ExtractFromFile(pathToLockfile, SbtExtractor{})
}
