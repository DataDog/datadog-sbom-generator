package scala

import (
	"fmt"
	"path/filepath"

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
	if !ok || !IsBuildRootTrigger(cleanPath, context.RootDir) {
		return []extractor.PackageDetails{}, nil
	}

	root, err := CollectBuildRoot(rootDir)
	if err != nil {
		return []extractor.PackageDetails{}, fmt.Errorf("could not extract from %s: %w", f.Path(), err)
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

var _ extractor.Extractor = SbtExtractor{}

//nolint:gochecknoinits
func init() {
	extractor.RegisterExtractor(models.SbtBuildFilePath, SbtExtractor{})
}

func ParseSbt(pathToLockfile string) ([]extractor.PackageDetails, error) {
	return extractor.ExtractFromFile(pathToLockfile, SbtExtractor{})
}
