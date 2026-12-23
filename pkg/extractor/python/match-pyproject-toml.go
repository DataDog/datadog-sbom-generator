package python

import (
	"maps"
	"path/filepath"
	"slices"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/reporter"
)

func (m PyprojectTOMLMatcher) GetSourceFile(depFile extractor.DepFile) (extractor.DepFile, error) {
	return depFile.Open("pyproject.toml")
}

// Match matches the packages against the root pyproject.toml, and the packages that a uv
// workspace member declares against that member's pyproject.toml: the uv.lock extractor gives
// those the member's directory as their name location.
func (m PyprojectTOMLMatcher) Match(sourceFile extractor.DepFile, packages []extractor.PackageDetails, context extractor.ScanContext) error {
	var rootIndices []int
	memberIndices := map[string][]int{}
	for i, pkg := range packages {
		if pkg.NameLocation == nil || pkg.NameLocation.Filename == "" {
			rootIndices = append(rootIndices, i)
			continue
		}
		memberIndices[pkg.NameLocation.Filename] = append(memberIndices[pkg.NameLocation.Filename], i)
	}

	// pyproject.toml format is almost the same as Pipfile format, we can reuse its matcher
	if err := matchIndices(sourceFile, packages, rootIndices, context); err != nil {
		return err
	}

	r := reporter.Effective(context.Reporter)
	for _, member := range slices.Sorted(maps.Keys(memberIndices)) {
		indices := memberIndices[member]
		for _, i := range indices {
			packages[i].NameLocation = nil
		}

		memberFile, err := sourceFile.Open(filepath.Join(member, "pyproject.toml"))
		if err != nil {
			r.Warnf("could not open the pyproject.toml of uv workspace member %s: %s\n", member, err)
			continue
		}
		err = matchIndices(memberFile, packages, indices, context)
		memberFile.Close()
		if err != nil {
			r.Warnf("could not match %s: %s\n", memberFile.Path(), err)
		}
	}

	return nil
}

// matchIndices matches the packages at indices against sourceFile.
func matchIndices(sourceFile extractor.DepFile, packages []extractor.PackageDetails, indices []int, context extractor.ScanContext) error {
	if len(indices) == 0 {
		return nil
	}

	subset := make([]extractor.PackageDetails, len(indices))
	for j, i := range indices {
		subset[j] = packages[i]
	}
	err := PipfileMatcher{}.Match(sourceFile, subset, context)
	for j, i := range indices {
		packages[i] = subset[j]
	}

	return err
}

var _ extractor.Matcher = PyprojectTOMLMatcher{}
