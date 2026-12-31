package python_test

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/python"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type requirementOccurrence struct {
	Version  string
	File     string
	Line     int
	Role     string
	IsDirect bool
}

func requirementOccurrences(t *testing.T, packages []extractor.PackageDetails) map[string]requirementOccurrence {
	t.Helper()

	occurrences := make(map[string]requirementOccurrence, len(packages))
	for _, pkg := range packages {
		if pkg.VersionLocation != nil {
			assert.Equal(t, pkg.BlockLocation.Filename, pkg.VersionLocation.Filename, pkg.Name)
		}
		occurrences[pkg.Name] = requirementOccurrence{
			Version:  pkg.Version,
			File:     filepath.Base(pkg.BlockLocation.Filename),
			Line:     pkg.BlockLocation.Line.Start,
			Role:     pkg.LocationRole,
			IsDirect: pkg.IsDirect,
		}
	}

	return occurrences
}

func TestParseRequirementsTxt_Constraints(t *testing.T) {
	t.Parallel()

	// requirements.txt requires requests without a version and urllib3 with a range, and
	// -c constraints.txt pins both. flask has its own pin, and idna is only a constraint.
	packages, err := python.ParseRequirementsTxt("../fixtures/pip/with-constraints/requirements.txt")
	require.NoError(t, err)

	assert.Equal(t, map[string]requirementOccurrence{
		"requests": {Version: "2.32.3", File: "constraints.txt", Line: 2, Role: models.LocationRoleManifest, IsDirect: true},
		"urllib3":  {Version: "2.5.0", File: "constraints.txt", Line: 3, Role: models.LocationRoleManifest, IsDirect: true},
		"flask":    {Version: "3.0.0", File: "requirements.txt", Line: 4, Role: models.LocationRoleManifest, IsDirect: true},
	}, requirementOccurrences(t, packages))
}

func TestParseRequirementsTxt_ConstraintsOfIncludes(t *testing.T) {
	t.Parallel()

	// requirements.txt names -c constraints.txt and includes base.txt, which requires requests
	// without a version: the constraints apply to it too. requirements.txt requires flask with a
	// wildcard, which constraints.txt pins exactly.
	packages, err := python.ParseRequirementsTxt("../fixtures/pip/with-included-constraints/requirements.txt")
	require.NoError(t, err)

	assert.Equal(t, map[string]requirementOccurrence{
		"requests": {Version: "2.32.3", File: "constraints.txt", Line: 1, Role: models.LocationRoleManifest, IsDirect: true},
		"flask":    {Version: "2.3.3", File: "constraints.txt", Line: 2, Role: models.LocationRoleManifest, IsDirect: true},
	}, requirementOccurrences(t, packages))
}

func TestParseRequirementsTxt_ConstraintsCollapseOnPinnedRequirement(t *testing.T) {
	t.Parallel()

	// prod.txt requires requests without a version and dev.txt pins the version that
	// constraints.txt pins. They are one package, in both groups, located on dev.txt's pin.
	packages, err := python.ParseRequirementsTxt("../fixtures/pip/with-split-constraints/requirements.txt")
	require.NoError(t, err)

	assert.Equal(t, map[string]requirementOccurrence{
		"requests": {Version: "2.32.3", File: "dev.txt", Line: 1, Role: models.LocationRoleManifest, IsDirect: true},
	}, requirementOccurrences(t, packages))
	require.Len(t, packages, 1)
	assert.ElementsMatch(t, []string{"prod", "dev"}, packages[0].DepGroups)
}

func TestParseRequirementsTxt_NestedConstraints(t *testing.T) {
	t.Parallel()

	// constraints.txt only names -c base.txt, which pins requests and names constraints.txt
	// back: the pin is followed, and the cycle doesn't loop.
	packages, err := python.ParseRequirementsTxt("../fixtures/pip/with-nested-constraints/requirements.txt")
	require.NoError(t, err)

	assert.Equal(t, map[string]requirementOccurrence{
		"requests": {Version: "2.32.3", File: "base.txt", Line: 1, Role: models.LocationRoleManifest, IsDirect: true},
	}, requirementOccurrences(t, packages))
}

func TestParseRequirementsTxt_InexactConstraints(t *testing.T) {
	t.Parallel()

	// constraints.txt pins requests with a wildcard, which allows several versions, and urllib3
	// under a marker that excludes the requirement's. Neither tells the installed version, so
	// both stay as requirements.txt declares them.
	packages, err := python.ParseRequirementsTxt("../fixtures/pip/with-inexact-constraints/requirements.txt")
	require.NoError(t, err)

	assert.Equal(t, map[string]requirementOccurrence{
		"requests": {Version: "", File: "requirements.txt", Line: 2, Role: models.LocationRoleManifest, IsDirect: true},
		"urllib3":  {Version: "2.0", File: "requirements.txt", Line: 3, Role: models.LocationRoleManifest, IsDirect: true},
	}, requirementOccurrences(t, packages))
}

func TestParseRequirementsTxt_CompiledWithInFileConstraints(t *testing.T) {
	t.Parallel()

	// requirements.in has --constraint=base_image_constraints.txt, which pins pyarrow (required
	// there without a version) and cryptography (pulled in by ray). ray's own pin in requirements.in
	// wins over the constraint, and numpy has no constraint.
	packages, err := python.ParseRequirementsTxt("../fixtures/pip/with-constraints-in-file/requirements.txt")
	require.NoError(t, err)

	occurrences := requirementOccurrences(t, packages)
	for name, occurrence := range occurrences {
		// IsDirect comes from pip-compile's "# via" comments and is not what this test is about.
		occurrence.IsDirect = false
		occurrences[name] = occurrence
	}
	assert.Equal(t, map[string]requirementOccurrence{
		"cryptography": {Version: "45.0.7", File: "base_image_constraints.txt", Line: 2, Role: models.LocationRoleManifest},
		"pyarrow":      {Version: "19.0.1", File: "base_image_constraints.txt", Line: 3, Role: models.LocationRoleManifest},
		"ray":          {Version: "2.54.0", File: "requirements.in", Line: 3, Role: models.LocationRoleManifest},
		"numpy":        {Version: "2.3.1", File: "requirements.in", Line: 5, Role: models.LocationRoleManifest},
	}, occurrences)
}
