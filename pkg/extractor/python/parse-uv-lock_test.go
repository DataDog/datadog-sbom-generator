package python_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/internal/testutil"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/python"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
)

func TestParseUvLock_SinglePackage(t *testing.T) {
	t.Parallel()
	dir, err := os.Getwd()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/uv/single-package.lock"))
	packages, err := python.ParseUvLock(path)
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "requests",
			Version:        "2.32.3",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       true,
		},
		{
			Name:           "certifi",
			Version:        "2025.4.26",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "charset-normalizer",
			Version:        "3.4.2",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "idna",
			Version:        "3.10",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "urllib3",
			Version:        "2.4.0",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
	})
}

func TestParseUvLock_NoPackages(t *testing.T) {
	t.Parallel()

	packages, err := python.ParseUvLock("../fixtures/uv/empty.lock")

	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{})
}

func TestParseUvLock_MultiplePackage(t *testing.T) {
	t.Parallel()
	dir, err := os.Getwd()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/uv/multiple-packages.lock"))
	packages, err := python.ParseUvLock(path)
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "bottle",
			Version:        "0.13.3",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       true,
		},
		{
			Name:           "requests",
			Version:        "2.32.3",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       true,
		},
		{
			Name:           "certifi",
			Version:        "2025.4.26",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "charset-normalizer",
			Version:        "3.4.2",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "idna",
			Version:        "3.10",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "urllib3",
			Version:        "2.4.0",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
	})
}

func TestParseUvLock_DevPackage(t *testing.T) {
	t.Parallel()
	dir, err := os.Getwd()
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	path := filepath.FromSlash(filepath.Join(dir, "../fixtures/uv/dev-package.lock"))
	packages, err := python.ParseUvLock(path)
	if err != nil {
		t.Errorf("Got unexpected error: %v", err)
	}

	testutil.ExpectPackagesWithoutLocations(t, packages, []extractor.PackageDetails{
		{
			Name:           "requests",
			Version:        "2.32.3",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       true,
		},
		{
			Name:           "bottle",
			Version:        "0.13.3",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       true,
		},
		{
			Name:           "pytest",
			Version:        "8.3.5",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       true,
			DepGroups:      []string{"dev"},
		},
		{
			Name:           "certifi",
			Version:        "2025.4.26",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "charset-normalizer",
			Version:        "3.4.2",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "idna",
			Version:        "3.10",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "urllib3",
			Version:        "2.4.0",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "colorama",
			Version:        "0.4.6",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "iniconfig",
			Version:        "2.1.0",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "packaging",
			Version:        "25.0",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
		{
			Name:           "pluggy",
			Version:        "1.6.0",
			PackageManager: models.Uv,
			Ecosystem:      models.EcosystemPyPI,
			IsDirect:       false,
		},
	})
}

func TestParseUvLock_SinglePackage_BlockLocation(t *testing.T) {
	t.Parallel()

	path, err := filepath.Abs("../fixtures/uv/single-package.lock")
	if err != nil {
		t.Fatalf("could not get absolute path: %v", err)
	}

	packages, err := python.ParseUvLock(path)
	if err != nil {
		t.Fatalf("Got unexpected error: %v", err)
	}

	// single-package.lock has 6 [[package]] sections:
	// line 5: certifi, line 14: charset-normalizer, line 36: idna,
	// line 45: requests, line 60: urllib3, line 69: uv (root, skipped)
	// Root package "uv" is skipped, so 5 packages returned.
	assert.Len(t, packages, 5, "expected 5 packages (root skipped)")

	for _, pkg := range packages {
		assert.NotEqual(t, 0, pkg.BlockLocation.Line.Start,
			"expected BlockLocation.Line.Start to be set for package %s", pkg.Name)
		assert.NotEmpty(t, pkg.BlockLocation.Filename,
			"expected BlockLocation.Filename to be set for package %s", pkg.Name)
		assert.Equal(t, path, pkg.BlockLocation.Filename,
			"expected BlockLocation.Filename to match the lockfile path for package %s", pkg.Name)
	}

	// Verify specific positions
	pkgMap := make(map[string]extractor.PackageDetails)
	for _, pkg := range packages {
		pkgMap[pkg.Name] = pkg
	}

	// certifi starts at line 5
	assert.Equal(t, 5, pkgMap["certifi"].BlockLocation.Line.Start)

	// idna starts at line 36
	assert.Equal(t, 36, pkgMap["idna"].BlockLocation.Line.Start)

	// requests starts at line 45
	assert.Equal(t, 45, pkgMap["requests"].BlockLocation.Line.Start)

	// Verify path is absolute
	assert.True(t, filepath.IsAbs(path), "path should be absolute")
}

func TestParseUvLock_Workspace(t *testing.T) {
	t.Parallel()

	// The root declares wandb, mlflow-skinny (optional) and pytest (dev). The train member declares
	// them too, with numpy, and the infra/clusters member declares pydantic. Each declaration is
	// located in its own pyproject.toml, and the members aren't reported as packages.
	packages, err := python.ParseUvLock("../fixtures/pyproject-toml/uv-workspace/uv.lock")
	if err != nil {
		t.Fatalf("Got unexpected error: %v", err)
	}

	root, err := filepath.Abs("../fixtures/pyproject-toml/uv-workspace")
	if err != nil {
		t.Fatalf("Got unexpected error: %v", err)
	}

	type occurrence struct {
		File     string
		Role     string
		IsDirect bool
		IsDev    bool
	}
	occurrences := make([]string, 0, len(packages))
	got := map[string][]occurrence{}
	for _, pkg := range packages {
		file, err := filepath.Rel(root, pkg.BlockLocation.Filename)
		if err != nil {
			t.Fatalf("Got unexpected error: %v", err)
		}
		occurrences = append(occurrences, pkg.Name)
		got[pkg.Name] = append(got[pkg.Name], occurrence{
			File:     filepath.ToSlash(file),
			Role:     pkg.LocationRole,
			IsDirect: pkg.IsDirect,
			IsDev:    models.EcosystemPyPI.IsDevGroup(pkg.DepGroups),
		})
	}
	for name := range got {
		slices.SortFunc(got[name], func(a, b occurrence) int { return strings.Compare(a.File, b.File) })
	}

	manifest := models.LocationRoleManifest
	assert.Equal(t, map[string][]occurrence{
		"wandb": {
			{File: "pyproject.toml", Role: manifest, IsDirect: true},
			{File: "train/pyproject.toml", Role: manifest, IsDirect: true},
		},
		"mlflow-skinny": {
			{File: "pyproject.toml", Role: manifest, IsDirect: true},
			{File: "train/pyproject.toml", Role: manifest, IsDirect: true},
		},
		"pytest": {
			{File: "pyproject.toml", Role: manifest, IsDirect: true, IsDev: true},
			{File: "train/pyproject.toml", Role: manifest, IsDirect: true, IsDev: true},
		},
		"numpy":             {{File: "train/pyproject.toml", Role: manifest, IsDirect: true}},
		"pydantic":          {{File: "infra/clusters/pyproject.toml", Role: manifest, IsDirect: true}},
		"typing-extensions": {{File: "uv.lock", Role: models.LocationRoleLockfile}},
	}, got, "packages: %v", occurrences)
}

func TestParseUvLock_WorkspaceForkedResolution(t *testing.T) {
	t.Parallel()

	// demo-dep resolves to 1.0 below Python 3.12 and to 2.0 otherwise. The root uses both, but the
	// app member only depends on 2.0, so only 2.0 is located in app/pyproject.toml.
	packages, err := python.ParseUvLock("../fixtures/pyproject-toml/uv-workspace-forked/uv.lock")
	if err != nil {
		t.Fatalf("Got unexpected error: %v", err)
	}

	root, err := filepath.Abs("../fixtures/pyproject-toml/uv-workspace-forked")
	if err != nil {
		t.Fatalf("Got unexpected error: %v", err)
	}

	got := map[string][]string{}
	for _, pkg := range packages {
		file, err := filepath.Rel(root, pkg.BlockLocation.Filename)
		if err != nil {
			t.Fatalf("Got unexpected error: %v", err)
		}
		key := pkg.Name + "@" + pkg.Version
		got[key] = append(got[key], filepath.ToSlash(file))
	}
	for key := range got {
		slices.Sort(got[key])
	}

	assert.Equal(t, map[string][]string{
		"demo-dep@1.0": {"pyproject.toml"},
		"demo-dep@2.0": {"app/pyproject.toml", "pyproject.toml"},
	}, got)
}

func TestParseUvLock_WorkspaceMemberDevDependency(t *testing.T) {
	t.Parallel()

	// The tools member declares pytest and urllib3 as dev dependencies only, while the root
	// needs urllib3 at runtime through requests. urllib3 stays in uv.lock as a runtime
	// dependency besides its dev declaration, and pytest is only a dev dependency of tools.
	packages, err := python.ParseUvLock("../fixtures/pyproject-toml/uv-workspace-member-dev/uv.lock")
	if err != nil {
		t.Fatalf("Got unexpected error: %v", err)
	}

	root, err := filepath.Abs("../fixtures/pyproject-toml/uv-workspace-member-dev")
	if err != nil {
		t.Fatalf("Got unexpected error: %v", err)
	}

	got := map[string][]string{}
	for _, pkg := range packages {
		file, err := filepath.Rel(root, pkg.BlockLocation.Filename)
		if err != nil {
			t.Fatalf("Got unexpected error: %v", err)
		}
		occurrence := filepath.ToSlash(file)
		if models.EcosystemPyPI.IsDevGroup(pkg.DepGroups) {
			occurrence += " (dev)"
		}
		got[pkg.Name] = append(got[pkg.Name], occurrence)
	}
	for name := range got {
		slices.Sort(got[name])
	}

	assert.Equal(t, map[string][]string{
		"requests": {"pyproject.toml"},
		"urllib3":  {"tools/pyproject.toml (dev)", "uv.lock"},
		"pytest":   {"tools/pyproject.toml (dev)"},
	}, got)
}
