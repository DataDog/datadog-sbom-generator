package scala

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-sbom-generator/pkg/models"
)

const (
	projectDirName          = "project"
	buildPropertiesFileName = "build.properties"
)

// BuildRoot describes a single discovered sbt build root and its Phase 2 input files.
type BuildRoot struct {
	Dir               string
	TriggerFile       string
	SbtFiles          []string
	ProjectScalaFiles []string
	BuildProperties   BuildProperties
}

// CollectBuildRoot gathers the root *.sbt files, project/*.scala files, and
// project/build.properties metadata for a single sbt build root directory.
// Meta-meta builds (project/project/) and project/plugins.sbt are intentionally excluded.
func CollectBuildRoot(rootDir string) (BuildRoot, error) {
	cleanDir := filepath.Clean(rootDir)
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return BuildRoot{}, err
	}

	root := BuildRoot{
		Dir: cleanDir,
	}

	sbtBuildName := models.SbtBuildFilePath.String()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".sbt") {
			continue
		}
		fullPath := filepath.Join(cleanDir, name)
		if !isRegularFile(fullPath) {
			continue
		}
		root.SbtFiles = append(root.SbtFiles, fullPath)
		if name == sbtBuildName {
			root.TriggerFile = fullPath
		}
	}

	projectDir := filepath.Join(cleanDir, projectDirName)
	if info, statErr := os.Stat(projectDir); statErr == nil && info.IsDir() {
		projEntries, readErr := os.ReadDir(projectDir)
		if readErr != nil {
			return BuildRoot{}, readErr
		}
		for _, entry := range projEntries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".scala") {
				continue
			}
			fullPath := filepath.Join(projectDir, name)
			if isRegularFile(fullPath) {
				root.ProjectScalaFiles = append(root.ProjectScalaFiles, fullPath)
			}
		}
	}

	propsPath := filepath.Join(projectDir, buildPropertiesFileName)
	if isRegularFile(propsPath) {
		props, readErr := ReadBuildProperties(propsPath)
		if readErr != nil {
			return BuildRoot{}, readErr
		}
		root.BuildProperties = props
		if root.TriggerFile == "" && props.HasSbtVersion() {
			root.TriggerFile = propsPath
		}
	}

	return root, nil
}

// IsBuildRootTrigger reports whether path is the canonical trigger file for an sbt build root:
//   - <dir>/build.sbt when <dir> is not inside an enclosing sbt build root's project/ directory
//   - <dir>/project/build.properties when <dir>/build.sbt does not exist, <dir> is not inside
//     an enclosing sbt build root's project/ directory, and build.properties has an uncommented
//     non-empty sbt.version entry.
func IsBuildRootTrigger(path string) bool {
	cleanPath := filepath.Clean(path)
	if !isRegularFile(cleanPath) {
		return false
	}

	base := filepath.Base(cleanPath)
	if base == models.SbtBuildFilePath.String() {
		return !isInsideMetaBuild(filepath.Dir(cleanPath))
	}

	if base != buildPropertiesFileName {
		return false
	}

	parentDir := filepath.Dir(cleanPath)
	if filepath.Base(parentDir) != projectDirName {
		return false
	}

	rootDir := filepath.Dir(parentDir)
	if isRegularFile(filepath.Join(rootDir, models.SbtBuildFilePath.String())) {
		return false
	}
	if isInsideMetaBuild(rootDir) {
		return false
	}

	props, err := ReadBuildProperties(cleanPath)

	return err == nil && props.HasSbtVersion()
}

// DiscoverBuildRoots walks rootDir and returns every non-PomBuild sbt build root.
// Nested independent builds (e.g., samples/, documentation/) are returned as separate roots,
// while each build root's project/ meta-build subtree is skipped.
func DiscoverBuildRoots(rootDir string) ([]BuildRoot, error) {
	cleanRoot := filepath.Clean(rootDir)
	buildRootDirs := make(map[string]struct{})
	var roots []BuildRoot

	err := filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			return nil
		}
		if path == cleanRoot && isInsideMetaBuild(path) {
			return filepath.SkipDir
		}
		if path != cleanRoot && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if path != cleanRoot && d.Name() == projectDirName {
			if _, parentIsRoot := buildRootDirs[filepath.Dir(path)]; parentIsRoot {
				return filepath.SkipDir
			}
		}

		if !isDirectBuildRoot(path) {
			return nil
		}

		// Record before checking IsPomBuild so a PomBuild root's project/ meta-build
		// is still skipped rather than discovered as a standalone root.
		buildRootDirs[path] = struct{}{}
		if IsPomBuild(path) {
			return nil
		}

		root, collectErr := CollectBuildRoot(path)
		if collectErr != nil {
			return collectErr
		}
		roots = append(roots, root)

		return nil
	})
	if err != nil {
		return nil, err
	}

	return roots, nil
}

func isDirectBuildRoot(dir string) bool {
	if isRegularFile(filepath.Join(dir, models.SbtBuildFilePath.String())) {
		return true
	}

	propsPath := filepath.Join(dir, projectDirName, buildPropertiesFileName)
	if !isRegularFile(propsPath) {
		return false
	}

	props, err := ReadBuildProperties(propsPath)

	return err == nil && props.HasSbtVersion()
}

func isInsideMetaBuild(dir string) bool {
	cur, err := filepath.Abs(dir)
	if err != nil {
		cur = filepath.Clean(dir)
	}

	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		if filepath.Base(cur) == projectDirName && isDirectBuildRoot(parent) {
			return true
		}
		cur = parent
	}
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)

	return err == nil && info.Mode().IsRegular()
}
