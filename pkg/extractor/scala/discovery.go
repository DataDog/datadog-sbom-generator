package scala

import (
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
	ProjectSbtFiles   []string
	BuildProperties   BuildProperties
}

// CollectBuildRoot gathers the root *.sbt files, project/*.scala files, project/*.sbt files,
// and project/build.properties metadata for a single sbt build root directory.
// Meta-meta builds (project/project/) are intentionally excluded.
// Callers (the scanner walk in Phase 2) drive directory traversal so .gitignore,
// --exclude, and per-file error isolation are preserved.
func CollectBuildRoot(rootDir string) (BuildRoot, error) {
	return collectBuildRoot(rootDir, nil)
}

func collectBuildRoot(rootDir string, isPathExcluded func(path string) bool) (BuildRoot, error) {
	excluded := func(path string) bool {
		return isPathExcluded != nil && isPathExcluded(path)
	}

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
		if excluded(fullPath) || !isRegularFile(fullPath) {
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
			switch {
			case strings.HasSuffix(name, ".scala"):
				fullPath := filepath.Join(projectDir, name)
				if !excluded(fullPath) && isRegularFile(fullPath) {
					root.ProjectScalaFiles = append(root.ProjectScalaFiles, fullPath)
				}
			case strings.HasSuffix(name, ".sbt"):
				fullPath := filepath.Join(projectDir, name)
				if !excluded(fullPath) && isRegularFile(fullPath) {
					root.ProjectSbtFiles = append(root.ProjectSbtFiles, fullPath)
				}
			}
		}
	}

	propsPath := filepath.Join(projectDir, buildPropertiesFileName)
	if !excluded(propsPath) && isRegularFile(propsPath) {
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

// IsBuildRootTrigger reports whether path is the canonical trigger file for an eligible
// non-PomBuild sbt build root within scanRoot:
//   - <dir>/build.sbt when <dir> is not inside an enclosing sbt build root's project/ directory
//   - <dir>/project/build.properties when <dir>/build.sbt does not exist, <dir> is not inside
//     an enclosing sbt build root's project/ directory, and build.properties has an uncommented
//     non-empty sbt.version entry.
//
// Ancestor checks never inspect directories above scanRoot. Callers (the scanner walk in
// Phase 2) drive traversal so .gitignore, --exclude, and per-file error isolation apply.
func IsBuildRootTrigger(path, scanRoot string) bool {
	return isBuildRootTrigger(path, scanRoot, nil)
}

func isBuildRootTrigger(path, scanRoot string, isPathExcluded func(path string) bool) bool {
	cleanPath := filepath.Clean(path)
	rootDir, ok := candidateBuildRootDir(cleanPath)
	if !ok {
		return false
	}

	if buildRootTriggerFile(rootDir) != cleanPath {
		return false
	}
	if isInsideMetaBuild(rootDir, scanRoot) {
		return false
	}

	return !isPomBuild(rootDir, isPathExcluded)
}

func candidateBuildRootDir(cleanPath string) (string, bool) {
	base := filepath.Base(cleanPath)
	if base == models.SbtBuildFilePath.String() {
		return filepath.Dir(cleanPath), true
	}

	if base != buildPropertiesFileName {
		return "", false
	}

	parentDir := filepath.Dir(cleanPath)
	if filepath.Base(parentDir) != projectDirName {
		return "", false
	}

	return filepath.Dir(parentDir), true
}

// buildRootTriggerFile returns the canonical trigger file path for dir when dir directly
// qualifies as an sbt build root, or "" otherwise.
func buildRootTriggerFile(dir string) string {
	buildSbt := filepath.Join(dir, models.SbtBuildFilePath.String())
	if isRegularFile(buildSbt) {
		return buildSbt
	}

	propsPath := filepath.Join(dir, projectDirName, buildPropertiesFileName)
	if !isRegularFile(propsPath) {
		return ""
	}

	props, err := ReadBuildProperties(propsPath)
	if err != nil || !props.HasSbtVersion() {
		return ""
	}

	return propsPath
}

// isInsideMetaBuild reports whether dir is inside an enclosing sbt build root's project/
// directory without inspecting any directory above scanRoot.
func isInsideMetaBuild(dir, scanRoot string) bool {
	if scanRoot == "" {
		return false
	}

	cur := absOrClean(dir)
	bound := absOrClean(scanRoot)

	for {
		rel, err := filepath.Rel(bound, cur)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		if filepath.Base(cur) == projectDirName && buildRootTriggerFile(parent) != "" {
			return true
		}
		cur = parent
	}
}

func absOrClean(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}

	return abs
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)

	return err == nil && info.Mode().IsRegular()
}
