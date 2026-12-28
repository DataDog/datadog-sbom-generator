package scala

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
	tree_sitter_scala "github.com/tree-sitter/tree-sitter-scala/bindings/go"
)

var scalaLanguage = treesitter.NewLanguage(tree_sitter_scala.Language())

// ParseScala parses Scala or sbt source code with tree-sitter-scala.
// It returns partial trees on recoverable syntax errors rather than failing.
// Callers must call Close() on the returned tree.
func ParseScala(src []byte) (*treesitter.Tree, error) {
	parser := treesitter.NewParser()
	defer parser.Close()

	if err := parser.SetLanguage(scalaLanguage); err != nil {
		return nil, fmt.Errorf("failed to set tree-sitter Scala language on parser: %w", err)
	}

	tree := parser.Parse(src, nil)
	if tree == nil {
		return nil, errors.New("tree-sitter failed to parse Scala source")
	}

	return tree, nil
}

// ParsedFile holds a parsed Scala or sbt source file and its tree-sitter AST.
type ParsedFile struct {
	Path   string
	Source []byte
	Tree   *treesitter.Tree
	IsSbt  bool
}

// RootNode returns the root syntax node of the parsed file, or nil if closed.
func (f *ParsedFile) RootNode() *treesitter.Node {
	if f == nil || f.Tree == nil {
		return nil
	}

	return f.Tree.RootNode()
}

// ParsedBuild holds all parsed project/*.scala, project/*.sbt, and root *.sbt files for an sbt BuildRoot.
type ParsedBuild struct {
	Root            BuildRoot
	ProjectFiles    []*ParsedFile
	ProjectSbtFiles []*ParsedFile
	SbtFiles        []*ParsedFile
}

// ParseBuildRoot reads and parses all project/*.scala, project/*.sbt, and root *.sbt files for root.
// It defensively skips any file under project/project/ (and project/plugins.sbt when passed in SbtFiles/ProjectScalaFiles).
// Callers must call Close() on the returned ParsedBuild.
func ParseBuildRoot(root BuildRoot) (*ParsedBuild, error) {
	build := &ParsedBuild{Root: root}

	var err error
	if build.ProjectFiles, err = parseBuildFiles(root.Dir, root.ProjectScalaFiles, false, true); err != nil {
		build.Close()

		return nil, err
	}
	if build.ProjectSbtFiles, err = parseBuildFiles(root.Dir, root.ProjectSbtFiles, true, false); err != nil {
		build.Close()

		return nil, err
	}
	if build.SbtFiles, err = parseBuildFiles(root.Dir, root.SbtFiles, true, true); err != nil {
		build.Close()

		return nil, err
	}

	return build, nil
}

// Close releases all underlying tree-sitter trees. It is nil-safe and idempotent.
func (b *ParsedBuild) Close() {
	if b == nil {
		return
	}
	closeParsedFiles(b.ProjectFiles)
	closeParsedFiles(b.ProjectSbtFiles)
	closeParsedFiles(b.SbtFiles)
}

func parseBuildFiles(rootDir string, paths []string, isSbt bool, skipPluginsSbt bool) ([]*ParsedFile, error) {
	files := make([]*ParsedFile, 0, len(paths))
	for _, p := range paths {
		if shouldSkipBuildFile(rootDir, p, skipPluginsSbt) {
			continue
		}
		cleanPath := filepath.Clean(p)
		src, err := os.ReadFile(cleanPath)
		if err != nil {
			closeParsedFiles(files)

			return nil, fmt.Errorf("could not extract from %s: %w", cleanPath, err)
		}
		tree, err := ParseScala(src)
		if err != nil {
			closeParsedFiles(files)

			return nil, fmt.Errorf("could not extract from %s: %w", cleanPath, err)
		}
		files = append(files, &ParsedFile{Path: cleanPath, Source: src, Tree: tree, IsSbt: isSbt})
	}

	return files, nil
}

func closeParsedFiles(files []*ParsedFile) {
	for _, f := range files {
		if f != nil && f.Tree != nil {
			f.Tree.Close()
			f.Tree = nil
		}
	}
}

func shouldSkipBuildFile(rootDir string, path string, skipPluginsSbt bool) bool {
	cleanPath := filepath.Clean(path)
	if rootDir != "" {
		if rel, err := filepath.Rel(filepath.Clean(rootDir), cleanPath); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			s := filepath.ToSlash(rel)

			return (skipPluginsSbt && s == "project/plugins.sbt") || s == "project/project" || strings.HasPrefix(s, "project/project/")
		}
	}
	parts := strings.Split(filepath.ToSlash(cleanPath), "/")
	for i := range len(parts) - 1 {
		if parts[i] == projectDirName && parts[i+1] == projectDirName {
			return true
		}
	}

	return skipPluginsSbt && len(parts) >= 2 && parts[len(parts)-2] == projectDirName && parts[len(parts)-1] == "plugins.sbt"
}
