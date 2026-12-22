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

// ParsedBuild holds all parsed project/*.scala and root *.sbt files for an sbt BuildRoot.
type ParsedBuild struct {
	Root         BuildRoot
	ProjectFiles []*ParsedFile
	SbtFiles     []*ParsedFile
}

// ParseBuildRoot reads and parses all project/*.scala and root *.sbt files for root.
// It defensively skips project/plugins.sbt and any file under project/project/.
// Callers must call Close() on the returned ParsedBuild.
func ParseBuildRoot(root BuildRoot) (*ParsedBuild, error) {
	build := &ParsedBuild{Root: root}

	for _, path := range root.ProjectScalaFiles {
		if shouldSkipBuildFile(root.Dir, path) {
			continue
		}
		pf, err := parseBuildFile(path, false)
		if err != nil {
			build.Close()

			return nil, err
		}
		build.ProjectFiles = append(build.ProjectFiles, pf)
	}

	for _, path := range root.SbtFiles {
		if shouldSkipBuildFile(root.Dir, path) {
			continue
		}
		pf, err := parseBuildFile(path, true)
		if err != nil {
			build.Close()

			return nil, err
		}
		build.SbtFiles = append(build.SbtFiles, pf)
	}

	return build, nil
}

// Close releases all underlying tree-sitter trees. It is nil-safe and idempotent.
func (b *ParsedBuild) Close() {
	if b == nil {
		return
	}
	for _, f := range b.ProjectFiles {
		if f != nil && f.Tree != nil {
			f.Tree.Close()
			f.Tree = nil
		}
	}
	for _, f := range b.SbtFiles {
		if f != nil && f.Tree != nil {
			f.Tree.Close()
			f.Tree = nil
		}
	}
}

func parseBuildFile(path string, isSbt bool) (*ParsedFile, error) {
	cleanPath := filepath.Clean(path)
	src, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("could not extract from %s: %w", cleanPath, err)
	}

	tree, err := ParseScala(src)
	if err != nil {
		return nil, fmt.Errorf("could not extract from %s: %w", cleanPath, err)
	}

	return &ParsedFile{
		Path:   cleanPath,
		Source: src,
		Tree:   tree,
		IsSbt:  isSbt,
	}, nil
}

func shouldSkipBuildFile(rootDir string, path string) bool {
	cleanPath := filepath.Clean(path)
	if rootDir != "" {
		rel, err := filepath.Rel(filepath.Clean(rootDir), cleanPath)
		if err == nil && !strings.HasPrefix(rel, "..") {
			slashRel := filepath.ToSlash(rel)
			if slashRel == "project/plugins.sbt" ||
				slashRel == "project/project" ||
				strings.HasPrefix(slashRel, "project/project/") {
				return true
			}
		}
	}

	parts := strings.Split(filepath.ToSlash(cleanPath), "/")
	for i := range len(parts) - 1 {
		if parts[i] == projectDirName && parts[i+1] == projectDirName {
			return true
		}
	}
	if len(parts) >= 2 && parts[len(parts)-2] == projectDirName && parts[len(parts)-1] == "plugins.sbt" {
		return true
	}

	return false
}
