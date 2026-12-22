package scala

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
)

const (
	pomBuildIdentifier   = "PomBuild"
	sbtPomReaderArtifact = "sbt-pom-reader"
)

var (
	pomBuildLiteral     = []byte(pomBuildIdentifier)
	sbtPomReaderLiteral = []byte(sbtPomReaderArtifact)
)

// IsPomBuild reports whether rootDir uses sbt-pom-reader / PomBuild to delegate
// dependency resolution to pom.xml (e.g., hybrid Maven+sbt repos such as Apache Spark).
func IsPomBuild(rootDir string) bool {
	cleanRoot := filepath.Clean(rootDir)
	projectDir := filepath.Join(cleanRoot, projectDirName)

	candidates := collectFilesBySuffix(cleanRoot, ".sbt")
	candidates = append(candidates, collectFilesBySuffix(projectDir, ".scala")...)
	candidates = append(candidates, collectFilesBySuffix(projectDir, ".sbt")...)

	for _, path := range candidates {
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if contentHasPomBuild(content) {
			return true
		}
	}

	return false
}

func contentHasPomBuild(content []byte) bool {
	if !bytes.Contains(content, pomBuildLiteral) && !bytes.Contains(content, sbtPomReaderLiteral) {
		return false
	}

	tree, err := ParseScala(content)
	if err != nil {
		return false
	}
	defer tree.Close()

	return nodeContainsPomBuild(tree.RootNode(), content)
}

func nodeContainsPomBuild(node *treesitter.Node, src []byte) bool {
	if node == nil {
		return false
	}

	kind := node.Kind()
	if kind == "comment" || kind == "block_comment" || kind == "xml_comment" {
		return false
	}

	switch kind {
	case "identifier", "type_identifier":
		text := strings.Trim(node.Utf8Text(src), "`")
		if text == pomBuildIdentifier {
			return true
		}
	case "string", "interpolated_string":
		if strings.Contains(node.Utf8Text(src), sbtPomReaderArtifact) {
			return true
		}
	}

	for i := range node.ChildCount() {
		if nodeContainsPomBuild(node.Child(i), src) {
			return true
		}
	}

	return false
}

func collectFilesBySuffix(dir string, suffix string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	var files []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		fullPath := filepath.Join(dir, name)
		if isRegularFile(fullPath) {
			files = append(files, fullPath)
		}
	}

	return files
}
