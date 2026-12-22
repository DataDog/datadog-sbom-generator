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
	addSbtPluginFunc     = "addSbtPlugin"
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

	for _, path := range collectFilesBySuffix(cleanRoot, ".sbt") {
		if fileHasPomBuild(path, false) {
			return true
		}
	}

	metaFiles := collectFilesBySuffix(projectDir, ".scala")
	metaFiles = append(metaFiles, collectFilesBySuffix(projectDir, ".sbt")...)
	for _, path := range metaFiles {
		if fileHasPomBuild(path, true) {
			return true
		}
	}

	return false
}

func fileHasPomBuild(path string, checkPluginArtifact bool) bool {
	content, err := os.ReadFile(path)
	if err != nil {
		return false
	}

	return contentHasPomBuild(content, checkPluginArtifact)
}

func contentHasPomBuild(content []byte, checkPluginArtifact bool) bool {
	hasPomBuild := bytes.Contains(content, pomBuildLiteral)
	hasPlugin := checkPluginArtifact && bytes.Contains(content, sbtPomReaderLiteral)
	if !hasPomBuild && !hasPlugin {
		return false
	}

	tree, err := ParseScala(content)
	if err != nil {
		return false
	}
	defer tree.Close()

	return nodeContainsPomBuild(tree.RootNode(), content, checkPluginArtifact, false)
}

func nodeContainsPomBuild(node *treesitter.Node, src []byte, checkPluginArtifact bool, inPluginRef bool) bool {
	if node == nil {
		return false
	}

	kind := node.Kind()
	if kind == "comment" || kind == "block_comment" {
		return false
	}

	switch kind {
	case "identifier", "type_identifier":
		text := strings.Trim(node.Utf8Text(src), "`")
		if text == pomBuildIdentifier {
			return true
		}
	case "string", "interpolated_string":
		if checkPluginArtifact && inPluginRef && unquoteScalaString(node.Utf8Text(src)) == sbtPomReaderArtifact {
			return true
		}
	}

	childInPluginRef := inPluginRef
	if checkPluginArtifact && !childInPluginRef {
		childInPluginRef = isPluginRefNode(node, kind, src)
	}

	for i := range node.ChildCount() {
		if nodeContainsPomBuild(node.Child(i), src, checkPluginArtifact, childInPluginRef) {
			return true
		}
	}

	return false
}

func isPluginRefNode(node *treesitter.Node, kind string, src []byte) bool {
	switch kind {
	case "infix_expression":
		op := node.ChildByFieldName("operator")
		if op == nil {
			return false
		}
		opText := op.Utf8Text(src)

		return opText == "%" || opText == "%%"
	case "call_expression":
		fn := node.ChildByFieldName("function")
		if fn == nil {
			return false
		}
		fnText := fn.Utf8Text(src)

		return fnText == addSbtPluginFunc || strings.HasSuffix(fnText, "."+addSbtPluginFunc)
	}

	return false
}

func unquoteScalaString(raw string) string {
	if strings.HasPrefix(raw, `"""`) && strings.HasSuffix(raw, `"""`) && len(raw) >= 6 {
		return raw[3 : len(raw)-3]
	}
	if strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`) && len(raw) >= 2 {
		return raw[1 : len(raw)-1]
	}

	return raw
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
