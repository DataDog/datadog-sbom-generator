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
	return isPomBuild(rootDir, nil)
}

func isPomBuild(rootDir string, isPathExcluded func(path string) bool) bool {
	excluded := func(path string) bool {
		return isPathExcluded != nil && isPathExcluded(path)
	}

	cleanRoot := filepath.Clean(rootDir)
	projectDir := filepath.Join(cleanRoot, projectDirName)

	for _, path := range collectFilesBySuffix(cleanRoot, ".sbt") {
		if !excluded(path) && fileHasPomBuild(path, false) {
			return true
		}
	}

	metaFiles := collectFilesBySuffix(projectDir, ".scala")
	metaFiles = append(metaFiles, collectFilesBySuffix(projectDir, ".sbt")...)
	for _, path := range metaFiles {
		if !excluded(path) && fileHasPomBuild(path, true) {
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

func nodeContainsPomBuild(node *treesitter.Node, src []byte, checkPluginArtifact bool, inAddSbtPlugin bool) bool {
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
	case "infix_expression":
		if checkPluginArtifact && isSbtPomReaderModuleID(node, src) {
			return true
		}
	case "string", "interpolated_string":
		if checkPluginArtifact && inAddSbtPlugin && unquoteScalaString(node.Utf8Text(src)) == sbtPomReaderArtifact {
			return true
		}
	}

	childInAddSbtPlugin := inAddSbtPlugin || (checkPluginArtifact && isAddSbtPluginCall(node, kind, src))

	for i := range node.ChildCount() {
		if nodeContainsPomBuild(node.Child(i), src, checkPluginArtifact, childInAddSbtPlugin) {
			return true
		}
	}

	return false
}

// isSbtPomReaderModuleID reports whether node is a 3-part sbt ModuleID coordinate
// of the form (<org> % "sbt-pom-reader") % <version> (with % or %% operators).
func isSbtPomReaderModuleID(node *treesitter.Node, src []byte) bool {
	if !isModuleIDOperator(node.ChildByFieldName("operator"), src) || node.ChildByFieldName("right") == nil {
		return false
	}

	inner := unwrapParens(node.ChildByFieldName("left"))
	if inner == nil || inner.Kind() != "infix_expression" {
		return false
	}
	if !isModuleIDOperator(inner.ChildByFieldName("operator"), src) {
		return false
	}

	return isModuleOrgExpr(inner.ChildByFieldName("left")) && isArtifactString(inner.ChildByFieldName("right"), src)
}

func isModuleIDOperator(node *treesitter.Node, src []byte) bool {
	if node == nil {
		return false
	}
	op := node.Utf8Text(src)

	return op == "%" || op == "%%"
}

func isModuleOrgExpr(node *treesitter.Node) bool {
	node = unwrapParens(node)
	if node == nil {
		return false
	}

	switch node.Kind() {
	case "string", "interpolated_string_expression", "identifier", "field_expression":
		return true
	}

	return false
}

func isArtifactString(node *treesitter.Node, src []byte) bool {
	node = unwrapParens(node)
	if node == nil {
		return false
	}

	switch node.Kind() {
	case "string":
		return unquoteScalaString(node.Utf8Text(src)) == sbtPomReaderArtifact
	case "interpolated_string_expression":
		for i := range node.ChildCount() {
			child := node.Child(i)
			if child != nil && child.Kind() == "interpolated_string" {
				return unquoteScalaString(child.Utf8Text(src)) == sbtPomReaderArtifact
			}
		}
	}

	return false
}

func isAddSbtPluginCall(node *treesitter.Node, kind string, src []byte) bool {
	if kind != "call_expression" {
		return false
	}
	fn := node.ChildByFieldName("function")
	if fn == nil {
		return false
	}
	fnText := fn.Utf8Text(src)

	return fnText == addSbtPluginFunc || strings.HasSuffix(fnText, "."+addSbtPluginFunc)
}

func unwrapParens(node *treesitter.Node) *treesitter.Node {
	for node != nil && node.Kind() == "parenthesized_expression" && node.NamedChildCount() == 1 {
		node = node.NamedChild(0)
	}

	return node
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
