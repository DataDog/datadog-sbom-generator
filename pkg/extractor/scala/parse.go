package scala

import (
	"errors"
	"fmt"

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
