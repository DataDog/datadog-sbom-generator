package scala

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	treesitter "github.com/tree-sitter/go-tree-sitter"
	tree_sitter_scala "github.com/tree-sitter/tree-sitter-scala/bindings/go"
)

var scalaLanguage = treesitter.NewLanguage(tree_sitter_scala.Language())

// SourceFile represents an in-memory Scala or sbt source file.
type SourceFile struct {
	Path    string
	Content []byte
}

// ParsedFile holds a parsed Scala or sbt source file and its tree-sitter syntax tree.
// Callers must call Close() when finished with the file.
type ParsedFile struct {
	Path   string
	IsSbt  bool
	Source []byte
	Tree   *treesitter.Tree
}

// Close releases the underlying tree-sitter syntax tree.
func (f *ParsedFile) Close() {
	if f == nil || f.Tree == nil {
		return
	}
	f.Tree.Close()
	f.Tree = nil
}

// ParsedBuildRoot holds the parsed syntax trees for every root *.sbt and project/*.scala
// file belonging to a single BuildRoot. Callers must call Close() when finished.
type ParsedBuildRoot struct {
	Root              BuildRoot
	ProjectScalaFiles []*ParsedFile
	SbtFiles          []*ParsedFile
}

// Close releases all syntax trees owned by the ParsedBuildRoot.
func (p *ParsedBuildRoot) Close() {
	if p == nil {
		return
	}
	for _, f := range p.ProjectScalaFiles {
		f.Close()
	}
	for _, f := range p.SbtFiles {
		f.Close()
	}
}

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

// ParseBuildRoot reads and parses all project/*.scala and root *.sbt files from root.
// On any read or parse error, all already-opened trees are closed before returning.
func ParseBuildRoot(root BuildRoot) (*ParsedBuildRoot, error) {
	sbtSources, err := readSourceFiles(root.SbtFiles)
	if err != nil {
		return nil, err
	}

	projectSources, err := readSourceFiles(root.ProjectScalaFiles)
	if err != nil {
		return nil, err
	}

	return ParseBuildRootSources(root, sbtSources, projectSources)
}

// ParseBuildRootSources parses in-memory sbt and project/*.scala source files for a BuildRoot.
// On any parse error, all already-opened trees are closed before returning.
func ParseBuildRootSources(root BuildRoot, sbtFiles, projectScalaFiles []SourceFile) (*ParsedBuildRoot, error) {
	parsed := &ParsedBuildRoot{
		Root:              root,
		ProjectScalaFiles: make([]*ParsedFile, 0, len(projectScalaFiles)),
		SbtFiles:          make([]*ParsedFile, 0, len(sbtFiles)),
	}

	for _, sf := range projectScalaFiles {
		pf, err := parseSourceFile(sf, false)
		if err != nil {
			parsed.Close()

			return nil, err
		}
		parsed.ProjectScalaFiles = append(parsed.ProjectScalaFiles, pf)
	}

	for _, sf := range sbtFiles {
		pf, err := parseSourceFile(sf, true)
		if err != nil {
			parsed.Close()

			return nil, err
		}
		parsed.SbtFiles = append(parsed.SbtFiles, pf)
	}

	return parsed, nil
}

func readSourceFiles(paths []string) ([]SourceFile, error) {
	files := make([]SourceFile, 0, len(paths))
	for _, p := range paths {
		content, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("could not read %s: %w", p, err)
		}
		files = append(files, SourceFile{
			Path:    p,
			Content: content,
		})
	}

	return files, nil
}

func parseSourceFile(sf SourceFile, isSbt bool) (*ParsedFile, error) {
	tree, err := ParseScala(sf.Content)
	if err != nil {
		return nil, fmt.Errorf("could not parse %s: %w", sf.Path, err)
	}

	return &ParsedFile{
		Path:   sf.Path,
		IsSbt:  isSbt,
		Source: sf.Content,
		Tree:   tree,
	}, nil
}

func isCommentKind(kind string) bool {
	return kind == "comment" || kind == "block_comment"
}

func isErrorOrMissing(node *treesitter.Node) bool {
	return node == nil || node.IsMissing() || node.Kind() == "ERROR"
}

func unwrapParens(node *treesitter.Node) *treesitter.Node {
	for node != nil && node.Kind() == "parenthesized_expression" {
		inner := singleNonCommentNamedChild(node)
		if inner == nil {
			break
		}
		node = inner
	}

	return node
}

func singleNonCommentNamedChild(node *treesitter.Node) *treesitter.Node {
	var found *treesitter.Node
	for i := range node.NamedChildCount() {
		child := node.NamedChild(i)
		if child == nil || isCommentKind(child.Kind()) {
			continue
		}
		if found != nil {
			return nil
		}
		found = child
	}

	return found
}

func unquoteIdentifier(raw string) string {
	if len(raw) >= 2 && raw[0] == '`' && raw[len(raw)-1] == '`' {
		return raw[1 : len(raw)-1]
	}

	return raw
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

// decodeScalaStringLiteral decodes a Scala string literal: triple-quoted strings are
// returned verbatim without escape processing; double-quoted strings interpret standard
// Scala escape sequences (\", \\, \', \n, \r, \t, \b, \f, \uXXXX).
func decodeScalaStringLiteral(raw string) string {
	if strings.HasPrefix(raw, `"""`) && strings.HasSuffix(raw, `"""`) && len(raw) >= 6 {
		return raw[3 : len(raw)-3]
	}
	if !strings.HasPrefix(raw, `"`) || !strings.HasSuffix(raw, `"`) || len(raw) < 2 {
		return raw
	}

	return unescapeScalaString(raw[1 : len(raw)-1])
}

func unescapeScalaString(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])

			continue
		}

		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case '"':
			b.WriteByte('"')
		case '\'':
			b.WriteByte('\'')
		case '\\':
			b.WriteByte('\\')
		case 'u':
			if i+4 < len(s) {
				if r, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(r))
					i += 4

					continue
				}
			}
			b.WriteByte('\\')
			b.WriteByte('u')
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}

	return b.String()
}
