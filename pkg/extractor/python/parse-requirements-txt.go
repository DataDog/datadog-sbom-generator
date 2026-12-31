package python

import (
	"bufio"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/datadog-sbom-generator/internal/cachedregexp"
	"github.com/DataDog/datadog-sbom-generator/internal/utility/fileposition"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"

	"maps"
)

// ParseComment parses a single comment line and returns the parsed comment
func (p *CommentParser) ParseComment(line string) *Comment {
	// Early return if not a comment
	if !strings.HasPrefix(strings.TrimSpace(line), "#") {
		return nil
	}

	// Remove spaces before and after the `#`
	content := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))

	// Handle empty comments
	if content == "" {
		return &Comment{Type: CommentTypeDirect}
	}

	// Continue multiline comments
	if len(p.currentComments) != 0 {
		comment := p.continueMultilineComment(content)
		p.currentComments = append(p.currentComments, comment)

		return comment
	}

	// Parse new comment
	return p.parseNewComment(content)
}

// parseNewComment starts parsing a new comment (or series of comments) and returns the first line's parsed comment
func (p *CommentParser) parseNewComment(content string) *Comment {
	// Handle "via" prefix
	if !strings.HasPrefix(strings.ToLower(content), "via") {
		return &Comment{Type: CommentTypeDirect, Content: content}
	}

	content = strings.TrimPrefix(strings.ToLower(content), "via")
	content = strings.TrimSpace(content)

	// If the comment was just "# via", start multiline parsing
	if content == "" {
		p.currentComments = append(p.currentComments, &Comment{Type: CommentTypeNone})
		p.multiline = true

		return p.currentComments[0]
	}

	// Else, parse a single-line comment
	return p.parseCommentContent(content)
}

// continueMultilineComment continues parsing a multiline comment and returns the parsed comment
func (p *CommentParser) continueMultilineComment(content string) *Comment {
	comment := p.parseCommentContent(content)
	return comment
}

// parseCommentContent parses the content of a comment and returns the parsed comment
// This is used for both single-line and multiline comments
func (p *CommentParser) parseCommentContent(content string) *Comment {
	// Parse to see if there's a package name only
	if isValidPackageName(content) {
		return &Comment{
			Type:    CommentTypeIndirect,
			Content: content,
		}
	}

	// Parse to see if there's the "-r" prefix, indicating a file reference
	if strings.HasPrefix(content, "-r ") {
		return &Comment{
			Type:    CommentTypeDirect,
			Content: strings.TrimPrefix(content, "-r "),
		}
	}

	// Else, treat as a manually-added comment
	return &Comment{Type: CommentTypeDirect, Content: content}
}

// reset resets the parser state
func (p *CommentParser) reset() {
	p.currentComments = []*Comment{}
	p.multiline = false
}

func (p *CommentParser) IsDirect() bool {
	for _, comment := range p.currentComments {
		if comment.Type == CommentTypeDirect {
			return true
		}
	}

	return false
}

func isValidPackageName(name string) bool {
	return cachedregexp.MustCompile(`^[a-zA-Z0-9_-]+$`).MatchString(name)
}

// todo: expand this to support more things, e.g.
//
//	https://pip.pypa.io/en/stable/reference/requirements-file-format/#example
func parseLine(path string, line string, lineNumber int, lineOffset int, columnStart int, columnEnd int) extractor.PackageDetails {
	// Remove environment markers
	// pre https://pip.pypa.io/en/stable/reference/requirement-specifiers/#overview
	line = strings.Split(line, ";")[0]

	var constraint string
	name := line

	version := ""

	if strings.Contains(line, "===") {
		constraint = "==="
	} else if strings.Contains(line, "==") {
		constraint = "=="
	}

	if strings.Contains(line, ">=") {
		constraint = ">="
	}

	if strings.Contains(line, "~=") {
		constraint = "~="
	}

	if strings.Contains(line, "!=") {
		constraint = "!="
	}

	if constraint != "" {
		unprocessedName, unprocessedVersion, _ := strings.Cut(line, constraint)
		name = strings.TrimSpace(unprocessedName)

		if constraint != "!=" {
			version, _, _ = strings.Cut(strings.TrimSpace(unprocessedVersion), " ")
		}
	} else if strings.Contains(line, "@") {
		unprocessedName, unprocessedFileLocation, _ := strings.Cut(line, "@")
		name = strings.TrimSpace(unprocessedName)
		fileLocation := strings.TrimSpace(unprocessedFileLocation)
		if strings.HasSuffix(fileLocation, ".whl") {
			version = extractVersionFromWheelURL(fileLocation)
		}
	}

	block := strings.Split(line, "\n")
	blockLocation := models.FilePosition{
		Line:     models.Position{Start: lineNumber, End: lineNumber + lineOffset},
		Column:   models.Position{Start: columnStart, End: columnEnd},
		Filename: path,
	}

	nameLocation := fileposition.ExtractStringPositionInBlock(block, name, lineNumber)
	if nameLocation != nil {
		nameLocation.Filename = path
	}

	versionLocation := fileposition.ExtractStringPositionInBlock(block, version, lineNumber)
	if versionLocation != nil {
		versionLocation.Filename = path
	}

	return extractor.PackageDetails{
		Name:            normalizedRequirementName(name),
		Version:         version,
		BlockLocation:   blockLocation,
		LocationRole:    models.LocationRoleManifest,
		NameLocation:    nameLocation,
		VersionLocation: versionLocation,
		PackageManager:  requirementsPackageManager,
		Ecosystem:       models.EcosystemPyPI,
		IsDirect:        true,
	}
}

// normalizedName ensures that the package name is normalized per PEP-0503
// and then removing "added support" syntax if present.
//
// This is done to ensure we don't miss any advisories, as while the OSV
// specification says that the normalized name should be used for advisories,
// that's not the case currently in our databases, _and_ Pip itself supports
// non-normalized names in the requirements.txt, so we need to normalize
// on both sides to ensure we don't have false negatives.
//
// It's possible that this will cause some false positives, but that is better
// than false negatives, and can be dealt with when/if it actually happens.
func normalizedRequirementName(name string) string {
	// per https://www.python.org/dev/peps/pep-0503/#normalized-names
	name = cachedregexp.MustCompile(`[-_.]+`).ReplaceAllString(name, "-")
	name = strings.ToLower(name)
	name, _, _ = strings.Cut(name, "[")

	return name
}

func removeComments(line string) string {
	re := cachedregexp.MustCompile(`(\s*)#.*$`)

	return strings.TrimSpace(re.ReplaceAllString(line, ""))
}

func isComment(line string) bool {
	re := cachedregexp.MustCompile(`^\s*#`)

	return re.MatchString(line)
}

func isNotRequirementLine(line string) bool {
	return line == "" ||
		// flags are not supported
		strings.HasPrefix(line, "-") ||
		// file urls
		strings.HasPrefix(line, "https://") ||
		strings.HasPrefix(line, "http://") ||
		// file paths are not supported (relative or absolute)
		strings.HasPrefix(line, ".") ||
		strings.HasPrefix(line, "/")
}

func isLineContinuation(line string) bool {
	// checks that the line ends with an odd number of back slashes,
	// meaning the last one isn't escaped
	trailingBackslashes := 0
	for i := len(line) - 1; i >= 0 && line[i] == '\\'; i-- {
		trailingBackslashes++
	}

	return trailingBackslashes%2 == 1
}

// Please note the whl filename has been standardized here :
// https://packaging.python.org/en/latest/specifications/binary-distribution-format/#file-name-convention
func extractVersionFromWheelURL(wheelURL string) string {
	paths := strings.Split(wheelURL, "/")
	filename := paths[len(paths)-1]
	parts := strings.Split(filename, "-")

	if len(parts) < 2 {
		return ""
	}

	return parts[1]
}

func (e RequirementsTxtExtractor) ShouldExtract(path string) bool {
	baseFilepath := filepath.Base(path)
	return strings.Contains(baseFilepath, "requirements") && strings.HasSuffix(baseFilepath, ".txt")
}

func (e RequirementsTxtExtractor) IsOfficiallySupported() bool {
	return requirementsOfficiallySupported
}

func (e RequirementsTxtExtractor) PackageManager() models.PackageManager {
	return requirementsPackageManager
}

func (e RequirementsTxtExtractor) Extract(f extractor.DepFile, context extractor.ScanContext) ([]extractor.PackageDetails, error) {
	pins := constraintPins{}
	parsed, err := parseRequirementsTxt(f, map[string]struct{}{}, pins)
	if err != nil {
		return []extractor.PackageDetails{}, err
	}
	applyConstraints(pins, parsed)

	return slices.Collect(maps.Values(parsed.packages)), nil
}

// parsedRequirements are the packages of a requirements file and of the files it includes,
// by name@version key. A key is exact when one of its lines pins its version, and loose
// otherwise.
type parsedRequirements struct {
	packages map[string]extractor.PackageDetails
	loose    map[string]bool
	exact    map[string]bool
}

// parseRequirementsTxt parses f and the files it includes. It adds the pins of the constraints
// files they name to pins: like pip, constraints apply to all the requirements, wherever they
// are named.
func parseRequirementsTxt(f extractor.DepFile, requiredAlready map[string]struct{}, pins constraintPins) (parsedRequirements, error) {
	packages := map[string]extractor.PackageDetails{}
	looseKeys := map[string]bool{}
	exactKeys := map[string]bool{}

	group := strings.TrimSuffix(filepath.Base(f.Path()), filepath.Ext(f.Path()))
	hasGroup := func(groups []string) bool {
		for _, g := range groups {
			if g == group {
				return true
			}
		}

		return false
	}

	scanner := bufio.NewScanner(f)
	var lineNumber, lineOffset, columnStart, columnEnd int

	// inHeaderComments is only true if we're in a block of comments at the top of the file
	inHeaderComments := false
	autoGenerated := false

	// This is used to store the last package details parsed,
	// so we can update it with information parsed from the comments following it
	lastPkg := extractor.PackageDetails{}
	lastPkgKey := ""

	commentParser := &CommentParser{}

	for scanner.Scan() {
		lineNumber += lineOffset + 1
		lineOffset = 0

		line := scanner.Text()
		lastLine := line
		columnStart = fileposition.GetFirstNonEmptyCharacterIndexInLine(line)

		for isLineContinuation(line) {
			line = strings.TrimSuffix(line, "\\")

			if scanner.Scan() {
				lineOffset++
				newLine := scanner.Text()
				line += "\n" + newLine
				lastLine = newLine
			}
		}

		isCommentLine := isComment(line)

		if isCommentLine && (inHeaderComments || lineNumber == 1) {
			inHeaderComments = true

			if strings.Contains(line, "autogenerated") {
				autoGenerated = true
			}
		} else {
			inHeaderComments = false
		}

		// Attempt to parse the comment if this is a comment line in an autogenerated file
		if autoGenerated && isCommentLine {
			comment := commentParser.ParseComment(line)

			// If this was a single-line comment, check if we should set `IsDirect` to false.
			if !commentParser.multiline && comment.Type == CommentTypeIndirect {
				lastPkg.IsDirect = false
				packages[lastPkgKey] = lastPkg
			}
		} else {
			if commentParser.multiline && len(commentParser.currentComments) > 0 {
				direct := commentParser.IsDirect()
				lastPkg.IsDirect = direct
				packages[lastPkgKey] = lastPkg
			}

			commentParser.reset()
		}

		line = removeComments(line)
		if cf, ok := constraintFile(line); ok {
			// Constraints don't add packages, but they pin the version of the ones required
			// without an exact pin. A constraints file that can't be read is skipped: the
			// requirements still are what the files declare.
			_ = pins.readConstraints(f, cf)

			continue
		}
		if ar, ok := optionValue(line, "-r", "--requirement"); ok {
			if strings.HasPrefix(ar, "http://") || strings.HasPrefix(ar, "https://") {
				// If the linked requirement file is not locally stored, we skip it
				continue
			}
			err := func() error {
				af, err := f.Open(ar)
				if err != nil {
					return fmt.Errorf("failed to include %s: %w", line, err)
				}

				defer af.Close()

				if _, ok := requiredAlready[af.Path()]; ok {
					return nil
				}

				requiredAlready[af.Path()] = struct{}{}

				included, err := parseRequirementsTxt(af, requiredAlready, pins)
				if err != nil {
					return fmt.Errorf("failed to include %s: %w", line, err)
				}

				maps.Copy(packages, included.packages)
				maps.Copy(looseKeys, included.loose)
				maps.Copy(exactKeys, included.exact)

				return nil
			}()
			if err != nil {
				return parsedRequirements{}, err
			}

			continue
		}

		if isNotRequirementLine(line) {
			continue
		}

		columnEnd = fileposition.GetLastNonEmptyCharacterIndexInLine(lastLine)

		detail := parseLine(f.Path(), line, lineNumber, lineOffset, columnStart, columnEnd)
		if autoGenerated {
			detail.LocationRole = models.LocationRoleLockfile
		}
		key := detail.Name + "@" + detail.Version
		if _, ok := packages[key]; !ok {
			packages[key] = detail
		}
		// A wildcard such as "==2.*" allows several versions, so it doesn't pin one
		if pinned := extractPinnedVersionFromLine(line); pinned != "" && pinned == detail.Version && !strings.Contains(pinned, "*") {
			exactKeys[key] = true
		} else {
			looseKeys[key] = true
		}
		d := packages[key]
		if !hasGroup(d.DepGroups) {
			d.DepGroups = append(d.DepGroups, group)
			packages[key] = d
		}

		lastPkg = d
		lastPkgKey = key
	}

	// if we had a multiline comment at the end of the file, we need to update the last package
	if commentParser.multiline && len(commentParser.currentComments) > 0 {
		direct := commentParser.IsDirect()
		lastPkg.IsDirect = direct
		packages[lastPkgKey] = lastPkg
	}

	if err := scanner.Err(); err != nil {
		return parsedRequirements{}, fmt.Errorf("error while scanning %s: %w", f.Path(), err)
	}

	return parsedRequirements{packages: packages, loose: looseKeys, exact: exactKeys}, nil
}

// applyConstraints gives each loosely required package the version that the constraints
// files pin, and locates it on that pin. A package that one line pins exactly keeps its pin.
func applyConstraints(pins constraintPins, parsed parsedRequirements) {
	for _, key := range slices.Sorted(maps.Keys(parsed.loose)) {
		pkg, ok := parsed.packages[key]
		if !ok || parsed.exact[key] {
			continue
		}
		pin, ok := pins.onlyPinFor(pkg.Name)
		if !ok {
			continue
		}

		delete(parsed.packages, key)
		pkg.Version = pin.Version
		locateAtPin(&pkg, pin)
		pinnedKey := pkg.Name + "@" + pkg.Version
		// Another line may already require this version: it keeps its location, and takes the
		// groups and directness of this one, so that a production requirement isn't lost to a
		// dev one
		if existing, exists := parsed.packages[pinnedKey]; exists {
			for _, group := range pkg.DepGroups {
				if !slices.Contains(existing.DepGroups, group) {
					existing.DepGroups = append(existing.DepGroups, group)
				}
			}
			existing.IsDirect = existing.IsDirect || pkg.IsDirect
			pkg = existing
		}
		parsed.packages[pinnedKey] = pkg
	}
}

var RequirementsExtractor = RequirementsTxtExtractor{
	extractor.WithMatcher{Matchers: []extractor.Matcher{&RequirementsInMatcher{}}},
}

// GetArtifact implements extractor.ArtifactExtractor.
// Requirements files do not carry module-identity metadata themselves,
// so this always returns nil. The implementation exists so that
// requirements.txt files are emitted as bare file-type SBOM components
// when ExtractArtifactIds is enabled, allowing them to appear in
// GetBuildFileTrees even when they contain no identifiable packages.
func (e RequirementsTxtExtractor) GetArtifact(_ extractor.DepFile, _ extractor.ScanContext) (*models.ScannedArtifact, error) {
	return nil, nil
}

var _ extractor.Extractor = RequirementsExtractor
var _ extractor.ArtifactExtractor = RequirementsExtractor

//nolint:gochecknoinits
func init() {
	extractor.RegisterExtractor(models.RequirementsFilePath, RequirementsExtractor)
}

func ParseRequirementsTxt(pathToLockfile string) ([]extractor.PackageDetails, error) {
	return extractor.ExtractFromFile(pathToLockfile, RequirementsExtractor)
}
