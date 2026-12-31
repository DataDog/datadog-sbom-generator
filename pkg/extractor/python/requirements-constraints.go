package python

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/DataDog/datadog-sbom-generator/internal/utility/fileposition"
	"github.com/DataDog/datadog-sbom-generator/pkg/extractor"
	"github.com/DataDog/datadog-sbom-generator/pkg/models"
)

// constraintPins maps a normalized package name to the exact pins ("name==version") that
// pip constraints files give it, with their locations in those files.
type constraintPins map[string][]extractor.PackageDetails

// optionValue returns the value of a requirements file option such as "-c <file>",
// "--constraint <file>" or "--constraint=<file>".
func optionValue(line string, short string, long string) (string, bool) {
	for _, prefix := range []string{short + " ", long + " ", long + "="} {
		if value, found := strings.CutPrefix(line, prefix); found {
			return strings.TrimSpace(value), true
		}
	}

	return "", false
}

// constraintFile returns the file a "-c" / "--constraint" line points to.
func constraintFile(line string) (string, bool) {
	return optionValue(line, "-c", "--constraint")
}

// readConstraints adds the exact pins of the constraints file at path, relative to f,
// to pins, and those of the constraints files it names in turn. Constraints files that are
// not stored locally are skipped.
func (pins constraintPins) readConstraints(f extractor.DepFile, path string) error {
	return pins.readConstraintsFile(f, path, map[string]bool{})
}

// readConstraintsFile reads the constraints file at path, relative to f, unless it is one of
// read already, which guards against constraints files that name each other.
func (pins constraintPins) readConstraintsFile(f extractor.DepFile, path string, read map[string]bool) error {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return nil
	}

	cf, err := f.Open(path)
	if err != nil {
		return fmt.Errorf("failed to read constraints file %s: %w", path, err)
	}
	defer cf.Close()

	if read[cf.Path()] {
		return nil
	}
	read[cf.Path()] = true

	scanner := bufio.NewScanner(cf)
	var lineNumber, lineOffset int
	for scanner.Scan() {
		lineNumber += lineOffset + 1
		lineOffset = 0

		line := scanner.Text()
		lastLine := line
		columnStart := fileposition.GetFirstNonEmptyCharacterIndexInLine(line)
		for isLineContinuation(line) {
			line = strings.TrimSuffix(line, "\\")
			if scanner.Scan() {
				lineOffset++
				lastLine = scanner.Text()
				line += "\n" + lastLine
			}
		}

		line = removeComments(line)
		if nested, ok := constraintFile(line); ok {
			// A nested constraints file that can't be read is skipped, like a top-level one
			_ = pins.readConstraintsFile(cf, nested, read)

			continue
		}
		if isNotRequirementLine(line) {
			continue
		}

		pinned := extractPinnedVersionFromLine(line)
		if !isExactPin(line, pinned) {
			continue
		}

		columnEnd := fileposition.GetLastNonEmptyCharacterIndexInLine(lastLine)
		pin := parseLine(cf.Path(), line, lineNumber, lineOffset, columnStart, columnEnd)
		if pin.Version != pinned {
			continue
		}
		pins[pin.Name] = append(pins[pin.Name], pin)
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error while scanning %s: %w", cf.Path(), err)
	}

	return nil
}

// isExactPin tells whether a constraints line pins one version that applies everywhere. A
// wildcard such as "==2.*" allows several versions, and a pin with an environment marker may not
// apply to the requirement it constrains, so neither tells which version is installed.
func isExactPin(line string, pinned string) bool {
	return pinned != "" && !strings.Contains(pinned, "*") && !strings.Contains(line, ";")
}

// pinFor returns the constraints file pin of name at version, if any.
func (pins constraintPins) pinFor(name string, version string) (extractor.PackageDetails, bool) {
	for _, pin := range pins[normalizedRequirementName(name)] {
		if pin.Version == version {
			return pin, true
		}
	}

	return extractor.PackageDetails{}, false
}

// onlyPinFor returns the constraints file pin of name when constraints files give it
// exactly one version.
func (pins constraintPins) onlyPinFor(name string) (extractor.PackageDetails, bool) {
	candidates := pins[normalizedRequirementName(name)]
	if len(candidates) == 0 {
		return extractor.PackageDetails{}, false
	}
	for _, pin := range candidates[1:] {
		if pin.Version != candidates[0].Version {
			return extractor.PackageDetails{}, false
		}
	}

	return candidates[0], true
}

// locateAtPin moves pkg's location to the constraints file line that pins its version:
// that line is where the version is declared, and where it has to change.
func locateAtPin(pkg *extractor.PackageDetails, pin extractor.PackageDetails) {
	pkg.LocationRole = models.LocationRoleManifest
	pkg.BlockLocation = pin.BlockLocation
	pkg.NameLocation = pin.NameLocation
	pkg.VersionLocation = pin.VersionLocation
}
