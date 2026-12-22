package scala

import (
	"os"
	"strconv"
	"strings"
)

const sbtVersionKey = "sbt.version"

// BuildProperties holds parsed metadata from project/build.properties.
type BuildProperties struct {
	SbtVersion   string
	MajorVersion int
}

// HasSbtVersion reports whether a non-empty sbt.version entry was found.
func (p BuildProperties) HasSbtVersion() bool {
	return p.SbtVersion != ""
}

// IsSbt2 reports whether the build targets sbt 2.x or newer.
func (p BuildProperties) IsSbt2() bool {
	return p.MajorVersion >= 2
}

// ParseBuildProperties parses a Java .properties file for sbt.version,
// ignoring blank lines, whitespace, and # or ! comment lines.
func ParseBuildProperties(content []byte) BuildProperties {
	text := strings.TrimPrefix(string(content), "\ufeff")

	var props BuildProperties
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}

		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		if strings.TrimSpace(key) != sbtVersionKey {
			continue
		}

		version := strings.TrimSpace(val)
		props.SbtVersion = version
		props.MajorVersion = parseMajorVersion(version)
	}

	return props
}

// ReadBuildProperties reads and parses a project/build.properties file.
func ReadBuildProperties(path string) (BuildProperties, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return BuildProperties{}, err
	}

	return ParseBuildProperties(content), nil
}

func parseMajorVersion(version string) int {
	if version == "" {
		return 0
	}

	end := strings.IndexAny(version, ".-")
	segment := version
	if end >= 0 {
		segment = version[:end]
	}

	if segment == "" {
		return 0
	}

	for i := range len(segment) {
		if segment[i] < '0' || segment[i] > '9' {
			return 0
		}
	}

	major, err := strconv.Atoi(segment)
	if err != nil {
		return 0
	}

	return major
}
