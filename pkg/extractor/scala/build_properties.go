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

// PluginCrossSuffix returns the sbt plugin Maven artifact suffix and meta-build Scala binary
// version corresponding to sbt.version in project/build.properties:
//   - sbt 1.x  -> ("_2.12_1.0", "2.12", true)
//   - sbt 0.13 -> ("_2.10_0.13", "2.10", true)
//   - sbt 2.x  -> ("_sbt2_3", "3", true)
//
// When project/build.properties is absent or sbt.version is unrecognized, it returns the
// sbt 1.x defaults with known=false so callers can warn and degrade gracefully.
func (p BuildProperties) PluginCrossSuffix() (string, string, bool) {
	sbtBinary, defaultScalaBin, ok := sbtPluginBinaryVersions(p.SbtVersion)
	if !ok {
		return "_2.12_1.0", "2.12", false
	}

	return formatSbtPluginSuffix(sbtBinary, defaultScalaBin), defaultScalaBin, true
}

func sbtPluginBinaryVersions(sbtVersion string) (string, string, bool) {
	sbtVersion = strings.TrimSpace(sbtVersion)
	major := parseMajorVersion(sbtVersion)

	switch {
	case major >= 2:
		return "2", "3", true
	case major == 1:
		return "1.0", "2.12", true
	case major == 0 && (sbtVersion == "0.13" || strings.HasPrefix(sbtVersion, "0.13.") || strings.HasPrefix(sbtVersion, "0.13-")):
		return "0.13", "2.10", true
	default:
		return "", "", false
	}
}

func formatSbtPluginSuffix(sbtBinary, scalaBin string) string {
	if sbtBinary == "2" {
		return "_sbt2_" + scalaBin
	}

	return "_" + scalaBin + "_" + sbtBinary
}

// pluginCrossSuffixForExplicitArgs derives the sbt plugin Maven artifact suffix for 2- and
// 3-argument addSbtPlugin overloads matching sbt's Defaults.scala:
//   - 2-arg addSbtPlugin(dep, sbtVersion) defaults scalaVersion to runningScalaBinary.
//   - For sbt 2 (sbtBinary == "2"), sbtPluginExtra formats as _sbt2_<runningScalaBinary>
//     (ignoring the 3rd explicitScalaVersion argument).
//   - For sbt 0.13 and 1.x, a 3rd explicitScalaVersion overrides runningScalaBinary.
//
// usesRunningScala reports whether the suffix depended on runningScalaBinary.
func pluginCrossSuffixForExplicitArgs(sbtVersion, runningScalaBinary, explicitScalaVersion string) (string, bool, bool) {
	sbtBinary, _, knownSbt := sbtPluginBinaryVersions(sbtVersion)
	if !knownSbt {
		return "", false, false
	}

	if explicitScalaVersion != "" {
		explicitBin := scalaBinaryVersion(strings.TrimSpace(explicitScalaVersion))
		if explicitBin == "" || strings.ContainsAny(explicitBin, " \t\r\n") {
			return "", false, false
		}
		if sbtBinary == "2" {
			return formatSbtPluginSuffix(sbtBinary, runningScalaBinary), true, true
		}

		return formatSbtPluginSuffix(sbtBinary, explicitBin), false, true
	}

	return formatSbtPluginSuffix(sbtBinary, runningScalaBinary), true, true
}

// ParseBuildProperties parses a Java .properties file for sbt.version,
// ignoring blank lines, whitespace, and # or ! comment lines, and accepting
// '=', ':', or horizontal whitespace as key/value separators.
func ParseBuildProperties(content []byte) BuildProperties {
	text := strings.TrimPrefix(string(content), "\ufeff")

	var props BuildProperties
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}

		key, version := splitPropertyLine(line)
		if key != sbtVersionKey {
			continue
		}

		props.SbtVersion = version
		props.MajorVersion = parseMajorVersion(version)
	}

	return props
}

// splitPropertyLine splits a trimmed Java .properties line into key and value
// using '=', ':', or horizontal whitespace (' ', '\t', '\f') as the separator.
func splitPropertyLine(line string) (string, string) {
	sepIdx := strings.IndexAny(line, "=: \t\f")
	if sepIdx < 0 {
		return line, ""
	}

	key := line[:sepIdx]
	rest := strings.TrimLeft(line[sepIdx:], " \t\f")
	if rest != "" && (rest[0] == '=' || rest[0] == ':') {
		rest = strings.TrimLeft(rest[1:], " \t\f")
	}

	return key, rest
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
