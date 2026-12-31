package scala

import (
	"slices"
	"strconv"
	"strings"
)

type crossVersionKind int

const (
	crossVersionDefault crossVersionKind = iota
	crossVersionDisabled
	crossVersionBinary
	crossVersionFull
	crossVersionPatch
	crossVersionFor3Use2_13
	crossVersionFor2_13Use3
)

// scalaBinaryVersion computes the sbt/Maven binary version suffix for a full Scala version.
// Examples:
//   - "3.3.3"       -> "3"
//   - "3.0.0-RC2"   -> "3.0.0-RC2"
//   - "2.13.14"     -> "2.13"
//   - "2.13.0-M5"   -> "2.13.0-M5"
//   - "2.13.0-bin-1" -> "2.13"
//   - "2.9.3"       -> "2.9.3"
func scalaBinaryVersion(version string) string {
	if version == "" {
		return ""
	}
	base, suffix, hasDash := strings.Cut(version, "-")
	parts := strings.Split(base, ".")
	if len(parts) < 2 {
		return version
	}
	major, errMaj := strconv.Atoi(parts[0])
	minor, errMin := strconv.Atoi(parts[1])
	if errMaj != nil || errMin != nil {
		return version
	}
	if major >= 3 {
		if hasDash && major == 3 && minor == 0 && len(parts) >= 3 && parts[2] == "0" &&
			(strings.HasPrefix(suffix, "M") || strings.HasPrefix(suffix, "RC")) {
			return version
		}

		return strconv.Itoa(major)
	}
	if major == 2 && minor >= 10 {
		if hasDash && len(parts) >= 3 && parts[2] == "0" && !strings.HasPrefix(suffix, "bin-") {
			return version
		}

		return "2." + strconv.Itoa(minor)
	}

	return version
}

func scalaPatchVersion(version string) string {
	if idx := strings.Index(version, "-bin-"); idx >= 0 {
		return version[:idx]
	}

	return version
}

func isScala3Version(version string) bool {
	return version == "3" || strings.HasPrefix(version, "3.")
}

func platformArtifactPrefix(platform Platform) string {
	switch platform {
	case PlatformJS:
		return "sjs1"
	case PlatformNative:
		return "native0.5"
	case PlatformJVM:
		return ""
	default:
		return ""
	}
}

func resolveArtifactName(artifact string, operator string, cv crossVersionKind, scalaVersion string, platform Platform, isSbt2 bool) (string, bool) {
	if artifact == "" {
		return "", false
	}
	usePlatform := operator == "%%%" || (operator == "%%" && isSbt2)
	platPrefix := ""
	if usePlatform {
		platPrefix = platformArtifactPrefix(platform)
	}
	formatCross := func(scalaSuffix string) string {
		if platPrefix != "" {
			return artifact + "_" + platPrefix + "_" + scalaSuffix
		}

		return artifact + "_" + scalaSuffix
	}

	switch cv {
	case crossVersionDisabled:
		return artifact, true
	case crossVersionFull:
		if scalaVersion == "" {
			return "", false
		}

		return formatCross(scalaVersion), true
	case crossVersionPatch:
		if scalaVersion == "" {
			return "", false
		}

		return formatCross(scalaPatchVersion(scalaVersion)), true
	case crossVersionBinary:
		if scalaVersion == "" {
			return "", false
		}

		return formatCross(scalaBinaryVersion(scalaVersion)), true
	case crossVersionFor3Use2_13:
		if scalaVersion == "" || isScala3Version(scalaVersion) || strings.HasPrefix(scalaVersion, "2.13") {
			return formatCross("2.13"), true
		}

		return formatCross(scalaBinaryVersion(scalaVersion)), true
	case crossVersionFor2_13Use3:
		if scalaVersion == "" || isScala3Version(scalaVersion) || strings.HasPrefix(scalaVersion, "2.13") {
			return formatCross("3"), true
		}

		return formatCross(scalaBinaryVersion(scalaVersion)), true
	case crossVersionDefault:
		switch operator {
		case "%":
			return artifact, true
		case "%%", "%%%":
			if scalaVersion == "" {
				return "", false
			}

			return formatCross(scalaBinaryVersion(scalaVersion)), true
		default:
			return "", false
		}
	default:
		return "", false
	}
}

// isIvyDynamicVersion reports whether version uses an Ivy/Maven dynamic version range
// (e.g. "1.0.+", "[1.0,2.0)", "]1.0,2.0[", "latest.release", "1.*") rather than a pinned version.
// Semver build metadata like "1.0.0+build.1" is NOT treated as a dynamic range.
func isIvyDynamicVersion(version string) bool {
	v := strings.TrimSpace(version)
	if v == "" {
		return false
	}
	if v == "+" || strings.HasSuffix(v, "+") {
		return true
	}
	if strings.HasPrefix(strings.ToLower(v), "latest.") {
		return true
	}
	if strings.ContainsAny(v, "*,<>") {
		return true
	}
	if len(v) >= 2 {
		first, last := v[0], v[len(v)-1]
		openBracket := first == '[' || first == ']' || first == '('
		closeBracket := last == ']' || last == '[' || last == ')'
		if openBracket && closeBracket {
			return true
		}
	}

	return false
}

// mapScopeToDepGroups maps an sbt/Ivy configuration string (e.g. "Test", "it", "provided",
// "compile;test->test", "it,test") to Maven-compatible DepGroups.
// Returns nil for default/compile production scope.
func mapScopeToDepGroups(rawScope string) []string {
	s := strings.TrimSpace(rawScope)
	if s == "" {
		return nil
	}
	var groups []string
	hasCompile := false
	for _, mapping := range strings.Split(s, ";") {
		lhs, _, _ := strings.Cut(mapping, "->")
		for _, part := range strings.Split(lhs, ",") {
			cfg := strings.ToLower(strings.TrimSpace(part))
			if cfg == "" {
				continue
			}
			switch cfg {
			case "compile", "default", "compile-internal":
				hasCompile = true
			case "test", "integrationtest", "it", "test-internal", "it-internal":
				if !slices.Contains(groups, "test") {
					groups = append(groups, "test")
				}
			case "provided", "provided-internal":
				if !slices.Contains(groups, "provided") {
					groups = append(groups, "provided")
				}
			case "optional":
				if !slices.Contains(groups, "optional") {
					groups = append(groups, "optional")
				}
			case "runtime", "runtime-internal":
				if !slices.Contains(groups, "runtime") {
					groups = append(groups, "runtime")
				}
			default:
				if !slices.Contains(groups, cfg) {
					groups = append(groups, cfg)
				}
			}
		}
	}
	if hasCompile || len(groups) == 0 {
		return nil
	}

	return groups
}

// mergeDepGroups merges two DepGroups slices for the same deduplicated dependency.
// Production/compile scope (nil/empty) takes precedence over test/optional/provided scopes.
func mergeDepGroups(a []string, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	out := append([]string(nil), a...)
	for _, g := range b {
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}

	return out
}
