package models

import (
	"slices"
	"strings"
)

type Ecosystem string

const (
	EcosystemGo            Ecosystem = "Go"
	EcosystemNPM           Ecosystem = "npm"
	EcosystemOSSFuzz       Ecosystem = "OSS-Fuzz"
	EcosystemPyPI          Ecosystem = "PyPI"
	EcosystemRubyGems      Ecosystem = "RubyGems"
	EcosystemCratesIO      Ecosystem = "crates.io"
	EcosystemPackagist     Ecosystem = "Packagist"
	EcosystemMaven         Ecosystem = "Maven"
	EcosystemNuGet         Ecosystem = "NuGet"
	EcosystemLinux         Ecosystem = "Linux"
	EcosystemDebian        Ecosystem = "Debian"
	EcosystemAlpine        Ecosystem = "Alpine"
	EcosystemHex           Ecosystem = "Hex"
	EcosystemAndroid       Ecosystem = "Android"
	EcosystemGitHubActions Ecosystem = "GitHub Actions"
	EcosystemPub           Ecosystem = "Pub"
	EcosystemConanCenter   Ecosystem = "ConanCenter"
	EcosystemRockyLinux    Ecosystem = "Rocky Linux"
	EcosystemAlmaLinux     Ecosystem = "AlmaLinux"
	EcosystemBitnami       Ecosystem = "Bitnami"
	EcosystemPhotonOS      Ecosystem = "Photon OS"
	EcosystemCRAN          Ecosystem = "CRAN"
	EcosystemBioconductor  Ecosystem = "Bioconductor"
	EcosystemSwiftURL      Ecosystem = "SwiftURL"
)

var knownEcosystems = map[Ecosystem]struct{}{
	EcosystemGo: {}, EcosystemNPM: {}, EcosystemOSSFuzz: {}, EcosystemPyPI: {},
	EcosystemRubyGems: {}, EcosystemCratesIO: {}, EcosystemPackagist: {}, EcosystemMaven: {},
	EcosystemNuGet: {}, EcosystemLinux: {}, EcosystemDebian: {}, EcosystemAlpine: {},
	EcosystemHex: {}, EcosystemAndroid: {}, EcosystemGitHubActions: {}, EcosystemPub: {},
	EcosystemConanCenter: {}, EcosystemRockyLinux: {}, EcosystemAlmaLinux: {}, EcosystemBitnami: {},
	EcosystemPhotonOS: {}, EcosystemCRAN: {}, EcosystemBioconductor: {}, EcosystemSwiftURL: {},
}

// IsKnownEcosystem reports whether s matches one of the canonical ecosystem names, exactly
// (ecosystem names are case-sensitive).
func IsKnownEcosystem(s string) bool {
	_, ok := knownEcosystems[Ecosystem(s)]

	return ok
}

// IsDevGroup returns if any string in groups indicates the development dependency group for the specified ecosystem.
func (sys Ecosystem) IsDevGroup(groups []string) bool {
	switch sys {
	case EcosystemNPM:
		return sys.isNpmDevGroup(groups)
	case EcosystemPackagist, EcosystemPub, EcosystemNuGet:
		return sys.isDevGroup(groups, string(DepGroupDev))
	case EcosystemPyPI, EcosystemCratesIO:
		return sys.isDevGroup(groups, string(DepGroupDev), string(DepGroupBuild))
	case EcosystemConanCenter:
		return sys.isDevGroup(groups, "build-requires")
	case EcosystemMaven:
		return sys.isMavenDevGroup(groups)
	case EcosystemRubyGems:
		return isBundlerDevGroup(groups)
	case EcosystemGo, EcosystemOSSFuzz, EcosystemLinux, EcosystemDebian, EcosystemAlpine, EcosystemHex, EcosystemAndroid, EcosystemGitHubActions, EcosystemRockyLinux, EcosystemAlmaLinux, EcosystemBitnami, EcosystemPhotonOS, EcosystemCRAN, EcosystemBioconductor, EcosystemSwiftURL:
		// Go does not have dev dependencies support
		// Other package managers are unsupported
		return false
	}

	return false
}

// isMavenDevGroup defines whether the dependency is only present in tests, in the Maven build (plugins, extensions and
// their dependencies) or on the Gradle build script classpath for the maven ecosystem (Maven and Gradle).
func (sys Ecosystem) isMavenDevGroup(groups []string) bool {
	if len(groups) == 0 {
		return false
	}

	for _, g := range groups {
		if !strings.HasPrefix(g, "test") && g != gradleBuildscriptClasspathGroup && g != string(DepGroupBuild) {
			return false
		}
	}

	return true
}

func (sys Ecosystem) isNpmDevGroup(groups []string) bool {
	containsDev := false

	if len(groups) == 0 {
		return false
	}
	for _, g := range groups {
		if g != string(DepGroupDev) && g != string(DepGroupOptional) {
			return false
		} else if g == string(DepGroupDev) {
			containsDev = true
		}
	}

	return containsDev
}

func isBundlerDevGroup(groups []string) bool {
	if len(groups) == 0 {
		return false
	}

	for _, group := range groups {
		if _, isDevGroup := knownBundlerDevelopmentGroups[group]; !isDevGroup {
			return false
		}
	}

	return true
}

// isDevGroup returns true if every group is one of devGroupNames.
func (sys Ecosystem) isDevGroup(groups []string, devGroupNames ...string) bool {
	if len(groups) == 0 {
		return false
	}

	for _, g := range groups {
		if !slices.Contains(devGroupNames, g) {
			return false
		}
	}

	return true
}
