package models

type DepGroup string

const (
	DepGroupProd     DepGroup = "prod"
	DepGroupDev      DepGroup = "dev"
	DepGroupOptional DepGroup = "optional"
	// DepGroupBuild marks dependencies only needed to build the project, such as Python
	// [build-system] requires or Cargo [build-dependencies]. They are reported as dev dependencies.
	DepGroupBuild DepGroup = "build"
)

// gradleBuildscriptClasspathGroup is the configuration Gradle writes in buildscript-gradle.lockfile
// for the plugins and libraries on the build script classpath.
const gradleBuildscriptClasspathGroup = "classpath"

// Source: https://www.bundler.cn/guides/groups.html
var knownBundlerDevelopmentGroups = map[string]struct{}{
	"dev":         {},
	"development": {},
	"test":        {},
	"ci":          {},
	"cucumber":    {},
	"linting":     {},
	"rubocop":     {},
}
