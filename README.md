# Datadog-Sbom-Generator

This repository contains the source code of Datadog's SBOM Generator.
Its goal is to scan a cloned repository folder to extract dependencies which would
be installed on your systems and produce a CycloneDX SBOM out of it.

If you're interested in this repository, you might be interested in [Setting up Software Composition Analysis in your repositories](https://docs.datadoghq.com/security/code_security/software_composition_analysis/setup_static/).

## How to install

1. Go to the [release page](https://github.com/DataDog/datadog-sbom-generator/releases)
2. Select the version you want to use (or use the [latest version](https://github.com/DataDog/datadog-sbom-generator/releases/latest))
3. Download the asset depending on your operating system and your CPU architecture
4. Unzip the asset

## Running the scanner

To scan a repository folder and generate a SBOM, you can use this command:

```bash
datadog-sbom-generator scan -o "/tmp/sbom.json" "/path/to/directory"
```

For detailed documentation on all commands and options, see [USAGE.md](USAGE.md).

Pass `--resolve-codeowners` to attach owning GitHub teams to each dependency location.
The generator reads `.github/CODEOWNERS`, `CODEOWNERS`, then `docs/CODEOWNERS` from the local repository and uses the first file found.
Ownership is omitted by default. When enabled, an empty `codeowners` array means no team matched; the field is omitted if the file could not be read or parsed.

You can also get help directly from the command line:

```bash
datadog-sbom-generator --help
datadog-sbom-generator scan --help
```

## Supported package managers

This tool sources all dependencies by parsing package manager files. As new package managers appears everyday, we do not support all of them. Here's a list of supported package managers:

| Language       | Package Manager                           |
| -------------- | ----------------------------------------- |
| .NET           | Nuget                                     |
| C++            | Conan                                     |
| GitHub Actions | Workflows, composite actions              |
| Go             | Golang                                    |
| Java           | Gradle, Maven, Bazel (rules_jvm_external) |
| JavaScript     | Bun, NPM, PNPM, Yarn, package.json        |
| PHP            | Composer                                  |
| Python         | Pdm, Pipenv, Poetry, Requirements, uv     |
| Ruby           | Bundler                                   |
| Rust           | Crates                                    |
| Scala          | Sbt                                       |
| Swift          | Swift Package Manager                     |

## Limitations

Datadog SBOM Generator reads package manager dependencies declaration files or their lock files. It means it can only scan
dependencies which are declared in a standard and enforced way by each supported dependency manager.

We will detail here any known limitations by language.

### Python

This tool supports extracting packages from the following Python lockfiles and requirements files:

- `requirements*.txt`
- `Pipfile.lock`
- `poetry.lock`
- `pdm.lock`
- `uv.lock`

This tool also supports enriching lockfile-derived package information from the following package manager declaration files:

- `Pipfile`
- `pyproject.toml`

#### pyproject.toml (no lockfile)

- This tool supports extracting packages directly from `pyproject.toml` when no sibling lockfile (`Pipfile.lock`, `poetry.lock`, `pdm.lock`, `uv.lock`) is present.
- Parses PEP 621 `dependencies` and `optional-dependencies`, PEP 735 `dependency-groups`, and Poetry dependency sections.
- Parses PEP 518 `[build-system] requires` even when a sibling lockfile is present, since lockfiles don't record build requirements. They are tagged `build` and reported as dev dependencies. A version range on a package that the project declares with another range is skipped, as both would share the same unversioned PURL.
- Keeps exact pins as versions.
- Preserves version ranges as `datadog:version-range`.
- Skips unsupported direct references, arbitrary equality (`===`), and unversioned dependencies.
- All packages are marked as direct dependencies requiring transitive enrichment.

### Java

#### Maven

- This tool only supports extracting packages and locations from `pom.xml`.
- `<dependencyManagement>` versions are reported as version constraints when they are declared in a pom file of the repository, or when a downloaded parent's entry takes its version from a property set in the repository (for example `<tomcat.version>` with `spring-boot-starter-parent`).
- With `--maven-expand-boms`, versions are resolved as in Maven's effective POM. BOMs imported with `<scope>import</scope>` are downloaded from Maven central with the BOMs they import, every version managed by a downloaded parent or an imported BOM is reported as a version constraint (located at the import or property that sets it in the repository, or else at the `<parent>` element), and imported versions resolve dependencies declared without a version. Maven's precedence applies: an entry declared in a `<dependencyManagement>` section wins over every import, and the first import wins, starting with the imports of the closest pom.
- Plugins and extensions declared in `<build>`, and the dependencies of those plugins, are reported in the `build` group as dev dependencies. A plugin declared without a version keeps the version of an inherited declaration or else takes it from `<pluginManagement>`, and is skipped if it has none there. A plugin or plugin dependency whose coordinates reference a property that can't be resolved, even in part, is skipped, and such a version is not replaced by an inherited or managed one. The dependencies declared on a plugin in `<pluginManagement>` apply to it too. Parent plugins with `<inherited>false</inherited>` are not reported for the child, and plugins declared in `<profiles>` are not reported. Coordinates still holding an unresolved `${property}` or an `@property@` placeholder, as in template poms, are skipped.
- It can only scan `pom.xml` files which are stored in the same repository.
- If a pom file defines a parent that is not stored in the repository or is an artifact hosted by an artifact registry, the scanner will try to download it from Google's mirror of Maven central (`maven-central.storage-download.googleapis.com`). If the scanner cannot locate it there, or cannot access it, it won't be able to resolve the version.

#### Gradle

- This tool only supports extracting packages from `gradle.lockfile` and `buildscript-gradle.lockfile`.
- Packages only on the build script classpath (`classpath` configuration of `buildscript-gradle.lockfile`) are reported as dev dependencies.
- This tool only supports package information enrichment from `build.gradle` and `gradle/verification-metadata.xml` files.

#### Bazel

- This tool supports extracting packages from `maven_install.json` (and any `{name}_maven_install.json` variant) produced by [`rules_jvm_external`](https://github.com/bazel-contrib/rules_jvm_external).
- Both the v1 `dependency_tree` format (rules_jvm_external < 5.1) and the v2/v3 `artifacts` map format (rules_jvm_external ≥ 5.1) are supported.
- `IsDirect` is not set; distinguishing direct from transitive dependencies would require parsing the Bazel workspace files.

### Javascript and Typescript

NPM, Yarn and PNPM have workspace support

#### Bun

- This tool only supports extracting packages from `bun.lock` (the text JSONC lockfile introduced in Bun 1.2). The legacy binary `bun.lockb` format is not supported.
- This tool only supports package information enrichment from `package.json`.

#### package.json (no lockfile)

- This tool supports extracting packages directly from `package.json` when no active lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) is present in the package directory or an ancestor directory.
- Parses `dependencies`, `devDependencies`, and `optionalDependencies` sections.
- Keeps exact pins as versions.
- Preserves version ranges as `datadog:version-range`.
- Skips unsupported non-version specifiers such as local file paths, URLs, and dist-tags.
- All packages are marked as direct dependencies requiring transitive enrichment.

#### NPM

- This tool only supports extracting packages from `package-lock.json`.
- This tool only supports package information enrichment from `package.json`.

#### Yarn

- This tool only supports extracting packages from `yarn.lock`.
- This tool only supports package information enrichment from `package.json`.

#### PNPM

- This tool only supports extracting packages from `pnpm-lock.yaml`.
- This tool only supports package information enrichment from `package.json`.

### .Net

#### Nuget

- This tool supports extracting packages from `packages.lock.json` and `*.csproj`.
- This tool only supports package information enrichment from `*.csproj` when parsing `packages.lock.json`.
- Central and build configuration discovery:
  - The tool automatically discovers `Directory.Packages.props` and `Directory.Build.props`.
  - Discovery is performed in the limit of the scanned directory.
  - Only configuration files found within the scan scope are considered; parent directories outside the scan root are intentionally ignored.

### Ruby

#### Bundler

- This tool only supports extracting packages from `Gemfile.lock`.
- This tool only supports package information enrichment from `Gemfile` and `*.gemspec`.
- If the version of a package is defined in a variable, the location reported by the scanner will be the usage of the variable.
- Dependencies sourced from Git repositories won't have any version reported.

### C++

#### Conan

- This tool only supports extracting packages from `conan.lock`.

### Rust

#### Crates

- This tool only supports extracting packages from `Cargo.lock`.
- This tool supports package information enrichment from `Cargo.toml`, including dependencies declared in `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` sections.
- Crates only declared in `[dev-dependencies]` or `[build-dependencies]` are reported as dev dependencies. A crate also declared in `[dependencies]` or in the dependencies of a target (e.g. `[target.'cfg(unix)'.dependencies]`) is not.
- Workspace support is not currently available.
- Renaming dependencies is not supported.

### Scala

#### Sbt

- Enabled by default (like Maven `pom.xml`); statically parses `build.sbt`, root `*.sbt`, `project/*.scala`, `project/plugins.sbt` (and other `project/*.sbt`), and `project/build.properties` without executing `sbt` at scan time.
- Emits Maven-ecosystem PURLs (`pkg:maven/...`) with Scala 2, Scala 3, and sbt 2 cross-version suffixes, and marks extracted dependencies as direct dependencies requiring transitive enrichment.
- Build plugins (`addSbtPlugin`), compiler plugins (`addCompilerPlugin` / `compilerPlugin`), and meta-build dependencies in `project/*.sbt` are reported in the `build` group as dev dependencies (meta-meta builds under `project/project/` are not scanned).
- `dependencyOverrides` are reported as version constraints (`datadog:version-constraint`), and `.exclude` / `.excludeAll` rules are reported as `datadog:exclusion` properties.
- Dynamic plugin keys, arbitrary macro or function code, and unresolved expressions cannot be evaluated statically; they emit warnings and degrade gracefully without failing the scan.
- Hybrid builds that use `sbt-pom-reader` / `PomBuild` are skipped by the sbt extractor so dependency extraction delegates to Maven `pom.xml`.

### Swift

#### Swift Package Manager

- This tool only supports extracting packages from `Package.resolved` (v1, v2, and v3 formats).
- This tool only supports package information enrichment from `Package.swift`.
- When Xcode writes the lockfile at `.swiftpm/configuration/Package.resolved`, `Package.swift` enrichment is not available because the manifest is two directory levels above the lockfile.
- `IsDirect` is only set for packages declared with a URL in `Package.swift`. Registry-based dependencies (`.package(id: ...)`) are always reported as transitive.

### GitHub Actions

- This tool extracts the actions and reusable workflows referenced by `uses:` in `.github/workflows/*.yml`, `.github/workflow-templates/*.yml` and composite actions (`action.yml` / `action.yaml`).
- Local actions and workflows (`./path`) and Docker images (`docker://`, `container`, `services`) are not reported.
- `uses:` values containing `${{ }}` expressions are skipped with a warning: GitHub rejects them, and their value is unknown before the run.
- The package name is `owner/repo` as written in the file (no case normalization), and the version is the ref after the `@`. A commit SHA is not resolved to a tag, and moving tags (`v4`) or branches (`main`) are reported as written.
- Actions in a sub-directory of a repository (`github/codeql-action/init`) are reported as the repository (`github/codeql-action`).
- Actions used by remote composite actions or reusable workflows are not reported: only the files present in the scanned repository are read.

## Using as a Go library

In addition to the CLI binary, `datadog-sbom-generator` can be imported as a Go library.

### Quick start — run the bundled example

The repository ships with a ready-made example program at `examples/main.go` that you can run directly against any local directory to see the full library output:

```bash
# Scan the built-in Cargo.lock fixture (no arguments needed)
go run examples/main.go

# Scan your own repository
go run examples/main.go /path/to/your/repo
```

The program prints the generated CycloneDX SBOM JSON to stdout and a summary of all manifest build files (with their dependencies) to stderr. It is the fastest way to verify library behaviour end-to-end without writing any code.

### Installation

```bash
go get github.com/DataDog/datadog-sbom-generator/pkg/sbomgen
```

### Usage

```go
package main

import (
    "fmt"
    "log"

    "github.com/DataDog/datadog-sbom-generator/pkg/sbomgen"
)

func main() {
    result, err := sbomgen.GenerateSBOM([]string{"/path/to/repo"}, sbomgen.DefaultOptions())
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(string(sbom)) // CycloneDX 1.5 JSON

    // Extract the manifest build files and their transitive dependencies.
    buildFiles := sbomgen.GetBuildFileTrees(sbom)
    for bf, rels := range buildFiles {
        fmt.Printf("[%s] %s (id: %s)\n", bf.FileType, bf.FilePath, rels.ID)
        for _, dep := range rels.Dependencies {
            fmt.Printf("  dep: %s\n", dep.FilePath)
        }
    }
}
```

### API

#### `GenerateSBOM(dirs []string, opts Options) ([]byte, error)`

Scans the given directories for lockfiles and returns a CycloneDX 1.5 SBOM as pretty-printed JSON bytes.

Returns an error if `dirs` is empty or if the scan fails.

#### `GetBuildFileTrees(sbom []byte, filters ...FileType) map[BuildFile]BuildFileRelations`

Parses a CycloneDX SBOM (as returned by `GenerateSBOM`) and returns all manifest build files enriched with their transitive dependencies.

Each `BuildFile` carries the file type (e.g. `FileTypePomXML`) and its path relative to the repository root. Each `BuildFileRelations` value holds an `ID` string (ecosystem-specific identifier, e.g. Maven "groupId:artifactId") and a `Dependencies` slice containing all transitively reachable build files sorted by file path.

Pass one or more `FileType` constants to restrict the result to a specific ecosystem:

```go
// Only pom.xml files, with Maven transitive dependencies resolved.
mavenFiles := sbomgen.GetBuildFileTrees(sbom, sbomgen.FileTypePomXML)
```

#### `DefaultOptions() Options`

Returns sensible defaults: recursive scanning enabled, no path exclusions.

#### `Options`

| Field                | Type       | Description                                                                                                                                 |
| -------------------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `Recursive`          | `bool`     | Scan subdirectories recursively (default: `true`)                                                                                           |
| `ExcludePaths`       | `[]string` | Glob patterns to exclude from scanning                                                                                                      |
| `ExtractArtifactIds` | `bool`     | Emit file-type components and dependency edges for build files, enabling `GetBuildFileTrees` dependency and ID resolution (default: `true`) |

## Contributing

Contributions are welcome! You can contribute by:

- Reporting issues or requesting features via [GitHub Issues](https://github.com/DataDog/datadog-sbom-generator/issues)
- Submitting pull requests with improvements or bug fixes

For detailed information on building, testing, and developing the project, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

The Datadog version of datadog-sbom-generator is licensed under the [Apache License, Version 2.0](LICENSE).

## Acknowledgement

This project builds upon portions of the osv-scanner project originally developed by Google and released under the Apache License 2.0.
We thank the original authors for their foundational work.
