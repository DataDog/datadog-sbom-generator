# Usage Guide

## Quick Start

```bash
# Scan current directory
datadog-sbom-generator scan .

# Scan with output file
datadog-sbom-generator scan -o sbom.json /path/to/directory

# Scan is the default command, so this is equivalent
datadog-sbom-generator -o sbom.json /path/to/directory

# List supported parsers
datadog-sbom-generator parsers list
```

## Commands

### scan (default)

Scans directories for package manager files and generates a Software Bill of Materials (SBOM) in CycloneDX format.

**Usage:**

```
datadog-sbom-generator scan [flags] [directory1 directory2...]
```

#### Flags

| Flag                       | Aliases | Default         | Description                                                                                                            |
| -------------------------- | ------- | --------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `--format`                 | `-f`    | `cyclonedx-1-5` | Output format. Supported: `cyclonedx-1-5`, `json`                                                                      |
| `--output`                 | `-o`    | stdout          | Save output to specified file path                                                                                     |
| `--verbosity`              | `-v`    | `error`         | Logging level. Values: `error`, `warn`, `info`, `verbose`                                                              |
| `--not-recursive`          |         | `false`         | Do not scan subdirectories                                                                                             |
| `--no-ignore`              |         | `false`         | Scan files normally ignored by .gitignore                                                                              |
| `--reachability`           |         | `false`         | Enable reachability analysis                                                                                           |
| `--resolve-codeowners`     |         | `false`         | Attach owning GitHub teams from the local CODEOWNERS file to dependency locations                                      |
| `--enable-parsers`         |         | (all)           | Filter by lockfile name, package manager, or language (see below)                                                      |
| `--exclude`                |         | (none)          | Exclude paths using doublestar glob patterns (relative to scanned directory); `**` matches any number of path segments |
| `--exclude-ecosystem`      |         | (none)          | Exclude an ecosystem (e.g. `npm`, `Go`, `PyPI`) from being scanned                                                     |
| `--exclude-package`        |         | (none)          | Exclude a package at any version, as `<ecosystem>:<name>`                                                              |
| `--maven-expand-boms`      |         | `false`         | Resolve Maven versions as in the effective POM, downloading every imported BOM from Maven central                      |
| `--pretty`                 |         | `false`         | Format JSON output with indentation                                                                                    |
| `--exit-on-config-failure` |         | `false`         | Exit with code 129 if fetching merged configuration fails                                                              |

#### Examples

**Basic scanning:**

```bash
# Scan current directory with verbose output
datadog-sbom-generator scan --verbosity verbose .

# Scan specific directory
datadog-sbom-generator scan /path/to/project
```

**Output control:**

```bash
# Save to file with pretty formatting
datadog-sbom-generator scan --output sbom.json --pretty .
```

**Filtering and exclusions:**

```bash
# Exclude paths at any depth (relative to scanned directory)
datadog-sbom-generator scan --exclude "node_modules/**,**/maven_install.json" .

# Exclude ecosystems from being scanned
datadog-sbom-generator scan --exclude-ecosystem "npm,Go" .

# Exclude specific packages, at any version, from being scanned
datadog-sbom-generator scan --exclude-package "npm:lodash,Go:golang.org/x/text" .

# Only scan specific parsers by language
datadog-sbom-generator scan --enable-parsers javascript,python .

# Only scan specific package managers
datadog-sbom-generator scan --enable-parsers npm,poetry .

# Only scan specific lockfiles
datadog-sbom-generator scan --enable-parsers "package-lock.json,yarn.lock" .
```

**Unified configuration:**

The scanner automatically reads `code-security.datadog.yaml` (or `.yml`) from the repository root and applies any `sca.ignore-paths`, `sca.ignore-ecosystems`, and `sca.ignore-packages` exclusions. `--exclude-ecosystem` and `--exclude-package` are unioned with the config-sourced values, the same way `--exclude` is unioned with `sca.ignore-paths`. When Datadog authentication is available (`DD_API_KEY` + `DD_APP_KEY`), the local config is sent to the Datadog API and merged with org- and repo-level settings before exclusions are applied.

```bash
# Fail hard if the merged config API is unavailable (useful in strict CI pipelines)
datadog-sbom-generator scan --exit-on-config-failure .
```

**Advanced options:**

```bash
# Non-recursive scan (current directory only)
datadog-sbom-generator scan --not-recursive .

# Include gitignored files
datadog-sbom-generator scan --no-ignore .

# Enable reachability analysis
datadog-sbom-generator scan --reachability .
```

**Multiple directories:**

```bash
# Scan multiple directories in one run
datadog-sbom-generator scan /path/to/project1 /path/to/project2
```

> **Note:** When scanning multiple directories, unified config exclusions are resolved from the first directory only. If the directories span separate repositories, exclusions for subsequent directories may be incorrect.

### parsers

Inspect parsers used for SBOM generation.

#### parsers list

Lists all supported lockfile parsers with their associated languages and package managers.

**Usage:**

```
datadog-sbom-generator parsers list
```

**Output format:**
Displays a table with columns: Language, Package Manager, Lockfile Parsers

**Example output:**

```
+------------+------------------+----------------------+
| LANGUAGE   | PACKAGE MANAGER  | LOCKFILE PARSERS     |
+------------+------------------+----------------------+
| Go         | Golang           | go.mod               |
| Java       | Gradle           | gradle.lockfile      |
| Java       | Maven            | pom.xml              |
| Javascript | NPM              | package-lock.json    |
| Scala      | Sbt              | build.sbt            |
...
```

## Notes

- The `scan` command is the default, so `datadog-sbom-generator <path>` is equivalent to `datadog-sbom-generator scan <path>`
- When using `--enable-parsers`, you can filter by:
  - **Lockfile name**: `package-lock.json`, `pom.xml`, `build.sbt`, etc.
  - **Package manager**: `npm`, `maven`, `gradle`, `poetry`, `sbt`, etc.
  - **Language**: `javascript`, `java`, `python`, `scala`, etc.
- Use `parsers list` to see all available parser names
- **Scala / sbt**: enabled by default (like Maven `pom.xml`), scanning `build.sbt`, root `*.sbt`, `project/*.scala`, `project/plugins.sbt`, and `project/build.properties` statically without running `sbt`. Extracted packages use the `Maven` PURL ecosystem (`pkg:maven/...`). Dynamic plugin keys, arbitrary macro/function code, and unresolved expressions emit warnings (visible with `--verbosity warn`) and degrade gracefully; builds using `sbt-pom-reader` / `PomBuild` delegate to Maven `pom.xml`.
- Glob patterns in `--exclude` are relative to the scanned directory and use doublestar syntax: `*` matches within one path segment, `**` matches any number of segments (e.g. `**/maven_install.json` matches that file at any depth, including the root)
- Multiple `--enable-parsers`, `--exclude`, `--exclude-ecosystem`, or `--exclude-package` values can be specified by repeating the flag or using comma separation
