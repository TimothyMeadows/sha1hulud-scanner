# sha1hulud-scanner
Scanner for detecting malicious npm packages from Sha1-Hulud: The Second Coming supply chain attack. Protects against credential theft and destructive home directory deletion.

_Code for this scanner was originally found in a CrowdStrike scanner module for detecting sha1hulud, not everyone has access to CrowdStrike, so i wanted to export it into a usable scanner via CLI since it was MIT licensed. However, after researching the origin of the code in the module during an audit i also found reference to a repository by @mottibec/sha1hulud-scanner. The code is almost _identical_ with exception to CLI support (what i was looking for). Since i'm unsure if mottibec is the original author, or if the CrowdStrike module author is some else, i have choosen to credit both in this repository for thier original work._

**_This repository is an audited fork that can safely be shared for use without having to depend on NPM for install under MIT license._**

## Quick Start

### 1. From Source

```bash
git clone https://github.com/timothymeadows/sha1hulud-scanner.git
cd sha1hulud-scanner
node bin/sha1hulud-scanner.js
```

## Features

- **Detects 622 compromised packages** with 860 malicious versions
- **Smart semver range checking** - detects if `^` or `~` ranges could install malicious versions
- **Fast recursive scanning** - scans entire project trees
- **Multiple output formats** - console (human-readable) or JSON (machine-readable)
- **Configurable** - customize scan paths, exclusions, and verbosity
- **Exit codes** - integrates with CI/CD pipelines
- **Zero dependencies** - pure Node.js implementation

## Usage

### Basic Scan

Scan the current directory:

```bash
sha1hulud-scanner
```

Scan a specific directory:

```bash
sha1hulud-scanner /path/to/your/project
```

### Advanced Options

```bash
sha1hulud-scanner [options] [path]

Options:
  -h, --help           Show help message
  -v, --version        Show version number
  --verbose            Show detailed scanning progress
  --json               Output results in JSON format
  --exclude <dirs>     Comma-separated directories to exclude
                       (default: node_modules,.git,.cache,dist,build)
```

### Examples

Verbose scan with detailed output:

```bash
sha1hulud-scanner --verbose
```

Export results as JSON:

```bash
sha1hulud-scanner --json > scan-results.json
```

Scan with custom exclusions:

```bash
sha1hulud-scanner --exclude "node_modules,dist,custom-dir"
```

Scan multiple projects:

```bash
for dir in project1 project2 project3; do
  sha1hulud-scanner "$dir"
done
```

## What It Scans

The scanner checks the following files:

- `package.json` - Direct dependencies
- `package-lock.json` - Locked versions
- `yarn.lock` - Yarn lock file
- `pnpm-lock.yaml` - pnpm lock file
- `npm-shrinkwrap.json` - npm shrinkwrap file

## Understanding Results

### Severity Levels

- **CRITICAL**: Your version range could install a malicious version, or you have a malicious version installed
- **WARNING**: Package name matches but your version appears safe (verify in lock files)
- **INFO**: Package found but no specific threat detected

### Exit Codes

- `0` - Clean, no issues found
- `1` - Warnings found (verification needed)
- `2` - Critical issues found (immediate action required)
- `3` - Error during scan
