# Go SBOM Generator

**Go SBOM Generator** is a command-line tool that creates a comprehensive Software Bill of Materials (SBOM) for your projects. It orchestrates popular security tools like `syft`, `grype`, and `govulncheck` to produce a single, enriched CycloneDX JSON file.

This tool simplifies the process of generating a detailed SBOM by combining dependency information, vulnerability scans, and Go-specific vulnerability checks into one unified document.

-----

## Key Features

  * **🧩 All-in-One:** Integrates `syft` for component detection, `grype` for broad vulnerability scanning, and `govulncheck` for Go-specific vulnerabilities.
  * **📄 Standard Format:** Outputs a single, merged SBOM in the **CycloneDX JSON** format.
  * **🔧 Customizable:** Use flags to add project metadata, exclude paths, toggle specific scanners, and control the output.
  * **⚙️ CI/CD Friendly:** Simple to integrate into your automated build and security pipelines.

-----

## Prerequisites

Before using this tool, you must have the following dependencies installed and available in your system's `PATH`:

  * **Go** (version 1.25+)
  * **Syft** ([Installation Guide](https://www.google.com/search?q=https://github.com/anchore/syft%23installation))
  * **Grype** ([Installation Guide](https://www.google.com/search?q=https://github.com/anchore/grype%23installation))
  * **Govulncheck** (`go install golang.org/x/vuln/cmd/govulncheck@latest`)

-----

## Installation

To build the generator from the source, clone the repository and use `go build`:

```bash
# Clone the repository (replace with the actual URL)
git clone https://github.com/your-repo/go-sbom-generator.git

# Navigate to the project directory
cd go-sbom-generator

# Build the binary
go build ./cmd/go-sbom-generator
```

This will create a `go-sbom-generator` executable in the current directory.

-----

## Usage

You can run the generator from the command line. Point it to your project's source code and specify an output file.

### Basic Example

To generate a standard SBOM for the project in the current directory:

```bash
./go-sbom-generator -source . -output sbom.json
```

### Advanced Example

To generate an SBOM with detailed project metadata and exclude the `vendor` directory:

```bash
./go-sbom-generator \
  -source="/path/to/your/project" \
  -output="myapp-sbom.json" \
  -project="My Awesome App" \
  -version="v1.2.3" \
  -exclude-patterns="*/vendor/*" \
  -verbose
```

### Available Options

Here are some of the most common command-line options. For a full list, run the tool with the `-help` flag.

| Flag                | Description                                                | Default          |
| ------------------- | ---------------------------------------------------------- | ---------------- |
| `-source`           | Source path to analyze.                                    | `.`              |
| `-output`           | Output file path for the SBOM.                             | `sbom.json`      |
| `-project`          | Project name to include in the SBOM metadata.              |                  |
| `-version`          | Project version to include in the SBOM metadata.           |                  |
| `-exclude-patterns` | Comma-separated patterns to exclude from the scan.         |                  |
| `-no-grype`         | Disable the `grype` vulnerability scan.                    | `false`          |
| `-no-govulncheck`   | Disable the `govulncheck` Go vulnerability scan.           | `false`          |
| `-verbose`          | Enable verbose logging for detailed output.                | `false`          |
| `-help`             | Show the full help message.                                |                  |