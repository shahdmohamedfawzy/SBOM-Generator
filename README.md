# SBOM Generator

A command-line tool that scans project directories, identifies dependencies across multiple ecosystems, resolves transitive dependency trees, and produces SBOM documents in CycloneDX 1.7 format. The tool also cross-references discovered packages against CVE databases (NVD and OSV) to generate vulnerability reports.

This project is relevant to **US Executive Order 14028** on improving national cybersecurity, which mandates SBOM production for all software sold to the federal government.

---

## Team Members & Contributions

| Member | Task |
|---|---|
| Member 1 | Ecosystem Parsers & Dependency Extraction |
| Member 2 | Dependency Graph & Visualization |
| Member 3 | Vulnerability Scanning |
| Member 4 | SBOM Generation & Schema Validation |

---

## Project Structure

```
sbom_generator/
├── models.py                  # Shared data structures (Package, DependencyNode, Vulnerability)
├── cli.py                     # CLI entry point with all commands
├── license_utils.py           # License detection, SPDX mapping, and flagging
├── parsers/
│   ├── base.py                # Abstract base parser interface
│   ├── python_parser.py       # Python ecosystem parser (PyPI)
│   └── java_parser.py         # Java ecosystem parser (Maven)
├── graph/
│   └── visualizer.py          # Dependency graph generation (PDF + HTML)
├── vulnerability/
│   └── scanner.py             # CVE scanning via NVD and OSV APIs
├── sbom/
│   └── cyclonedx_generator.py # CycloneDX 1.7 SBOM generation (JSON + XML)
├── reports/
│   └── pdf_reporter.py        # PDF vulnerability report generation
├── test_projects/             # Test environments for demo
│   ├── demo_python/           # Python-only demo project
│   ├── demo_java/             # Java-only demo project
│   ├── demo_mixed/            # Mixed Python + Java demo project
│   ├── python_requirements/   # requirements.txt test
│   ├── python_pipfile/        # Pipfile.lock test
│   ├── python_uvlock/         # uv.lock test
│   ├── python_pyproject/      # pyproject.toml test
│   ├── python_imports/        # Import scanning fallback test
│   ├── java_pom/              # pom.xml test
│   ├── java_gradle/           # build.gradle test
│   └── java_imports/          # Java import scanning fallback test
├── Dockerfile
└── requirements.txt
```

---

## Features

### Ecosystem Parsers
- **Python**: `requirements.txt`, `pyproject.toml`, `Pipfile.lock`, `uv.lock`, fallback to `.py` import scanning
- **Java**: `pom.xml`, `build.gradle`, fallback to `.java` import scanning
- Plugin-style architecture — each parser implements `detect()` and `parse()`
- Handles all version constraint syntax: `==`, `>=`, `~=`, `^`, `*`, `!=`
- Resolves Maven property placeholders (`${spring.version}`)
- Skips `test` and `provided` scope in Java
- Detects version conflicts across the dependency tree
- Detects circular dependencies

### Transitive Dependency Resolution
- Python: queries PyPI JSON API recursively
- Java: fetches and parses Maven POM files recursively
- Tracks direct vs transitive dependencies
- Depth tracking up to level 3
- Parallel API calls for faster resolution

### License Detection
- Detects licenses from registry APIs (PyPI, Maven)
- Detects licenses from local files (`LICENSE`, `COPYING`, SPDX headers)
- Maps license strings to official SPDX identifiers
- Flags missing licenses, copyleft licenses, and problematic licenses

### SBOM Generation (CycloneDX 1.7)
- JSON format — hierarchical and flat dependency views
- XML format
- Schema validation against official CycloneDX 1.7 schema
- Includes: components, purl, licenses, checksums, download URLs, vulnerability representation, metadata

### Vulnerability Scanning
- Integrates with **OSV API** (Google) — open-source focused, purl-based
- Integrates with **NVD API** (NIST) — government-backed, broad coverage
- Records: CVE ID, CVSS score, severity, affected versions, fix version, description
- Results sorted by severity: CRITICAL → HIGH → MEDIUM → LOW

### Dependency Graph
- PDF output using matplotlib and networkx
- Interactive HTML output using vis.js
- Nodes colored by vulnerability severity
- Legend showing severity levels
- Adjacency list exported as JSON
- Navigation controls in HTML view

### PDF Vulnerability Report
- Summary table sorted by severity
- Detailed section per CVE with mitigation recommendations
- Color-coded severity indicators

---

## Installation

### Local

```bash
git clone <your-repo-url>
cd sbom_generator
pip install -r requirements.txt
```

### Docker

```bash
docker build -t sbom-generator .
```

---

## Usage

### CLI Commands

#### Scan — detect ecosystem and list dependencies
```bash
python cli.py scan <project-directory>
```

#### SBOM — generate CycloneDX SBOM
```bash
python cli.py sbom <project-directory> --output <output-dir>
```

#### Check — scan for CVE vulnerabilities
```bash
python cli.py check <project-directory> --output <output-dir>
```

#### Graph — generate dependency graph
```bash
python cli.py graph <project-directory> --output <output-dir> --fmt=pdf
python cli.py graph <project-directory> --output <output-dir> --fmt=html
```

#### Full — run everything at once
```bash
python cli.py full <project-directory> --output <output-dir>
```

#### GitHub — clone and scan a GitHub repository
```bash
python cli.py github <github-url> --output <output-dir>
```

---

### Docker Usage

```bash
docker run --rm \
  -v /path/to/project:/target \
  -v /path/to/output:/app/output \
  sbom-generator full /target --output /app/output
```

---

## Demo Examples

### Python project
```bash
python cli.py full test_projects/demo_python --output output/demo_python
```

### Java project
```bash
python cli.py full test_projects/demo_java --output output/demo_java
```

### Mixed project
```bash
python cli.py full test_projects/demo_mixed --output output/demo_mixed
```

### GitHub repository
```bash
python cli.py github https://github.com/spring-projects/spring-petclinic --output output/petclinic
```

---

## Output Files

| File | Description |
|---|---|
| `sbom.json` | CycloneDX 1.7 SBOM — hierarchical view |
| `sbom_flat.json` | CycloneDX 1.7 SBOM — flat view |
| `sbom.xml` | CycloneDX 1.7 SBOM — XML format |
| `vulnerability_report.pdf` | CVE report sorted by severity with mitigation |
| `dependency_graph.pdf` | Dependency graph PDF |
| `dependency_graph.html` | Interactive dependency graph HTML |
| `adjacency_list.json` | Adjacency list of dependency relationships |

---

## Supported Ecosystems

| Ecosystem | Manifest Files | Lockfiles | Fallback |
|---|---|---|---|
| Python | `requirements.txt`, `pyproject.toml` | `Pipfile.lock`, `uv.lock` | `.py` import scanning |
| Java | `pom.xml`, `build.gradle` | None | `.java` import scanning |

---

## CVE Databases

| Database | Provider | Coverage | Identifier |
|---|---|---|---|
| OSV | Google | Open-source focused | Package URL (purl) |
| NVD | NIST (US Government) | Broad — commercial + open-source | CPE / keyword |

---

## Architecture

```
Project Directory
      ↓
Parser Detection (detect())
      ↓
Dependency Parsing (parse())
      ↓
Transitive Resolution (PyPI/Maven API)
      ↓
┌─────────────────────────────────────┐
↓              ↓              ↓       ↓
SBOM JSON   SBOM XML    Vuln Scan   Graph
(CycloneDX) (CycloneDX) (NVD+OSV)  (PDF/HTML)
                            ↓
                       PDF Report
```

---

## Requirements

- Python 3.9+
- Docker (for containerized runs)
- Internet connection (for API calls to PyPI, Maven, NVD, OSV)

---

## License

MIT License
