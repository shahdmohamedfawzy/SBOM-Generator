"""
cli.py
------
The main entry point for the SBOM Generator tool.

This file wires together all four subsystems:
  - Parsers     — extract dependencies from project directories
  - Visualizer  — generate dependency graphs
  - Scanner     — scan packages for CVE vulnerabilities
  - Generator   — produce CycloneDX SBOM documents

Commands available:
  scan    — detect ecosystem and list all dependencies
  sbom    — generate CycloneDX 1.7 SBOM (JSON + XML)
  check   — scan for CVE vulnerabilities and generate PDF report
  graph   — generate dependency graph (PDF or HTML)
  full    — run everything at once
  github  — clone a GitHub repo and run full scan on it
"""

import typer
import os
from parsers.python_parser import PythonParser
from parsers.java_parser import JavaParser
from graph.graph_builder import GraphBuilder
from graph.visualizer import visualize
from license_utils import flag_license_issues
import subprocess
import tempfile
import shutil

# Initialize the Typer CLI application
app = typer.Typer(help="SBOM Generator — scan projects, generate SBOMs, check vulnerabilities.")

# Register all available parsers — add new ecosystem parsers here to extend the tool
PARSERS = [PythonParser(), JavaParser()]


def _get_parsers(directory: str):
    """
    Auto-detect which parsers apply to the given project directory.

    Runs detect() on each registered parser and returns only the ones
    that recognize the project's ecosystem (e.g. finds requirements.txt
    for Python, pom.xml for Java, or .py/.java files as fallback).
    """
    matched = [p for p in PARSERS if p.detect(directory)]
    return matched


def _print_license_warnings(all_packages: list):
    """
    Check all packages for license issues and print warnings to the console.

    Flags three categories:
      - MISSING_LICENSE: no license info found for the package
      - COPYLEFT_LICENSE: GPL/LGPL/AGPL licenses that restrict proprietary use
      - PROBLEMATIC_LICENSE: licenses like BUSL or SSPL with commercial restrictions

    Returns the list of warnings for potential further use.
    """
    license_warnings = flag_license_issues(all_packages)
    if license_warnings:
        typer.echo(f"\nLicense warnings ({len(license_warnings)}):")
        for w in license_warnings:
            typer.echo(f"  [{w['issue']}] {w['message']}")
    else:
        typer.echo("\nNo license issues found.")
    return license_warnings


def _print_conflicts(parsers_used: list):
    """
    Print version conflicts and circular dependencies detected during parsing.

    Version conflicts happen when two different parts of the dependency tree
    require different versions of the same package — a common real-world problem.

    Circular dependencies happen when package A depends on B which depends on A.
    Both are detected during transitive resolution and stored on the parser instance.
    """
    for parser in parsers_used:
        # print version conflicts if any were found
        if hasattr(parser, 'conflicts') and parser.conflicts:
            typer.echo(f"\nVersion conflicts detected ({len(parser.conflicts)}):")
            for c in parser.conflicts:
                typer.echo(f"  [CONFLICT] {c}")
        # print circular dependency cycles if any were found
        if hasattr(parser, 'cycles') and parser.cycles:
            typer.echo(f"\nCircular dependencies detected ({len(parser.cycles)}):")
            for c in parser.cycles:
                typer.echo(f"  [CYCLE] {c}")


def _save_adjacency_list(graph_obj, output: str):
    """
    Build and save the dependency adjacency list as a JSON file.

    An adjacency list represents the graph as a dictionary where each key
    is a package and its value is a list of its direct dependencies.
    This is used by Member 2's graph visualization and is also a standalone
    deliverable required by the project rubric.
    """
    adj_path = os.path.join(output, "adjacency_list.json")
    with open(adj_path, "w", encoding="utf-8") as f:
        # Export the richer graph-builder JSON so the saved adjacency file
        # includes metadata, depth, and direct/transitive information.
        f.write(graph_obj.to_adjacency_json())
    typer.echo(f"Adjacency list saved to {adj_path}")


@app.command()
def scan(directory: str = typer.Argument(..., help="Path to project directory")):
    """Detect ecosystem and list all dependencies."""
    directory = os.path.abspath(directory)

    # auto-detect which parsers apply to this project
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    for parser in matched:
        typer.echo(f"\nParser: {parser.__class__.__name__}")
        packages, _ = parser.parse(directory)
        typer.echo(f"Found {len(packages)} packages:")
        for pkg in packages:
            # show whether each package is a direct or transitive dependency
            direct = "direct" if pkg.is_direct else "transitive"
            typer.echo(f"  {pkg.name}=={pkg.version} [{pkg.ecosystem}] ({direct})")

    # print version conflicts and cycles detected during resolution
    _print_conflicts(matched)


@app.command()
def sbom(
    directory: str = typer.Argument(..., help="Path to project directory"),
    output: str = typer.Option("output", help="Output directory for SBOM files"),
):
    """Generate CycloneDX SBOM in JSON and XML formats."""
    # Import lazily so the graph command and CLI help still work even if SBOM
    # generation dependencies are not installed on this machine yet.
    from sbom.cyclonedx_generator import generate_json, generate_xml

    directory = os.path.abspath(directory)
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    all_packages = []
    root = None

    # run all matching parsers and collect their results
    for parser in matched:
        typer.echo(f"Parsing with {parser.__class__.__name__}...")
        pkgs, tree = parser.parse(directory)
        all_packages.extend(pkgs)
        root = tree

    typer.echo(f"Total packages found: {len(all_packages)}")
    direct = sum(1 for p in all_packages if p.is_direct)
    transitive = sum(1 for p in all_packages if not p.is_direct)
    typer.echo(f"  Direct: {direct} | Transitive: {transitive}")

    # print version conflicts and cycles
    _print_conflicts(matched)

    # check and report license issues
    _print_license_warnings(all_packages)

    os.makedirs(output, exist_ok=True)

    # generate both hierarchical (tree) and flat (list) SBOM views
    generate_json(all_packages, root, [], os.path.join(output, "sbom.json"))
    generate_json(all_packages, root, [], os.path.join(output, "sbom_flat.json"), flat=True)
    generate_xml(all_packages, root, [], os.path.join(output, "sbom.xml"))
    typer.echo(f"\nSBOM files saved to ./{output}/")
    typer.echo("  sbom.json        → hierarchical dependency view")
    typer.echo("  sbom_flat.json   → flat dependency view")
    typer.echo("  sbom.xml         → XML format")


@app.command()
def check(
    directory: str = typer.Argument(..., help="Path to project directory"),
    output: str = typer.Option("output", help="Output directory for reports"),
):
    """Scan dependencies for CVE vulnerabilities and generate PDF report."""
    # Import lazily so environments missing report dependencies can still use
    # non-report commands like `scan` and `graph`.
    from reports.pdf_reporter import generate_pdf
    from vulnerability.scanner import scan_all

    directory = os.path.abspath(directory)
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    all_packages = []
    for parser in matched:
        typer.echo(f"Parsing with {parser.__class__.__name__}...")
        pkgs, _ = parser.parse(directory)
        all_packages.extend(pkgs)

    # print version conflicts and cycles
    _print_conflicts(matched)

    # query NVD and OSV APIs for each package
    typer.echo(f"\nScanning {len(all_packages)} packages for vulnerabilities...")
    vulns = scan_all(all_packages)
    typer.echo(f"Found {len(vulns)} vulnerabilities.")

    os.makedirs(output, exist_ok=True)

    # generate the PDF report sorted by severity (CRITICAL first)
    generate_pdf(vulns, os.path.join(output, "vulnerability_report.pdf"))
    typer.echo(f"\nReport saved to ./{output}/")


@app.command()
def graph(
    directory: str = typer.Argument(..., help="Path to project directory"),
    output: str = typer.Option("output", help="Output directory for graph"),
    fmt: str = typer.Option("both", help="Output format: pdf, html, or both"),
):
    """Generate visual dependency graph as PDF or HTML."""
    directory = os.path.abspath(directory)
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    roots = []
    for parser in matched:
        typer.echo(f"Parsing with {parser.__class__.__name__}...")
        _, tree = parser.parse(directory)
        roots.append(tree)

    # Merge parser trees into one shared graph object so statistics, conflict
    # detection, visualization, and adjacency export all use the same source.
    graph_obj = GraphBuilder.build_from_roots(roots)
    stats = graph_obj.get_statistics()

    typer.echo(
        f"Graph stats: total={stats['total_packages']}, "
        f"direct={stats['root_packages']}, "
        f"transitive={stats['transitive_packages']}, "
        f"max_depth={stats['max_depth']}"
    )

    if graph_obj.conflicts:
        typer.echo(f"\nVersion conflicts detected ({len(graph_obj.conflicts)}):")
        for pkg_name, versions in graph_obj.conflicts:
            typer.echo(f"  [CONFLICT] {pkg_name}: {', '.join(versions)}")

    if graph_obj.cycles:
        typer.echo(f"\nCircular dependencies detected ({len(graph_obj.cycles)}):")
        for cycle in graph_obj.cycles:
            typer.echo(f"  [CYCLE] {' -> '.join(cycle)}")

    os.makedirs(output, exist_ok=True)
    typer.echo("Generating dependency graph...")

    fmt = fmt.lower()
    if fmt not in {"pdf", "html", "both"}:
        typer.echo("Format must be one of: pdf, html, both")
        raise typer.Exit(1)

    # Support both outputs in one run because the rubric and README mention
    # PDF for static output and HTML for interactive exploration.
    if fmt in {"pdf", "both"}:
        visualize(graph_obj, os.path.join(output, "dependency_graph.pdf"))
    if fmt in {"html", "both"}:
        visualize(graph_obj, os.path.join(output, "dependency_graph.html"))

    # also save the adjacency list as JSON (required deliverable)
    _save_adjacency_list(graph_obj, output)

    typer.echo(f"\nGraph saved to ./{output}/")


@app.command()
def full(
    directory: str = typer.Argument(..., help="Path to project directory"),
    output: str = typer.Option("output", help="Output directory for all outputs"),
    fmt: str = typer.Option("both", help="Graph output format: pdf, html, or both"),
):
    """Run everything: scan + SBOM + vulnerability check + graph."""
    # Keep heavyweight imports local so partial workflows do not fail just by
    # importing the CLI module.
    from reports.pdf_reporter import generate_pdf
    from sbom.cyclonedx_generator import generate_json, generate_xml
    from vulnerability.scanner import scan_all

    directory = os.path.abspath(directory)
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    all_packages = []
    roots = []

    # parse the project with all matching ecosystem parsers
    for parser in matched:
        typer.echo(f"Parsing with {parser.__class__.__name__}...")
        pkgs, tree = parser.parse(directory)
        all_packages.extend(pkgs)
        roots.append(tree)

    typer.echo(f"\nTotal packages found: {len(all_packages)}")
    direct = sum(1 for p in all_packages if p.is_direct)
    transitive = sum(1 for p in all_packages if not p.is_direct)
    typer.echo(f"  Direct: {direct} | Transitive: {transitive}")

    # Build the graph once here and reuse it for visualization and JSON export
    # instead of reconstructing the dependency structure multiple times.
    graph_obj = GraphBuilder.build_from_roots(roots)

    os.makedirs(output, exist_ok=True)

    # report any version conflicts or circular dependencies
    _print_conflicts(matched)

    # check and report license compliance issues
    _print_license_warnings(all_packages)

    # step 1: generate CycloneDX SBOM in JSON (hierarchical + flat) and XML
    typer.echo("\nGenerating SBOM...")
    # The existing SBOM generator expects a single root tree, so use the first
    # parser root here while the combined graph powers Member 2 outputs.
    primary_root = roots[0] if roots else None
    generate_json(all_packages, primary_root, [], os.path.join(output, "sbom.json"))
    generate_json(all_packages, primary_root, [], os.path.join(output, "sbom_flat.json"), flat=True)
    generate_xml(all_packages, primary_root, [], os.path.join(output, "sbom.xml"))

    # step 2: query CVE databases and generate PDF vulnerability report
    typer.echo("\nScanning vulnerabilities...")
    vulns = scan_all(all_packages)
    typer.echo(f"Found {len(vulns)} vulnerabilities.")
    generate_pdf(vulns, os.path.join(output, "vulnerability_report.pdf"))

    # step 3: generate dependency graph colored by vulnerability severity
    typer.echo("\nGenerating dependency graph...")
    # Convert vulnerability results into the simple severity map expected by
    # the visualizer so risky packages are highlighted in the graph output.
    vuln_map = graph_obj.get_vulnerability_map(vulns)
    fmt = fmt.lower()
    if fmt not in {"pdf", "html", "both"}:
        typer.echo("Format must be one of: pdf, html, both")
        raise typer.Exit(1)

    if fmt in {"pdf", "both"}:
        visualize(graph_obj, os.path.join(output, "dependency_graph.pdf"), vuln_map)
    if fmt in {"html", "both"}:
        visualize(graph_obj, os.path.join(output, "dependency_graph.html"), vuln_map)

    # step 4: save adjacency list as JSON
    _save_adjacency_list(graph_obj, output)

    typer.echo(f"\nAll outputs saved to ./{output}/")
    typer.echo("Done!")


@app.command()
def github(
    repo_url: str = typer.Argument(..., help="GitHub repository URL to scan"),
    output: str = typer.Option("output", help="Output directory for all outputs"),
    fmt: str = typer.Option("both", help="Graph output format: pdf, html, or both"),
):
    """Clone a GitHub repo and run full scan on it."""
    # Use lazy imports for the same reason as `full`: cloning should not make
    # simple CLI usage depend on every optional package being installed.
    from reports.pdf_reporter import generate_pdf
    from sbom.cyclonedx_generator import generate_json, generate_xml
    from vulnerability.scanner import scan_all

    typer.echo(f"\nCloning {repo_url}...")

    # create a temporary directory to clone into — cleaned up automatically after
    temp_dir = tempfile.mkdtemp()

    try:
        # shallow clone (depth=1) for speed — we only need the latest state
        result = subprocess.run(
            ["git", "clone", "--depth=1", repo_url, temp_dir],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            typer.echo(f"Failed to clone repo: {result.stderr}")
            raise typer.Exit(1)

        typer.echo(f"Cloned successfully.")

        # detect which ecosystems are present in the cloned repo
        matched = _get_parsers(temp_dir)
        if not matched:
            typer.echo("No supported ecosystem detected in this repo.")
            raise typer.Exit(1)

        typer.echo(f"Detected ecosystems: {[p.__class__.__name__ for p in matched]}")

        all_packages = []
        roots = []

        # parse the cloned repo with all matching parsers
        for parser in matched:
            typer.echo(f"Parsing with {parser.__class__.__name__}...")
            pkgs, tree = parser.parse(temp_dir)
            all_packages.extend(pkgs)
            roots.append(tree)

        typer.echo(f"\nTotal packages found: {len(all_packages)}")
        direct = sum(1 for p in all_packages if p.is_direct)
        transitive = sum(1 for p in all_packages if not p.is_direct)
        typer.echo(f"  Direct: {direct} | Transitive: {transitive}")

        # Reuse the same combined graph workflow for cloned repositories so the
        # GitHub path behaves like the local `full` command.
        graph_obj = GraphBuilder.build_from_roots(roots)

        os.makedirs(output, exist_ok=True)

        # report conflicts, cycles, and license issues
        _print_conflicts(matched)
        _print_license_warnings(all_packages)

        # generate all outputs — same as full command
        typer.echo("\nGenerating SBOM...")
        primary_root = roots[0] if roots else None
        generate_json(all_packages, primary_root, [], os.path.join(output, "sbom.json"))
        generate_json(all_packages, primary_root, [], os.path.join(output, "sbom_flat.json"), flat=True)
        generate_xml(all_packages, primary_root, [], os.path.join(output, "sbom.xml"))

        typer.echo("\nScanning vulnerabilities...")
        vulns = scan_all(all_packages)
        typer.echo(f"Found {len(vulns)} vulnerabilities.")
        generate_pdf(vulns, os.path.join(output, "vulnerability_report.pdf"))

        typer.echo("\nGenerating dependency graph...")
        # Apply the same severity mapping here so cloned-repo graphs use the
        # same color rules as local project scans.
        vuln_map = graph_obj.get_vulnerability_map(vulns)
        fmt = fmt.lower()
        if fmt not in {"pdf", "html", "both"}:
            typer.echo("Format must be one of: pdf, html, both")
            raise typer.Exit(1)

        if fmt in {"pdf", "both"}:
            visualize(graph_obj, os.path.join(output, "dependency_graph.pdf"), vuln_map)
        if fmt in {"html", "both"}:
            visualize(graph_obj, os.path.join(output, "dependency_graph.html"), vuln_map)

        # save adjacency list
        _save_adjacency_list(graph_obj, output)

        typer.echo(f"\nAll outputs saved to ./{output}/")
        typer.echo("Done!")

    finally:
        # always clean up the temp directory even if something went wrong
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    app()
