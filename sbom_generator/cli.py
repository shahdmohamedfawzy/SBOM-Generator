import typer
import os
import json as _json
from parsers.python_parser import PythonParser
from parsers.java_parser import JavaParser
from graph.visualizer import visualize, build_adjacency_list
from vulnerability.scanner import scan_all
from sbom.cyclonedx_generator import generate_json, generate_xml
from reports.pdf_reporter import generate_pdf
from license_utils import flag_license_issues
import subprocess
import tempfile
import shutil

app = typer.Typer(help="SBOM Generator — scan projects, generate SBOMs, check vulnerabilities.")

PARSERS = [PythonParser(), JavaParser()]


def _get_parsers(directory: str):
    matched = [p for p in PARSERS if p.detect(directory)]
    return matched


def _print_license_warnings(all_packages: list):
    """Check and print license warnings for all packages."""
    license_warnings = flag_license_issues(all_packages)
    if license_warnings:
        typer.echo(f"\nLicense warnings ({len(license_warnings)}):")
        for w in license_warnings:
            typer.echo(f"  [{w['issue']}] {w['message']}")
    else:
        typer.echo("\nNo license issues found.")
    return license_warnings


def _print_conflicts(parsers_used: list):
    """Print any version conflicts and cycles detected during parsing."""
    for parser in parsers_used:
        if hasattr(parser, 'conflicts') and parser.conflicts:
            typer.echo(f"\nVersion conflicts detected ({len(parser.conflicts)}):")
            for c in parser.conflicts:
                typer.echo(f"  [CONFLICT] {c}")
        if hasattr(parser, 'cycles') and parser.cycles:
            typer.echo(f"\nCircular dependencies detected ({len(parser.cycles)}):")
            for c in parser.cycles:
                typer.echo(f"  [CYCLE] {c}")


def _save_adjacency_list(root, output: str):
    """Build and save adjacency list to JSON file."""
    adjacency = build_adjacency_list(root)
    adj_path = os.path.join(output, "adjacency_list.json")
    with open(adj_path, "w") as f:
        _json.dump(adjacency, f, indent=2)
    typer.echo(f"Adjacency list saved to {adj_path}")


@app.command()
def scan(directory: str = typer.Argument(..., help="Path to project directory")):
    """Detect ecosystem and list all dependencies."""
    directory = os.path.abspath(directory)
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    for parser in matched:
        typer.echo(f"\nParser: {parser.__class__.__name__}")
        packages, _ = parser.parse(directory)
        typer.echo(f"Found {len(packages)} packages:")
        for pkg in packages:
            direct = "direct" if pkg.is_direct else "transitive"
            typer.echo(f"  {pkg.name}=={pkg.version} [{pkg.ecosystem}] ({direct})")

    # print version conflicts and cycles
    _print_conflicts(matched)


@app.command()
def sbom(
    directory: str = typer.Argument(..., help="Path to project directory"),
    output: str = typer.Option("output", help="Output directory for SBOM files"),
):
    """Generate CycloneDX SBOM in JSON and XML formats."""
    directory = os.path.abspath(directory)
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    all_packages = []
    root = None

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

    # check license issues
    _print_license_warnings(all_packages)

    os.makedirs(output, exist_ok=True)

    # generate both hierarchical and flat views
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

    typer.echo(f"\nScanning {len(all_packages)} packages for vulnerabilities...")
    vulns = scan_all(all_packages)
    typer.echo(f"Found {len(vulns)} vulnerabilities.")

    os.makedirs(output, exist_ok=True)
    generate_pdf(vulns, os.path.join(output, "vulnerability_report.pdf"))
    typer.echo(f"\nReport saved to ./{output}/")


@app.command()
def graph(
    directory: str = typer.Argument(..., help="Path to project directory"),
    output: str = typer.Option("output", help="Output directory for graph"),
    fmt: str = typer.Option("pdf", help="Output format: pdf or html"),
):
    """Generate visual dependency graph as PDF or HTML."""
    directory = os.path.abspath(directory)
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    all_packages = []
    root = None
    for parser in matched:
        typer.echo(f"Parsing with {parser.__class__.__name__}...")
        pkgs, tree = parser.parse(directory)
        all_packages.extend(pkgs)
        root = tree

    # print version conflicts and cycles
    _print_conflicts(matched)

    os.makedirs(output, exist_ok=True)
    typer.echo("Generating dependency graph...")

    if fmt == "html":
        output_path = os.path.join(output, "dependency_graph.html")
    else:
        output_path = os.path.join(output, "dependency_graph.pdf")

    visualize(root, output_path)

    # save adjacency list
    _save_adjacency_list(root, output)

    typer.echo(f"\nGraph saved to ./{output}/")


@app.command()
def full(
    directory: str = typer.Argument(..., help="Path to project directory"),
    output: str = typer.Option("output", help="Output directory for all outputs"),
    fmt: str = typer.Option("pdf", help="Graph output format: pdf or html"),
):
    """Run everything: scan + SBOM + vulnerability check + graph."""
    directory = os.path.abspath(directory)
    matched = _get_parsers(directory)

    if not matched:
        typer.echo("No supported ecosystem detected.")
        raise typer.Exit(1)

    all_packages = []
    root = None
    for parser in matched:
        typer.echo(f"Parsing with {parser.__class__.__name__}...")
        pkgs, tree = parser.parse(directory)
        all_packages.extend(pkgs)
        root = tree

    typer.echo(f"\nTotal packages found: {len(all_packages)}")
    direct = sum(1 for p in all_packages if p.is_direct)
    transitive = sum(1 for p in all_packages if not p.is_direct)
    typer.echo(f"  Direct: {direct} | Transitive: {transitive}")

    os.makedirs(output, exist_ok=True)

    # print version conflicts and cycles
    _print_conflicts(matched)

    # check license issues
    _print_license_warnings(all_packages)

    typer.echo("\nGenerating SBOM...")
    generate_json(all_packages, root, [], os.path.join(output, "sbom.json"))
    generate_json(all_packages, root, [], os.path.join(output, "sbom_flat.json"), flat=True)
    generate_xml(all_packages, root, [], os.path.join(output, "sbom.xml"))

    typer.echo("\nScanning vulnerabilities...")
    vulns = scan_all(all_packages)
    typer.echo(f"Found {len(vulns)} vulnerabilities.")
    generate_pdf(vulns, os.path.join(output, "vulnerability_report.pdf"))

    typer.echo("\nGenerating dependency graph...")
    vuln_map = {v.package_name: v.severity for v in vulns}

    if fmt == "html":
        graph_path = os.path.join(output, "dependency_graph.html")
    else:
        graph_path = os.path.join(output, "dependency_graph.pdf")

    visualize(root, graph_path, vuln_map)

    # save adjacency list
    _save_adjacency_list(root, output)

    typer.echo(f"\nAll outputs saved to ./{output}/")
    typer.echo("Done!")


@app.command()
def github(
    repo_url: str = typer.Argument(..., help="GitHub repository URL to scan"),
    output: str = typer.Option("output", help="Output directory for all outputs"),
    fmt: str = typer.Option("pdf", help="Graph output format: pdf or html"),
):
    """Clone a GitHub repo and run full scan on it."""
    typer.echo(f"\nCloning {repo_url}...")

    temp_dir = tempfile.mkdtemp()

    try:
        result = subprocess.run(
            ["git", "clone", "--depth=1", repo_url, temp_dir],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            typer.echo(f"Failed to clone repo: {result.stderr}")
            raise typer.Exit(1)

        typer.echo(f"Cloned successfully.")

        matched = _get_parsers(temp_dir)
        if not matched:
            typer.echo("No supported ecosystem detected in this repo.")
            raise typer.Exit(1)

        typer.echo(f"Detected ecosystems: {[p.__class__.__name__ for p in matched]}")

        all_packages = []
        root = None
        for parser in matched:
            typer.echo(f"Parsing with {parser.__class__.__name__}...")
            pkgs, tree = parser.parse(temp_dir)
            all_packages.extend(pkgs)
            root = tree

        typer.echo(f"\nTotal packages found: {len(all_packages)}")
        direct = sum(1 for p in all_packages if p.is_direct)
        transitive = sum(1 for p in all_packages if not p.is_direct)
        typer.echo(f"  Direct: {direct} | Transitive: {transitive}")

        os.makedirs(output, exist_ok=True)

        # print version conflicts and cycles
        _print_conflicts(matched)

        # check license issues
        _print_license_warnings(all_packages)

        typer.echo("\nGenerating SBOM...")
        generate_json(all_packages, root, [], os.path.join(output, "sbom.json"))
        generate_json(all_packages, root, [], os.path.join(output, "sbom_flat.json"), flat=True)
        generate_xml(all_packages, root, [], os.path.join(output, "sbom.xml"))

        typer.echo("\nScanning vulnerabilities...")
        vulns = scan_all(all_packages)
        typer.echo(f"Found {len(vulns)} vulnerabilities.")
        generate_pdf(vulns, os.path.join(output, "vulnerability_report.pdf"))

        typer.echo("\nGenerating dependency graph...")
        vuln_map = {v.package_name: v.severity for v in vulns}

        if fmt == "html":
            graph_path = os.path.join(output, "dependency_graph.html")
        else:
            graph_path = os.path.join(output, "dependency_graph.pdf")

        visualize(root, graph_path, vuln_map)

        # save adjacency list
        _save_adjacency_list(root, output)

        typer.echo(f"\nAll outputs saved to ./{output}/")
        typer.echo("Done!")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    app()