import typer
import os
from parsers.python_parser import PythonParser
from parsers.java_parser import JavaParser
from graph.visualizer import visualize
from vulnerability.scanner import scan_all
from sbom.cyclonedx_generator import generate_json, generate_xml
from reports.pdf_reporter import generate_pdf
import subprocess
import tempfile
import shutil

app = typer.Typer(help="SBOM Generator — scan projects, generate SBOMs, check vulnerabilities.")

PARSERS = [PythonParser(), JavaParser()]


def _get_parsers(directory: str):
    matched = [p for p in PARSERS if p.detect(directory)]
    return matched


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
            typer.echo(f"  {pkg.name}=={pkg.version} [{pkg.ecosystem}]")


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
    os.makedirs(output, exist_ok=True)

    generate_json(all_packages, root, [], os.path.join(output, "sbom.json"))
    generate_xml(all_packages, root, [], os.path.join(output, "sbom.xml"))
    typer.echo(f"\nSBOM files saved to ./{output}/")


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
):
    """Generate visual dependency graph as PDF."""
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

    os.makedirs(output, exist_ok=True)
    typer.echo("Generating dependency graph...")
    visualize(root, os.path.join(output, "dependency_graph.pdf"))
    typer.echo(f"\nGraph saved to ./{output}/")


@app.command()
def full(
    directory: str = typer.Argument(..., help="Path to project directory"),
    output: str = typer.Option("output", help="Output directory for all outputs"),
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
    os.makedirs(output, exist_ok=True)

    typer.echo("\nGenerating SBOM...")
    generate_json(all_packages, root, [], os.path.join(output, "sbom.json"))
    generate_xml(all_packages, root, [], os.path.join(output, "sbom.xml"))

    typer.echo("\nScanning vulnerabilities...")
    vulns = scan_all(all_packages)
    typer.echo(f"Found {len(vulns)} vulnerabilities.")
    generate_pdf(vulns, os.path.join(output, "vulnerability_report.pdf"))

    typer.echo("\nGenerating dependency graph...")
    vuln_map = {v.package_name: v.severity for v in vulns}
    visualize(root, os.path.join(output, "dependency_graph.pdf"), vuln_map)

    typer.echo(f"\nAll outputs saved to ./{output}/")
    typer.echo("Done!")


@app.command()
def github(
    repo_url: str = typer.Argument(..., help="GitHub repository URL to scan"),
    output: str = typer.Option("output", help="Output directory for all outputs"),
):
    """Clone a GitHub repo and run full scan on it."""
    typer.echo(f"\nCloning {repo_url}...")

    # create a temporary directory
    temp_dir = tempfile.mkdtemp()

    try:
        # clone the repo
        result = subprocess.run(
            ["git", "clone", "--depth=1", repo_url, temp_dir],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            typer.echo(f"Failed to clone repo: {result.stderr}")
            raise typer.Exit(1)

        typer.echo(f"Cloned successfully. Scanning...")

        # detect parsers
        matched = _get_parsers(temp_dir)
        if not matched:
            typer.echo("No supported ecosystem detected in this repo.")
            raise typer.Exit(1)

        all_packages = []
        root = None
        for parser in matched:
            typer.echo(f"Parsing with {parser.__class__.__name__}...")
            pkgs, tree = parser.parse(temp_dir)
            all_packages.extend(pkgs)
            root = tree

        typer.echo(f"\nTotal packages found: {len(all_packages)}")
        os.makedirs(output, exist_ok=True)

        typer.echo("\nGenerating SBOM...")
        generate_json(all_packages, root, [], os.path.join(output, "sbom.json"))
        generate_xml(all_packages, root, [], os.path.join(output, "sbom.xml"))

        typer.echo("\nScanning vulnerabilities...")
        vulns = scan_all(all_packages)
        typer.echo(f"Found {len(vulns)} vulnerabilities.")
        generate_pdf(vulns, os.path.join(output, "vulnerability_report.pdf"))

        typer.echo("\nGenerating dependency graph...")
        vuln_map = {v.package_name: v.severity for v in vulns}
        visualize(root, os.path.join(output, "dependency_graph.pdf"), vuln_map)

        typer.echo(f"\nAll outputs saved to ./{output}/")
        typer.echo("Done!")

    finally:
        # always clean up temp directory
        shutil.rmtree(temp_dir, ignore_errors=True)

if __name__ == "__main__":
    app()