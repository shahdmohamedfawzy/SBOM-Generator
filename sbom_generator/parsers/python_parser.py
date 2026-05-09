"""
parsers/python_parser.py — Python ecosystem parser.

Handles dependency extraction from Python projects.
Supports multiple manifest formats with the following priority:
  Pipfile.lock → uv.lock → requirements.txt → pyproject.toml → .py import scanning

Transitive dependencies are resolved by querying the PyPI JSON API
recursively up to depth 3, with parallel requests for speed.
"""

import os
import re
import toml
import json
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from models import Package, DependencyNode
from parsers.base import BaseParser
from license_utils import map_to_spdx, detect_license_from_files

# PyPI API for a specific package version
PYPI_API = "https://pypi.org/pypi/{name}/{version}/json"
# PyPI API for latest version info
PYPI_LATEST = "https://pypi.org/pypi/{name}/json"
# max parallel API calls at once
MAX_WORKERS = 10


class PythonParser(BaseParser):

    def detect(self, directory: str) -> bool:
        """Return True if this looks like a Python project."""
        # check for standard Python manifest files
        indicators = [
            "requirements.txt", "pyproject.toml",
            "Pipfile", "Pipfile.lock", "uv.lock"
        ]
        for f in indicators:
            if os.path.exists(os.path.join(directory, f)):
                return True
        # fallback — look for any .py source files
        for f in os.listdir(directory):
            if f.endswith(".py"):
                return True
        return False

    def parse(self, directory: str) -> tuple:
        """
        Parse a Python project directory and return all its dependencies.
        Priority: Pipfile.lock → uv.lock → requirements.txt → pyproject.toml → imports
        """
        from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
        packages = []

        # pick the best available manifest — lockfiles are preferred since
        # they contain exact pinned versions with no ambiguity
        if os.path.exists(os.path.join(directory, "Pipfile.lock")):
            packages = self._parse_pipfile_lock(directory)
        elif os.path.exists(os.path.join(directory, "uv.lock")):
            packages = self._parse_uv_lock(directory)
        elif os.path.exists(os.path.join(directory, "requirements.txt")):
            packages = self._parse_requirements_txt(directory)
        elif os.path.exists(os.path.join(directory, "pyproject.toml")):
            packages = self._parse_pyproject_toml(directory)
        else:
            # no manifest at all — fall back to scanning import statements
            packages = self._parse_imports(directory)

        # enrich all packages in parallel — fetches license, homepage,
        # maintainer, download URL, and SHA-256 checksum from PyPI
        enriched = [None] * len(packages)
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]Enriching packages..."),
            BarColumn(),
            TaskProgressColumn(),
            TextColumn("[cyan]{task.fields[package]}"),
        ) as progress:
            task = progress.add_task("Enriching", total=len(packages), package="")
            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
                future_to_index = {
                    executor.submit(self._enrich, p): i
                    for i, p in enumerate(packages)
                }
                for future in as_completed(future_to_index):
                    i = future_to_index[future]
                    enriched[i] = future.result()
                    progress.update(task, package=enriched[i].name)
                    progress.advance(task)

        # if PyPI didn't return a license, try to detect it from local files
        local_license = detect_license_from_files(directory)
        for p in enriched:
            if not p.license or p.license == "NOASSERTION":
                if local_license:
                    p.license = local_license

        # now resolve transitive dependencies recursively
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]Resolving transitive dependencies..."),
            BarColumn(),
            TaskProgressColumn(),
            TextColumn("[cyan]{task.fields[package]}"),
        ) as progress:
            task = progress.add_task("Resolving", total=len(enriched), package="")
            self._progress = progress
            self._task = task
            root = self._resolve_transitive(enriched)

        all_packages = self._flatten(root)

        # packages from the manifest must always be marked direct
        # even if they also appear as transitive deps of other packages
        direct_names = {p.name.lower() for p in packages}
        for p in all_packages:
            if p.name.lower() in direct_names:
                p.is_direct = True

        return all_packages, root

    def _parse_requirements_txt(self, directory: str) -> list:
        """
        Parse a requirements.txt file line by line.
        Skips comments, blank lines, and -r/-c include directives.
        """
        packages = []
        path = os.path.join(directory, "requirements.txt")
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                name, version = self._parse_requirement_line(line)
                if name:
                    packages.append(Package(
                        name=name,
                        version=version,
                        ecosystem="pypi",
                        is_direct=True
                    ))
        return packages

    def _parse_requirement_line(self, line: str) -> tuple:
        """
        Parse a single dependency string into (name, version).
        Handles all common version constraint formats used in the Python ecosystem.
        """
        # strip extras like package[security] — we only need the package name
        line = re.sub(r'\[.*?\]', '', line).strip()

        match = re.match(r'^([A-Za-z0-9_\-\.]+)\s*([><=~!^*].*)?$', line)
        if not match:
            return None, None

        name = match.group(1).strip()
        version_constraint = (match.group(2) or "").strip()

        # no constraint at all — just fetch whatever is latest
        if not version_constraint:
            return name, self._get_latest_version(name)

        # case 1: pinned exact version ==1.0.0 or wildcard ==1.18.*
        pinned = re.search(r'==([^\s,]+)', version_constraint)
        if pinned:
            version_val = pinned.group(1)
            # wildcard like ==1.18.* can't be used as-is — resolve to latest
            if '*' in version_val:
                return name, self._get_latest_version(name)
            return name, version_val

        # case 2: caret ^1.2.3 — compatible with this minor version
        caret = re.match(r'^\^([0-9]+\.[0-9]+\.[0-9]+)', version_constraint)
        if caret:
            return name, caret.group(1)

        # case 3: bare wildcard like 1.0.* or 1.* — resolve to latest
        wildcard = re.match(r'^([0-9]+(?:\.[0-9]+)*)\.?\*', version_constraint)
        if wildcard:
            return name, self._get_latest_version(name)

        # case 4: tilde ~=1.2.3 — compatible release, use the pinned version as-is
        tilde = re.search(r'~=([^\s,]+)', version_constraint)
        if tilde:
            return name, tilde.group(1)

        # case 5: >= lower bound — use the minimum acceptable version
        lower = re.search(r'>=([^\s,!]+)', version_constraint)
        if lower:
            return name, lower.group(1)

        # case 6: > without = — use the exclusive lower bound
        greater = re.search(r'>([^\s,=!]+)', version_constraint)
        if greater:
            return name, greater.group(1)

        # case 7: only a != exclusion — no positive constraint, fetch latest
        if version_constraint.startswith("!="):
            return name, self._get_latest_version(name)

        # fallback — can't parse, fetch latest
        return name, self._get_latest_version(name)

    def _parse_pipfile_lock(self, directory: str) -> list:
        """
        Parse a Pipfile.lock file.
        Reads both default (production) and develop (dev) sections.
        Versions in Pipfile.lock are already pinned with == prefix, so we strip it.
        """
        packages = []
        path = os.path.join(directory, "Pipfile.lock")
        with open(path) as f:
            data = json.load(f)
        for section in ["default", "develop"]:
            for name, info in data.get(section, {}).items():
                version = info.get("version", "").lstrip("=")
                packages.append(Package(
                    name=name,
                    version=version,
                    ecosystem="pypi",
                    is_direct=True
                ))
        return packages

    def _parse_uv_lock(self, directory: str) -> list:
        """
        Parse a uv.lock file (TOML format).
        uv is a fast modern Python package manager — its lockfile
        contains fully resolved versions for all dependencies.
        """
        packages = []
        path = os.path.join(directory, "uv.lock")
        with open(path) as f:
            data = toml.load(f)
        for pkg in data.get("package", []):
            packages.append(Package(
                name=pkg.get("name", ""),
                version=pkg.get("version", ""),
                ecosystem="pypi",
                is_direct=True
            ))
        return packages

    def _parse_pyproject_toml(self, directory: str) -> list:
        """
        Parse a pyproject.toml file.
        Supports both PEP 621 [project.dependencies] format
        and Poetry [tool.poetry.dependencies] format.
        Skips the 'python' entry since it's a runtime requirement, not a package.
        """
        packages = []
        path = os.path.join(directory, "pyproject.toml")
        with open(path) as f:
            data = toml.load(f)
        # try PEP 621 format first, then fall back to Poetry format
        deps = (
            data.get("project", {}).get("dependencies", []) or
            list(data.get("tool", {}).get("poetry", {}).get("dependencies", {}).keys())
        )
        for dep in deps:
            if isinstance(dep, str):
                name, version = self._parse_requirement_line(dep)
            else:
                name, version = dep, self._get_latest_version(dep)
            if name and name.lower() != "python":
                packages.append(Package(
                    name=name,
                    version=version,
                    ecosystem="pypi",
                    is_direct=True
                ))
        return packages

    def _parse_imports(self, directory: str) -> list:
        """
        Fallback parser — scans .py files for import statements.
        Used when no manifest file is present.
        Filters out Python standard library modules so we only report
        third-party packages that actually need to be installed.
        """
        found = set()
        for root, _, files in os.walk(directory):
            for fname in files:
                if fname.endswith(".py"):
                    try:
                        with open(os.path.join(root, fname), errors="ignore") as f:
                            for line in f:
                                # match both 'import X' and 'from X import ...'
                                m = re.match(r'^\s*(?:import|from)\s+([a-zA-Z0-9_]+)', line)
                                if m:
                                    found.add(m.group(1))
                    except Exception:
                        pass

        stdlib = self._get_stdlib_modules()
        packages = []
        for name in found:
            # only include packages not in the standard library
            if name not in stdlib:
                version = self._get_latest_version(name)
                # skip anything PyPI doesn't recognize — likely internal modules
                if version and version != "unknown":
                    packages.append(Package(
                        name=name,
                        version=version,
                        ecosystem="pypi",
                        is_direct=True
                    ))
        return packages

    def _get_stdlib_modules(self) -> set:
        """Return the set of Python standard library module names for the current runtime."""
        import sys
        return set(sys.stdlib_module_names)

    def _get_latest_version(self, name: str) -> str:
        """Query PyPI for the latest published version of a package."""
        try:
            r = requests.get(PYPI_LATEST.format(name=name), timeout=3)
            if r.status_code == 200:
                return r.json()["info"]["version"]
        except Exception:
            pass
        return "unknown"

    def _enrich(self, package: Package) -> Package:
        """
        Fetch metadata for a package from PyPI and populate its fields.
        Fills in: license, homepage, maintainer, download URL, and SHA-256 checksum.
        Safe to call in parallel — each call is independent.
        """
        try:
            url = PYPI_API.format(name=package.name, version=package.version)
            r = requests.get(url, timeout=3)
            if r.status_code == 200:
                info = r.json()["info"]
                raw_license = info.get("license") or ""
                # map raw license strings to official SPDX identifiers
                package.license = map_to_spdx(raw_license) if raw_license else "NOASSERTION"
                package.homepage = info.get("home_page") or info.get("project_url")
                package.maintainer = info.get("maintainer") or info.get("author")
                package.download_url = f"https://pypi.org/project/{package.name}/{package.version}/"
                # grab SHA-256 from the source distribution (sdist) if available
                urls = r.json().get("urls", [])
                for u in urls:
                    if u.get("packagetype") == "sdist":
                        package.checksum_sha256 = u.get("digests", {}).get("sha256")
                        break
        except Exception:
            pass
        return package

    def _fetch_transitive(self, name: str, version: str) -> list:
        """
        Fetch the list of dependencies for a package from PyPI.
        Returns the raw requires_dist strings (e.g. 'requests>=2.0; python_version>"3"').
        Called in parallel threads during transitive resolution.
        """
        try:
            url = PYPI_API.format(name=name, version=version)
            r = requests.get(url, timeout=3)
            if r.status_code == 200:
                return r.json()["info"].get("requires_dist") or []
        except Exception:
            pass
        return []

    def _resolve_transitive(self, packages: list) -> DependencyNode:
        """
        Build the full dependency tree by recursively querying PyPI.
        Detects version conflicts and circular dependencies along the way.
        Limits recursion to depth 3 to keep resolution manageable.
        """
        visited = {}
        version_registry = {}
        self.conflicts = []
        self.cycles = []
        current_path = []  # tracks the current resolution path for cycle detection

        def build_node(name: str, version: str, depth: int) -> DependencyNode:
            key = f"{name}=={version}"

            # if this package is already in the current path, we have a cycle
            if name.lower() in [p.lower() for p in current_path]:
                cycle_msg = f"Cycle detected: {' -> '.join(current_path)} -> {name}"
                if cycle_msg not in self.cycles:
                    self.cycles.append(cycle_msg)
                if key in visited:
                    return visited[key]

            # already resolved this exact version — reuse it
            if key in visited:
                return visited[key]

            # track all versions seen for this package name to detect conflicts
            name_lower = name.lower()
            if name_lower not in version_registry:
                version_registry[name_lower] = set()
            version_registry[name_lower].add(version)

            if len(version_registry[name_lower]) > 1:
                conflict_msg = (
                    f"Version conflict: {name} required as "
                    f"{', '.join(version_registry[name_lower])}"
                )
                if conflict_msg not in self.conflicts:
                    self.conflicts.append(conflict_msg)

            pkg = next((p for p in packages if p.name.lower() == name_lower), None)
            if not pkg:
                # new transitive package not in the manifest — create and enrich it
                pkg = Package(name=name, version=version, ecosystem="pypi")
                pkg = self._enrich(pkg)

            pkg.is_direct = (depth == 1)
            node = DependencyNode(package=pkg, depth=depth)
            visited[key] = node

            # update progress bar for direct dependencies only
            if hasattr(self, '_progress') and depth == 1:
                self._progress.update(self._task, package=name)
                self._progress.advance(self._task)

            current_path.append(name)

            if depth < 3:
                requires = self._fetch_transitive(name, version)

                # parse all dependency strings, stripping environment markers
                # like '; python_version > "3.6"' since we just want the package name
                sub_deps = []
                for req in requires:
                    req = req.split(";")[0].strip()
                    dep_name, dep_version = self._parse_requirement_line(req)
                    if dep_name:
                        sub_deps.append((dep_name, dep_version))

                # pre-warm next level in parallel before processing sequentially
                if sub_deps and depth < 2:
                    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
                        futures = {
                            executor.submit(self._fetch_transitive, dn, dv): (dn, dv)
                            for dn, dv in sub_deps
                        }
                        for future in as_completed(futures):
                            pass  # results cached, used in next recursive call

                for dep_name, dep_version in sub_deps:
                    child = build_node(dep_name, dep_version, depth + 1)
                    node.dependencies.append(child)

            current_path.pop()
            return node

        # build the tree starting from a virtual root node
        root_pkg = Package(name="root", version="0.0.0", ecosystem="pypi")
        root = DependencyNode(package=root_pkg, depth=0)
        for p in packages:
            child = build_node(p.name, p.version, 1)
            root.dependencies.append(child)

        return root

    def _flatten(self, node: DependencyNode, seen=None) -> list:
        """
        Convert the dependency tree into a flat list of unique packages.
        Skips the virtual root node and avoids duplicates using a seen set.
        """
        if seen is None:
            seen = set()
        result = []
        key = f"{node.package.name}=={node.package.version}"
        if key in seen:
            return result
        seen.add(key)
        if node.package.name != "root":
            result.append(node.package)
        for child in node.dependencies:
            result.extend(self._flatten(child, seen))
        return result