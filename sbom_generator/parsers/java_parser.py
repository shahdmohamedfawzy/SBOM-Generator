"""
parsers/java_parser.py — Java ecosystem parser.

Handles dependency extraction from Maven and Gradle projects.
Supports pom.xml, build.gradle, and falls back to scanning
.java import statements when no manifest file is present.

Transitive dependencies are resolved by fetching POM files
from Maven Central recursively up to depth 3.
"""

import os
import re
import requests
from lxml import etree
from concurrent.futures import ThreadPoolExecutor, as_completed
from models import Package, DependencyNode
from parsers.base import BaseParser
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

# Maven Central search API — used to look up latest versions
MAVEN_API = "https://search.maven.org/solrsearch/select?q=g:{group}+AND+a:{artifact}&rows=1&wt=json"
# Maven Central POM download URL template
MAVEN_POM = "https://repo1.maven.org/maven2/{group_path}/{artifact}/{version}/{artifact}-{version}.pom"
# max parallel API calls at once
MAX_WORKERS = 10


class JavaParser(BaseParser):

    def detect(self, directory: str) -> bool:
        """Return True if this looks like a Java project."""
        # check for standard Java build files
        for f in ["pom.xml", "build.gradle", "build.gradle.kts"]:
            if os.path.exists(os.path.join(directory, f)):
                return True
        # fallback — look for any .java source files
        for root, _, files in os.walk(directory):
            for f in files:
                if f.endswith(".java"):
                    return True
        return False

    def parse(self, directory: str) -> tuple:
        """
        Parse a Java project directory and return all its dependencies.
        Priority: pom.xml → build.gradle → .java import scanning
        """
        packages = []

        # pick the best available manifest file
        if os.path.exists(os.path.join(directory, "pom.xml")):
            packages = self._parse_pom(directory)
        elif os.path.exists(os.path.join(directory, "build.gradle")):
            packages = self._parse_gradle(directory)
        else:
            # no manifest found — fall back to scanning import statements
            packages = self._parse_java_imports(directory)

        # pre-fetch all direct dependency POMs in parallel for speed
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]Fetching Maven metadata..."),
            BarColumn(),
            TaskProgressColumn(),
            TextColumn("[cyan]{task.fields[package]}"),
        ) as progress:
            task = progress.add_task("Fetching", total=len(packages), package="")
            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
                future_to_pkg = {
                    executor.submit(self._fetch_pom, p.name, p.version): p
                    for p in packages
                }
                for future in as_completed(future_to_pkg):
                    pkg = future_to_pkg[future]
                    progress.update(task, package=pkg.name)
                    progress.advance(task)

        # now recursively resolve transitive dependencies
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]Resolving transitive dependencies..."),
            BarColumn(),
            TaskProgressColumn(),
            TextColumn("[cyan]{task.fields[package]}"),
        ) as progress:
            task = progress.add_task("Resolving", total=len(packages), package="")
            self._progress = progress
            self._task = task
            root = self._resolve_transitive(packages)

        all_packages = self._flatten(root)

        # packages from the manifest must always be marked direct
        # even if they also appear as transitive deps of other packages
        direct_names = {p.name.lower() for p in packages}
        for p in all_packages:
            if p.name.lower() in direct_names:
                p.is_direct = True

        return all_packages, root

    def _parse_pom(self, directory: str) -> list:
        """
        Parse a Maven pom.xml file and extract direct dependencies.
        Resolves ${property} placeholders and skips test/provided scope.
        """
        packages = []
        path = os.path.join(directory, "pom.xml")
        tree = etree.parse(path)
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        root = tree.getroot()

        # collect <properties> block for variable substitution later
        properties = {}
        for prop in root.findall(".//m:properties/*", ns):
            properties[prop.tag.split("}")[-1]] = prop.text or ""

        for dep in root.findall(".//m:dependency", ns):
            group = dep.findtext("m:groupId", namespaces=ns) or ""
            artifact = dep.findtext("m:artifactId", namespaces=ns) or ""
            version = dep.findtext("m:version", namespaces=ns) or ""
            scope = dep.findtext("m:scope", namespaces=ns) or "compile"

            # test and provided deps are not shipped with the final product
            if scope in ("test", "provided"):
                continue

            # resolve ${spring.version} style placeholders using <properties>
            version = re.sub(
                r'\$\{(.+?)\}',
                lambda m: properties.get(m.group(1), "unknown"),
                version
            )

            # if version is still missing or unresolved, fetch latest from Maven
            if not version or version.startswith("${"):
                version = self._get_latest_maven_version(group, artifact)

            # convert Maven version ranges like [2.17.1,3) to a concrete version
            version = self._resolve_version_range(version)

            name = f"{group}:{artifact}"
            packages.append(Package(
                name=name,
                version=version,
                ecosystem="maven",
                is_direct=True
            ))

        return packages

    def _parse_gradle(self, directory: str) -> list:
        """
        Parse a Gradle build.gradle file and extract direct dependencies.
        Matches implementation, api, compile, and runtimeOnly declarations.
        """
        packages = []
        path = os.path.join(directory, "build.gradle")
        with open(path, errors="ignore") as f:
            content = f.read()
        # match lines like: implementation 'group:artifact:version'
        pattern = r"(?:implementation|api|compile|runtimeOnly)\s+['\"]([^:]+):([^:]+):([^'\"]+)['\"]"
        for match in re.finditer(pattern, content):
            group, artifact, version = match.groups()
            packages.append(Package(
                name=f"{group}:{artifact}",
                version=version,
                ecosystem="maven",
                is_direct=True
            ))
        return packages

    def _parse_java_imports(self, directory: str) -> list:
        """
        Fallback parser — scans .java files for import statements.
        Used when no pom.xml or build.gradle is present.
        Extracts package prefixes and skips Java standard library imports.
        """
        found = set()
        for root, _, files in os.walk(directory):
            for fname in files:
                if fname.endswith(".java"):
                    try:
                        with open(os.path.join(root, fname), errors="ignore") as f:
                            for line in f:
                                m = re.match(r'^\s*import\s+([\w\.]+);', line)
                                if m:
                                    parts = m.group(1).split(".")
                                    if len(parts) >= 2:
                                        # lowercase second part = package name, use both
                                        if parts[1][0].islower():
                                            found.add(f"{parts[0]}.{parts[1]}")
                                        else:
                                            # uppercase = class name, use only first part
                                            found.add(parts[0])
                    except Exception:
                        pass

        packages = []
        # skip Java standard library prefixes
        stdlib_prefixes = {"java", "javax", "sun", "com.sun", "jdk"}
        seen_names = set()

        for pkg in found:
            if not any(pkg.startswith(p) for p in stdlib_prefixes):
                if pkg not in seen_names:
                    seen_names.add(pkg)
                    packages.append(Package(
                        name=pkg,
                        version="unknown",  # no version info available from imports
                        ecosystem="maven",
                        is_direct=True
                    ))
        return packages

    def _get_latest_maven_version(self, group: str, artifact: str) -> str:
        """Query Maven Central search API to get the latest version of a package."""
        try:
            url = MAVEN_API.format(group=group, artifact=artifact)
            r = requests.get(url, timeout=3)
            docs = r.json().get("response", {}).get("docs", [])
            if docs:
                return docs[0].get("latestVersion", "unknown")
        except Exception:
            pass
        return "unknown"

    def _resolve_version_range(self, version: str) -> str:
        """
        Convert a Maven version range to a concrete version string.
        Takes the lower bound of the range as the resolved version.

        Examples:
          [2.17.1, 3)  ->  2.17.1
          (1.0, 2.0]   ->  1.0
          [1.5]        ->  1.5
          1.2.3        ->  1.2.3 (unchanged)
        """
        if not version:
            return "unknown"

        if version.startswith("[") or version.startswith("("):
            content = version.strip("[]()").strip()
            parts = content.split(",")
            lower = parts[0].strip()
            if lower:
                return lower
            # empty lower bound like (,2.0] — take upper bound instead
            if len(parts) > 1:
                upper = parts[1].strip().strip("[]()").strip()
                if upper:
                    return upper
            return "unknown"

        return version

    def _fetch_pom(self, name: str, version: str) -> list:
        """
        Download and parse a POM file from Maven Central.
        Returns a list of (name, version) tuples for its dependencies.
        Skips test/provided scope and unresolvable internal references.
        """
        try:
            parts = name.split(":")
            if len(parts) != 2:
                return []
            group, artifact = parts
            group_path = group.replace(".", "/")
            pom_url = MAVEN_POM.format(
                group_path=group_path,
                artifact=artifact,
                version=version
            )
            r = requests.get(pom_url, timeout=3)
            if r.status_code == 200:
                tree = etree.fromstring(r.content)
                ns = {"m": "http://maven.apache.org/POM/4.0.0"}
                deps = []
                for dep in tree.findall(".//m:dependency", ns):
                    g = dep.findtext("m:groupId", namespaces=ns) or ""
                    a = dep.findtext("m:artifactId", namespaces=ns) or ""
                    v = dep.findtext("m:version", namespaces=ns) or ""
                    scope = dep.findtext("m:scope", namespaces=ns) or "compile"
                    if scope not in ("test", "provided") and g and a:
                        # fetch latest if version is missing or still a placeholder
                        if not v or v.startswith("${") or v == "unknown":
                            v = self._get_latest_maven_version(g, a)
                        # skip dependencies with unresolvable groupId/artifactId
                        if g.startswith("${") or a.startswith("${"):
                            continue
                        v = self._resolve_version_range(v)
                        deps.append((f"{g}:{a}", v))
                return deps

        except Exception:
            pass
        return []

    def _resolve_transitive(self, packages: list) -> DependencyNode:
        """
        Build the full dependency tree by recursively fetching POM files.
        Detects version conflicts and circular dependencies along the way.
        Limits recursion to depth 3 to keep things manageable.
        """
        visited = {}
        version_registry = {}
        self.conflicts = []
        self.cycles = []
        current_path = []  # tracks the current resolution path for cycle detection

        def build_node(name: str, version: str, depth: int) -> DependencyNode:
            key = f"{name}:{version}"

            # if this package is already in the current path, we have a cycle
            if name in current_path:
                cycle_msg = f"Cycle detected: {' -> '.join(current_path)} -> {name}"
                if cycle_msg not in self.cycles:
                    self.cycles.append(cycle_msg)
                if key in visited:
                    return visited[key]

            # already resolved this exact version — reuse it
            if key in visited:
                return visited[key]

            # track all versions seen for this package name to detect conflicts
            if name not in version_registry:
                version_registry[name] = set()
            version_registry[name].add(version)

            if len(version_registry[name]) > 1:
                conflict_msg = (
                    f"Version conflict: {name} required as "
                    f"{', '.join(version_registry[name])}"
                )
                if conflict_msg not in self.conflicts:
                    self.conflicts.append(conflict_msg)

            pkg = next((p for p in packages if p.name == name), None)
            if not pkg:
                pkg = Package(name=name, version=version, ecosystem="maven")

            pkg.is_direct = (depth == 1)
            node = DependencyNode(package=pkg, depth=depth)
            visited[key] = node

            # update progress bar for direct dependencies only
            if hasattr(self, '_progress') and depth == 1:
                self._progress.update(self._task, package=name)
                self._progress.advance(self._task)

            current_path.append(name)

            if depth < 3:
                sub_deps = self._fetch_pom(name, version)

                # pre-warm next level in parallel before processing sequentially
                if sub_deps and depth < 2:
                    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
                        futures = {
                            executor.submit(self._fetch_pom, dn, dv): (dn, dv)
                            for dn, dv in sub_deps
                        }
                        for future in as_completed(futures):
                            pass  # results cached, used in next recursive call

                for dep_name, dep_version in sub_deps:
                    # skip anything still referencing unresolved Maven variables
                    if dep_name.startswith("${") or dep_version.startswith("${"):
                        continue
                    dep_version = self._resolve_version_range(dep_version)
                    child = build_node(dep_name, dep_version, depth + 1)
                    node.dependencies.append(child)

            current_path.pop()
            return node

        # build the tree starting from a virtual root node
        root_pkg = Package(name="root", version="0.0.0", ecosystem="maven")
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
        key = f"{node.package.name}:{node.package.version}"
        if key in seen:
            return result
        seen.add(key)
        if node.package.name != "root":
            result.append(node.package)
        for child in node.dependencies:
            result.extend(self._flatten(child, seen))
        return result