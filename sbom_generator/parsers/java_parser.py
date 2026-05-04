import os
import re
import requests
from lxml import etree
from models import Package, DependencyNode
from parsers.base import BaseParser

MAVEN_API = "https://search.maven.org/solrsearch/select?q=g:{group}+AND+a:{artifact}&rows=1&wt=json"
MAVEN_POM = "https://repo1.maven.org/maven2/{group_path}/{artifact}/{version}/{artifact}-{version}.pom"


class JavaParser(BaseParser):

    def detect(self, directory: str) -> bool:
        for f in ["pom.xml", "build.gradle", "build.gradle.kts"]:
            if os.path.exists(os.path.join(directory, f)):
                return True
        for root, _, files in os.walk(directory):
            for f in files:
                if f.endswith(".java"):
                    return True
        return False

    def parse(self, directory: str) -> tuple:
        packages = []

        if os.path.exists(os.path.join(directory, "pom.xml")):
            packages = self._parse_pom(directory)
        elif os.path.exists(os.path.join(directory, "build.gradle")):
            packages = self._parse_gradle(directory)
        else:
            packages = self._parse_java_imports(directory)

        root = self._resolve_transitive(packages)
        all_packages = self._flatten(root)
        return all_packages, root

    def _parse_pom(self, directory: str) -> list:
        packages = []
        path = os.path.join(directory, "pom.xml")
        tree = etree.parse(path)
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        root = tree.getroot()

        # collect properties for variable substitution
        properties = {}
        for prop in root.findall(".//m:properties/*", ns):
            properties[prop.tag.split("}")[-1]] = prop.text or ""

        for dep in root.findall(".//m:dependency", ns):
            group = dep.findtext("m:groupId", namespaces=ns) or ""
            artifact = dep.findtext("m:artifactId", namespaces=ns) or ""
            version = dep.findtext("m:version", namespaces=ns) or ""
            scope = dep.findtext("m:scope", namespaces=ns) or "compile"

            if scope in ("test", "provided"):
                continue

            # resolve property placeholders like ${spring.version}
            version = re.sub(
                r'\$\{(.+?)\}',
                lambda m: properties.get(m.group(1), "unknown"),
                version
            )

            if not version:
                version = self._get_latest_maven_version(group, artifact)

            name = f"{group}:{artifact}"
            packages.append(Package(
                name=name,
                version=version,
                ecosystem="maven",
                is_direct=True
            ))

        return packages

    def _parse_gradle(self, directory: str) -> list:
        packages = []
        path = os.path.join(directory, "build.gradle")
        with open(path, errors="ignore") as f:
            content = f.read()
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
                                        found.add(f"{parts[0]}.{parts[1]}")
                    except Exception:
                        pass
        packages = []
        stdlib_prefixes = {"java", "javax", "sun", "com.sun", "jdk"}
        for pkg in found:
            if not any(pkg.startswith(p) for p in stdlib_prefixes):
                packages.append(Package(
                    name=pkg,
                    version="unknown",
                    ecosystem="maven",
                    is_direct=True
                ))
        return packages

    def _get_latest_maven_version(self, group: str, artifact: str) -> str:
        try:
            url = MAVEN_API.format(group=group, artifact=artifact)
            r = requests.get(url, timeout=5)
            docs = r.json().get("response", {}).get("docs", [])
            if docs:
                return docs[0].get("latestVersion", "unknown")
        except Exception:
            pass
        return "unknown"

    def _resolve_transitive(self, packages: list) -> DependencyNode:
        visited = {}

        def build_node(name: str, version: str, depth: int) -> DependencyNode:
            key = f"{name}:{version}"
            if key in visited:
                return visited[key]

            pkg = next((p for p in packages if p.name == name), None)
            if not pkg:
                pkg = Package(name=name, version=version, ecosystem="maven")

            node = DependencyNode(package=pkg, depth=depth)
            visited[key] = node

            if depth < 3:  # limit depth
                try:
                    parts = name.split(":")
                    if len(parts) == 2:
                        group, artifact = parts
                        group_path = group.replace(".", "/")
                        pom_url = MAVEN_POM.format(
                            group_path=group_path,
                            artifact=artifact,
                            version=version
                        )
                        r = requests.get(pom_url, timeout=5)
                        if r.status_code == 200:
                            tree = etree.fromstring(r.content)
                            ns = {"m": "http://maven.apache.org/POM/4.0.0"}
                            for dep in tree.findall(".//m:dependency", ns):
                                g = dep.findtext("m:groupId", namespaces=ns) or ""
                                a = dep.findtext("m:artifactId", namespaces=ns) or ""
                                v = dep.findtext("m:version", namespaces=ns) or "unknown"
                                scope = dep.findtext("m:scope", namespaces=ns) or "compile"
                                if scope not in ("test", "provided") and g and a:
                                    child = build_node(f"{g}:{a}", v, depth + 1)
                                    node.dependencies.append(child)
                except Exception:
                    pass

            return node

        root_pkg = Package(name="root", version="0.0.0", ecosystem="maven")
        root = DependencyNode(package=root_pkg, depth=0)
        for p in packages:
            child = build_node(p.name, p.version, 1)
            root.dependencies.append(child)

        return root

    def _flatten(self, node: DependencyNode, seen=None) -> list:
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