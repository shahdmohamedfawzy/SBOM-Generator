"""
Core graph construction, cycle detection, and conflict detection.
This module builds an internal dependency graph from parser-produced
DependencyNode trees while staying compatible with the project's models.
"""

from __future__ import annotations

import json
import logging
from typing import Dict, Iterable, List, Optional, Set, Tuple

from models import DependencyNode, Vulnerability

logger = logging.getLogger(__name__)


def _node_key(node: DependencyNode) -> str:
    # Use a stable "name@version" key everywhere so graph edges, exports,
    # and conflict detection all talk about the same package identity.
    return f"{node.package.name}@{node.package.version}"


class DependencyGraph:
    """
    Internal graph representation shared by the CLI, visualizer, and SBOM export.

    The parsers currently return a virtual `root@0.0.0` node with real project
    dependencies hanging below it. This graph class skips that synthetic root and
    stores only real packages as graph nodes.
    """

    def __init__(self) -> None:
        self.nodes: Dict[str, DependencyNode] = {}
        self.edges: Dict[str, List[str]] = {}
        self.conflicts: List[Tuple[str, List[str]]] = []
        self.cycles: List[List[str]] = []
        self.root_packages: List[str] = []

    def add_dependency_node(self, node: DependencyNode, is_root: bool = False) -> None:
        """
        Add a dependency node and its children to the graph.

        Re-processing an existing node is skipped to avoid infinite recursion on
        cyclic input trees, but edges from the current parent are still preserved.
        """
        key = _node_key(node)

        # Store each package node once, then let multiple parents point to it
        # through the adjacency list when shared dependencies exist.
        if key not in self.nodes:
            self.nodes[key] = node
            self.edges[key] = []

        # Keep direct dependencies separate so CLI statistics can report
        # root vs transitive packages the way the rubric expects.
        if is_root and key not in self.root_packages:
            self.root_packages.append(key)

        for child in node.dependencies:
            child_key = _node_key(child)
            # Add the parent -> child relationship even if the child node was
            # already seen elsewhere in the graph.
            if child_key not in self.edges[key]:
                self.edges[key].append(child_key)
            if child_key not in self.nodes:
                self.add_dependency_node(child, is_root=False)

    def detect_cycles(self) -> List[List[str]]:
        """Detect circular dependencies using DFS and a recursion stack."""
        visited: Set[str] = set()
        rec_stack: Set[str] = set()
        path: List[str] = []
        cycles: List[List[str]] = []
        seen_cycles: Set[Tuple[str, ...]] = set()

        def dfs(node_key: str) -> None:
            visited.add(node_key)
            rec_stack.add(node_key)
            path.append(node_key)

            for neighbor in self.edges.get(node_key, []):
                if neighbor not in visited:
                    dfs(neighbor)
                elif neighbor in rec_stack:
                    # If we hit a node currently in the recursion stack, the
                    # current DFS path contains a real circular dependency.
                    try:
                        start_index = path.index(neighbor)
                    except ValueError:
                        continue
                    cycle = path[start_index:] + [neighbor]
                    cycle_tuple = tuple(cycle)
                    if cycle_tuple not in seen_cycles:
                        seen_cycles.add(cycle_tuple)
                        cycles.append(cycle)
                        logger.warning("Circular dependency detected: %s", " -> ".join(cycle))

            rec_stack.remove(node_key)
            path.pop()

        for node_key in list(self.nodes):
            if node_key not in visited:
                dfs(node_key)

        self.cycles = cycles
        return cycles

    def detect_conflicts(self) -> List[Tuple[str, List[str]]]:
        """Detect packages that appear with multiple versions."""
        versions_by_name: Dict[str, Set[str]] = {}
        display_names: Dict[str, str] = {}

        for node in self.nodes.values():
            # Normalize by lowercase name so the same package is grouped even if
            # different ecosystems or APIs return slightly different casing.
            normalized_name = node.package.name.lower()
            display_names.setdefault(normalized_name, node.package.name)
            versions_by_name.setdefault(normalized_name, set()).add(node.package.version)

        self.conflicts = [
            (display_names[name], sorted(versions))
            for name, versions in versions_by_name.items()
            if len(versions) > 1
        ]

        for pkg_name, versions in self.conflicts:
            logger.warning("Version conflict detected: %s has versions %s", pkg_name, versions)

        return self.conflicts

    def to_adjacency_dict(self) -> Dict[str, Dict]:
        """Export the graph as a metadata-rich adjacency dictionary."""
        adjacency: Dict[str, Dict] = {}

        for node_key, node in self.nodes.items():
            # Export enough package metadata for Member 4 to reuse this file for
            # SBOM relationship building without reparsing the graph.
            adjacency[node_key] = {
                "package": {
                    "name": node.package.name,
                    "version": node.package.version,
                    "ecosystem": node.package.ecosystem,
                    "licenses": [node.package.license] if node.package.license else [],
                    "download_url": node.package.download_url,
                    "homepage": node.package.homepage,
                    "maintainer": node.package.maintainer,
                    "checksum_sha256": node.package.checksum_sha256,
                },
                "dependencies": list(self.edges.get(node_key, [])),
                "depth": node.depth,
                "is_direct": bool(node.package.is_direct),
                "is_transitive": not bool(node.package.is_direct),
            }

        return adjacency

    def to_adjacency_json(self) -> str:
        """Export the graph as formatted JSON."""
        return json.dumps(self.to_adjacency_dict(), indent=2)

    def get_vulnerability_map(
        self,
        vulnerabilities: Optional[Iterable[Vulnerability] | Dict] = None,
    ) -> Dict[str, str]:
        """
        Build a {package_name: max_severity} map for graph coloring.

        Accepts either:
        - a list of Vulnerability objects
        - a dict like {name: severity}
        - a nested dict keyed by package name
        """
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4, "UNKNOWN": 5}
        pkg_severity_map: Dict[str, str] = {}

        if not vulnerabilities:
            return pkg_severity_map

        def update(name: str, severity: str) -> None:
            # Keep only the highest severity seen for each package so the
            # visualizer colors each node according to the worst risk level.
            current = pkg_severity_map.get(name, "UNKNOWN")
            if severity_order.get(severity, 5) < severity_order.get(current, 5):
                pkg_severity_map[name] = severity

        if isinstance(vulnerabilities, dict):
            for pkg_name, value in vulnerabilities.items():
                # Accept both simple maps like {pkg: "HIGH"} and nested
                # scanner outputs so Member 2 integrates cleanly with Member 3.
                if isinstance(value, str):
                    update(pkg_name, value)
                elif isinstance(value, dict):
                    if "severity" in value:
                        update(pkg_name, value.get("severity", "UNKNOWN"))
                    else:
                        for cve_data in value.values():
                            if isinstance(cve_data, dict):
                                update(pkg_name, cve_data.get("severity", "UNKNOWN"))
            return pkg_severity_map

        for vuln in vulnerabilities:
            if isinstance(vuln, Vulnerability):
                update(vuln.package_name, vuln.severity)

        return pkg_severity_map

    def to_dict(self) -> Dict[str, Dict]:
        """Export a visualization-friendly representation of the graph."""
        return {
            "nodes": {
                key: {
                    "name": node.package.name,
                    "version": node.package.version,
                    "ecosystem": node.package.ecosystem,
                    "depth": node.depth,
                    "is_direct": node.package.is_direct,
                }
                for key, node in self.nodes.items()
            },
            "edges": self.edges,
            "conflicts": self.conflicts,
            "cycles": self.cycles,
            "root_packages": self.root_packages,
        }

    def get_statistics(self) -> Dict[str, int]:
        """Return basic graph statistics for CLI summaries."""
        return {
            "total_packages": len(self.nodes),
            "root_packages": len(self.root_packages),
            "transitive_packages": len(self.nodes) - len(self.root_packages),
            "version_conflicts": len(self.conflicts),
            "circular_dependencies": len(self.cycles),
            "max_depth": max((node.depth for node in self.nodes.values()), default=0),
        }


class GraphBuilder:
    """Factory methods for constructing a DependencyGraph from parser trees."""

    @staticmethod
    def build_from_roots(root_nodes: List[DependencyNode]) -> DependencyGraph:
        graph = DependencyGraph()

        for root in root_nodes:
            # The current parsers wrap real packages under a synthetic "root"
            # node, so skip that wrapper and mark its children as graph roots.
            if root.package.name == "root":
                for child in root.dependencies:
                    graph.add_dependency_node(child, is_root=True)
            else:
                graph.add_dependency_node(root, is_root=True)

        graph.detect_cycles()
        graph.detect_conflicts()
        return graph

    @staticmethod
    def build_from_packages(packages: List[DependencyNode]) -> DependencyGraph:
        return GraphBuilder.build_from_roots(packages)
