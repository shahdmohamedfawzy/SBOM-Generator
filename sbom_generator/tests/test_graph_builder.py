from graph.graph_builder import GraphBuilder
from graph.visualizer import build_adjacency_list
from models import DependencyNode, Package, Vulnerability


def make_node(name, version, ecosystem="pypi", depth=1, is_direct=True, children=None):
    # Small factory to keep graph tests readable while still building the same
    # Package/DependencyNode objects used by the real parsers.
    package = Package(
        name=name,
        version=version,
        ecosystem=ecosystem,
        is_direct=is_direct,
    )
    return DependencyNode(package=package, dependencies=children or [], depth=depth)


def make_virtual_root(children):
    # Match the parser contract: both Python and Java parsers currently return
    # a synthetic root node with real dependencies attached underneath it.
    return make_node("root", "0.0.0", depth=0, is_direct=False, children=children)


def test_build_from_virtual_root_tracks_stats():
    # The graph builder should ignore the synthetic parser root and treat the
    # first real dependencies as graph roots for statistics and exports.
    child = make_node("requests", "2.31.0", depth=1, is_direct=True)
    root = make_virtual_root([child])

    graph = GraphBuilder.build_from_roots([root])
    stats = graph.get_statistics()

    assert stats["total_packages"] == 1
    assert stats["root_packages"] == 1
    assert stats["transitive_packages"] == 0
    assert graph.root_packages == ["requests@2.31.0"]


def test_detect_conflicts_groups_versions_of_same_package():
    # Different branches can require different versions of the same package,
    # and Member 2's graph layer should surface that conflict clearly.
    dep_a = make_node("urllib3", "1.26.0", depth=2, is_direct=False)
    dep_b = make_node("urllib3", "2.0.0", depth=2, is_direct=False)
    root_a = make_node("requests", "2.31.0", depth=1, is_direct=True, children=[dep_a])
    root_b = make_node("botocore", "1.34.0", depth=1, is_direct=True, children=[dep_b])

    graph = GraphBuilder.build_from_roots([make_virtual_root([root_a, root_b])])

    assert ("urllib3", ["1.26.0", "2.0.0"]) in graph.conflicts


def test_detect_cycles_reports_cycle_path():
    # A real dependency graph may contain cycles, so verify the DFS-based
    # detector reports the loop path instead of recursing forever.
    a = make_node("a", "1.0.0", depth=1, is_direct=True)
    b = make_node("b", "1.0.0", depth=2, is_direct=False)
    c = make_node("c", "1.0.0", depth=3, is_direct=False)

    a.dependencies = [b]
    b.dependencies = [c]
    c.dependencies = [a]

    graph = GraphBuilder.build_from_roots([make_virtual_root([a])])

    assert graph.cycles
    assert graph.cycles[0][0] == "a@1.0.0"
    assert graph.cycles[0][-1] == "a@1.0.0"


def test_to_adjacency_dict_includes_metadata_fields():
    # The exported adjacency JSON is an integration point for SBOM generation,
    # so it should include relationship and depth metadata.
    child = make_node("jinja2", "3.1.2", depth=2, is_direct=False)
    root = make_node("flask", "2.3.0", depth=1, is_direct=True, children=[child])

    graph = GraphBuilder.build_from_roots([make_virtual_root([root])])
    adjacency = build_adjacency_list(graph)

    assert adjacency["flask@2.3.0"]["dependencies"] == ["jinja2@3.1.2"]
    assert adjacency["flask@2.3.0"]["depth"] == 1
    assert adjacency["flask@2.3.0"]["is_direct"] is True
    assert adjacency["jinja2@3.1.2"]["is_transitive"] is True


def test_get_vulnerability_map_uses_highest_severity():
    # When multiple CVEs affect one package, the graph should use the highest
    # severity so the node color reflects the worst known risk.
    root = make_node("flask", "2.3.0", depth=1, is_direct=True)
    graph = GraphBuilder.build_from_roots([make_virtual_root([root])])

    vulnerabilities = [
        Vulnerability("CVE-1", "LOW", "flask", "2.3.0"),
        Vulnerability("CVE-2", "CRITICAL", "flask", "2.3.0"),
    ]

    assert graph.get_vulnerability_map(vulnerabilities) == {"flask": "CRITICAL"}
