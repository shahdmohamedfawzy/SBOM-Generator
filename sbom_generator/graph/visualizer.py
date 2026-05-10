"""
PDF and HTML visualization of dependency graphs.
Uses matplotlib/networkx for PDF and vis.js for interactive HTML output.
"""

from __future__ import annotations

import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
import networkx as nx

from models import DependencyNode
from .graph_builder import DependencyGraph, GraphBuilder

SEVERITY_COLORS = {
    "CRITICAL": "#d32f2f",
    "HIGH": "#f57c00",
    "MEDIUM": "#fbc02d",
    "LOW": "#388e3c",
    "NONE": "#90a4ae",
    "UNKNOWN": "#90a4ae",
}

DEFAULT_NODE_COLOR = "#1976d2"


def _normalize_graph(root_or_graph) -> DependencyGraph:
    # Accept either the raw parser tree or the richer DependencyGraph so the
    # same visualizer works for both standalone tests and CLI integration.
    if isinstance(root_or_graph, DependencyGraph):
        return root_or_graph
    if isinstance(root_or_graph, DependencyNode):
        return GraphBuilder.build_from_roots([root_or_graph])
    raise TypeError("Expected DependencyGraph or DependencyNode")


def build_graph(root_or_graph) -> nx.DiGraph:
    """Build a NetworkX directed graph from a DependencyGraph or root node."""
    graph_obj = _normalize_graph(root_or_graph)
    graph = nx.DiGraph()

    for node_key, node in graph_obj.nodes.items():
        # Keep useful package attributes on each NetworkX node so both PDF and
        # HTML renderers can label and color nodes without recomputing metadata.
        graph.add_node(
            node_key,
            label=f"{node.package.name}\n{node.package.version}",
            package_name=node.package.name,
            version=node.package.version,
            ecosystem=node.package.ecosystem,
            is_direct=node.package.is_direct,
            depth=node.depth,
        )

    for src, targets in graph_obj.edges.items():
        for dst in targets:
            # Add every dependency relationship exactly as captured by the
            # graph builder so the visualization matches the exported JSON.
            graph.add_edge(src, dst)

    return graph


def build_adjacency_list(root_or_graph) -> dict:
    """Build and return the graph adjacency list."""
    # Reuse the graph builder's export logic so CLI JSON output and helper
    # functions produce the same structure.
    return _normalize_graph(root_or_graph).to_adjacency_dict()


def visualize(root_or_graph, output_path: str = "dependency_graph.pdf", vulnerabilities: dict = None):
    """
    Generate and save a dependency graph visualization.

    Args:
        root_or_graph: DependencyGraph or DependencyNode root
        output_path: path to save, ending in `.pdf` or `.html`
        vulnerabilities: dict mapping package name -> severity string
    """
    graph = build_graph(root_or_graph)

    if len(graph.nodes) == 0:
        print("No dependencies to visualize.")
        return

    ext = os.path.splitext(output_path)[1].lower()
    if ext == ".html":
        _generate_html(graph, output_path, vulnerabilities)
    else:
        _generate_pdf(graph, output_path, vulnerabilities)


def _generate_pdf(graph: nx.DiGraph, output_path: str, vulnerabilities: dict = None):
    """Generate a PDF dependency graph using matplotlib."""
    plt.figure(figsize=(24, 16))

    # Prefer hierarchical dot layouts for dependency trees, but keep a pure
    # Python fallback so graph generation still works without Graphviz extras.
    try:
        pos = nx.nx_agraph.graphviz_layout(graph, prog="dot")
    except Exception:
        try:
            pos = nx.drawing.nx_pydot.pydot_layout(graph, prog="dot")
        except Exception:
            pos = nx.spring_layout(graph, k=2, seed=42)

    node_colors = []
    labels = {}
    for node_key, attrs in graph.nodes(data=True):
        pkg_name = attrs["package_name"]
        labels[node_key] = attrs["label"]
        # Color nodes by the highest known vulnerability severity when scanner
        # results are available; otherwise use the default safe color.
        if vulnerabilities and pkg_name in vulnerabilities:
            node_colors.append(SEVERITY_COLORS.get(vulnerabilities[pkg_name], DEFAULT_NODE_COLOR))
        else:
            node_colors.append(DEFAULT_NODE_COLOR)

    nx.draw(
        graph,
        pos,
        with_labels=True,
        labels=labels,
        node_color=node_colors,
        node_size=2500,
        font_size=7,
        font_color="white",
        font_weight="bold",
        edge_color="#555555",
        arrows=True,
        arrowsize=15,
        arrowstyle="->",
    )

    plt.title("Dependency Graph", fontsize=18, fontweight="bold")
    legend_elements = [
        Patch(facecolor=SEVERITY_COLORS["CRITICAL"], label="CRITICAL"),
        Patch(facecolor=SEVERITY_COLORS["HIGH"], label="HIGH"),
        Patch(facecolor=SEVERITY_COLORS["MEDIUM"], label="MEDIUM"),
        Patch(facecolor=SEVERITY_COLORS["LOW"], label="LOW"),
        Patch(facecolor=DEFAULT_NODE_COLOR, label="No vulnerability"),
    ]
    plt.legend(handles=legend_elements, loc="upper left", fontsize=9)

    try:
        plt.tight_layout()
    except Exception:
        pass

    plt.savefig(output_path, format="pdf", bbox_inches="tight", dpi=300)
    plt.close()
    print(f"Dependency graph (PDF) saved to {output_path}")


def _generate_html(graph: nx.DiGraph, output_path: str, vulnerabilities: dict = None):
    """Generate an interactive HTML dependency graph using vis.js."""
    nodes = []
    edges = []

    # Assign numeric IDs because vis.js handles compact numeric node IDs more
    # reliably than long package identifier strings.
    ordered_nodes = list(graph.nodes(data=True))
    node_index = {node_key: idx for idx, (node_key, _) in enumerate(ordered_nodes)}

    for node_key, attrs in ordered_nodes:
        pkg_name = attrs["package_name"]
        color = DEFAULT_NODE_COLOR
        if vulnerabilities and pkg_name in vulnerabilities:
            color = SEVERITY_COLORS.get(vulnerabilities[pkg_name], DEFAULT_NODE_COLOR)

        # Package the display styling directly into each node so the generated
        # HTML file stays self-contained and easy to demo offline.
        nodes.append({
            "id": node_index[node_key],
            "label": attrs["label"],
            "color": color,
            "font": {"color": "white", "size": 12},
            "shape": "box",
        })

    for src, dst in graph.edges():
        if src in node_index and dst in node_index:
            edges.append({
                "from": node_index[src],
                "to": node_index[dst],
                "arrows": "to",
            })

    # Serialize to JSON rather than relying on Python string formatting so the
    # embedded JavaScript stays valid for all node labels and values.
    nodes_js = json.dumps(nodes)
    edges_js = json.dumps(edges)

    html_content = f"""<!DOCTYPE html>
<html>
<head>
    <title>Dependency Graph</title>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/vis/4.21.0/vis.min.js"></script>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/vis/4.21.0/vis.min.css"/>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 0;
            background: #1e1e2e;
            color: white;
        }}
        h1 {{
            text-align: center;
            padding: 20px;
            color: #cdd6f4;
            font-size: 24px;
        }}
        #graph {{
            width: 100%;
            height: 85vh;
            border: 1px solid #444;
        }}
        .legend {{
            display: flex;
            justify-content: center;
            gap: 20px;
            padding: 10px;
            flex-wrap: wrap;
        }}
        .legend-item {{
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 13px;
        }}
        .legend-color {{
            width: 16px;
            height: 16px;
            border-radius: 3px;
        }}
    </style>
</head>
<body>
    <h1>Dependency Graph</h1>
    <div class="legend">
        <div class="legend-item"><div class="legend-color" style="background:#d32f2f"></div>CRITICAL</div>
        <div class="legend-item"><div class="legend-color" style="background:#f57c00"></div>HIGH</div>
        <div class="legend-item"><div class="legend-color" style="background:#fbc02d"></div>MEDIUM</div>
        <div class="legend-item"><div class="legend-color" style="background:#388e3c"></div>LOW</div>
        <div class="legend-item"><div class="legend-color" style="background:#1976d2"></div>No vulnerability</div>
    </div>
    <div id="graph"></div>
    <script>
        var nodes = new vis.DataSet({nodes_js});
        var edges = new vis.DataSet({edges_js});
        var container = document.getElementById('graph');
        var data = {{ nodes: nodes, edges: edges }};
        var options = {{
            layout: {{ improvedLayout: true }},
            physics: {{
                enabled: true,
                stabilization: {{ iterations: 200 }},
                barnesHut: {{
                    gravitationalConstant: -8000,
                    springConstant: 0.04,
                    springLength: 150
                }}
            }},
            edges: {{
                arrows: {{ to: {{ enabled: true, scaleFactor: 0.5 }} }},
                color: {{ color: '#aaaaaa' }},
                smooth: {{ type: 'continuous' }},
                width: 0.5
            }},
            nodes: {{
                borderWidth: 1,
                borderWidthSelected: 3,
                chosen: true,
                font: {{ size: 10, color: 'white' }},
                size: 15
            }},
            interaction: {{
                hover: true,
                zoomView: true,
                dragView: true,
                navigationButtons: true,
                keyboard: true
            }}
        }};
        new vis.Network(container, data, options);
    </script>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as file_obj:
        file_obj.write(html_content)
    print(f"Dependency graph (HTML) saved to {output_path}")
