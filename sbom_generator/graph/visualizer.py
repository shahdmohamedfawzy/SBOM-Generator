import networkx as nx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from models import DependencyNode
import os

SEVERITY_COLORS = {
    "CRITICAL": "#d32f2f",
    "HIGH": "#f57c00",
    "MEDIUM": "#fbc02d",
    "LOW": "#388e3c",
    "NONE": "#90a4ae",
    "UNKNOWN": "#90a4ae",
}


def build_graph(root: DependencyNode) -> nx.DiGraph:
    """Build a NetworkX directed graph from the dependency tree."""
    G = nx.DiGraph()

    def add_edges(node: DependencyNode, seen: set):
        parent = f"{node.package.name}\n{node.package.version}"
        if parent in seen:
            return
        seen.add(parent)
        for child in node.dependencies:
            child_label = f"{child.package.name}\n{child.package.version}"
            G.add_edge(parent, child_label)
            add_edges(child, seen)

    add_edges(root, set())
    return G


def build_adjacency_list(root: DependencyNode) -> dict:
    """
    Build and return an adjacency list representation of the dependency tree.
    Format: { package_name: [dependency1, dependency2, ...] }
    """
    adjacency = {}

    def traverse(node: DependencyNode, seen: set):
        name = f"{node.package.name}@{node.package.version}"
        if name in seen:
            return
        seen.add(name)
        adjacency[name] = [
            f"{child.package.name}@{child.package.version}"
            for child in node.dependencies
        ]
        for child in node.dependencies:
            traverse(child, seen)

    traverse(root, set())
    return adjacency


def visualize(root: DependencyNode, output_path: str = "dependency_graph.pdf",
              vulnerabilities: dict = None):
    """
    Generate and save a dependency graph visualization.

    root: DependencyNode — root of the dependency tree
    output_path: path to save — .pdf or .html
    vulnerabilities: dict mapping package name -> severity string
    """
    G = build_graph(root)

    if len(G.nodes) == 0:
        print("No dependencies to visualize.")
        return

    # determine output format from extension
    ext = os.path.splitext(output_path)[1].lower()

    if ext == ".html":
        _generate_html(G, output_path, vulnerabilities)
    else:
        _generate_pdf(G, output_path, vulnerabilities)


def _generate_pdf(G: nx.DiGraph, output_path: str, vulnerabilities: dict = None):
    """Generate a PDF dependency graph using matplotlib."""
    plt.figure(figsize=(24, 16))

    # try graphviz layout first, fall back to spring layout
    try:
        pos = nx.nx_agraph.graphviz_layout(G, prog="dot")
    except Exception:
        try:
            pos = nx.drawing.nx_pydot.pydot_layout(G, prog="dot")
        except Exception:
            pos = nx.spring_layout(G, k=2, seed=42)

    # color nodes by vulnerability severity
    node_colors = []
    for node in G.nodes:
        pkg_name = node.split("\n")[0]
        if vulnerabilities and pkg_name in vulnerabilities:
            severity = vulnerabilities[pkg_name]
            node_colors.append(SEVERITY_COLORS.get(severity, "#1976d2"))
        else:
            node_colors.append("#1976d2")

    nx.draw(
        G,
        pos,
        with_labels=True,
        labels={n: n for n in G.nodes},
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

    # legend
    legend_elements = [
        Patch(facecolor="#d32f2f", label="CRITICAL"),
        Patch(facecolor="#f57c00", label="HIGH"),
        Patch(facecolor="#fbc02d", label="MEDIUM"),
        Patch(facecolor="#388e3c", label="LOW"),
        Patch(facecolor="#1976d2", label="No vulnerability"),
    ]
    plt.legend(handles=legend_elements, loc="upper left", fontsize=9)
    try:
        plt.tight_layout()
    except Exception:
        pass
    plt.savefig(output_path, format="pdf", bbox_inches="tight")
    plt.close()
    print(f"Dependency graph (PDF) saved to {output_path}")


def _generate_html(G: nx.DiGraph, output_path: str, vulnerabilities: dict = None):
    """Generate an interactive HTML dependency graph."""

    # build nodes and edges for HTML
    nodes = []
    edges = []

    for node in G.nodes:
        pkg_name = node.split("\n")[0]
        pkg_version = node.split("\n")[1] if "\n" in node else ""
        if vulnerabilities and pkg_name in vulnerabilities:
            severity = vulnerabilities[pkg_name]
            color = SEVERITY_COLORS.get(severity, "#1976d2")
        else:
            color = "#1976d2"
        nodes.append({
            "id": node,
            "label": f"{pkg_name}\n{pkg_version}",
            "color": color
        })

    for src, dst in G.edges:
        edges.append({"from": src, "to": dst})

    # generate HTML with vis.js
    nodes_js = str([
        {
            "id": i,
            "label": n["label"],
            "color": n["color"],
            "font": {"color": "white", "size": 12},
            "shape": "box"
        }
        for i, n in enumerate(nodes)
    ]).replace("True", "true").replace("False", "false")

    node_index = {n["id"]: i for i, n in enumerate(nodes)}

    edges_js = str([
        {
            "from": node_index.get(e["from"], 0),
            "to": node_index.get(e["to"], 0),
            "arrows": "to"
        }
        for e in edges
        if e["from"] in node_index and e["to"] in node_index
    ]).replace("True", "true").replace("False", "false")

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
        <div class="legend-item">
            <div class="legend-color" style="background:#d32f2f"></div>CRITICAL
        </div>
        <div class="legend-item">
            <div class="legend-color" style="background:#f57c00"></div>HIGH
        </div>
        <div class="legend-item">
            <div class="legend-color" style="background:#fbc02d"></div>MEDIUM
        </div>
        <div class="legend-item">
            <div class="legend-color" style="background:#388e3c"></div>LOW
        </div>
        <div class="legend-item">
            <div class="legend-color" style="background:#1976d2"></div>No vulnerability
        </div>
    </div>
    <div id="graph"></div>
    <script>
        var nodes = new vis.DataSet({nodes_js});
        var edges = new vis.DataSet({edges_js});
        var container = document.getElementById('graph');
        var data = {{ nodes: nodes, edges: edges }};
        var options = {{
                    layout: {{
                        improvedLayout: true
                    }},
                    physics: {{
                        enabled: true,
                        stabilization: {{
                            iterations: 200
                        }},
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

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"Dependency graph (HTML) saved to {output_path}")