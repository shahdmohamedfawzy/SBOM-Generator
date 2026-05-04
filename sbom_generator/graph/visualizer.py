import networkx as nx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from models import DependencyNode

SEVERITY_COLORS = {
    "CRITICAL": "#d32f2f",
    "HIGH": "#f57c00",
    "MEDIUM": "#fbc02d",
    "LOW": "#388e3c",
    "NONE": "#90a4ae",
    "UNKNOWN": "#90a4ae",
}


def build_graph(root: DependencyNode) -> nx.DiGraph:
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


def visualize(root: DependencyNode, output_path: str = "dependency_graph.pdf",
              vulnerabilities: dict = None):
    """
    root: DependencyNode — the root of the dependency tree
    output_path: where to save the graph (pdf or html)
    vulnerabilities: dict mapping package name -> severity string
    """
    G = build_graph(root)

    if len(G.nodes) == 0:
        print("No dependencies to visualize.")
        return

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

    # add legend
    from matplotlib.patches import Patch
    legend_elements = [
        Patch(facecolor="#d32f2f", label="CRITICAL"),
        Patch(facecolor="#f57c00", label="HIGH"),
        Patch(facecolor="#fbc02d", label="MEDIUM"),
        Patch(facecolor="#388e3c", label="LOW"),
        Patch(facecolor="#1976d2", label="No vulnerability"),
    ]
    plt.legend(handles=legend_elements, loc="upper left", fontsize=9)

    plt.tight_layout()

    if output_path.endswith(".pdf"):
        plt.savefig(output_path, format="pdf", bbox_inches="tight")
    else:
        plt.savefig(output_path, bbox_inches="tight")

    plt.close()
    print(f"Dependency graph saved to {output_path}")