
import json
from pathlib import Path

from cloudsentinel.engine import (
    build_graph,
    graph_statistics
)

DATA_DIR = (
    Path(__file__).parent
    / "data"
    / "benchmark"
    / "synthetic"
)

files = sorted(DATA_DIR.glob("*.json"))

if not files:
    raise FileNotFoundError(
        "No synthetic JSON files found."
    )

total_nodes = 0
total_edges = 0
successful = 0
failed = 0

for file in files:

    try:

        with file.open("r", encoding="utf-8") as f:
            snapshot = json.load(f)

        graph = build_graph(snapshot)
        stats = graph_statistics(graph)

        total_nodes += stats["total_nodes"]
        total_edges += stats["total_edges"]

        successful += 1

        print("\n" + "=" * 55)
        print("Environment:", file.name)
        print("=" * 55)

        print("Total nodes:", stats["total_nodes"])
        print("Total edges:", stats["total_edges"])
        print("Node types:", stats["node_types"])
        print("Edge types:", stats["edge_types"])
        print("Entry points:", stats["entry_points"])
        print("Critical assets:", stats["critical_assets"])
        print("Isolated nodes:", stats["isolated_nodes"])

    except Exception as error:

        failed += 1
        print(f"FAILED: {file.name}: {error}")

print("\n" + "=" * 55)
print("GRAPH CONSTRUCTION SUMMARY")
print("=" * 55)

print("Total environments:", len(files))
print("Successfully constructed:", successful)
print("Failed:", failed)
print("Total nodes:", total_nodes)
print("Total edges:", total_edges)
