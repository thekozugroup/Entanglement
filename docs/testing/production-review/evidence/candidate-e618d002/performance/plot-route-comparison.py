"""Plot the source-bound primary and supplemental route comparisons as SVG."""
import io
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import matplotlib

matplotlib.use("svg")
matplotlib.rcParams.update({"svg.fonttype": "none", "svg.hashsalt": "entanglement-e618-performance"})
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import FuncFormatter


HERE = Path(__file__).resolve().parent
OUTPUT = HERE / "route-comparison.svg"
SVG = "http://www.w3.org/2000/svg"
ROUTES = (
    ("local / 1", "Greeting · local · 1 client"),
    ("local / 4", "Greeting · local · 4 clients"),
    ("remote / 1", "Greeting · remote · 1 client"),
    ("remote / 4", "Greeting · remote · 4 clients"),
    ("image local", "Image · local worker"),
    ("image one_remote", "Image · 1 remote worker"),
    ("image three_remote", "Image · 3 remote workers"),
)
METRICS = (
    ("p95_ratio", "p95_ratios", "p95 latency", "lower is better", 1.05),
    ("throughput_ratio", "throughput_ratios", "Throughput", "higher is better", 0.95),
)


def svg_tag(name):
    return f"{{{SVG}}}{name}"


def main():
    primary = json.loads((HERE / "results.json").read_text())
    supplement = json.loads((HERE.parent / "same-jammy-route-supplement/results.json").read_text())
    assert primary["source_before"] == primary["source_after"] == supplement["host_source"]
    assert primary["exit_code"] == supplement["exit_code"] == 0
    assert primary["archives"] == supplement["archives"]
    assert set(primary["comparisons"]) == set(supplement["route_diagnostics"]) == {
        name for name, _ in ROUTES
    }
    a, b = (primary["archives"][label]["source"]["commit"][:8] for label in ("A", "B"))
    fig, axes = plt.subplots(1, 2, figsize=(10.6, 5.1), sharey=True)
    fig.subplots_adjust(left=.238, right=.975, top=.71, bottom=.15, wspace=.15)
    fig.text(.029, .972, "Signed route performance", size=20, weight="bold", color="#122435", va="top")
    fig.text(.029, .904, f"Jammy x86 {b} (B) / {a} (A) on one shared host",
             size=10, color="#425463")
    legend = [
        Line2D([], [], ls="", marker="D", markersize=7, color="#075c77", label="Primary ratio"),
        Line2D([], [], ls="", marker="o", markersize=6, markerfacecolor="white",
               markeredgecolor="#153645", label="Individual crossover"),
        Line2D([], [], color="#556474", ls=":", label="Equal at 1.00"),
        Line2D([], [], color="#a44312", ls="--", label="Threshold · shaded side misses"),
    ]
    fig.legend(handles=legend, loc="upper left", bbox_to_anchor=(.022, .886),
               fontsize=8.5, frameon=False, ncol=4, columnspacing=1.5)
    points = {}
    for index, (panel, metric) in enumerate(zip(axes, METRICS, strict=True)):
        primary_key, cross_key, label, direction, threshold = metric
        rows = [(primary["comparisons"][route][primary_key],
                 supplement["route_diagnostics"][route][cross_key]) for route, _ in ROUTES]
        assert all(len(samples) == 4 for _, samples in rows)
        limits = [1.0, threshold, *(item for value, samples in rows for item in (value, *samples))]
        pad = .07 * (max(limits) - min(limits))
        left, right = min(limits) - pad, max(limits) + pad
        panel.set_xlim(left, right)
        panel.set_ylim(len(ROUTES) - .46, -.55)
        if index == 0:
            panel.axvspan(threshold, right, color="#fff0e7", zorder=0)
        else:
            panel.axvspan(left, threshold, color="#fff0e7", zorder=0)
        panel.axvline(1, color="#556474", ls=":", lw=1.3)
        panel.axvline(threshold, color="#a44312", ls="--", lw=1.3)
        panel.set_title(f"{label} ratio · {direction}\nThreshold {threshold:.2f}",
                        size=10, loc="left", color="#122435", pad=10)
        panel.set_xlabel("B / A (unitless)", size=9, color="#425463")
        panel.set_yticks(range(len(ROUTES)), [label for _, label in ROUTES], fontsize=9)
        panel.tick_params(axis="both", length=0, colors="#304958")
        panel.tick_params(axis="x", labelsize=8)
        panel.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:.2f}"))
        panel.grid(axis="x", color="#cbd5dc", lw=.55, zorder=1)
        for boundary in (i + .5 for i in range(len(ROUTES) - 1)):
            panel.axhline(boundary, color="#dbe3e8", lw=.55, zorder=1)
        for spine in panel.spines.values():
            spine.set_visible(False)
        for route_index, (value, samples) in enumerate(rows):
            for sample_index, (ratio, offset) in enumerate(zip((value, *samples),
                                                               (0, -.25, -.12, .12, .25), strict=True)):
                gid = f"point-{index}-{route_index}-{sample_index}"
                panel.scatter(ratio, route_index + offset, s=33 if sample_index else 39,
                              marker="o" if sample_index else "D", linewidth=1,
                              facecolor="white" if sample_index else "#075c77",
                              edgecolor="#153645" if sample_index else "#075c77",
                              gid=gid, zorder=5)
                category = f"crossover {sample_index}" if sample_index else "primary"
                points[gid] = (ratio, f"{ROUTES[route_index][1]}, {label}, {category}: {ratio:.4f}")
    fig.text(.029, .068, "Before division, latency is in ms and throughput is in requests/s for greetings and images/s for images.",
             size=8.5, color="#425463")
    fig.text(.029, .039, "Crossover observations are supplemental. The primary comparison passed 6 of 7 routes.",
             size=8.5, color="#425463")
    stream = io.StringIO()
    fig.savefig(stream, format="svg", metadata={"Date": None})
    plt.close(fig)

    ET.register_namespace("", SVG)
    ET.register_namespace("xlink", "http://www.w3.org/1999/xlink")
    root = ET.fromstring(stream.getvalue())
    root.set("role", "img")
    root.set("aria-labelledby", "chart-title chart-description")
    root.set("width", "100%")
    root.attrib.pop("height", None)
    title = ET.Element(svg_tag("title"), {"id": "chart-title"})
    title.text = "Signed route performance on two Jammy x86 release archives"
    desc = ET.Element(svg_tag("desc"), {"id": "chart-description"})
    desc.text = (
        f"Two dot plots compare {b} with {a} over seven routes on one host. "
        "Diamonds show the primary ratios. Four circles per route show the balanced crossover observations. "
        "Ratios above 1.05 miss the p95 latency threshold, while ratios below 0.95 miss the throughput threshold. "
        "The only primary miss was single-client remote greeting, at 1.1231 latency and 0.9270 throughput. "
        "Each point has its own description and full-precision ratio."
    )
    root.insert(0, title)
    root.insert(1, desc)
    found = {}
    for group in root.iter(svg_tag("g")):
        gid = group.get("id")
        if gid in points:
            value, name = points[gid]
            group.set("data-ratio", repr(value))
            marker_title = ET.Element(svg_tag("title"))
            marker_title.text = name
            group.insert(0, marker_title)
            found[gid] = float(group.get("data-ratio"))
    assert found == {gid: row[0] for gid, row in points.items()}
    assert len(found) == 70
    ET.ElementTree(root).write(OUTPUT, encoding="utf-8", xml_declaration=True)


if __name__ == "__main__":
    main()
