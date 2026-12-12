#!/usr/bin/env python3
import argparse
import html
import json
import sys
from pathlib import Path

BUCKETS = ("<10us", "<100us", "<1ms", "<10ms", ">=10ms")
COLORS = ("#2563eb", "#16a34a", "#d97706", "#dc2626", "#7c3aed")


def as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def load_jsonl(path):
    samples = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    print(f"{path}:{line_no}: skipping invalid JSON: {exc}",
                          file=sys.stderr)
                    continue
                if isinstance(obj, dict):
                    samples.append(obj)
    except OSError as exc:
        print(f"{path}: cannot read: {exc}", file=sys.stderr)
    return samples


def summarize(name, path, samples):
    rates = [as_int(s.get("syscall_count")) for s in samples]
    histogram = [0] * len(BUCKETS)
    per_syscall = {}
    errors = 0
    start_failures = 0

    for sample in samples:
        errors += as_int(sample.get("syscall_errors"))
        start_failures += as_int(sample.get("start_failures"))
        values = sample.get("syscall_duration_histogram")
        if isinstance(values, list):
            for index, value in enumerate(values[:len(histogram)]):
                histogram[index] += as_int(value)
        breakdown = sample.get("syscalls_by_name")
        if isinstance(breakdown, dict):
            for syscall, count in breakdown.items():
                per_syscall[syscall] = (per_syscall.get(syscall, 0) +
                                        as_int(count))

    return {
        "name": name,
        "path": str(path),
        "stem": path.stem,
        "rates": rates,
        "histogram": histogram,
        "per_syscall": per_syscall,
        "samples": len(samples),
        "active": sum(1 for rate in rates if rate > 0),
        "total": sum(rates),
        "errors": errors,
        "start_failures": start_failures,
    }


def xml_escape(value):
    return html.escape(str(value), quote=True)


def svg_line(series, title, ylabel):
    width, height = 760, 300
    left, right, top, bottom = 68, 22, 44, 52
    plot_w = width - left - right
    plot_h = height - top - bottom
    maximum = max(series) if series else 0
    ymax = maximum if maximum > 0 else 1
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{width / 2:.0f}" y="24" text-anchor="middle" '
        f'font-family="sans-serif" font-size="15" fill="#111827">'
        f'{xml_escape(title)}</text>',
    ]
    for tick in range(5):
        value = ymax * tick / 4
        y = top + plot_h - plot_h * tick / 4
        parts.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" '
            f'y2="{y:.1f}" stroke="#e5e7eb"/>')
        parts.append(
            f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" '
            f'font-family="sans-serif" font-size="10" fill="#6b7280">'
            f'{value:.0f}</text>')
    parts.append(
        f'<line x1="{left}" y1="{top}" x2="{left}" '
        f'y2="{top + plot_h}" stroke="#374151"/>')
    parts.append(
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" '
        f'y2="{top + plot_h}" stroke="#374151"/>')
    parts.append(
        f'<text x="{left}" y="{height - 16}" font-family="sans-serif" '
        f'font-size="11" fill="#374151">sample</text>')
    parts.append(
        f'<text transform="translate(18 {top + plot_h / 2:.1f}) rotate(-90)" '
        f'text-anchor="middle" font-family="sans-serif" font-size="11" '
        f'fill="#374151">{xml_escape(ylabel)}</text>')

    if not series:
        parts.append(
            f'<text x="{left + plot_w / 2:.1f}" y="{top + plot_h / 2:.1f}" '
            f'text-anchor="middle" font-family="sans-serif" font-size="13" '
            f'fill="#9ca3af">no samples</text>')
    else:
        step = plot_w / max(1, len(series) - 1)
        points = []
        for index, value in enumerate(series):
            x = left + index * step
            y = top + plot_h - plot_h * value / ymax
            points.append(f"{x:.1f},{y:.1f}")
        if len(points) == 1:
            parts.append(
                f'<circle cx="{points[0].split(",")[0]}" '
                f'cy="{points[0].split(",")[1]}" r="3" fill="#2563eb"/>')
        else:
            parts.append(
                f'<polyline points="{" ".join(points)}" fill="none" '
                f'stroke="#2563eb" stroke-width="2"/>')
        parts.append(
            f'<text x="{left + plot_w}" y="{height - 16}" text-anchor="end" '
            f'font-family="sans-serif" font-size="11" fill="#374151">'
            f'{len(series)}</text>')
    parts.append("</svg>")
    return "\n".join(parts)


def svg_bars(labels, values, title, ylabel, percentages=False):
    width, height = 760, 320
    left, right, top, bottom = 72, 22, 44, 72
    plot_w = width - left - right
    plot_h = height - top - bottom
    maximum = max(values) if values else 0
    ymax = maximum if maximum > 0 else 1
    count = max(1, len(values))
    slot = plot_w / count
    bar_w = slot * 0.62
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{width / 2:.0f}" y="24" text-anchor="middle" '
        f'font-family="sans-serif" font-size="15" fill="#111827">'
        f'{xml_escape(title)}</text>',
    ]
    for tick in range(5):
        value = ymax * tick / 4
        y = top + plot_h - plot_h * tick / 4
        parts.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" '
            f'y2="{y:.1f}" stroke="#e5e7eb"/>')
        parts.append(
            f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" '
            f'font-family="sans-serif" font-size="10" fill="#6b7280">'
            f'{value:.0f}</text>')
    parts.append(
        f'<line x1="{left}" y1="{top}" x2="{left}" '
        f'y2="{top + plot_h}" stroke="#374151"/>')
    parts.append(
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" '
        f'y2="{top + plot_h}" stroke="#374151"/>')
    parts.append(
        f'<text transform="translate(18 {top + plot_h / 2:.1f}) rotate(-90)" '
        f'text-anchor="middle" font-family="sans-serif" font-size="11" '
        f'fill="#374151">{xml_escape(ylabel)}</text>')

    if not values:
        parts.append(
            f'<text x="{left + plot_w / 2:.1f}" y="{top + plot_h / 2:.1f}" '
            f'text-anchor="middle" font-family="sans-serif" font-size="13" '
            f'fill="#9ca3af">no data</text>')
    else:
        for index, (label, value) in enumerate(zip(labels, values)):
            x = left + index * slot + (slot - bar_w) / 2
            y = top + plot_h - plot_h * value / ymax
            h = top + plot_h - y
            color = COLORS[index % len(COLORS)]
            parts.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" '
                f'height="{max(0.0, h):.1f}" fill="{color}" rx="2"/>')
            text = f"{value:.1f}%" if percentages else f"{value:.0f}"
            parts.append(
                f'<text x="{x + bar_w / 2:.1f}" y="{y - 6:.1f}" '
                f'text-anchor="middle" font-family="sans-serif" '
                f'font-size="10" fill="#111827">{text}</text>')
            parts.append(
                f'<text x="{left + index * slot + slot / 2:.1f}" '
                f'y="{height - 32}" text-anchor="end" '
                f'transform="rotate(-30 {left + index * slot + slot / 2:.1f} '
                f'{height - 32})" font-family="sans-serif" font-size="10" '
                f'fill="#374151">{xml_escape(label)}</text>')
    parts.append("</svg>")
    return "\n".join(parts)


def histogram_percentages(histogram):
    total = sum(histogram)
    if total <= 0:
        return [0.0 for _ in histogram]
    return [100.0 * value / total for value in histogram]


def top_syscalls(per_syscall, limit):
    ordered = sorted(per_syscall.items(), key=lambda item: (-item[1], item[0]))
    return ordered[:limit]


def render_svg_result(result, output_dir, top):
    stem = result["stem"]
    files = []
    rate_name = f"{stem}-syscall-rate.svg"
    (output_dir / rate_name).write_text(
        svg_line(result["rates"], f"{result['name']}: syscalls per sample",
                 "syscalls"), encoding="utf-8")
    files.append(rate_name)

    hist_name = f"{stem}-histogram.svg"
    (output_dir / hist_name).write_text(
        svg_bars(BUCKETS, histogram_percentages(result["histogram"]),
                 f"{result['name']}: duration histogram",
                 "percent of syscalls", percentages=True),
        encoding="utf-8")
    files.append(hist_name)

    ordered = top_syscalls(result["per_syscall"], top)
    if ordered:
        syscall_name = f"{stem}-syscalls.svg"
        (output_dir / syscall_name).write_text(
            svg_bars([name for name, _ in ordered],
                     [count for _, count in ordered],
                     f"{result['name']}: top syscalls", "calls"),
            encoding="utf-8")
        files.append(syscall_name)
    return files


def render_matplotlib_result(result, output_dir, top):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    ordered = top_syscalls(result["per_syscall"], top)
    panels = 3 if ordered else 2
    fig, axes = plt.subplots(panels, 1, figsize=(10, 3.1 * panels),
                             constrained_layout=True)
    if panels == 2:
        axes = list(axes)

    axes[0].plot(range(1, len(result["rates"]) + 1), result["rates"],
                 color="#2563eb", linewidth=1.8)
    axes[0].set_title("syscalls per sample")
    axes[0].set_xlabel("sample")
    axes[0].set_ylabel("syscalls")
    axes[0].grid(alpha=0.25)

    percentages = histogram_percentages(result["histogram"])
    axes[1].bar(BUCKETS, percentages, color=list(COLORS[:len(BUCKETS)]))
    axes[1].set_title("duration histogram")
    axes[1].set_ylabel("percent of syscalls")
    axes[1].grid(axis="y", alpha=0.25)
    for index, value in enumerate(percentages):
        axes[1].text(index, value, f"{value:.1f}%", ha="center", va="bottom",
                     fontsize=9)

    if ordered:
        names = [name for name, _ in ordered][::-1]
        counts = [count for _, count in ordered][::-1]
        axes[2].barh(names, counts, color="#7c3aed")
        axes[2].set_title("top syscalls")
        axes[2].set_xlabel("calls")
        axes[2].grid(axis="x", alpha=0.25)
        for index, value in enumerate(counts):
            axes[2].text(value, index, f" {value}", va="center", fontsize=9)

    fig.suptitle(f"{result['name']} (pid output: {result['path']})",
                 fontsize=13)
    name = f"{result['stem']}-plots.png"
    fig.savefig(output_dir / name, dpi=140)
    plt.close(fig)
    return [name]


def render_html(results, output_dir, rendered, mode):
    rows = []
    for result in results:
        rows.append(
            "<tr>"
            f"<td>{xml_escape(Path(result['path']).name)}</td>"
            f"<td>{result['samples']}</td>"
            f"<td>{result['active']}</td>"
            f"<td>{result['total']}</td>"
            f"<td>{result['errors']}</td>"
            f"<td>{result['start_failures']}</td>"
            "</tr>")

    sections = []
    for result, files in zip(results, rendered):
        images = "\n".join(
            f'<figure><img src="{xml_escape(name)}" alt="{xml_escape(name)}">'
            '</figure>' for name in files)
        sections.append(
            f"<section><h2>{xml_escape(result['name'])}</h2>"
            f"<p>samples={result['samples']}, active={result['active']}, "
            f"syscalls={result['total']}, errors={result['errors']}, "
            f"start_failures={result['start_failures']}</p>"
            f"{images}</section>")

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>eBPF observer results</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 24px; color: #111827; }}
table {{ border-collapse: collapse; margin: 16px 0; }}
th, td {{ border: 1px solid #d1d5db; padding: 6px 10px; text-align: right; }}
th:first-child, td:first-child {{ text-align: left; }}
section {{ margin: 28px 0; padding-top: 8px; border-top: 1px solid #e5e7eb; }}
img {{ max-width: 100%; height: auto; border: 1px solid #e5e7eb; }}
figure {{ margin: 12px 0; }}
code {{ background: #f3f4f6; padding: 2px 4px; }}
</style>
</head>
<body>
<h1>eBPF observer results</h1>
<p>Generated from JSON lines in <code>results/</code> with
<code>scripts/plot_results.py</code> ({xml_escape(mode)} mode). No synthetic
values are added; missing optional fields are simply not plotted.</p>
<table>
<thead><tr><th>file</th><th>samples</th><th>active</th><th>syscalls</th>
<th>errors</th><th>start failures</th></tr></thead>
<tbody>
{''.join(rows)}
</tbody>
</table>
{''.join(sections)}
</body>
</html>
"""
    (output_dir / "index.html").write_text(page, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Plot observer JSONL results (matplotlib, or SVG fallback).")
    parser.add_argument("files", nargs="*", help="JSONL files (default: results/*.json)")
    parser.add_argument("--input-dir", default="results")
    parser.add_argument("--output-dir", default="plots")
    parser.add_argument("--top", type=int, default=10,
                        help="number of syscalls in the breakdown plot")
    parser.add_argument("--format", choices=("auto", "png", "svg"),
                        default="auto")
    args = parser.parse_args()

    if args.files:
        paths = [Path(name) for name in args.files]
    else:
        paths = sorted(Path(args.input_dir).glob("*.json"))
    if not paths:
        print("no result files found", file=sys.stderr)
        return 1

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    results = []
    for path in paths:
        samples = load_jsonl(path)
        if not samples:
            print(f"{path}: no valid samples; skipping", file=sys.stderr)
            continue
        results.append(summarize(path.stem, path, samples))

    if not results:
        print("no result file contained valid samples", file=sys.stderr)
        return 1

    mode = args.format
    if mode in ("auto", "png"):
        try:
            import matplotlib
            mode = "png"
        except ImportError:
            if mode == "png":
                print("matplotlib is not installed; use --format svg",
                      file=sys.stderr)
                return 1
            mode = "svg"

    rendered = []
    for result in results:
        if mode == "png":
            rendered.append(render_matplotlib_result(result, output_dir,
                                                     args.top))
        else:
            rendered.append(render_svg_result(result, output_dir, args.top))

    render_html(results, output_dir, rendered, mode)
    print(f"wrote {len(results)} result plot(s) to {output_dir / 'index.html'} "
          f"({mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
