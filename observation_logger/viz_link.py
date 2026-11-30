"""Display live receive and transmit bandwidth for ONOS links."""

import sys
import time
import argparse
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import module_paths as paths

import pandas as pd
import matplotlib.pyplot as plt
import numpy as np

STATS = ["rx_mbps", "tx_mbps"]
STAT_LABELS = ["RX Mbps", "TX Mbps"]
STAT_COLOURS = ["#4C9BE8", "#E8734C"]
STAT_STYLES = ["-", "-"]

COLS = 4
ROWS = 6

MBPS_MAX = 10
PPS_MAX = 1000


def shorten_link(link_id: str) -> str:
    parts = link_id.split(" -> ")

    def short(dev):
        segs = dev.split(":")
        return f"{segs[-2].lstrip('0') or '0'}:{segs[-1]}"

    return " → ".join(short(p) for p in parts)


def load_csv(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path, parse_dates=["timestamp"])
    return df.sort_values("timestamp").reset_index(drop=True)


def build_figure(links, short_names):
    n = len(links)

    fig, axes = plt.subplots(
        ROWS,
        COLS,
        figsize=(22, 14),
        facecolor="#0f1117",
        squeeze=False,
    )
    fig.suptitle(
        "ONOS Link Statistics — All Links",
        color="white",
        fontsize=13,
        fontweight="bold",
        y=0.995,
    )

    for idx in range(n, ROWS * COLS):
        r, c = divmod(idx, COLS)
        axes[r][c].set_visible(False)

    twin_axes = []

    for idx, (link, name) in enumerate(zip(links, short_names)):
        r, c = divmod(idx, COLS)
        ax = axes[r][c]
        ax.set_facecolor("#1a1d27")
        ax.tick_params(colors="white", labelsize=5)
        ax.tick_params(axis="y", colors="#4C9BE8", labelsize=5)
        for spine in ax.spines.values():
            spine.set_edgecolor("#333")
        ax.set_title(name, color="white", fontsize=6.5, pad=2, fontweight="bold")
        ax.set_ylabel("Mbps", color="#4C9BE8", fontsize=5.5)
        ax.grid(True, color="#2a2d3a", linewidth=0.4, linestyle="--")

        twin_axes.append(None)

    legend_elements = [
        plt.Line2D(
            [0],
            [0],
            color=STAT_COLOURS[i],
            lw=1.5,
            linestyle=STAT_STYLES[i],
            label=STAT_LABELS[i],
        )
        for i in range(len(STATS))
    ]
    fig.legend(
        handles=legend_elements,
        loc="lower right",
        bbox_to_anchor=(0.98, 0.002),
        fontsize=7.5,
        framealpha=0.25,
        labelcolor="white",
        facecolor="#1a1d27",
        edgecolor="#444",
        ncol=4,
    )

    fig.tight_layout(rect=[0, 0.02, 1, 0.995], pad=1.2, h_pad=1.5, w_pad=1.0)
    ts_text = fig.text(0.01, 0.002, "", ha="left", color="#888", fontsize=7)
    return fig, axes, twin_axes, ts_text


def build_lines(axes, twin_axes, links):
    lines = []
    for idx in range(len(links)):
        r, c = divmod(idx, COLS)
        ax = axes[r][c]

        mbps_lines = []
        for col in STAT_COLOURS:
            (line,) = ax.plot([], [], lw=1.2, color=col, alpha=0.9, linestyle="-")
            mbps_lines.append(line)

        lines.append({"mbps": mbps_lines, "pps": [], "ax": ax, "twin": twin_axes[idx]})
    return lines


def refresh_plot(df, links, lines, ts_text):
    timestamps = sorted(df["timestamp"].unique())
    ts_map = {ts: i for i, ts in enumerate(timestamps)}
    n_ts = len(timestamps)

    for idx, link in enumerate(links):
        sub = df[df["link_id"] == link].copy()
        sub["x"] = sub["timestamp"].map(ts_map)
        sub = sub.sort_values("x")

        entry = lines[idx]
        ax = entry["ax"]
        twin = entry["twin"]

        for j, stat in enumerate(["rx_mbps", "tx_mbps"]):
            entry["mbps"][j].set_data(sub["x"].values, sub[stat].values)

        ax.set_xlim(-0.5, max(1, n_ts - 0.5))

        mbps_vals = pd.concat([sub["rx_mbps"], sub["tx_mbps"]]).values
        valid = mbps_vals[~np.isnan(mbps_vals)]
        mbps_max = max(MBPS_MAX, valid.max()) if len(valid) else MBPS_MAX
        ax.set_ylim(0, mbps_max)

        step = max(1, n_ts // 4)
        tick_idx = list(range(0, n_ts, step))
        ax.set_xticks(tick_idx)
        ax.set_xticklabels(
            [str(timestamps[i])[-8:] for i in tick_idx],
            rotation=30,
            ha="right",
            fontsize=4.5,
            color="white",
        )

    if timestamps:
        ts_text.set_text(f"Latest: {timestamps[-1]}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "csv",
        nargs="?",
        default=paths.LINK_CSV,
        help="Link statistics CSV (default: %(default)s)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Seconds between CSV re-reads (default: 1)",
    )
    args = parser.parse_args()

    csv_path = Path(args.csv)
    if not csv_path.exists():
        sys.exit(f"[ERROR] File not found: {csv_path}")

    df = load_csv(str(csv_path))
    links = sorted(df["link_id"].unique())
    short_names = [shorten_link(l) for l in links]

    print(f"Found {len(links)} links.")

    fig, axes, twin_axes, ts_text = build_figure(links, short_names)
    lines = build_lines(axes, twin_axes, links)

    plt.ion()
    plt.show()

    seen_timestamps = set()
    print(f"Watching {csv_path}  (refresh every {args.interval}s) ...")
    print("Close the window to stop.\n")

    while plt.fignum_exists(fig.number):
        try:
            df = load_csv(str(csv_path))
        except Exception as e:
            print(f"[WARN] Could not read CSV: {e}")
            time.sleep(args.interval)
            continue

        new_ts = set(df["timestamp"].unique()) - seen_timestamps
        if new_ts:
            seen_timestamps.update(new_ts)
            print(f"  +{len(new_ts)} new timestamp(s) — total {len(seen_timestamps)}")
            refresh_plot(df, links, lines, ts_text)
            fig.canvas.draw()
            fig.canvas.flush_events()

        time.sleep(args.interval)

    print("Window closed — done.")


if __name__ == "__main__":
    main()
