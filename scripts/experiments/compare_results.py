"""Compare saved LLM predictions and plot the notebook's APIR scores."""

import argparse
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / "comparison",
    )
    args = parser.parse_args(argv)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    import pandas as pd, numpy as np, matplotlib.pyplot as plt, re
    from io import BytesIO
    from zipfile import ZipFile

    zip_name = args.archive

    files = {
        "GPT-OSS 120B": "results_full_output-gptoss120b_cloud.csv",
        "GPT-OSS 20B": "results_full_output--oss20b_cloud.csv",
        "Nemotron-3 Super": "results_nemotron-3-super-results.csv",
        "Gemma 4 31B": "results_gemma4_31b-results.csv",
        "Gemini 3.5 Flash Lite": "results_full_output--gemini-3.5-flash-lite.csv",
    }
    patterns = {
        1: r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b",
        2: r"of:[0-9a-f]{16}:\d+\s*->\s*of:[0-9a-f]{16}:\d+",
    }

    def points(v, c):
        return {
            re.sub(r"\s*->\s*", "->", s).lower()
            for s in re.findall(patterns[c], str(v), re.I)
        }

    results, per_class, overall = [], [], []
    with ZipFile(zip_name) as z:
        for model, filename in files.items():
            if filename not in z.namelist():
                continue
            data = pd.read_csv(BytesIO(z.read(filename)))
            data["predicted"] = pd.to_numeric(
                data["predicted"], errors="coerce"
            ).fillna(-1)
            m, scores = [], {1: [], 2: []}
            for c, name in enumerate(("do_nothing", "ip", "rm")):
                tp = ((data.label == c) & (data.predicted == c)).sum()
                cases, predicted = (data.label == c).sum(), (data.predicted == c).sum()
                p, r = tp / predicted if predicted else 0, tp / cases if cases else 0
                f1 = 2 * p * r / (p + r) if p + r else 0
                m.append([100 * p, 100 * r, 100 * f1])
                per_class.append([model, name, 100 * p, 100 * r, 100 * f1, cases])
            overall.append(
                [
                    model,
                    100 * (data.label == data.predicted).mean(),
                    *np.mean(m, axis=0),
                ]
            )

            for idx, row in enumerate(data.itertuples(index=False)):
                c = int(row.label)
                if c not in (1, 2):
                    continue
                gt = points(row.victim, c)
                if not gt:
                    raise ValueError(
                        f"{model}: invalid ground truth at Excel row {idx+2}"
                    )
                pred = points(row.final_macs if c == 1 else row.final_links, c)
                tp, fp, fn = len(gt & pred), len(pred - gt), len(gt - pred)
                scores[c].append(100 * tp / (tp + fp + fn) if row.predicted == c else 0)
            results.append([model, np.mean(scores[1]), np.mean(scores[2])])

    if not results:
        raise ValueError("Archive contains no recognized LLM result files.")
    df = pd.DataFrame(results, columns=["Model", "Host", "Link"])
    pc = pd.DataFrame(
        per_class,
        columns=["Model", "Class", "Precision (%)", "Recall (%)", "F1 (%)", "Cases"],
    )
    ov = pd.DataFrame(
        overall,
        columns=[
            "Model",
            "Accuracy (%)",
            "Macro precision (%)",
            "Macro recall (%)",
            "Macro F1 (%)",
        ],
    )

    for title, table, filename in [
        ("Classification", ov, "classification_overall.csv"),
        ("Per class", pc, "classification_per_class.csv"),
        ("APIR (%)", df, "APIR_penalized_scores.csv"),
    ]:
        print(f"\n{title}\n{table.round(2).to_string(index=False)}")
        table.to_csv(args.output_dir / filename, index=False)

    fig, ax = plt.subplots(figsize=(20, 9))
    x, w = np.arange(len(df)), 0.34
    for offset, col, color, hatch in [
        (-0.5, "Host", "white", "/"),
        (0.5, "Link", "lightgray", "x"),
    ]:
        bars = ax.bar(
            x + offset * w,
            df[col],
            w,
            label=f"{col} APIR",
            color=color,
            edgecolor="black",
            linewidth=1.7,
            hatch=hatch,
        )

    ax.set(xlabel="Models", ylabel="APIR (%)", ylim=(0, 125), xticks=x)
    ax.set_xticklabels(df.Model, rotation=15, ha="right", fontsize=24)
    ax.xaxis.label.set_size(24)
    ax.yaxis.label.set_size(24)
    ax.tick_params(axis="y", labelsize=24)
    ax.legend(loc="upper center", ncol=2, fontsize=22, edgecolor="black")
    ax.grid(axis="y", linestyle="--", alpha=0.25)
    ax.set_axisbelow(True)
    plt.tight_layout()
    plt.savefig(args.output_dir / "APIR_penalized_comparison.pdf", bbox_inches="tight")
    plt.savefig(
        args.output_dir / "APIR_penalized_comparison.png", dpi=600, bbox_inches="tight"
    )
    plt.close(fig)

    with ZipFile(args.output_dir / "APIR_outputs.zip", "w") as z:
        for filename in [
            "classification_overall.csv",
            "classification_per_class.csv",
            "APIR_penalized_scores.csv",
            "APIR_penalized_comparison.pdf",
            "APIR_penalized_comparison.png",
        ]:
            z.write(args.output_dir / filename, arcname=filename)


if __name__ == "__main__":
    main()
