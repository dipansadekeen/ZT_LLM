"""Run Random Forest, XGBoost, GCN, and Isolation Forest plus LR baselines."""

import argparse
from pathlib import Path

if __package__:
    from .parameters import prompt_parameters as parameters
else:
    from parameters import prompt_parameters as parameters


def run_benchmark(args):
    import os

    os.environ["OMP_NUM_THREADS"] = "1"
    os.environ["OPENBLAS_NUM_THREADS"] = "1"
    os.environ["MKL_NUM_THREADS"] = "1"
    os.environ["NUMEXPR_NUM_THREADS"] = "1"

    from dataclasses import dataclass
    import hashlib
    import importlib.metadata
    import json
    import platform
    import random
    import re
    import time
    from pathlib import Path

    import numpy as np
    import pandas as pd
    import torch
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        precision_recall_fscore_support,
        f1_score,
    )
    from sklearn.model_selection import (
        StratifiedGroupKFold,
        StratifiedKFold,
        train_test_split,
    )
    from sklearn.preprocessing import StandardScaler
    from threadpoolctl import threadpool_limits
    from torch import nn
    from torch.nn import functional as F
    from xgboost import XGBClassifier

    METRICS = ("rx_pps_trend", "tx_pps_trend", "rx_kbps_trend", "tx_kbps_trend")
    MODELS = (
        "Random Forest",
        "XGBoost",
        "Graph Neural Network",
        "Isolation Forest + LR",
    )
    CLASSES = np.arange(3)

    def seed_everything(seed):
        random.seed(seed)
        np.random.seed(seed)
        torch.manual_seed(seed)
        torch.set_num_threads(1)
        torch.use_deterministic_algorithms(True)

    def entities(scene):
        for kind, id_field in [("host_stats", "mac"), ("link_stats", "link_id")]:
            for record in scene.get(kind, []):
                yield (kind, record[id_field].lower()), record

    def load_data(path):
        frame = pd.read_csv(path)
        if not {"scene", "label"}.issubset(frame.columns):
            raise ValueError("CSV must contain scene and label columns.")
        if frame[["scene", "label"]].isna().any().any():
            raise ValueError("Missing scenes or labels are not silently dropped.")
        labels = pd.to_numeric(frame.label, errors="raise").to_numpy()
        if not np.isin(labels, CLASSES).all() or set(labels) != set(CLASSES):
            raise ValueError("Expected all three labels: 0, 1, 2.")
        scenes = [json.loads(value) for value in frame.scene]
        canonical = []
        for scene in scenes:
            canonical.append(
                json.dumps(
                    {
                        key: sorted(
                            scene.get(key, []),
                            key=lambda r: json.dumps(r, sort_keys=True),
                        )
                        for key in ("host_stats", "link_stats")
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
        groups = np.array([hashlib.sha256(v.encode()).hexdigest() for v in canonical])
        for group in np.unique(groups):
            if len(np.unique(labels[groups == group])) != 1:
                raise ValueError("Identical telemetry scenes have conflicting labels.")
        return frame, scenes, labels.astype(np.int64), groups

    class TelemetryEncoder:
        """Fit entity vocabulary on training data, then preserve original trend arrays."""

        def __init__(self, history=10):
            self.history = history

        def fit(self, scenes):
            self.keys = sorted({key for scene in scenes for key, _ in entities(scene)})
            self.index = {key: i for i, key in enumerate(self.keys)}
            self.width = len(METRICS) * self.history + len(METRICS) + 3
            n = len(self.keys)
            self.topology = np.zeros((n, n), dtype=np.float32)
            switches = [
                (
                    set(re.findall(r"of:[0-9a-f]+", key[1]))
                    if key[0] == "link_stats"
                    else set()
                )
                for key in self.keys
            ]
            for i in range(n):
                for j in range(i + 1, n):
                    if switches[i] & switches[j]:
                        self.topology[i, j] = self.topology[j, i] = 1
            return self

        def transform(self, scenes):
            x = np.zeros((len(scenes), len(self.keys), self.width), dtype=np.float32)
            mask = np.zeros(x.shape[:2], dtype=bool)
            unknown = 0
            for row, scene in enumerate(scenes):
                seen = set()
                for key, record in entities(scene):
                    if key in seen:
                        raise ValueError(f"Duplicate entity in scene: {key}")
                    seen.add(key)
                    if key not in self.index:
                        unknown += 1
                        continue
                    node = self.index[key]
                    mask[row, node] = True
                    for m, metric in enumerate(METRICS):
                        values = np.asarray(record[metric], dtype=np.float32)
                        if values.ndim != 1 or not np.isfinite(values).all():
                            raise ValueError(f"Invalid trend: {metric}")
                        if len(values) > self.history:
                            raise ValueError(
                                "Trend exceeds configured history; no silent truncation."
                            )
                        if len(values):
                            start = (m + 1) * self.history - len(values)
                            x[row, node, start : (m + 1) * self.history] = values
                        x[row, node, len(METRICS) * self.history + m] = len(values)
                    x[row, node, -3:] = [
                        1,
                        key[0] == "host_stats",
                        key[0] == "link_stats",
                    ]
            a = self.topology[None] * mask[:, :, None] * mask[:, None, :]
            a += np.eye(len(self.keys), dtype=np.float32)[None] * mask[:, :, None]
            degree = a.sum(axis=2)
            inv = np.zeros_like(degree)
            np.divide(1, np.sqrt(degree), out=inv, where=degree > 0)
            a = a * inv[:, :, None] * inv[:, None, :]
            return x, mask, a, unknown

    INNER_VAL_SIZE = 0.20
    GCN_METRICS = ("tx_pps_trend", "rx_pps_trend", "tx_kbps_trend", "rx_kbps_trend")

    def set_seed(seed):
        random.seed(seed)
        np.random.seed(seed)
        torch.manual_seed(seed)
        torch.use_deterministic_algorithms(False)

    def graph_parsed(scene):
        return {
            "host": [
                {m: r.get(m, []) for m in GCN_METRICS}
                for r in scene.get("host_stats", [])
            ],
            "link": [
                {m: r.get(m, []) for m in GCN_METRICS}
                for r in scene.get("link_stats", [])
            ],
        }

    def parse_link_endpoints(scene):
        pairs = []
        for i, link in enumerate(scene.get("link_stats", [])):
            m = re.search(
                r"of:([0-9a-fA-F]+):\d+\s*->\s*of:([0-9a-fA-F]+):\d+",
                str(link.get("link_id", "")),
            )
            pairs.append(
                (m.group(1).lower(), m.group(2).lower())
                if m
                else (f"unknown_a_{i}", f"unknown_b_{i}")
            )
        return pairs

    def slope(series):
        if len(series) < 2:
            return 0.0
        y = np.asarray(series, dtype=float)
        x = np.linspace(0.0, 1.0, len(y))
        return float(np.polyfit(x, y, 1)[0])

    def entity_features(entity):
        feats = []
        for metric in GCN_METRICS:
            values = np.asarray(entity.get(metric, []), dtype=float)
            if len(values) == 0:
                feats.extend([0.0] * 6)
                continue
            feats.extend(
                [
                    float(np.mean(values)),
                    float(np.std(values)),
                    float(np.max(values)),
                    float(values[-1]),
                    float(values[-1] - values[0]),
                    slope(values),
                ]
            )
        return np.asarray(feats, dtype=np.float32)

    @dataclass
    class GraphData:
        x: np.ndarray
        edge_index: np.ndarray
        y: int
        row_id: int

    def build_graph(scene: str, parsed: dict, label: int, row_id: int):
        link_pairs = parse_link_endpoints(scene)
        switch_ids = sorted({v for pair in link_pairs for v in pair})
        switch_to_idx = {}
        node_features = [np.zeros(24, dtype=np.float32)]
        node_types = [(0.0, 0.0, 1.0)]
        host_indices = []
        for host in parsed["host"]:
            host_indices.append(len(node_features))
            node_features.append(entity_features(host))
            node_types.append((1.0, 0.0, 0.0))
        incident = {sid: [] for sid in switch_ids}
        for link, pair in zip(parsed["link"], link_pairs):
            feat = entity_features(link)
            incident.setdefault(pair[0], []).append(feat)
            incident.setdefault(pair[1], []).append(feat)
        for sid in switch_ids:
            switch_to_idx[sid] = len(node_features)
            feats = incident.get(sid, [])
            node_features.append(
                np.mean(np.stack(feats), axis=0)
                if feats
                else np.zeros(24, dtype=np.float32)
            )
            node_types.append((0.0, 1.0, 0.0))
        edges = []
        for idx in host_indices:
            edges.extend([(0, idx), (idx, 0)])
        for sid in switch_ids:
            idx = switch_to_idx[sid]
            edges.extend([(0, idx), (idx, 0)])
        for a, b in link_pairs:
            ia, ib = switch_to_idx[a], switch_to_idx[b]
            edges.extend([(ia, ib), (ib, ia)])
        n_nodes = len(node_features)
        degree = np.zeros(n_nodes, dtype=np.float32)
        for src, dst in edges:
            degree[src] += 1
            degree[dst] += 1
        degree = np.log1p(degree)[:, None]
        types = np.asarray(node_types, dtype=np.float32)
        counts = np.zeros((n_nodes, 2), dtype=np.float32)
        counts[:, 0] = min(len(parsed["host"]) / 20.0, 1.0)
        counts[:, 1] = min(len(parsed["link"]) / 25.0, 1.0)
        x = np.concatenate(
            [np.stack(node_features), types, degree, counts], axis=1
        ).astype(np.float32)
        edge_index = (
            np.asarray(edges, dtype=np.int64).T
            if edges
            else np.empty((2, 0), dtype=np.int64)
        )
        return GraphData(x, edge_index, label, row_id)

    class GCNLayer(nn.Module):
        def __init__(self, in_dim, out_dim):
            super().__init__()
            self.linear = nn.Linear(in_dim, out_dim)

        def forward(self, x, edge_index):
            n = x.shape[0]
            self_loop = torch.arange(n, device=x.device, dtype=torch.long)
            if edge_index.numel() == 0:
                src = self_loop
                dst = self_loop
            else:
                src = torch.cat([edge_index[0], self_loop])
                dst = torch.cat([edge_index[1], self_loop])
            deg = torch.bincount(dst, minlength=n).float().clamp(min=1.0)
            norm = deg[src].pow(-0.5) * deg[dst].pow(-0.5)
            agg = torch.zeros_like(x)
            agg.index_add_(0, dst, x[src] * norm[:, None])
            return self.linear(agg)

    class SceneGCN(nn.Module):
        def __init__(self, in_dim, hidden=64, classes=3):
            super().__init__()
            self.gcn1 = GCNLayer(in_dim, hidden)
            self.gcn2 = GCNLayer(hidden, hidden)
            self.dropout = nn.Dropout(0.25)
            self.fc1 = nn.Linear(hidden * 2, 64)
            self.fc2 = nn.Linear(64, classes)

        def forward(self, x, edge_index, batch, n_graphs):
            x = F.relu(self.gcn1(x, edge_index))
            x = self.dropout(x)
            x = F.relu(self.gcn2(x, edge_index))
            hidden = x.shape[1]
            sums = torch.zeros((n_graphs, hidden), dtype=x.dtype, device=x.device)
            sums.index_add_(0, batch, x)
            counts = (
                torch.bincount(batch, minlength=n_graphs)
                .to(x.dtype)
                .clamp(min=1.0)
                .unsqueeze(1)
            )
            means = sums / counts
            maxima = torch.full(
                (n_graphs, hidden), -torch.inf, dtype=x.dtype, device=x.device
            )
            index = batch.unsqueeze(1).expand(-1, hidden)
            maxima.scatter_reduce_(0, index, x, reduce="amax", include_self=True)
            pooled = torch.cat([means, maxima], dim=1)
            return self.fc2(self.dropout(F.relu(self.fc1(pooled))))

    def batch_graphs(graphs, node_mean, node_std):
        xs = []
        edges = []
        batches = []
        ys = []
        offset = 0
        for gid, g in enumerate(graphs):
            x = (g.x - node_mean) / node_std
            xs.append(torch.tensor(x, dtype=torch.float32))
            if g.edge_index.shape[1]:
                edges.append(torch.tensor(g.edge_index + offset, dtype=torch.long))
            batches.append(torch.full((len(g.x),), gid, dtype=torch.long))
            ys.append(g.y)
            offset += len(g.x)
        edge_index = (
            torch.cat(edges, dim=1) if edges else torch.empty((2, 0), dtype=torch.long)
        )
        return (
            torch.cat(xs),
            edge_index,
            torch.cat(batches),
            torch.tensor(ys, dtype=torch.long),
        )

    def gnn_predict(model, graphs, node_mean, node_std, batch_size=32):
        model.eval()
        probs = []
        with torch.no_grad():
            for i in range(0, len(graphs), batch_size):
                chunk = graphs[i : i + batch_size]
                x, e, b, _ = batch_graphs(chunk, node_mean, node_std)
                probs.append(torch.softmax(model(x, e, b, len(chunk)), dim=1).numpy())
        prob = np.concatenate(probs, axis=0)
        return prob.argmax(axis=1), prob

    def train_gnn(graphs, y, train_idx, test_idx, seed):
        set_seed(seed)
        fit_idx, val_idx = train_test_split(
            train_idx,
            test_size=INNER_VAL_SIZE,
            random_state=seed,
            stratify=y[train_idx],
        )
        fit_graphs = [graphs[i] for i in fit_idx]
        val_graphs = [graphs[i] for i in val_idx]
        test_graphs = [graphs[i] for i in test_idx]
        all_nodes = np.concatenate([g.x for g in fit_graphs], axis=0)
        node_mean = all_nodes.mean(axis=0, keepdims=True).astype(np.float32)
        node_std = (all_nodes.std(axis=0, keepdims=True) + 1e-6).astype(np.float32)

        x_fit, e_fit, b_fit, target_fit = batch_graphs(fit_graphs, node_mean, node_std)
        x_val, e_val, b_val, _ = batch_graphs(val_graphs, node_mean, node_std)
        x_test, e_test, b_test, _ = batch_graphs(test_graphs, node_mean, node_std)

        model = SceneGCN(graphs[0].x.shape[1])
        counts = np.bincount(y[fit_idx], minlength=3)
        weights = torch.tensor(len(fit_idx) / (3.0 * counts), dtype=torch.float32)
        criterion = nn.CrossEntropyLoss(weight=weights)
        optimizer = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=5e-4)
        best_state = None
        best_val = -1.0
        best_epoch = 0
        stale = 0
        patience = 30
        start = time.perf_counter()
        for epoch in range(1, 301):
            model.train()
            optimizer.zero_grad()
            logits = model(x_fit, e_fit, b_fit, len(fit_graphs))
            loss = criterion(logits, target_fit)
            loss.backward()
            optimizer.step()
            model.eval()
            with torch.no_grad():
                val_pred = (
                    model(x_val, e_val, b_val, len(val_graphs)).argmax(dim=1).numpy()
                )
            val_f1 = f1_score(y[val_idx], val_pred, average="macro", zero_division=0)
            if val_f1 > best_val + 1e-5:
                best_val = float(val_f1)
                best_epoch = epoch
                best_state = {
                    k: v.detach().clone() for k, v in model.state_dict().items()
                }
                stale = 0
            else:
                stale += 1
                if stale >= patience:
                    break
        model.load_state_dict(best_state)
        model.eval()
        with torch.no_grad():
            prob = torch.softmax(
                model(x_test, e_test, b_test, len(test_graphs)), dim=1
            ).numpy()
        pred = prob.argmax(axis=1)
        return (
            pred,
            prob,
            {
                "best_epoch": best_epoch,
                "validation_macro_f1": best_val,
                "seconds": time.perf_counter() - start,
                "training_batch": "full outer-fold fit set",
            },
        )

    def make_table(y, predictions):
        rows, summary, confusions = [], [], []
        for name in MODELS:
            pred = predictions[name]
            precision, recall, f1, support = precision_recall_fscore_support(
                y, pred, labels=CLASSES, zero_division=0
            )
            cm = confusion_matrix(y, pred, labels=CLASSES)
            for c in CLASSES:
                rows.append(
                    {
                        "Model": name,
                        "Class": int(c),
                        "Precision": precision[c],
                        "Recall": recall[c],
                        "F1-Score": f1[c],
                        "Accuracy": np.mean((y == c) == (pred == c)),
                        "Support": int(support[c]),
                    }
                )
                for d in CLASSES:
                    confusions.append(
                        {
                            "Model": name,
                            "Actual": int(c),
                            "Predicted": int(d),
                            "Count": int(cm[c, d]),
                        }
                    )
            summary.append(
                {
                    "Model": name,
                    "Overall Accuracy": accuracy_score(y, pred),
                    "Macro F1": f1.mean(),
                    "Weighted F1": np.average(f1, weights=support),
                    "OOF Predictions": len(pred),
                }
            )
        return pd.DataFrame(rows), pd.DataFrame(summary), pd.DataFrame(confusions)

    def markdown_table(frame):
        columns = list(frame.columns)
        lines = [
            "| " + " | ".join(columns) + " |",
            "| " + " | ".join(["---"] * len(columns)) + " |",
        ]
        for _, row in frame.iterrows():
            values = [
                (
                    f"{row[c]:.4f}"
                    if isinstance(row[c], (float, np.floating))
                    else str(row[c])
                )
                for c in columns
            ]
            lines.append("| " + " | ".join(values) + " |")
        return "\n".join(lines)

    seed_everything(args.seed)
    args.output.mkdir(parents=True, exist_ok=True)
    frame, scenes, y, groups = load_data(args.data)
    graphs = [
        build_graph(s, graph_parsed(s), int(y[i]), i) for i, s in enumerate(scenes)
    ]
    splitter = (StratifiedGroupKFold if args.group_duplicates else StratifiedKFold)(
        n_splits=args.folds, shuffle=True, random_state=args.seed
    )
    splits = list(
        splitter.split(np.zeros(len(y)), y, groups if args.group_duplicates else None)
    )
    predictions = {name: np.full(len(y), -1, dtype=int) for name in MODELS}
    assignments = np.full(len(y), -1, dtype=int)
    visits = np.zeros(len(y), dtype=int)
    logs = []
    for fold, (train_idx, test_idx) in enumerate(splits, start=1):
        seed = args.seed + fold
        assignments[test_idx] = fold
        visits[test_idx] += 1
        encoder = TelemetryEncoder(args.history).fit([scenes[i] for i in train_idx])
        train = encoder.transform([scenes[i] for i in train_idx])
        test = encoder.transform([scenes[i] for i in test_idx])
        x_train = train[0].reshape(len(train_idx), -1)
        x_test = test[0].reshape(len(test_idx), -1)
        fold_log = {
            "fold": fold,
            "train_rows": len(train_idx),
            "test_rows": len(test_idx),
            "train_class_counts": np.bincount(y[train_idx], minlength=3).tolist(),
            "test_class_counts": np.bincount(y[test_idx], minlength=3).tolist(),
            "test_rows_with_train_duplicate": int(
                np.isin(groups[test_idx], groups[train_idx]).sum()
            ),
            "unknown_test_entity_records": test[3],
            "entity_schema": encoder.keys,
            "models": {},
        }
        rf = RandomForestClassifier(
            n_estimators=300,
            class_weight="balanced_subsample",
            random_state=seed,
            n_jobs=1,
        )
        xgb = XGBClassifier(
            n_estimators=180,
            max_depth=4,
            learning_rate=0.05,
            objective="multi:softprob",
            num_class=3,
            tree_method="hist",
            eval_metric="mlogloss",
            random_state=seed,
            n_jobs=1,
            device="cpu",
        )
        for name, model in [("Random Forest", rf), ("XGBoost", xgb)]:
            started = time.perf_counter()
            model.fit(x_train, y[train_idx])
            predictions[name][test_idx] = model.predict(x_test)
            fold_log["models"][name] = {"seconds": time.perf_counter() - started}
        started = time.perf_counter()
        pred, _, detail = train_gnn(graphs, y, train_idx, test_idx, seed)
        predictions["Graph Neural Network"][test_idx] = pred
        detail["seconds"] = time.perf_counter() - started
        fold_log["models"]["Graph Neural Network"] = detail
        started = time.perf_counter()
        scaler = StandardScaler().fit(x_train)
        z_train, z_test = scaler.transform(x_train), scaler.transform(x_test)
        isolation = IsolationForest(
            n_estimators=500, contamination="auto", random_state=seed, n_jobs=1
        ).fit(z_train)
        lr_train = np.column_stack([z_train, -isolation.score_samples(z_train)])
        lr_test = np.column_stack([z_test, -isolation.score_samples(z_test)])
        hybrid_scaler = StandardScaler().fit(lr_train)
        lr = LogisticRegression(
            C=1.0,
            class_weight="balanced",
            max_iter=5000,
            solver="lbfgs",
            random_state=seed,
        )
        lr.fit(hybrid_scaler.transform(lr_train), y[train_idx])
        if np.any(lr.n_iter_ >= lr.max_iter):
            raise RuntimeError("Logistic Regression failed to converge.")
        predictions["Isolation Forest + LR"][test_idx] = lr.predict(
            hybrid_scaler.transform(lr_test)
        )
        fold_log["models"]["Isolation Forest + LR"] = {
            "seconds": time.perf_counter() - started
        }
        logs.append(fold_log)
        print(
            f"Fold {fold}/{args.folds}: {len(train_idx)} train, {len(test_idx)} test; all models complete.",
            flush=True,
        )
    if not np.all(visits == 1) or any(
        not np.isin(v, CLASSES).all() for v in predictions.values()
    ):
        raise AssertionError(
            "Each row must have exactly one valid OOF prediction per model."
        )
    table, summary, confusions = make_table(y, predictions)
    table.to_csv(
        args.output / "model_comparison.csv", index=False, float_format="%.10f"
    )
    summary.to_csv(args.output / "model_summary.csv", index=False, float_format="%.10f")
    confusions.to_csv(args.output / "confusion_matrices.csv", index=False)
    pd.DataFrame(
        {
            "Row": np.arange(len(y)),
            "Fold": assignments,
            "True Class": y,
            "Scene SHA256": groups,
            **predictions,
        }
    ).to_csv(args.output / "oof_predictions.csv", index=False)
    metadata = {
        "arguments": {
            k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()
        },
        "dataset_sha256": hashlib.sha256(args.data.read_bytes()).hexdigest(),
        "code_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "dataset_rows": len(y),
        "class_counts": np.bincount(y, minlength=3).tolist(),
        "duplicate_extra_rows": len(groups) - len(np.unique(groups)),
        "empty_scene_rows": sum(
            not (s.get("host_stats") or s.get("link_stats")) for s in scenes
        ),
        "ignored_columns": [c for c in frame.columns if c not in ("scene", "label")],
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "package_versions": {
            p: importlib.metadata.version(p)
            for p in [
                "numpy",
                "pandas",
                "scipy",
                "scikit-learn",
                "xgboost",
                "torch",
                "threadpoolctl",
            ]
        },
        "folds": logs,
    }
    (args.output / "run_metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )
    report = "# Model comparison\n\n" + markdown_table(table.drop(columns="Support"))
    report += "\n\nAccuracy is class-wise one-vs-rest accuracy: (TP + TN) / N.\n\n"
    report += markdown_table(summary) + "\n"
    (args.output / "model_comparison.md").write_text(report)
    tex = [
        r"\begin{tabular}{llrrrr}",
        r"\hline",
        r"Model & Class & Precision & Recall & F1-Score & Accuracy \\",
        r"\hline",
    ]
    for _, row in table.iterrows():
        tex.append(
            f"{row['Model']} & {int(row['Class'])} & {row['Precision']:.4f} & "
            f"{row['Recall']:.4f} & {row['F1-Score']:.4f} & {row['Accuracy']:.4f} "
            + r"\\"
        )
    tex.extend([r"\hline", r"\end{tabular}"])
    (args.output / "model_comparison.tex").write_text("\n".join(tex) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument(
        "--output-dir",
        "--output",
        dest="output",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / "ml_baselines",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument("--history", type=int, default=parameters.TREND_POINTS)
    parser.add_argument(
        "--group-duplicates",
        action="store_true",
        help="Keep identical telemetry scenes in the same fold.",
    )
    args = parser.parse_args(argv)
    if args.folds < 2 or args.history < 1:
        parser.error("--folds must be at least 2 and --history must be positive.")
    if not args.data.is_file():
        parser.error(f"Dataset does not exist: {args.data}")
    from threadpoolctl import threadpool_limits

    with threadpool_limits(limits=1):
        run_benchmark(args)


if __name__ == "__main__":
    main()
