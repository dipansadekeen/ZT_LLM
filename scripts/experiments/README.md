# Workbook experiments

Python modules extracted from `workbook.ipynb`. Each experiment can run
independently, with no Colab upload or notebook execution order required.
The original notebook is retained as a reference.

| File | Purpose |
| --- | --- |
| `llm_runs.py` | Full-prompt LLM runs, including Ollama and Gemini models |
| `last_data_only.py` | Ablation retaining only the last value of each telemetry trend |
| `no_attack_signature.py` | Ablation using the notebook's prompt without attack signatures |
| `rule_based.py` | Deterministic rule-based baseline from the ablation section |
| `ml_baselines.py` | Random Forest, XGBoost, GCN, and Isolation Forest plus Logistic Regression |
| `support_functions.py` | Scene parsing, dataset loading, API clients, retries, metrics, and CSV/JSON output |
| `compare_results.py` | Classification tables and APIR comparison from saved LLM results |

## Setup

From the repository root, activate your Python environment and install the
evaluation dependencies:

```bash
python -m pip install -r scripts/experiments/requirements.txt
```

For LLM-only experiments, `requests` and `scikit-learn` are sufficient.
ML training additionally needs NumPy, pandas, XGBoost, PyTorch, and threadpoolctl;
result plotting needs Matplotlib. These scripts do not install packages at runtime.

Set `OLLAMA_API_KEY` for Ollama models and `GEMINI_API_KEY` for Gemini models in
the process environment. `OLLAMA_CLOUD_URL` optionally overrides the Ollama endpoint.
Keys are read at runtime; the modules contain no embedded API keys. Environment
variables must be exported; the scripts do not automatically load `.env` files.

Supply your evaluation CSV using `--data`. It is not included with these scripts.
For LLM runs and their ablations, its first columns must be `scene,label`, followed
optionally by the victim identifiers. The action names correspond as follows:

| Numeric label | Stored action value | Experiment terminology | Meaning |
| --- | --- | --- | --- |
| `0` | `do_nothing` | `no_action` | Apply no mutation |
| `1` | `ip` | HM | Host mutation, implemented through IP mutation |
| `2` | `rm` | RM | Route mutation |

The scripts and datasets retain the stored action values shown above. Read `ip`
as HM and `do_nothing` as `no_action` when interpreting experiment outputs.

ML and rule-based scripts require named `scene` and `label` columns.
ML scenes must be valid JSON and include entity IDs and numeric telemetry trends.

## Run experiments

Run these commands from the repository root, replacing the example dataset path:

```bash
python -m scripts.experiments.llm_runs --data path/to/unit_dataset.csv --models gpt-oss:120b-cloud
python -m scripts.experiments.last_data_only --data path/to/unit_dataset.csv --model gpt-oss:120b-cloud
python -m scripts.experiments.no_attack_signature --data path/to/unit_dataset.csv --model gpt-oss:120b-cloud
python -m scripts.experiments.rule_based --data path/to/unit_dataset.csv
python -m scripts.experiments.ml_baselines --data path/to/unit_dataset.csv --group-duplicates
```

The scripts also support direct execution, for example
`python scripts/experiments/last_data_only.py --help`.
Use `--output-dir` to select an output directory. Default outputs are under
`scripts/experiments/results/<experiment>/`, which Git ignores.
Relative dataset and explicit output paths resolve from the current working directory.

`llm_runs.py` accepts multiple names after `--models`. Omitting that option runs
all five models listed in the notebook, including Gemini, and requires both keys.
The other LLM experiments default to `gpt-oss:120b-cloud`.
Use `--max-samples` for a smaller LLM run and `--max-retries` to change its retry limit.

LLM runs write predictions, metrics, and an `all_model_results.zip` archive.
Compare the recognized notebook models in an archive with:

```bash
python -m scripts.experiments.compare_results --archive scripts/experiments/results/llm_runs/all_model_results.zip
```

The comparison supports a subset of the notebook's five models. Custom model
names can be evaluated and archived, but are not included in that comparison.
It writes classification CSVs, APIR scores, PDF/PNG charts, and an output ZIP.

## Link bandwidth and utilization settings

The data-collection setup used **13 Mbps** links. The baseline system uses
**10 Mbps** links with a congestion threshold of **70% utilization**:

```text
baseline_link_capacity = 10 Mbps = 10000 Kbps
baseline_threshold = 0.70 * baseline_link_capacity = 7 Mbps = 7000 Kbps
```

These are separate setup configurations. Use the 13 Mbps capacity when describing
the collected telemetry and the 10 Mbps capacity when describing the baseline
system. Record the capacity and threshold used for each evaluation run.

The extracted notebook prompts and rule-based baseline currently retain their
original **9000 Kbps** threshold. This is about 69.2% of the 13 Mbps collection
capacity; exactly 70% of 13 Mbps would be 9100 Kbps. Their retained 9000 Kbps
setting does not implement the baseline system's 7000 Kbps threshold.

The runtime path selector and prompt parameters use 70% of 10 Mbps. The current
`module_static_function.py` instead sets its link filter to `0.5 * 10000`, or
5000 Kbps. Align that setting to `0.7 * 10000` before describing a runtime
evaluation as consistently applying the 70% baseline threshold.

## Preserved experiment behavior

The notebook's prompts and rule-based decisions are preserved, including their
original **9000 Kbps** link threshold. See the setup distinction above before
comparing results with the 10 Mbps, 70%-utilization baseline. Change the experiment
definitions explicitly when evaluating a different configuration.

As in the notebook, LLM accuracy and F1 use valid decisions only. Metrics also
record total, valid, and invalid case counts so response failures remain visible.
Invalid predictions remain in the result CSV and are counted as errors by the
archive comparison. The last-data-only ablation changes telemetry arrays;
the no-attack-signature ablation changes the prompt.

ML uses five stratified folds by default and fits feature representations and
scalers on training folds. `--group-duplicates` keeps identical scenes in the same
fold; it is recommended for avoiding duplicate-scene overlap. Seed, fold count,
and telemetry history length are configurable. The GCN retains the notebook's
inferred switch topology, aggregate host connections, and early-stopping settings;
its graph is not a reconstruction of the full Mininet topology. Every evaluated
row receives one out-of-fold prediction per model. Outputs include predictions,
per-class and overall metrics, confusion matrices, dataset/code hashes, package
versions, and fold details.

The rule-based script accepts datasets of different sizes instead of requiring
the notebook's fixed 533 rows.
