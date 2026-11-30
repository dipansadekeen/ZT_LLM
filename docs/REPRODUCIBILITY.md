# Reproducing experiments

## Scope

The repository contains the implementation, topology, candidate routes, examples,
and retained statistics, histories, and model-input scenes from the supplied
working directory. The reference files under `logs/reference_run/` have been
shortened to the latest twenty timestamp sets per statistics file and one hundred
scene records. The manifest records original and retained counts.
Route-mutation terminology in the example records has been standardized to `rm`.
The manifest preserves the source checksum and records this transformation.

The modified controller source is included at
`config/routes/ReactiveForwarding.java`. Download ONOS, replace its forwarding
class with that source, and rebuild and deploy the app following
`config/routes/README.md`. An ONOS distribution and build environment are not
bundled here.

The snapshots do not include a complete experiment configuration, ground-truth
attack schedule, evaluation harness, or paper-specific result tables. Artifact
verification confirms integrity and retention; it does not establish
reproduction of a paper result.

## Verify the supplied files

1. Create the Python 3.12 environment described in the README.
2. Run `python scripts/check_artifacts.py` to verify the ten published files.
3. Run `python -m unittest discover -s tests -v` for offline integration checks.
4. Inspect host and link snapshots using the plot commands in the README.

The manifest contains SHA-256 hashes and sizes for the topology, route database,
example dataset, and reference-run files. A publication revision that edits these
files should update the manifest and describe the new provenance.

## Record a new experiment

Select a new `REACTIVE_DEFENSE_OUTPUT_DIR` under `logs/runs/` for each experiment.
Use the same value in the topology, collector, and defense terminals. Record:

- Repository revision and changes to the supplied topology or routes.
- Python, Linux, Mininet, Open vSwitch, and ONOS versions.
- Controller applications and the rule-file consumer used by the lab.
- CPU, memory, interfaces, link capacities, and external OPAL configuration.
- Cloud model name, endpoint, request settings, and execution date.
- Traffic commands, attack schedule, ground-truth labels, and seeds for each
  stochastic component that exposes one.
- Thresholds, collection intervals, and mitigation parameters.
- Evaluation metrics, sampling windows, repeated trials, and aggregation rules.

Exclude API keys from experiment metadata. Hosted-model behavior and latency may
vary even when the model name and request settings are unchanged.

## Preserve evaluation evidence

The collector retains up to twenty complete timestamp sets per statistics CSV,
subject to its existing time windows. JSONL scene and generated-example logs
retain the latest one hundred records. These files provide a bounded recent view
rather than a complete trace of a long experiment. Archive the evidence needed
for an evaluation before it leaves that window.

Optional validation and example saving in `module_main.py` remain commented out.
Enabling them adds validation waiting time and writes bounded new examples under
the run directory. The dataset under `examples/` remains unchanged.

Histories carry state across defense cycles and restarts using the same run
directory. Use a new directory for a fresh experiment. Copy reference histories
into a run's `histories/` only when the experiment calls for restoring that state,
and record that choice.

The `/tmp/path_match_log.txt`, shuffle flags, IP notifications, and Mininet PID
files are external integration interfaces. Their locations must agree with the
controller and namespace processes. The repository does not supply those lab
services; the required forwarding source replacement is documented in
`config/routes/README.md`.

## Publication metadata

Add the final paper citation, authors, controller integration version, and a
license selected by the rights holders before public release. These details were
not supplied, so this preparation does not invent them or assign a license.
