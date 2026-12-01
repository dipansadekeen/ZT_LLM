# LLM-Guided Cyber Agility for DoS Defense in Power Grids

Research code and retained experiment artifacts for a zero-training LLM-guided
approach that coordinates host address mutation and route mutation to defend
power-grid communications against host and link flooding attacks. The LLM
interprets structured telemetry and selects the appropriate defense or no action,
without task-specific training or fine-tuning.

Mininet and ONOS support telemetry collection and defense enforcement. Route
selection uses a PuLP optimization model with fallback selection when optimization
is infeasible.
The JSON action values are `ip`, `rm`, and `do_nothing`. In the experiment
terminology, `ip` means **HM (host mutation)**, implemented through IP mutation;
`rm` means **RM (route mutation)**; and `do_nothing` means **`no_action`**.

## Repository layout

```text
config/
  topology/topology_s10.txt       Mininet topology definitions
  routes/hop_list.csv             Candidate route database
  routes/ReactiveForwarding.java   Modified ONOS reactive-forwarding source
examples/examples.jsonl            Preserved example dataset
logs/
  reference_run/                  Published artifacts with checksums
    onos_stats/                  Host, link, and flow statistics
    histories/                   IP and route histories
    scenes/                      Model input records
    manifest.json                Provenance, retention counts, and SHA-256 hashes
  runs/                          New writable runs, excluded from Git
docs/REPRODUCIBILITY.md            Experiment procedure and reproduction limits
scripts/check_artifacts.py         Offline artifact verification
tests/                            Offline integration and retention tests
observation_logger/               Host and link observation loggers
scripts/experiments/          Independent evaluation scripts from the workbook
```

The main executable modules remain at the root, and plotters are under
`observation_logger/`. Default paths resolve relative to the repository through
`module_paths.py`, independently of the working directory. Explicit file arguments
retain their normal path semantics.

For LLM evaluations, ablations, and ML baselines extracted from the notebook,
see [the experiment guide](scripts/experiments/README.md).

## Requirements and installation

- Linux and Python 3.12; the supplied environment uses Python 3.12.3.
- Mininet, Open vSwitch with OpenFlow 1.3, and an ONOS controller.
- Download ONOS source, replace its reactive-forwarding class with
  `config/routes/ReactiveForwarding.java`, then rebuild and deploy the app as
  described in [the route configuration guide](config/routes/README.md).
- ONOS REST access on port 8181 and OpenFlow access on port 6653.
- Networking utilities: `ip`, `mnexec`, `nsenter`, `iptables`, `arping`, `ping`,
  `ovs-vsctl`, and `ovs-ofctl`.
- `iperf3` for optional traffic helpers; the TCP helper also invokes `iperf`.
- An Ollama cloud API key with access to the configured model.

Install the system dependencies using the procedure appropriate for the lab host.
The Python requirements do not install or pin these external systems.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

`requirements.txt` pins the direct Python dependencies and Black, the code
formatter. Indirect dependencies are resolved during installation.

Set `OLLAMA_API_KEY` in `.env`, then export the configuration:

```bash
set -a
source .env
set +a
```

The application reads exported variables and does not load `.env` automatically.

| Variable | Default |
| --- | --- |
| `OLLAMA_CLOUD_URL` | `https://ollama.com/api/chat` |
| `OLLAMA_MODEL` | `gpt-oss:120b-cloud` |
| `REACTIVE_DEFENSE_OUTPUT_DIR` | `logs/runs/default` |

Select a separate run directory for each experiment:

```bash
export REACTIVE_DEFENSE_OUTPUT_DIR=logs/runs/experiment_01
```

Set the same value in every process belonging to the experiment. Relative output
paths resolve from the repository root; absolute paths are supported. Writers
create directories automatically. The published reference directory is rejected
as a writable output directory.

## Retention and supplied artifacts

Each `onos_stats` CSV retains at most **20 complete timestamp sets**, keeping all
rows belonging to each retained timestamp. Existing collector time windows can
shorten retention further. Flow summary and route-overlap exports are current
snapshots and may contain only one timestamp set.

Each JSONL scene or generated-example log retains at most **100 records** in
append order. Host and link scenes share a scene log in the active prompt builder.
History queues retain their existing bounded lengths. Optional ping and iperf
diagnostics are separate from these structured retention limits.

The same limits apply to `logs/reference_run/`. Its manifest records original
and retained counts. These files were supplied without a complete run
configuration or ground-truth attack labels; they do not establish reproduction
of paper results. Verify the ten published files with:

```bash
python scripts/check_artifacts.py
```

`examples/examples.jsonl` retains its records with route-mutation terminology
standardized to `rm`; its transformation and checksums are recorded in the
manifest. Optional validation, example creation, saving, and result printing in
`module_main.py` remain **commented out**. If
enabled, new examples go to the run's `examples/examples.jsonl`, preserving the
published dataset.

## Configure the lab

The supplied topology defines forty Mininet hosts. Controller addresses and
credentials are configured in `flow_stats.py`, `merge_link_host.py`,
`route_mutate_endpoint.py`, `ip_mutate_endpoint.py`, `module_llm_helper.py`, and
`module_path_selector.py`. ONOS REST defaults are `onos` / `rocks`.

Adapt the controller connection, physical interface (`PHYSICAL_IF`), bridge,
external address mappings, OPAL destinations, and ports in `mininet_topology.py`. Review the
external notification destination in `IPHopper.send_last_octets` in
`ip_mutate_endpoint.py`. The topology and mitigation code requires privileges
for Linux networking and the running Mininet namespaces.

The supplied `config/routes/ReactiveForwarding.java` reads the route selections
written by the Python endpoint to `/tmp/path_match_log.txt`. Download ONOS and
replace its `apps/fwd/src/main/java/org/onosproject/fwd/ReactiveForwarding.java`
with this file, then rebuild and deploy the reactive-forwarding app before
running experiments. See [the route configuration guide](config/routes/README.md)
for setup and the required shuffle flag. The default per-host IP output is
`/tmp/rm_<host>_ip.txt`. These `/tmp` and `/var/run/mininet` paths are live
interprocess interfaces outside the experiment log directories.

## Run an experiment

1. Start ONOS and the lab's forwarding integration. Start the topology using a
   Python interpreter that can import Mininet:

   ```bash
   sudo python3 mininet_topology.py
   ```

2. In another terminal with the Python environment active and the run directory
   exported, start collection:

   ```bash
   python merge_link_host.py
   ```

   The collector polls every thirty seconds and writes host, link, host-summary,
   and route-overlap statistics into the run's `onos_stats/` directory.

3. Allow two or more host/link samples to accumulate. Start the defense process
   with the same run directory, Python environment, and cloud configuration:

   ```bash
   python module_main.py
   ```

   Use the privileges required by the lab while preserving Python dependencies
   and exported configuration. The loop filters trends, requests a model decision,
   dispatches mitigation, and sleeps for ten seconds in addition to request and
   mitigation time. Stop each process with `Ctrl+C`.

Fresh run directories start with default host IP suffixes and empty route
histories. Published history snapshots are not restored automatically. Reusing a
run directory resumes its available histories.

## Inspect statistics

Plot the selected run's live statistics with a graphical Matplotlib backend:

```bash
python observation_logger/viz_host.py --interval 1
python observation_logger/viz_link.py --interval 1
```

Or inspect the published snapshots:

```bash
python observation_logger/viz_host.py logs/reference_run/onos_stats/host_stats_onos.csv
python observation_logger/viz_link.py logs/reference_run/onos_stats/link_stats_onos.csv
```

The host plotter defaults to the selected run's `onos_stats/host_stats_onos.csv`,
and the link plotter defaults to `onos_stats/link_stats_onos.csv`. Both follow
`REACTIVE_DEFENSE_OUTPUT_DIR`. They can also be launched from the repository root
as `python -m observation_logger.viz_host` and `python -m observation_logger.viz_link`.

Both mutation endpoints expose command options through `--help`.

## Source modules

| Module | Purpose |
| --- | --- |
| `module_main.py` | Defense decision and mitigation loop |
| `module_static_function.py` | Host and link threshold and trend filters |
| `module_llm_prompts.py` | Telemetry scenes and inline prompts |
| `module_llm_helper.py` | Model requests, dispatch, validation, and examples |
| `module_path_selector.py` | Congestion-aware route optimization |
| `route_observation_extraction.py` | Route demand and link membership |
| `ip_mutate_endpoint.py` | Callable and command-line IP mutation |
| `route_mutate_endpoint.py` | Callable and command-line route mutation |
| `config/routes/ReactiveForwarding.java` | ONOS forwarding integration for route selections |
| `mtd_utils.py` | Bounded IP and route histories |
| `merge_link_host.py`, `flow_stats.py` | ONOS telemetry collection |
| `mininet_topology.py` | Mininet topology and lab integration |
| `module_paths.py`, `module_io.py` | File paths and retention |
| `observation_logger/viz_link.py`, `observation_logger/viz_host.py` | Link and host plots |

## Offline verification

```bash
python -m pip install -r requirements.txt
python scripts/check_artifacts.py
python -m unittest discover -s tests -v
python -m black --check .
```

Tests exercise file integrity, path resolution outside the repository, retention,
scene construction from snapshots, and history persistence. They do not start
Mininet, contact ONOS or the cloud model, or apply mitigations. Live integration
requires the configured lab.

See [the reproducibility guide](docs/REPRODUCIBILITY.md) for experiment records
and the limits of the supplied artifacts.

# ZT_LLM
