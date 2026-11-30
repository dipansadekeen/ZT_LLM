# Experiment logs

`reference_run/` contains the supplied experiment artifacts. Its manifest records
provenance, checksums, sizes, and retention counts. Statistics are in
`onos_stats/`, IP and route state in `histories/`, and model inputs in `scenes/`.

`runs/` contains new writable experiments and is excluded from Git. The default
is `runs/default/`; use `REACTIVE_DEFENSE_OUTPUT_DIR` to select another run.
Writers create directories automatically.

Statistics retain at most twenty complete timestamp sets per CSV. JSONL scene
and generated-example logs retain at most one hundred records. Flow exports may
contain only one timestamp set, and existing time windows can shorten retention.
History queues retain their existing bounded lengths. Optional diagnostic ping
CSVs and iperf text output are separate from these structured retention limits.

The reference directory cannot be selected as a writable run directory. Verify
the published files with `python scripts/check_artifacts.py` from the root.
