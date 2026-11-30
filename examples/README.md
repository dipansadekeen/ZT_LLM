# Preserved experiment examples

`examples.jsonl` contains the sixty-two records supplied with the working
directory. Route-mutation terminology has been standardized to `rm`; record
counts and telemetry values are retained. The original and current checksums
and the transformation are recorded in `logs/reference_run/manifest.json`.

Optional validation, example creation, saving, and result printing in
`module_main.py` remain commented out. When enabled, new examples are written to
`logs/runs/<run>/examples/examples.jsonl`, retaining at most one hundred records,
without appending to this published dataset.
