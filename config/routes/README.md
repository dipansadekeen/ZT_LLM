# Route configuration and ONOS integration

`hop_list.csv` contains the candidate route database used by the Python selector
and route mutation endpoint. `ReactiveForwarding.java` is the supplied modified
ONOS reactive-forwarding class that consumes the selected route rules.

## Required ONOS setup

1. Download the ONOS source from the
   [official repository](https://github.com/opennetworkinglab/onos), selecting the
   release or revision that matches the experiment's controller environment.
2. Replace ONOS's
   [`apps/fwd/src/main/java/org/onosproject/fwd/ReactiveForwarding.java`](https://github.com/opennetworkinglab/onos/blob/master/apps/fwd/src/main/java/org/onosproject/fwd/ReactiveForwarding.java)
   with the copy supplied in this directory. From this repository's root:

   ```bash
   cp config/routes/ReactiveForwarding.java \
     /path/to/onos/apps/fwd/src/main/java/org/onosproject/fwd/ReactiveForwarding.java
   ```

3. Build ONOS and deploy the updated reactive-forwarding app using the build and
   deployment instructions for the selected ONOS release. Copying the Java file
   alone does not update an already-running controller.
4. Start the updated `org.onosproject.fwd` application before running Mininet,
   telemetry collection, and the defense loop described in the main README.

The supplied class belongs to `org.onosproject.fwd` and depends on ONOS APIs and
other classes from its forwarding app. It is a source replacement for that app,
not a standalone Java program. The exact experiment ONOS revision and JDK version
have not yet been recorded, and this repository does not contain an ONOS build
tree. Record the versions used when reproducing an experiment.

## Python-to-controller interfaces

| Path | Purpose |
| --- | --- |
| `/tmp/path_match_log.txt` | Route selections written by `route_mutate_endpoint.py` and read by the modified forwarding app |
| `/tmp/shuffle_flag.txt` | Enables the custom route-matching branch when the file contains `1`; absent or unreadable flags default to disabled |
| `/tmp/pathlog_flag.txt` | Enables optional candidate-path diagnostic output when the file contains `1` |
| `/tmp/pathmatch_log.txt` | Optional Java diagnostic output, distinct from the route-selection input |
| `/tmp/rm_<host>_ip.txt` | Default per-host IP output from the Python IP mutation endpoint; custom `--ipfile` paths are also supported |

Enable route matching before testing route mutation:

```bash
printf '1\n' | sudo tee /tmp/shuffle_flag.txt
```

The ONOS process and Python mutation process must see the same route-selection
and flag files with suitable permissions. When ONOS runs in a container or on
another host, provide the corresponding shared-file arrangement. New selections
must be available before packets trigger route matching; the app's existing
forwarding behavior applies when no candidate matches.

These live interface paths remain fixed even when Python statistics and histories
are stored under a selected `logs/runs/` directory. The Java diagnostic text output
uses the supplied source's logging behavior and is separate from Python's bounded
JSONL scene logs.

The Java file retains its original Apache 2.0 notice. It has not been compiled or
deployed against an ONOS installation as part of this repository preparation.
