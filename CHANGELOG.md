# Changelog

## 2.0.0 - 2026-11-25

### Breaking

- Meerkat ranks incidents and no longer reads Wazuh, Suricata or AMiner
  alerts. The commands, the Wazuh connector, the model bundle and the
  inventory of 1.3.0 are removed.
- The dependencies are numpy and pandas. `bench/train.py` also needs
  scikit-learn.
- Meerkat reads Defender XDR incidents from a Microsoft Graph JSON file, or a
  CSV in its own columns.

### Added

- `queue`, `classify`, `details`, `budget`, `serve`, `runs` and `config`.
- The score is a logistic regression on seven inputs, fitted on GUIDE, with
  the classification history shown beside each score.
- `details` lists the verdicts of loaded files with your classifications,
  oldest first, with a source column.
- The page offers Undo after a classification; the history keeps the
  withdrawn click.
- The queue lists as many rows as the reading budget. A random sample of the
  rest gives a 95% interval for the true positives left unread.
- `examples/incidents.csv`, one organisation of GUIDE.

### Fixed

- A CSV file links incidents by host, account, device, object ID and SHA256
  whatever their case, and a host by its name without the DNS domain, as a
  Defender file does. Runs saved before load the same way.

## 1.3.0 - 2026-10-22

### Breaking

- The inventory reads roles from `"roles"` only. `"groups"` and the AIT
  testbed names (`servers`, `intranet`, `beatservers` and others) are no
  longer translated; `meerkat inventory --list-roles` lists the names.
- The model bundle no longer carries a probability calibrator, which nothing
  displayed. Bundles saved by 1.2.0 or `retrain` before this change no
  longer load; rerun `meerkat retrain`.
- The forest reads a host's alert, session and detector counts as their rank
  within the day. Bundles saved before this change score hosts on the old
  scale; rerun `meerkat retrain`.

### Fixed

- `check` samples evenly across each alert file instead of reading only its
  first lines.
- A missing inventory now says how to point at one: `--inventory FILE` or
  `inventory` in `meerkat.toml`.
- A malformed alert field, an empty alert file or a malformed inventory now
  stops triage, check, drift and retrain with the file and line named.
- A session decision typed in lowercase (`--session s01`) now reaches
  `export decisions`.
- The alert table compares the target user field.

### Changed

- `drift` names what it compares against: the AIT lab data the model ships
  with, or the environment, days and date of the last `retrain`. Against the
  AIT data it exits 0, because a first run would compare a company with the lab.
- Host volume enters the forest as its rank within the day, so a network of a
  different size scores the same. At 10 a day the queue reaches 57 of 60
  steps, down from 58, and holds 44,463 alerts a day, up from 14,660. With
  the held-out network's volume raised tenfold the old model reached 51 and
  this one 55.
- `check` and `triage` skip up to 1% bad records per alert file and report how many
  they skipped and the first one. A file over the limit still stops the run.
  `run.json` records `skipped_records` and `skipped_first`.
- Alert files beside `<environment>_wazuh.json` are read too, except other
  environments' `*_wazuh.json` and `*_aminer.json`. `meerkat inventory` names a
  machine by `agent.name` when the alert has no hostname and no other address
  uses that name.
- A Wazuh alert with no agent address is matched to the inventory by the hostname in
  its log line, so syslog devices share their asset's address.
- `pull` exits with status 1 when the window holds no alerts.
- `pull` writes each page to disk as it arrives, so a window can hold more than
  2 million alerts.
- `pull` retries an indexer answer of HTTP 429 or 503 up to 3 times, waiting for
  `Retry-After`, or 1, 2 and 4 seconds.
- `pull --source file` reads `.json.gz` files.
- `pull --source file` skips up to 1% bad lines per file and reports how many. A
  file over the limit stops the pull and writes nothing.
- `retrain` saves a model when a majority of its forests reach every test
  incident the shipped one reaches and leave no larger share of the test days'
  alerts on rules it never saw. It no longer needs 6 incidents where the two
  models disagree, and prints that count instead.

### Added

- `check` names inventory assets that have no IP address, which match no alert, and
  roles the model has no column for.
- `check` and `triage` warn when more than 20% of alerts come from rules the model
  never saw, and report the share in `check --json` and `run.json`. `check --model
  PATH` names the model to compare with.
- `pull --ca-file FILE` and `ca_file` under `[pull]` trust a company's own
  certificate authority.

## 1.2.0 - 2026-10-07

### Added

- `meerkat pull` fetches a window of alerts into the input directory, from the
  Wazuh indexer over HTTPS or from a local `alerts.json`. The window is one UTC
  day, or an explicit range in ISO 8601 or epoch seconds. Credentials come from
  the environment or `meerkat.toml`.
- An asset can carry a criticality: `critical`, `high`, `medium` or `low`. The
  queue shows it, `inspect` shows it, and `queue --criticality TIER` filters on
  it. It never changes the score. `check` warns about assets without one and
  refuses an unknown value.
- The queue has a `chain` column and `inspect` an ATT&CK chain panel: the
  longest time-ordered run of a host's tactics that day that never goes back in
  matrix order, after RapSheet (Hassan et al., IEEE S&P 2020). `queue --tactic
  NAME` lists families whose alerts map to a tactic.
- `inspect` lists the largest contributions to a family's score as shares, and
  the queue's `why` column names the largest one after the session scores. A
  run stores the contributions, and they add up to the score.
- `meerkat attack` lists every rule in a run with its alert count, its mapping
  source and its techniques, unmapped rules first. `--json` for scripts.
- `check` reports the share of alerts with an ATT&CK tactic per detector and
  the five busiest rules without one.
- A local mapping file adds or corrects rules: `--attack-mappings FILE`,
  `MEERKAT_ATTACK_MAPPINGS` or `attack_mappings` in `meerkat.toml`. A local
  rule replaces the shipped one. `run.json` records the file and its sha256.
- On a narrow terminal the queue drops `why`, `chain` and `esc%`, then `start`
  and `crit`.

### Breaking

- meerkat needs Python 3.12, numpy 2.0, pandas 2.2.2 and scikit-learn 1.4.2 or
  later. A run saved under numpy 1 no longer opens; re-run triage.
- `inspect` replaces "Related ATT&CK observations" with "ATT&CK chain on this
  host", computed over the whole host and day.
- `retrain` drops `--reviewed-periods`, `--refit-ranking-weights`, `--prior-k`,
  `--min-positives`, `--trees`, `--seed` and `--fits`. The values are fixed at
  the old defaults.
- `meerkat completion` is removed.
- `inspect` drops `--where` and `--exclude`. `--distinct` stays.

### Changed

- The shipped model is retrained under scikit-learn 1.9 with 200 trees.

### Security

- Opening a run no longer unpickles its files without limits. Only the pandas
  and numpy types a saved run holds are accepted, named one by one, so a
  hostile run file cannot run code.
- `pull` refuses a redirect from the indexer, which would resend the
  credentials to another host. A response above 256 MB or a window above two
  million alerts is refused.
- Error messages escape terminal markup, so a handle, a path or a file name
  cannot restyle or break the output.

### Fixed

- A scikit-learn bug-fix release no longer prints the model version note.
- `review --session all` records a decision for the whole family.
- `review --analyst NAME` records the name; it was ignored.
- `retrain` finds the inventory like the other commands: `--inventory`, then
  `MEERKAT_INVENTORY` or `meerkat.toml`, then `<input>/inventory/<environment>.json`.
  It was required.
- `pull --day 9999-12-31` exits with an error message. It printed a traceback.
- `verify_tls` under `[pull]` must be `true` or `false`; the string `"false"`
  kept verification on.
- `pull` writes each file in one step, so an interrupted pull leaves no
  partial file.
- A session review no longer replaces the family decision in the queue.
  Lines in `reviews.jsonl` without a `family_id` or a `decision` are skipped.
- `meerkat queue | head` exits 0. It exited 1, and 120 after `--json`.
- A run saved by another pandas version reports that, instead of a traceback.
- An AMiner record no longer stops the ingest. Embedded JSON of an unexpected
  shape leaves the CPU fields empty. A record whose `RawLogData` or
  `Timestamps` is not a list is skipped. `LogResources` given as one string is
  one resource.
- `drift` no longer compares `detectors_on_entity`, `groups_on_entity` and
  `log_alerts_on_entity`. Each session on a host repeats the host's value, so
  one day gave about ten observations. Compared with the same network's other
  days, all 19 AIT days read as major drift. 7 still do, on features that repeat
  for every session of a rule (`log_rarity`, `severity_mean`, `severity_max`,
  `detector_aminer`). The model still reads the three host counts. `--json`
  lists three fewer features.
- `drift` warns when the alerts make fewer than 300 sessions.

## 1.1.0 - 2026-07-29

This minor release carries breaking changes; read the Breaking list before
upgrading. 1.0.0 was a first cut and not usable for real work; this is the
first release meant to be used.

The release attaches two files. The `.whl` is the package `pip install`
takes; the `.tar.gz` is the same code as a source archive. One wheel serves
Linux, macOS and Windows, Python 3.11 or newer. A wheel install brings the
CLI alone; the demo data, the trained bundle and the benchmark need the
repository clone. [docs/manual.md](docs/manual.md) is the manual.

Scores unchanged: the normalized frame digest is `4b390168afda96bf` before
and after.

### Breaking

- `conf%` and `evidence_probability` leave the queue, the views and the
  exports. The column is `esc%` now: how often you escalated your past
  reviewed families at the same score, with the count. Blank until five
  reviews sit at that score. Old bundles and runs still load.
- `meerkat train` removed. Use `python -m bench.train`.
- `--company` is `--environment` now, on every command that takes it.
- `--input` defaults to `./alerts`, was `data/raw`.
- Model bundles must be skops. 1.0.0 bundles no longer load.

### Added

- `meerkat retrain`, from a CSV of `start,end,host,verdict`. Trains on earlier
  days, scores the last `--holdout-days`, and saves only when a majority of its
  forests reach at least as many unseen incidents as the shipped bundle and
  disagree with it on at least six of them.
- Incident and reviewed-period times read ISO 8601 beside epoch seconds; a
  time in neither format is refused with its column named.
- `retrain --refit-ranking-weights`, fits the family ranking weights on your
  own incidents and keeps them only when they beat the shipped weights on the
  held-out days. Below about 15 positive families the run warns and continues.
  Provenance records which weights the bundle carries.
- `meerkat check`, reports per-detector counts, inventory match rate, role
  coverage and rule cardinality from a bounded sample.
- `meerkat drift`, reports input distribution change with no labels. Population
  stability index per feature, plus unseen-rule share and inventory coverage.
- `meerkat inventory`, scaffolds an asset inventory from the wazuh alert file,
  from the records that carry an `agent.ip`.
- `meerkat.toml` and `MEERKAT_*` variables fill flags that were not passed.
  Flags beat variables, variables beat the file. `demo` ignores both.
- Bare `meerkat` prints where things stand and the next commands, instead of a
  usage error.
- Handles are unpadded: `F1`, `S1`. Runs saved with padded handles still open.
- Alert handles: `inspect F3 S1 A2` opens one alert's full record, `--raw` adds
  the source line. Alert tables carry the handles.
- The family view always lists its sessions; every view prints the next
  command on stderr.
- `meerkat browse`, a prompt loop over the same views the commands print:
  type `F3`, `S1`, `A2` to drill, `review <decision> [note]` to record,
  `b` walks back, `q` quits.
- `--no-color`, and `meerkat completion` prints a bash completion script.
- The queue shows each family's start time, and table titles say what the
  handle order means: F1 top priority, S1 strongest, A1 first in time.
- Alert tables carry the field that varies inside the session. Session views
  report native severity, burst shape and techniques.
- ATT&CK ids embedded in Suricata rule metadata are read as native techniques.
  Ids the lookup knows link to attack.mitre.org; nothing else becomes a link.
- Long `inspect` output pages on a terminal that has a pager; `--no-pager`
  refuses. `queue` always prints and exits.
- `drift --all` lists every feature. `retrain` reports every failed
  precondition in one run.
- `meerkat export decisions`, the review pass as a grid: one row per alert
  with the decision it inherits. A session review covers its alerts; a family
  review covers every session without its own; the audit order decides.
  `--decided-only` keeps the handoff summary.
- Every review records its analyst: the login name, or `--analyst`.
- `meerkat export html`, the review pass as one self-contained page:
  escalations with their evidence, closed families one line each, the rest
  listed unreviewed. With a handle, one family's page.
- `meerkat export queue --format csv|json`.
- `--json` on `queue`, `runs`, `inspect`, `check` and `drift`. The drift
  report carries every feature. Errors go to stderr.
- `queue --budget`, recuts a saved run without rescoring.
- Alert files resolved by name first, `<environment>_wazuh.json` and
  `<environment>_aminer.json`, then by format. Every recognised file is read,
  including a native Suricata `eve.json` beside a Wazuh export. `--wazuh-file`
  and `--aminer-file` read only the named file.
- `bench/digest.py`, says in seconds whether a change moved the normalized
  frame.
- The evaluation reports the alerts a queue contains and their share of the
  day, a one-item-per-day floor row, and exact sign tests per seed.
- OCSF-anchored role vocabulary. `--list-roles`.
- `bench/check`, verifies the benchmark layout.
- `CITATION.cff`.

### Security

- `load_model` accepts skops bundles only, and rejects types outside its
  allowlist.
- Alert-derived text is escaped and stripped of control characters before
  rendering. Affects rule names, hostnames, user agents, URLs and commands.
- `export queue --format csv` quotes cells starting with `=`, `+`, `-` or `@`.
- Run ids must be a single path component.
- The AMiner sudo pattern caps input at 4096 characters.

### Fixed

- An `--output` path the OS refuses, a directory or a missing parent, prints
  a one-line error, was a traceback.
- A Suricata alert forwarded by Wazuh from `eve.json` is counted once when both
  files are present. Repeats inside one file are kept.
- Wazuh's own `timestamp` field is read beside Elastic's `@timestamp`.
- AMiner records are read without the `AMiner` wrapper; the wrapper comes from
  the export. The log path is read from `LogData.LogResources` beside
  `AnalysisComponent.LogResource`.
- A miner line with the wrapper but no analysis block stopped the whole ingest.
- `--help` and the read commands no longer import scikit-learn. Cold start drops
  from four seconds to under one; a test keeps it that way.
- Malformed alert lines, inventories and incident CSVs report the file and the
  problem instead of raising.
- The chunked alert reader behind `triage`, `check`, `drift` and `retrain` reads
  `utf-8-sig`, so a byte-order mark no longer stops a run. The format sniffer and
  `meerkat inventory` still read plain `utf-8`. Timestamps without a zone are
  read as UTC.
- Single-detector exports group correctly.
- `--budget` and `--prior-k` reject values that produce an empty or unweighted
  queue. `--input` must be an existing directory.
- Run directories carry milliseconds and never overwrite an existing run.
- `queue --rule` matches a substring, as documented.
- Commands that need a model report it before reading any alerts, and say whether
  the bundle is missing from the working directory or unfetched from Git LFS.
- A missing input directory is named as such rather than as a missing inventory.

### Changed

- `retrain` fits 200 trees by default, was 300, matching the shipped model.
  A saved retrain reports what was refit, rescaled and kept. Provenance
  records depth, leaf size and class weight beside trees and seed.
- The family view no longer prints `family_id`, a second run id, or the list
  of the panels it just printed.
- The README terminal captures use a flat style.
- CLI messages describe what the tool does with the input rather than instruct
  the operator, and figures measured on the benchmark stay in the report.
- `export navigator` documents its scope: a saved run, every alert in it by
  default, `--queue-only` for queued families.
- Exit codes: 0 success, 1 error, 2 usage, 3 retrain refused, 4 major feature
  drift or too many rules the model never saw.
- Benchmark harness moved to `bench/`. The product does not import it and the
  installed package does not carry it. Reproduction needs a 2.7 GB download, see
  [bench/README.md](bench/README.md).
- Normalisation reads in 10,000-row chunks.
- The log-anomaly detector is optional. Without one, 41 of 60 windows are
  reachable rather than 60.
- Bag-size discount default 2/n to 1/n.
- Tests 137 to 429.

## 1.0.0

Alerts to sessions to daily families, random forest with a learned family
re-ranker, calibrated top-K queue. Leave-one-environment-out over eight simulated
company networks.
