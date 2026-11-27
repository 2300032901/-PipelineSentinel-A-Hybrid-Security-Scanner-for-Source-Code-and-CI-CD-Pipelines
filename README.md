# PipelineSentinel

PipelineSentinel combines context-aware secret checks, Python AST analysis,
optional Semgrep, optional pip-audit dependency checks, and GitHub Actions
workflow analysis. Findings share one model and appear together in JSON and
SARIF reports. It is an educational baseline, not a replacement for a dedicated
secret manager, code review, or production security testing.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run the built-in tests and scan the current project:

```bash
pytest -v
python -m pipelinesentinel .
```

The scanner writes JSON and SARIF reports to `reports/`. Its default quality
gate exits with status 1 when a high or critical finding is present; use
`--fail-on medium`, `--fail-on low`, `--fail-on critical`, or `--fail-on none`
to change the threshold.

The default **project** scan excludes the bundled `samples/` and `evaluation/`
directories so demo vulnerabilities and benchmark fixtures are not reported as
project issues. To scan every directory, including those fixtures, use
`--include-demo-data`; the JSON report records the selected profile and
exclusions:

```bash
python -m pipelinesentinel . --include-demo-data
```

## Checks

- **Secrets:** scans common source and configuration files (including Python,
  YAML, JSON, shell, and infrastructure files) for credential-like assignments,
  expanded provider token formats, and private-key headers. It filters common
  template placeholders, uses Shannon entropy, and attaches a heuristic
  confidence plus test-context note to likely fixture credentials. Confidence
  is a prioritization hint, not a calibrated probability.
- **Python AST:** enabled by default for Python files. It checks calls to
  `eval()`, `exec()`, and aliased `subprocess` functions using `shell=True`
  based on parsed syntax rather than source text.
- **Semgrep:** an optional external CLI can be selected with `--semgrep` instead
  of the built-in AST checks for Python. It uses bundled
  `pipelinesentinel/rules.yml`, disables Semgrep metrics, and does not fetch
  remote rules. The latest available Semgrep release pins dependencies with
  known advisories, so CI uses the built-in AST scanner until a patched
  compatible Semgrep release is available.
- **Dependencies:** `--pip-audit` checks `requirements*.txt` manifests for
  known advisories. This uses the pip-audit vulnerability service and therefore
  requires network access. Findings use medium severity when pip-audit does not
  provide severity metadata; review the linked advisory before prioritizing.
- **GitHub Actions:** checks workflow permissions, direct interpolation of
  untrusted event fields into `run`, and `pull_request_target` triggers.
- **Reports:** emits a severity summary in JSON and SARIF 2.1.0 results.
- **Normalized scanners:** each finding includes a rule, severity, message,
  relative file, line, and source engine (`secrets`, `semgrep`, or
  `python-ast`, `pip-audit`, or `github-actions`).

Install the base application dependencies:

```bash
python -m pip install -r requirements.txt
```

Use `--semgrep` only if a Semgrep CLI is installed in an isolated environment
and available on `PATH`; otherwise use the built-in AST engine. Use
`--pip-audit` to audit dependency manifests; this option is opt-in because it
requires network access.

The scanner does not execute files being analyzed. Findings are heuristic and
need human review; entropy and pattern matches can produce false positives and
will not identify every secret or vulnerability. Avoid placing real credentials
in the sample fixture: its values are intentionally fake.

### False-positive suppressions

Add a narrow, documented suppression to `.pipelinesentinel-ignore.yml`:

```yaml
suppressions:
  - rule_id: PS-SECRET-001
    file: samples/demo_app.py
    line: 6
    reason: Intentional fake credential used by the demo fixture.
```

`rule_id` and `file` are required; `line` is optional, and the file supports
glob patterns. A reason is mandatory. Suppressed findings no longer trigger
the quality gate; JSON records each suppression and SARIF retains it with an
accepted suppression status. Review suppressions regularly and do not use broad
patterns to hide findings unintentionally. Pass `--ignore-file PATH` to use a
different suppression file.

## Dashboard

Start the local dashboard for the current project:

```bash
python -m pipelinesentinel.dashboard .
```

Open `http://127.0.0.1:8765`. Use **Run scan** to refresh JSON and SARIF reports
and update the dashboard. The dashboard shows live per-engine scan progress,
severity totals, findings by scanner and rule, recent run history, and
remediation details when a finding is selected. Search/filter by severity,
engine, active/suppressed status, rule, file, and message. Download the current
JSON or SARIF report from the dashboard, or use **Settings** to add and remove
reasoned false-positive suppressions.
Dashboard scans use the **Project** profile by default, excluding `samples/`
and `evaluation/`; select **Include samples & evaluation** before running a
scan to use the full-workspace profile. The latest JSON report and scan history
record the profile and excluded paths.
If an isolated Semgrep CLI is available on `PATH`, add `--semgrep` to use it
instead of the built-in AST checks in dashboard-triggered scans:

```bash
python -m pipelinesentinel.dashboard . --semgrep
```

Add `--pip-audit` to enable dependency auditing from dashboard-triggered scans:

```bash
python -m pipelinesentinel.dashboard . --pip-audit
```

The dependency option is intentionally explicit because it contacts the
configured vulnerability service. It scans requirements manifests, not all
installed packages or every dependency lockfile format.

The dashboard uses `.pipelinesentinel-ignore.yml` when running scans and
persists the latest 50 scan summaries in `reports/history.json`. Scan status is
available from its local API; settings and scan execution are only exposed on
the configured bind address.

The server binds to localhost by default. Keep it on localhost unless you
intentionally want to expose scan results on another network interface.

The GitHub Actions workflow installs only application dependencies in the job
environment, then runs tests, labeled evaluation, built-in AST checks, and
pip-audit. The scan excludes demo/evaluation directories and gates critical
findings; dependency advisories without severity data are reported as medium
and still need review. Generated reports are uploaded as workflow artifacts.

## Measurable evaluation

The expanded labeled benchmark contains 19 source/config/workflow files and 15
expected findings across secrets, Python AST, and GitHub Actions. It also includes
clean placeholder/configuration controls. Run all engines and create a
machine-readable metrics report:

```bash
python -m pipelinesentinel.evaluate evaluation/benchmark_dataset \
  --ground-truth evaluation/benchmark_ground_truth.json \
  --output evaluation/benchmark_results.json
```

The evaluator reports TP, FP, FN, precision, recall, F1, dataset file count,
elapsed time, and scanner-specific metrics. Findings are matched by exact rule
ID, relative file, and line. Precision = TP / (TP + FP), recall = TP / (TP +
FN), and F1 = 2 * precision * recall / (precision + recall); a zero denominator
yields 0. Evaluation uses raw scanner output (before suppressions), so ignore
rules cannot inflate scores.

The current benchmark baseline records 15 TP, 0 FP, and 0 FN (precision 1.0,
recall 1.0, F1 1.0) across 19 fixture files. These are synthetic fixtures
authored alongside their expected labels, not independently reviewed or
representative of production projects. See [evaluation/README.md](evaluation/README.md)
before interpreting or citing the metrics. The original three-file smoke
dataset remains available at `evaluation/dataset/`.

## Project layout

```text
pipelinesentinel/   Scanner implementation and bundled Semgrep rules
samples/            Fake-credential and unsafe-code demonstration
tests/              Automated tests
reports/             Generated reports
evaluation/          Labeled fixtures, ground truth, and evaluation output
.github/workflows/   GitHub Actions CI workflow
```
