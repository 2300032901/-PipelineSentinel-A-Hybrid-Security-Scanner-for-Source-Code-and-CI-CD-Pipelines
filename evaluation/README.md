# Evaluation datasets

## Expanded fixture benchmark

- Dataset: `benchmark_dataset/` (19 source/config/workflow files)
- Labels: `benchmark_ground_truth.json` (15 expected findings)
- Latest run: `benchmark_results.json`
- Run it with:

  ```bash
  python -m pipelinesentinel.evaluate evaluation/benchmark_dataset \
    --ground-truth evaluation/benchmark_ground_truth.json \
    --semgrep \
    --output evaluation/benchmark_results.json
  ```

The fixture set covers clean placeholder/configuration controls, environment
lookups, hardcoded values across Python/JSON/YAML/dotenv/PEM, a synthetic
provider-token format, Python `eval`/`exec`/shell subprocess calls, and safe and
unsafe GitHub Actions workflow settings.

Labels are authored against the known fixture intent and matched by exact
scanner rule ID, relative path, and line. They have not been independently
reviewed by an external security reviewer or validated against a representative
production corpus. Treat the results as a reproducible regression benchmark,
not a claim of real-world precision or recall. Before using these scores in
research or product claims, have reviewers who did not write the fixtures
independently assess the labels and expand the corpus with diverse real-world
projects and false-positive cases.

The benchmark intentionally uses fake credentials only. It must not contain
live API tokens, passwords, private keys, or other real secrets.

## Small smoke dataset

`dataset/` and `ground_truth.json` remain a compact end-to-end smoke fixture.
The expanded benchmark is used for the CI evaluation.
