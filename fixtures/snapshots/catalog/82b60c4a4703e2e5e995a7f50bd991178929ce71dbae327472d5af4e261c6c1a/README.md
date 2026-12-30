# Edge 159.0.4402.55 on Windows x64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/52850856164). To repeat its workflow inputs, run `gh run rerun 52850856164 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/82b60c4a4703e2e5e995a7f50bd991178929ce71dbae327472d5af4e261c6c1a/report.json \
  target/catalog-verification
```
