# Opera 142.0.6098.63 on Windows x64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/52850856164). To repeat its workflow inputs, run `gh run rerun 52850856164 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/d8a00ed7719e7e2b7e43d09bf9d12eae503058c6fba305b94ffae78570351952/report.json \
  target/catalog-verification
```
