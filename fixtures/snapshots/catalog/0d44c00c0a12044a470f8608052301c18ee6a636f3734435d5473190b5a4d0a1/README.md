# Brave 159.1.101.68 on Windows x64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/52850856164). To repeat its workflow inputs, run `gh run rerun 52850856164 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/0d44c00c0a12044a470f8608052301c18ee6a636f3734435d5473190b5a4d0a1/report.json \
  target/catalog-verification
```
