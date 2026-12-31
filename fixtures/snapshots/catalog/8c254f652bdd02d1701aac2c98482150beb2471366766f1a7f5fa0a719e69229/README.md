# Opera 143.0.6115.8 on Linux x86_64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/53033483149). To repeat its workflow inputs, run `gh run rerun 53033483149 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/8c254f652bdd02d1701aac2c98482150beb2471366766f1a7f5fa0a719e69229/report.json \
  target/catalog-verification
```
