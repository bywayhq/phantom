# Chrome 159.0.8154.112 on Linux x86_64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/52698548671). To repeat its workflow inputs, run `gh run rerun 52698548671 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/2f5a15e4782bdfcbfb0fb56d3fd750755877e165058c4a09c46dc6174ccafefa/report.json \
  target/catalog-verification
```
