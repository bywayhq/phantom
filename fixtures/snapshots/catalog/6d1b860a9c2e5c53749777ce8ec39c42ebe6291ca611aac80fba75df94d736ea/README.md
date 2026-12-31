# Edge 159.0.4402.72 on Linux x86_64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/52864808972). To repeat its workflow inputs, run `gh run rerun 52864808972 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/6d1b860a9c2e5c53749777ce8ec39c42ebe6291ca611aac80fba75df94d736ea/report.json \
  target/catalog-verification
```
