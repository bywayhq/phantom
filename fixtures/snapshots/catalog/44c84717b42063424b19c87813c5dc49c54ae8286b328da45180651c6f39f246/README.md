# Chrome 159.0.8154.59 on macOS arm64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/50851577145). To repeat its workflow inputs, run `gh run rerun 50851577145 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/44c84717b42063424b19c87813c5dc49c54ae8286b328da45180651c6f39f246/report.json \
  target/catalog-verification
```
