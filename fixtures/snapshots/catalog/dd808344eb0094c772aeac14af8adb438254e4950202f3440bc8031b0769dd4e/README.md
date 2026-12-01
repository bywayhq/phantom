# Chrome 158.0.8127.88 on macOS arm64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/46769979602). To repeat its workflow inputs, run `gh run rerun 46769979602 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/dd808344eb0094c772aeac14af8adb438254e4950202f3440bc8031b0769dd4e/report.json \
  target/catalog-verification
```
