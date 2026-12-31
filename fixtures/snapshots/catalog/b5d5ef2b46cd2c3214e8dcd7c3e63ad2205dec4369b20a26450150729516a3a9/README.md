# Edge 159.0.4402.72 on macOS arm64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/b5d5ef2b46cd2c3214e8dcd7c3e63ad2205dec4369b20a26450150729516a3a9/report.json \
  target/catalog-verification
```
