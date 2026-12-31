# Opera 142.0.6098.63 on macOS arm64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/b0a54b4299d65afbbfa9f7b34a06568ae5392d7486a2c4626e6cc872db31d160/report.json \
  target/catalog-verification
```
