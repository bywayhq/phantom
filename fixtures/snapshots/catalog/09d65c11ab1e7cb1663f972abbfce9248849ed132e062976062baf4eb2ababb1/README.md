# Brave 159.1.101.68 on macOS arm64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/09d65c11ab1e7cb1663f972abbfce9248849ed132e062976062baf4eb2ababb1/report.json \
  target/catalog-verification
```
