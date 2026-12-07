# Chrome 158.0.8127.89 on macOS arm64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/47915903232). To repeat its workflow inputs, run `gh run rerun 47915903232 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/fd0fec7dbff81cba467a7b75111ad725130b857a1dac7144326da247435febb6/report.json \
  target/catalog-verification
```
