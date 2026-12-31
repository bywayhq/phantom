# Brave 159.1.101.68 on Linux x86_64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/52912409580). To repeat its workflow inputs, run `gh run rerun 52912409580 --repo bywayhq/phantom`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/de7cbe3417239343c241b894f1f4ae916cdaada842768e5ff08dd87c70156b5a/report.json \
  target/catalog-verification
```
