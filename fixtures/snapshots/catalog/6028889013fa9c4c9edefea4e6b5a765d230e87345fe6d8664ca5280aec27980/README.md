# Chrome 158.0.8127.88 on macOS arm64

The [probe report](report.json) identifies the browser executable, runner and sample digests. The [capture manifest](matrix.json) records the launch settings.

[Hosted capture](https://github.com/bywayhq/phantom/actions/runs/46591121762). To repeat its workflow inputs, run `gh run rerun 46591121762 --repo bywayhq/phantom`.

The run selected `probe=chrome`, pinned Chrome for Testing
`chrome_build=158.0.8127.88`, and set `disable_testing_field_trials=true`.

From the repository root, install the Python wheel built from this catalog and the dependencies in `scripts/requirements.txt`. Compare the installed profile against the three retained browser samples.

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/catalog/6028889013fa9c4c9edefea4e6b5a765d230e87345fe6d8664ca5280aec27980/report.json \
  target/catalog-verification
```
