# Publish packages

The **Publish packages** workflow (`publish-packages.yml`) builds the Python
and npm packages for every target, runs their installation checks, and uploads
only the files that the same run verified. It uses OpenID Connect trusted
publishing, so no registry token is stored in GitHub. npm packages carry
provenance. Nothing has been published yet.

## Set up once

GitHub:

1. Keep the repository public. npm provenance requires it.
2. Create the environments `pypi` and `npm`. Require a reviewer and allow only
   the `main` branch.

PyPI:

1. Add a [pending trusted publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)
   for the project `phantom-http`: owner `bywayhq`, repository `phantom`,
   workflow `publish-packages.yml`, environment `pypi`. Replace any publisher
   that names `publish-pypi.yml`.

A pending publisher does not reserve the name. The first upload does.

npm:

1. Confirm that your organization owns the `@byway` scope. Turn on two-factor
   authentication for its members.
2. npm attaches a trusted publisher only to a package that exists. Create each
   name below by publishing an empty `0.0.0` package with your own login
   (`npm publish --access public`), then check npm's current documentation in
   case it now accepts a publisher before the first upload.

   - `@byway/phantom`
   - `@byway/phantom-linux-x64-gnu`
   - `@byway/phantom-linux-arm64-gnu`
   - `@byway/phantom-linux-x64-musl`
   - `@byway/phantom-linux-arm64-musl`
   - `@byway/phantom-darwin-x64`
   - `@byway/phantom-darwin-arm64`
   - `@byway/phantom-win32-x64-msvc`

3. On each package, add a [trusted publisher](https://docs.npmjs.com/trusted-publishers):
   GitHub Actions, organization `bywayhq`, repository `phantom`, workflow
   `publish-packages.yml`, environment `npm`.

## Dry run

A dry run is the default. It builds and checks everything, stages the PyPI
files and runs `npm publish --dry-run`:

```sh
gh workflow run publish-packages.yml --ref main -f dry_run=true
```

## Publish

1. Publish a GitHub Release from a signed annotated tag `vX.Y.Z` whose version
   matches the workspace version.
2. While `main` is still at the tagged commit, run:

   ```sh
   gh workflow run publish-packages.yml --ref main -f tag=vX.Y.Z -f dry_run=false
   ```

3. Approve both environments, then install the new version from each public
   index.

If an upload stops partway, use **Re-run failed jobs**. It reuses the run's
verified files, and files already published are skipped. A new run rebuilds
them, and both registries refuse different bytes under a published version.

Node.js 22 bundles an npm that omits `libc` from lockfiles, so `npm ci` on
Linux can also download the other libc's package. Only the matching one loads.
