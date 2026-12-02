# Publish F5AuditDNS using GitHub Actions (English)

[User guide](USER_GUIDE_EN.md)

This project has three workflows: `.github/workflows/ci.yml` tests pushes and pull requests; `.github/workflows/publish-testpypi.yml` supports manually triggered TestPyPI publishing; `.github/workflows/release.yml` publishes **non-prerelease** GitHub Releases to PyPI using **Trusted Publishing (OIDC)**. The current example development version is `0.5.2`; do **not** create a release until review and TMOS validation are complete.

## 1. Prepare the repository

Copy the contents of the source package into a development branch and open a pull request. Never commit real BIG-IP RAW snapshots, IP inventories, credentials or UCS archives. Execute `python -m pytest -q`, `python -m build` and `python -m twine check dist/*`. Check that the README is present in the built wheel's `METADATA` under `Description`.

## 2. Configure GitHub environments

Repository → Settings → Environments: create `testpypi` and `pypi`. Protect `pypi` with required reviewers or tag restrictions where your repository plan permits it.

## 3. Configure Trusted Publishers

On https://test.pypi.org/manage/account/publishing/ register or update a Trusted Publisher for project `f5auditdns`, with your real GitHub owner, repository `F5AuditDNS`, workflow `publish-testpypi.yml`, and environment `testpypi`. On https://pypi.org/manage/account/publishing/ configure workflow `release.yml` and environment `pypi`. TestPyPI and PyPI maintain independent account settings.

## 4. TestPyPI validation

GitHub → Actions → **Publish F5AuditDNS to TestPyPI** → **Run workflow**. The workflow tests, builds, validates and uploads to TestPyPI. A package name/version combination is immutable after upload, so bump the version for another attempt. In an isolated environment, install a downloaded wheel or inspect its metadata.

## 5. Production release

**One click (recommended).**

1. Bump `version` in `pyproject.toml` and `f5auditdns/__init__.py`, and add a `## [X.Y.Z]` section to `CHANGELOG.md`.
2. Push the branch and wait for CI to pass.
3. Open **Actions → Publish F5AuditDNS to PyPI → Run workflow**.
4. In **Use workflow from**, choose the branch to release, then click **Run workflow**.

The workflow then:
- refuses to continue if tag `vX.Y.Z` already exists;
- runs the tests and builds the wheel and sdist;
- creates tag `vX.Y.Z` and the GitHub release on the exact commit that was tested, with the `CHANGELOG.md` section as notes and the distributions attached;
- publishes to PyPI through Trusted Publishing (environment `pypi`).

Tick **pre-release** to create only a GitHub pre-release, without publishing to PyPI.

The **Run workflow** button only appears when `release.yml` with `workflow_dispatch` exists on the default branch.
Publishing stays inside `release.yml` because the PyPI Trusted Publisher is bound to that file name and to the `pypi` environment.

**Manual.** Publish a GitHub release whose tag is exactly `v` + the `pyproject.toml` version. In **Target**, choose the branch that contains that version. The same workflow validates the tag and publishes it.

## 6. Verify the PyPI page

`[project] readme = "README.md"` makes PyPI render the README. Verify headings, Markdown, code examples and absolute GitHub documentation links on the project page.

## 7. Install after publication

```powershell
py -m pip install --upgrade f5auditdns==0.5.2
f5auditdns --version
```

Use the PyPI index only for versions actually published, and keep sensitive infrastructure details out of public releases.

References: https://docs.pypi.org/trusted-publishers/using-a-publisher/ and https://packaging.python.org/en/latest/guides/making-a-pypi-friendly-readme/
