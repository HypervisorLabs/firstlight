# CI (not active)

GitHub Actions workflows, kept outside `.github/workflows/` so that nothing runs
until a maintainer decides to. To activate them:

```sh
mkdir -p .github/workflows && git mv ci/github-actions/*.yml .github/workflows/
```

Before activating, pin each `uses:` to a full commit SHA.

- `ci.yml`: on push and pull request, runs clippy (`-D warnings`), the tests
  (the e2e tests need no server) and the reproducibility check.
- `release.yml`: on a `v*` tag, builds the static musl binary with
  `scripts/build-release.sh` and attaches it and `SHA256SUMS` to a draft
  GitHub release, for a maintainer to review and publish.
