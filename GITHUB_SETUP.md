# GitHub setup handoff

The user is handing this project to Claude to create or update its GitHub repository. Nothing has been pushed. Preferred account: **Optimusprimeums**. Suggested repository: **open-network-observatory**, private initially. Naming/visibility need clarification only if there is a collision or another concrete ambiguity.

## Package layout

- `project/`: current source, documentation, workflows, lockfile and verification logs.
- `provenance/original-source.zip`: exact original archive, unchanged.
- `provenance/source-inspection.json`: original archive hash and validation metadata.
- `provenance/local-history.bundle`: Git history including intact source baseline and handoff changes.
- `MANIFEST.sha256`: hashes for packaged files other than itself.

## Restore history (preferred)

From the extracted package root, with Git installed:

```sh
git bundle verify provenance/local-history.bundle
git clone provenance/local-history.bundle open-network-observatory
cd open-network-observatory
git remote remove origin
git status --short
git log --oneline
```

The clone's origin initially points to the local bundle; removing that local reference does not delete any source. The checkout should match `project/`. Alternatively, copy `project/` to a new repository and make an initial commit, retaining the separate original archive as provenance.

## Verify before publication

Read CLAUDE.md and docs/VERIFICATION.md. Run the checks in docs/BUILD_TEST.md. Review `git diff`, ignored files and the manifest. The archive contains only source and documentation, not build outputs or credentials. Keep provenance archives and validation output private if later additions contain sensitive information.

## Authenticate and publish

Use your available GitHub integration. If using the CLI:

```sh
gh auth status
# If needed, have the user complete the normal GitHub authentication flow.
gh api user --jq .login
gh repo view optimusprime-nn/open-network-observatory
```

Distinguish a genuine not-found response from an authorization error. Inspect an existing repository before updating it. If the repository is absent and the authenticated account is correct:

```sh
gh repo create optimusprime-nn/open-network-observatory --private --source=. --remote=origin --push
```

If it exists, choose a safe branch or pull request as appropriate. Never force-push unrelated history. Do not create a release tag from the archive filename alone; Cargo still reports 0.1.0.

## Confirm the outcome

```sh
git rev-parse HEAD
git ls-remote origin refs/heads/main
gh repo view optimusprime-nn/open-network-observatory --json url,visibility,defaultBranchRef
gh run list --repo optimusprime-nn/open-network-observatory --limit 10
```

Compare remote and local commits, then observe Rust CI and dependency-audit results for that exact commit. Report the actual URL, visibility, commit SHA, jobs passed/failed, and platforms not tested. Scheduled/advisory checks need registry access and can fail independently of compilation. Do not call a queued or running workflow passed.
