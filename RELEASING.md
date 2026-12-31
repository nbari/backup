# Releasing

Prepare the version on `sandbox`, promote the same commit to `develop`, and
choose when to publish with `just release`. GitHub creates the version tag when
the verified draft is published.

## Prepare and publish

Install Bash, Git, Just, jq, Cargo Edit (`cargo set-version`), and the GitHub CLI.
Authenticate `gh` for the release repository and configure a Git signing key
that GitHub recognizes. The `origin` fetch and push URLs must identify that same
GitHub.com repository.

1. Commit your changes on `sandbox` (when the project keeps a `CHANGELOG.md`,
   including release notes under `## Unreleased`). From the clean branch,
   choose a bump and push the signed candidate when it succeeds.

   ```sh
   git switch sandbox
   # Substitute bump-minor or bump-major for a minor or major release.
   just bump && candidate=$(git rev-parse HEAD) && git push origin "${candidate}:refs/heads/sandbox"
   ```

   The bump runs `just test`, then prepares the new version in a temporary
   Git worktree. It checks the version against the latest stable tag and runs
   `cargo update`. When there is a `CHANGELOG.md`, it changes `## Unreleased`
   to `## [X.Y.Z] - YYYY-MM-DD` using the UTC date, or adds a dependency update
   entry when there are no pending notes. After a second `just test` passes,
   the recipe creates a signed local commit containing `Cargo.toml` and
   `Cargo.lock` (and `CHANGELOG.md`) and fast-forwards `sandbox` to it. A
   failed candidate leaves your checkout intact.

2. Wait for Test & Build's **CI OK** on that `sandbox` SHA. Fast-forward
   `develop` to it.

   ```sh
   git push origin "${candidate}:refs/heads/develop"
   ```

   Use the same full SHA if you resume in another shell. The regular push
   rejects a non-fast-forward update. A rebase or squash creates a new SHA
   that needs its own CI.

3. Wait for **CI OK** on the `develop` push. When you are ready to publish, run
   `just release`. It captures the remote `develop` SHA, checks the gate, and
   checks for a Release run for that SHA. It reuses a successful run,
   follows an active run, or retries the failed jobs of an existing run
   once. It dispatches a new run when there is no applicable run or version
   tag. Optional coverage can finish independently. After Release succeeds,
   the recipe checks the gate again and fast-forwards `main` to that SHA.

![Release overview from a signed sandbox candidate to the tested SHA on main](.github/diagrams/releasing/overview.svg)

[D2 source](.github/diagrams/releasing/overview.d2)

<details>
<summary>Mermaid version</summary>

```mermaid
flowchart TD
    S["Prepare the candidate on sandbox<br/>Test, bump, update dependencies, and test again<br/>Push the signed commit and wait for CI OK"]
    D["Qualify the same SHA on develop<br/>Fast-forward develop and wait for CI OK"]
    R["Publish with just release<br/>Build and verify the draft<br/>Publish the release, creating the tag at that SHA<br/>Publish or verify the crate"]
    M["Promote the released SHA to main<br/>Recheck develop CI and fast-forward main"]
    S --> D --> R --> M
```

</details>

### What `just release` does

The [Release workflow](.github/workflows/release.yml) builds the archives, Linux
packages, and crate using one resolved Rust version. It checks the file set,
writes `SHA256SUMS`, and attests the build. The release notes are the
version's entry in `CHANGELOG.md` when there is one (the release stops if the
entry is missing), and otherwise the commit subjects since the previous
version. Before publishing the draft it
checks the uploaded asset digests, the latest stable tag, and the crates.io
checksum if the version already exists there. It verifies the public tag and
downloaded files, then publishes or verifies the crate on crates.io.

![Release sequence showing the SHA-pinned dispatch, artifact publication, and final push to main](.github/diagrams/releasing/sequence.svg)

[D2 source](.github/diagrams/releasing/sequence.d2)

<details>
<summary>Mermaid version</summary>

```mermaid
sequenceDiagram
    actor O as Operator
    participant R as just release
    participant C as develop CI
    participant W as Release workflow
    participant M as main

    O->>R: Run when ready to publish
    R->>R: Capture remote develop SHA
    R->>C: Require CI OK for that SHA
    C-->>R: CI OK passed
    R->>W: Dispatch with expected SHA, or find its run
    W-->>R: Return run ID
    R->>W: Follow the returned run ID
    W->>W: Guard, build, and verify draft
    W->>W: Publish release and tag
    W->>W: Verify assets and publish or verify crate
    W-->>R: Release succeeded
    R->>C: Require CI OK again
    C-->>R: CI OK passed
    R->>M: Fast-forward to released SHA
```

</details>

After the first stable tag, each new release must be the next patch, minor, or
major version above the highest stable tag. For example, after `0.22.4` the
allowed versions are `0.22.5`, `0.23.0`, and `1.0.0`. Releasing `0.22.6`
requires `0.22.5` to be tagged first. Both the bump recipe and the workflow
enforce this sequence.

## When something fails

![Recovery paths for a CI refusal, a release job failure, or an interrupted push to main](.github/diagrams/releasing/recovery.svg)

[D2 source](.github/diagrams/releasing/recovery.d2)

<details>
<summary>Mermaid version</summary>

```mermaid
flowchart TD
    F{"Where did it stop?"}
    F -->|CI or guard| C["Inspect CI or the guard<br/>for the candidate SHA"]
    F -->|Release job| N{"Need a new commit?"}
    F -->|Release succeeded| V["Run just release again<br/>It checks the Release run and develop CI"]
    N -->|No| R["Fix the cause, then run just release again<br/>It retries failed jobs on the original run"]
    N -->|Yes| T{"Version tagged?"}
    T -->|Untagged| K["Fix on sandbox<br/>Keep the version if still eligible"]
    T -->|Tagged| B["Fix on sandbox<br/>Bump as the last commit"]
    K --> Q["Push the candidate and wait for sandbox CI OK<br/>Fast-forward develop to that SHA and push<br/>Wait for develop CI OK and run just release"]
    B --> Q
    V --> M["Fast-forward main<br/>to the released SHA"]
```

</details>

- **CI or guard refused the release.** Check the workflow link and the SHA.
  Rerun failed CI jobs on the same push run for a transient failure. A source
  fix goes through `sandbox` and a fresh CI run.
- **The failure can be fixed on the same commit.** After a transient failure
  or a publishing settings fix, run `just release` again. It tries the
  original run's failed jobs once and waits for the new attempt. The same
  run can replace its own incomplete draft before tagging or finish
  verifying and publishing after tagging. For a published version, the
  recipe uses the publishing run recorded in the release notes. If it
  cannot match that run to the same commit, check the original run in GitHub.
- **The CLI exited or the push to `main` failed.** Run `just release` again.
  It works on the current remote `develop`. When a Release run for that commit
  already succeeded, it only checks `develop`'s **CI OK** and fast-forwards
  `main`. When one is under way, it follows it. Since listing and dispatch
  are separate requests, two overlapping calls can dispatch two runs before
  GitHub lists the first. The workflow runs them in sequence, and the release
  guard refuses a version an earlier run already tagged. To finish by hand,
  verify that the run succeeded, that its SHA matches the published tag, and
  that `develop`'s **CI OK** passed for that SHA. Then run
  `git push origin <released-sha>:refs/heads/main`.
- **CI fails after `main` advances.** The GitHub release and crates.io package
  remain available at the released version. Rerun failed jobs for a transient
  failure. Ship any source fix in the next version.

### Fix the source and release again

1. Switch to `sandbox`, make the fix, run `just test`, and make a signed commit.
2. Keep the existing bump if that version is still untagged and eligible (with
   a `CHANGELOG.md`, put the note for the fix in that version's dated section:
   a new `## Unreleased` section would be left out of its release notes). If
   the version has a release tag, make the next bump the last commit on
   `sandbox`. A newer tag or unresolved crates.io checksum conflict can also
   require a different allowed version. Keep published tags in place.
3. Push `sandbox` and wait for **CI OK**. Fast-forward `develop` to that exact
   SHA and push it. Wait for `develop`'s own **CI OK**, then run `just release`
   when ready to publish.

If an earlier run left an incomplete draft for the same version, it belongs to
that run. Before starting a new run, confirm the earlier run has stopped and
remove its draft once you have verified that it is unpublished.

## Verify a download

Download the asset and `SHA256SUMS` from the release. Substitute your GitHub
repository and the downloaded asset's path in the commands below.

```sh
repo=OWNER/REPO
asset=path/to/downloaded-asset
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "$asset" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml"
```

The release notes record the source SHA and the resolved Rust version.
## Maintaining this flow

The bump recipes ([`.justfiles/release.just`](.justfiles/release.just)), the
helpers under [`.github/scripts`](.github/scripts), the
[local actions](.github/actions) and the
[Release workflow](.github/workflows/release.yml) follow the template in
[cron-when](https://github.com/nbari/cron-when/blob/main/RELEASING.md#adopting-this-flow-in-another-project).
Take fixes from there.

`just test` runs the tests of this flow:
[`scripts/test-release-bump.sh`](scripts/test-release-bump.sh) checks that a
bump that fails leaves the checkout as it was, and
[`scripts/test-release-develop.sh`](scripts/test-release-develop.sh) runs
`just release` against a stand-in for GitHub, including reuse of an existing
run and retrying failed jobs while GitHub still reports the previous attempt.

There is no `CHANGELOG.md` yet: while the project is a prototype, the release
notes are the commit subjects. Both the bump and the Release workflow look for
the file and use [the changelog helper](.github/scripts/changelog.sh) when it
is there (`changelog.sh release X.Y.Z` dates the `## Unreleased` section,
`changelog.sh notes X.Y.Z` prints a version's entry). To start keeping one, add
a tracked `CHANGELOG.md` with `## Unreleased` as its first section; nothing
else has to change.

`backup` targets unix only, so the release builds Linux (x86_64 and aarch64,
static musl) and macOS (x86_64 and aarch64) and has no Windows archive. No
container image is published. When the build matrix in `release.yml` changes,
update the expected file list in its "Check the release files" step as well,
or the release refuses the new set of files.

The CI helper expects the `CI OK` job in a `build.yml` push to `develop`. The
bump accepts named working branches and reserves `main` and `develop`.

When editing a diagram under [`.github/diagrams/releasing`](.github/diagrams/releasing),
update both versions and render its SVG from the D2 source. For example, from
the diagram directory run
`d2 --layout dagre --theme 0 --dark-theme 200 --pad 24 --scale 1 overview.d2 overview.svg`.

For the two README diagrams in [`.github/diagrams/overview`](.github/diagrams/overview),
edit the D2 source and render its SVG with the same options, using `backup`
or `recovery` as the basename. The README embeds the SVGs only.

## Settings

- **Branches.** Make `main` the default branch. Require `CI OK` from GitHub
  Actions on `main`. Require signed commits and linear history on `main` and
  `develop`, and disallow force pushes and deletions. Permit the operator to
  fast-forward both branches directly. `develop` receives the candidate and
  then runs CI.
- **Tags and releases.** Protect stable version tags from updates and
  deletion and permit the release workflow to create them. Enable GitHub
  immutable releases where available.
- **Actions.** Use read-only defaults and grant write permissions to the jobs
  that need them. Environments used by the release must allow `develop`.
- **crates.io.** Configure Trusted Publishing for this repository and
  `release.yml` on the existing `backup` crate
  ([instructions](https://crates.io/docs/trusted-publishing)). Keep that
  workflow filename stable.
