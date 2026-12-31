# Upstream Porting Guide

This is the repeatable procedure for moving new features from
`ITxiao6666/CustomMyKeymint` (upstream) into this repository
(`goodbanner/OhMyKeymint`, target). It is written for a maintainer or an agent
doing a later incremental port. It records the current baseline and the
constraints that must hold after every port; it is not a history of earlier
ports.

## Non-negotiable constraints

- **Soter remote attestation is frozen.** Upstream hunks touching any of these
  paths are `SKIP`, even if they look like harmless cleanups:
  - `injector/src/hook/soter.rs`
  - `injector/src/soter_watch.rs`
  - `src/soter_beta.rs`
  - `src/soter_hal.rs`
  - `soter-ta/`
  - the remote-priority arbitration and local-Service exception in
    `soter-ta/src/bridge.rs`
  - the `soter` field in `WebUiDiagnostics`, `ensure_soter_features_are_exclusive`,
    and the Soter diagnostics in `src/main.rs`
  - `SoterDialog.vue`, `SoterHalDialog.vue`, and the per-app SOTER takeover
    switch in `ApplicationsView.vue`
- **Beta identity integration has a narrow scope.** Its shared public CPU-ID
  snapshot, existing Beta management, local-management host-refresh wrapper and
  Beta dialog and the local identity dialog's management-error recovery may be
  maintained together. Preserve opcode 4 and the existing
  state file; the new versioned companion operation yields to native local app
  policy. Do not apply this exception to the native supervisor, remote bridge,
  formal identity ledger, remote controls or diagnostics. An upstream global
  Forge takeover is not an equivalent replacement.
- **Diagnostics is a strict wire contract.** `webui/src/cli.ts` `hasOnlyKeys`
  requires the exact length and order:
  `keymint, keystore2, injector, soter, tee, strongbox, rkp_tee, rkp_strongbox,
  selinux`. If a backend field changes, update the frontend allow-list and
  parser in the same change. A mismatch surfaces only as "Needs attention"
  with no detail, which is hard to diagnose from the symptom.
- **Keep OMK branding.** Skip branding-only hunks (log tags, titles, config
  descriptions renamed to `CustomMyKeymint`).
- **Reboot semantics are target-specific.** Skip upstream soft-reboot
  (`ksud soft-reboot`) hunks unless the owner explicitly approves them.
- **AI commits must include `NOTICE.txt`.** It is already tracked at the repo
  root with the exact required text; keep it staged in every AI-authored
  commit and never modify or unstage it.

## Current baseline

The synchronized upstream baseline is pinned to `a53059e`:

| | Repository | HEAD |
|---|---|---|
| upstream | `ITxiao6666/CustomMyKeymint` | `a53059e` |
| target | `goodbanner/OhMyKeymint` | `de38883` (`master`), preserving the target-specific differences listed above |

The next port uses `a53059e..<new upstream HEAD>` and applies only that
increment. Record the current target HEAD and worktree status at the start of
each port; a baseline entry does not establish that a local checkout is clean.

Target-only build fixes on top of the upstream sync:

- `build.py` keeps `-Wl,-z,lazy` for the zygisk cdylib because recent rustc
  nightlies emit `BIND_NOW`, which breaks `zn-daemon`'s builtin linker preload.
- `boringssl/build.rs` emits `-bundle=c++abi` only for `kmr-crypto-boring` or
  when `soter-crypto` is enabled, so the zygisk payload does not gain
  unsatisfied version-less C++ imports.

Use the available upstream and target checkouts. When there is no local Rust
toolchain or Android NDK, use GitHub Actions for Android validation; host builds
alone are insufficient.

## Module release identity

`Cargo.toml` stores the synchronized upstream tag in
`package.metadata.upstream.release-tag`. The packaging script derives the module
version and versionCode from that tag rather than the fork's commit count.
The tag's version must match `package.version`; invalid metadata stops the build.
The current tag is `v1.4.6-299-a53059e`, giving release module version
`1.4.6 (299-a53059e-release)` and versionCode `299`. Debug packages use the same
identity with the `debug` suffix.

Keep the upstream tag name when tagging a synchronized target commit. Its hash
suffix identifies the upstream baseline; the target tag points to the target
commit containing the retained customizations. `module.prop` records the actual
target checkout hash separately in `sourceCommit`, including a `-dirty` suffix
when the packaging worktree has changes. Module ID and OMK branding are retained.
Update the metadata and package version together when advancing upstream.
CI checks module fields and, for a tag build, the pushed tag name before upload.
The release metadata workflow reads the tagged `Cargo.toml` through the same
version helper and verifies the downloaded release ZIP's version and versionCode
before generating `update.json`. It does not use the current branch's commit
count or release pin when publishing or editing a release.

## Procedure

1. **Sync and snapshot.** Fetch both repos; confirm both trees are clean;
   record both HEADs. Refetch/reset only with the owner's approval.
2. **Enumerate the increment.**
   ```sh
   git -C "$UPSTREAM_CHECKOUT" log --oneline 8154d0f..HEAD
   git -C "$UPSTREAM_CHECKOUT" diff --stat 8154d0f..HEAD
   ```
   Read each commit diff in full before touching the target.
3. **Classify every hunk:** `PORT`, `SKIP-SOTER`, `SKIP-BRAND`,
   `SKIP-REBOOT`, or `DEFER`. If an upstream change conflicts with a target
   `AGENTS.md` invariant, ask the owner to decide explicitly; do not silently
   pick one side.
4. **Apply in layers:** backend Rust + AIDL, injector, docs, WebUI source, then
   regenerate `template/webroot`. Several files have already been patched and
   need per-hunk merging, not wholesale replacement:
   `injector/src/hook/rewrite/reply.rs`, `request.rs`, `injector/src/ipc.rs`,
   `injector/src/legacy.rs`, `webui/src/cli.ts`, `App.vue`,
   `ApplicationsView.vue`. Preserve the AAID passthrough, the alias-addressed
   `KEY_NOT_FOUND` fallback, the RKP removal command, the key-reset card, and
   the nine-field diagnostics whitelist.
5. **Check the invariants.** `git status --short` must show zero changes in
   every frozen Soter path; confirm the diagnostics allow-list still has
   `soter`; confirm both Soter dialogs and the per-app switch are intact.
6. **WebUI gate.** From `webui/`, run
   `corepack pnpm@10.15.1 test` and `corepack pnpm@10.15.1 build`, then commit
   the regenerated `template/webroot` assets. CI checks this directory with
   `git diff --exit-code`. Use Corepack's pinned 10.15.1; other pnpm versions
   are rejected by `packageManager`.
7. **Rust gate.** If a toolchain is available, run `cargo fmt --all -- --check`,
   `cargo clippy --target aarch64-linux-android --workspace --all-targets -- -D warnings`,
   and `cargo test --target aarch64-linux-android --workspace --no-run`.
   The existing CI lint job also compiles workspace tests for this Android
   target. Compilation does not execute the tests. Run the generated binaries
   on an authorized Android device when available; otherwise report that the
   device gate was not run.
8. **Commit and push.** Stage `NOTICE.txt` with the change. A PAT is needed for
   authenticated push/CI; keep credentials ephemeral and out of repository
   files, command output, documentation, and memory.
9. **CI.** A push to `master` triggers the four jobs (`build-boringssl`, `lint`,
   `debug`, `release`). Query runs with `?per_page=N`, not `?head_sha=`.
   Fetch job logs and strip BOM/ANSI before grepping; error lines begin with an
   ISO timestamp, so `grep '^error'` never matches. Look for `"##[error]"`,
   `"Diff in"`, and `"error: "`. A `422` from a manual dispatch is transient —
   retry and check the run list instead of concluding Actions is disabled.
10. **Artifacts.** Download release/debug artifacts, verify `module.prop`
    (`version`/`versionCode`), confirm the `webroot/index.html` asset hashes
    match the local build, confirm the Soter files are present, and record
    SHA-256 values. Some runs produce a zip nested inside the artifact; unpack
    and repackage only when that happens. Report any device-level check that
    was not performed.

## Known traps

- Nightly Clippy gives contradictory lints in sequence
  (`map_or_else` → `map_or` → `ok_or`). Apply the final suggested form once
  instead of following each step.
- Rust module declarations must be in alphabetical path order. Line length is
  not a signal: this repo's rustfmt `max_width` is large, so trust CI's
  `Diff in` output.
- `Cargo.lock` is ignored, so dependency advisories can appear over time.
  `chrono` (RUSTSEC-2026-0543) and `curve25519-dalek` (RUSTSEC-2026-0620)
  currently have reasoned ignores in `deny.toml`.
- A push containing only `**.md` / `**.txt` files does not trigger the build
  workflow; no binary or bundle refresh is needed for a docs-only change.

## Related documents

- [`AGENTS.md`](../AGENTS.md) — behavioral invariants and repository rules.
- [GitHub Actions Porting and CI Troubleshooting Runbook](GITHUB-ACTIONS-PORTING-RUNBOOK.md) — failure ladder, push/artifact/device delivery checklist.
- [Configuration Guide](CONFIGURATION.md) — active configuration schema.
- [FAQ](FAQ.md) — current user-visible behavior.
