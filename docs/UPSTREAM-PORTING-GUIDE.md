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

As of 2026-12-05, commit `18ef25c`:

| | Repository | HEAD |
|---|---|---|
| upstream | `ITxiao6666/CustomMyKeymint` | `f7abd55` |
| target | `goodbanner/OhMyKeymint` | `18ef25c` |

Both worktrees are clean and track their remotes. The earlier range
`a6afaa5..f7abd55` is fully ported; do not re-apply it. The next port uses
`f7abd55..<new upstream HEAD>` and applies only the increment.

Local checkouts used for the port:
`/root/projects/omk-compare/custom` and
`/root/projects/omk-compare/ohmykeymint` (both unshallowed).

There is no local Rust toolchain or Android NDK. Rust changes are validated by
GitHub Actions, not by host builds.

## Procedure

1. **Sync and snapshot.** Fetch both repos; confirm both trees are clean;
   record both HEADs. Refetch/reset only with the owner's approval.
2. **Enumerate the increment.**
   ```sh
   git -C /root/projects/omk-compare/custom log --oneline f7abd55..HEAD
   git -C /root/projects/omk-compare/custom diff --stat f7abd55..HEAD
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
   Otherwise let CI do it and say the device gate was not run.
8. **Commit and push.** Stage `NOTICE.txt` with the change. A PAT is needed for
   push/CI; keep it in a temporary 600-mode file and never in chat or memory.
   Re-request it from the owner if the old file is stale.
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
- [Configuration Guide](CONFIGURATION.md) — active configuration schema.
- [FAQ](FAQ.md) — current user-visible behavior.
