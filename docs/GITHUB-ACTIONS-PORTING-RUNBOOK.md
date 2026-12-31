# GitHub Actions Porting and CI Troubleshooting Runbook

This is the operational checklist for syncing `ITxiao6666/CustomMyKeymint` into
`goodbanner/OhMyKeymint` and getting a clean Android build through GitHub
Actions. It records the concrete failure ladder observed during the
`8154d0f..a53059e` sync so a later agent can work through each layer once
instead of spending a dozen rounds rediscovering it.

Related: [`AGENTS.md`](../AGENTS.md), [Upstream Porting Guide](UPSTREAM-PORTING-GUIDE.md).

## 1. Agent guardrails

- Android (`aarch64-linux-android`) is the only acceptance target. Host builds
  and host-side `cargo fmt`/`clippy` alone are not validation: this checkout has
  no Rust nightly or Android NDK, so the CI `lint` job is the Android target
  gate. Documentation-only changes do not trigger the build workflow.
- SOTER paths listed in `AGENTS.md` and `UPSTREAM-PORTING-GUIDE.md` are frozen.
- Any commit made by an AI agent must stage the root `NOTICE.txt` with its exact
  required text; never edit, remove, or unstage it in the same workflow.
- Device-side file replacement, reboot, or deletion requires explicit
  per-action owner approval. Default to "replace files only, owner reboots",
  and back up every overwritten file under `/data/local/tmp/omk-bak-*`.

## 2. Pushing a single complete commit

Push one complete commit at a time using the configured GitHub credential (a
PAT from the local MCP connector credential store works with a temporary git
`credential.helper`; never write the token into repository files, command
output, documentation, or memory):

```sh
git -c credential.helper='!f() { echo username=x-access-token; echo password=$DSH_GH_TOK; }; f' \
  push origin HEAD:master
```

- **Never** roll back remote files one by one with `delete_file` style API
  calls: each deletion triggers a CI run whose intermediate state cannot
  compile. Revert locally in one commit and push once.
- If local HEAD diverged from remote, rebase onto `origin/master` before
  pushing, then `git branch -f master HEAD` so local `master` matches
  `origin/master`.

## 3. CI query and failure ladder

Query runs with `https://api.github.com/repos/goodbanner/OhMyKeymint/actions/runs?per_page=N`
— **not** `?head_sha=`, which misses or misreports reruns. Each run has four
jobs: `build-boringssl`, `lint`, `setup-and-build (debug)`,
`setup-and-build (release)`. Job logs need admin scope; strip ANSI and leading
ISO timestamps before grepping for `##[error]`, `Diff in`, `error: `,
`panicked at`, `Must compile`. A bare `grep '^error'` never matches because
every line carries a timestamp. A `422` from manual dispatch is transient:
retry and inspect the run list instead of concluding Actions is disabled.

The incremental sync hit this eight-layer chain. Fix one layer at a time:

1. **AIDL stability annotation vs directory group**: `... does not have VINTF
   level stability (marked @VintfStability), but this interface requires it in
   rust` → move `android/system/keystore2` from the `vintf` group to
   `source_dir`. If it then reports `Must compile @VintfStability type w/
   aidl_interface 'stability: "vintf"'`, remove the `@VintfStability` lines
   from the 15 keystore2 AIDL files (this restores the fork's pre-existing
   non-vintf behavior and permits the fork's `attestationApplicationId`
   extension).
2. **Transport interface not generated**: `common/build.rs:63 panic "a
   requested transport interface was not generated"` → the AIDL directory is
   in no `source_dir` group; add `android/system/keystore2`.
3. **rustfmt missing in CI**: `error: 'rustfmt' is not installed for the
   toolchain 'nightly-...'` → install `rustup component add --toolchain nightly
   rustfmt` in the workflow; the AIDL generator invokes rustfmt.
4. **Paths not migrated with the directory move**: `root build.rs:62 panic
   NotFound` (`aidl/android/system/keystore2`) → upstream moved `aidl/` to
   `libs/aidl/`; update **all** 18 occurrences in root `build.rs` and
   `injector/build.rs`, not just `injector/build.rs`.
5. **Public trait implementation missing a parameter**: `error[E0050]: method
   generateKey has 6 parameters but the declaration in trait ... has 7` →
   upstream's `IKeystoreSecurityLevel` gained a 7th
   `attestation_application_id` parameter; update `AospSecurityLevelWrapper`
   and fork call sites in `src/keymaster/security_level.rs` and
   `src/plat/vbmeta.rs` (pass `, None` where appropriate).
6. **Injector test mocks need the same signature**: `cargo clippy
   --all-targets` compiles tests, so `FakeAospSecurityLevel`'s
   `generateKey`/`importKey` need the 7th parameter too. Reference the **inner**
   type `crate::android::security::keystore::KeyAttestationApplicationId`;
   using the outer module yields `error[E0573]: expected type, found module`.
7. **`cargo fmt --all -- --check`**: long lines added in step 5/6 need rustfmt
   wrapping. Extract the exact format diff from the CI log after stripping
   ANSI/timestamps instead of guessing.
8. **cargo-deny / dependency advisories**: `Cargo.lock` is ignored, so
   `chrono` (RUSTSEC-2026-0543) and `curve25519-dalek` (RUSTSEC-2026-0620)
   have reasoned ignores in `deny.toml`; do not delete them casually.

Two target-only build fixes must be retained on top of upstream (in
`master` at `e8b4879`):

- `build.py` `build_cdylib()` passes `--config
  build.rustflags=["-C","link-arg=-Wl,-z,lazy"]`: recent rustc nightlies emit
  `BIND_NOW`, which breaks `zn-daemon`'s builtin linker preload of the zygisk
  payload (`not preloaded` / `cannot locate symbol GetStringUTFChars`).
- `boringssl/build.rs` emits `cargo:rustc-link-lib=static:-bundle=c++abi`
  only for `kmr-crypto-boring` or when `CARGO_FEATURE_SOTER_CRYPTO` is set:
  otherwise the C++-free zygisk cdylib gains version-less undefined imports
  such as `__sF`. Note that `__sF` is defined by bionic libc.so and is **not**
  the root cause; `BIND_NOW` is.

## 4. Artifact download and device delivery

- Actions artifact download URLs redirect (302) to Azure Blob. **Strip the
  `Authorization` header on redirect** or the request fails with `401 Server
  failed to authenticate the request`. In Python, override
  `HTTPRedirectHandler.redirect_request` and call
  `r.remove_header('Authorization')`.
- When adb is unavailable, deliver binaries over a temporary host HTTP service
  on a free port and `curl -fsSL http://<host-ip>:<port>/zygisk/arm64-v8a.so
  -o /data/local/tmp/...` from the device, then verify the MD5 and `cat >`
  into the target path to preserve permissions and SELinux context. Remove the
  temporary file and stop the HTTP service afterwards. A GitHub Release asset
  is a viable fallback; **do not** use base64 chunks (4.3 MB becomes 5.7 MB of
  tool output and exceeds practical limits).
- Before installing, verify `module.prop` version/versionCode, `webroot`
  asset hashes, presence of SOTER files, and the `zygisk/arm64-v8a.so` MD5.
  For a rollback, also check that sensitive strings have zero hits in the
  binary.

## 5. Keep the sync baseline current

After every sync or rollback, update `Current baseline` in
[`UPSTREAM-PORTING-GUIDE.md`](UPSTREAM-PORTING-GUIDE.md) to the current
upstream hash, record target-only build fixes and the current tag, and commit
with `NOTICE.txt`. Otherwise the next port uses a stale baseline and repeats
the same misdiagnosis. Keep historical commits (including reverted attempts)
so a future agent recognizes them as already tried and rolled back.

Baseline as of 2026-12-31: upstream `a53059e`, target `e8b4879`, tag
`v1.4.6-299-a53059e`; the chunqiu RKP hook experiment was fully reverted.
