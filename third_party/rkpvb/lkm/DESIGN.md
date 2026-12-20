# RKP boot-state patch for Duck Detector and picked apps (LKM)

## The problem

Duck Detector (commit `c99a155`, 2026-12-16, "warn when RKP reports a non-green
boot state") reads the RKP provisioning-info extension (OID
`1.3.6.1.4.1.11129.2.1.30`) from the attestation chain and raises a warning when
its `vb_state` (CBOR map key 8) is not `green`. On a device with an unlocked or
non-green verified-boot state the keybox is fine but Duck flags the boot state.

`vb_state` is signed by Google's RKP server as part of the certificate, so it
**cannot be changed in the certificate bytes** — any edit breaks the chain
signature. What we *can* do is change the value Duck reads *after* the signature
has been verified, in Duck's process only, leaving the signed bytes untouched.

Conscrypt reads the extension through BoringSSL:

```
NativeCrypto_X509_get_ext_oid
  -> ASN1ToByteArray<ASN1_OCTET_STRING>(env, X509_EXTENSION_get_data(ext),
                                        i2d_ASN1_OCTET_STRING)
```

`X509_EXTENSION_get_data(ext)` returns the extension's `ASN1_OCTET_STRING`
(`struct asn1_string_st { int length; int type; unsigned char *data; long flags; }`);
its `data`/`length` is the CBOR map. `i2d_ASN1_OCTET_STRING(a, out)` then
serialises that into the byte array Java receives. Signature verification and
`getEncoded()` use BoringSSL's **saved original DER** (the `X509_CINF enc`
copy), not this parsed `ASN1_STRING`, so rewriting the parsed copy before
`i2d` runs leaves every signature valid. Duck's other raw-byte uses
(fingerprints, chain equality, PEM export) also read the original encoding.

## Why not a userspace hook

Duck hunts for exactly the hooks a userspace spoof would use: `.text` CRC checks
on libc/libart/linker, GOT/PLT walks, and a comparison of executable pages
against their backing file that catches the BRK byte a uprobe leaves as a
copy-on-write page. A global property spoof is also wrong here: it would lie
about the whole device's boot state, not just to the one detector.

## The LKM

A **per-task CPU hardware breakpoint** (arm64 debug register, `HW_BREAKPOINT_X`)
on the first instruction of `i2d_ASN1_OCTET_STRING`. A debug register changes no
bytes anywhere — not `.text`, not the GOT, not a COW page — so none of Duck's
scans see it. It is set only on Duck's own threads, as a perf breakpoint bound to
each task, so no other process is touched and the global boot state is unchanged.

When it fires, the handler (running in Duck's thread context, so its user pages
are reachable with `copy_from_user_nofault`) reads `x0` (the `ASN1_STRING*`),
sniffs the CBOR at `->data`, and if it is the provisioning map:

- `vb_state` length ≥ 5 (`orange`/`yellow`) → overwrite with `green`, shift the
  trailing CBOR left, shrink `->length` (the map header counts *pairs*, not
  bytes, so it is untouched);
- `vb_state` length < 5 (`red`) → flip the map key `8` → `9` (both single CBOR
  bytes), so Duck finds no `vb_state` and — per its own logic, a
  missing/unverified state yields no row — raises nothing.

`i2d` is called twice by conscrypt (measure with `out=NULL`, then fill); the
first call shrinks `->length`, the second sees `green` already and is a no-op.

The CBOR walker (`kernel/rkpvb_cbor.h`, pure byte logic) measures every
definite-length item — 1/2/4/8-byte arguments, tags, simple values and floats —
so the undocumented, nested key 5 that precedes key 8 in real RKP maps is
skipped correctly. It changes nothing when it meets what it cannot measure
(indefinite lengths, nesting deeper than 16). `tests/rkpvb_cbor.test.sh` builds
the same header on the host and runs it against real-shaped maps.

### Reading Duck's memory: tagged pointers

Android tags heap pointers: with TBI every `malloc()` result carries `0xb4` in
its top byte (with MTE, a tag there too). The kernel's
`copy_{from,to}_user_nofault()` range-check the raw address with
`__access_ok()` on current kernels (6.1.y since about 6.1.150, 6.12, 6.18), and
that rejects every tagged pointer. The `ASN1_STRING` and its data come from
BoringSSL's `malloc`, so a build using those helpers hit the breakpoint, passed
the Duck check, and then failed every read (`cannot read the ASN1_STRING` with
`debug=1`). The object therefore uses its own `peek_user()`/`poke_user()`:
range-check the untagged address (`untagged_addr()`), then copy with
`__copy_{from,to}_user_inatomic()` under `pagefault_disable()` through the
original pointer. The arm64 uaccess routines only clear bit 55, keeping the
tag, so a process with MTE on stays tag-correct.

### Stepping past the breakpoint

A breakpoint exception is taken *before* the instruction runs, and arm64 has no
resume flag (x86 has `RF`): returning to the same PC hits the same breakpoint
again. `arch/arm64/kernel/hw_breakpoint.c` only steps a thread past a hit when
the perf event uses perf's **default** overflow handler
(`is_default_overflow_handler()`); with a custom handler — ours, or ptrace's — it
assumes the owner moves the thread on. The first build did not, so a hooked Duck
thread re-hit `i2d_ASN1_OCTET_STRING` forever at 100% CPU: Duck's TEE scan froze
on its first `getExtensionValue()` (the key attestation extension, before map[8]
was ever read) and Android reported or killed the app.

`rkpvb_step_over()` now runs on every hit and does what the kernel does for a
default handler, user-mode branch:

1. `current->thread.debug.bps_disabled = 1`;
2. clear `DBGBCR<n>_EL1.E` on this CPU for every enabled EL0 slot
   (`toggle_bp_registers(AARCH64_DBG_REG_BCR, DBG_ACTIVE_EL0, 0)`; slots counted
   from this CPU's `ID_AA64DFR0_EL1.BRPs`, never beyond);
3. unless a watchpoint step is already pending, `user_enable_single_step()`:
   set `TIF_SINGLESTEP` and `SPSR.SS` (or `suspended_step` if something else is
   stepping).

After one instruction the software-step exception reaches the kernel's own
`reinstall_suspended_bps()` (5.10 to 6.12) / `try_step_suspended_breakpoints()`
(6.18), which sees `bps_disabled`, switches the EL0 slots back on and ends the
step — no `SIGTRAP` reaches the app. Because `bps_disabled` is per task,
`hw_breakpoint_thread_switch()` and the install path keep the slots off if the
thread is preempted or migrates before the step. The same fields and flags exist
unchanged in every KMI from android12-5.10 to android17-6.18. A second slot
firing in the same exception finds `bps_disabled` already set and does nothing,
so a step is never armed twice (that would end in a stray `SIGTRAP`).

### Who gets the patch

**Duck Detector, always.** Its package is the compile-time constant
`TARGET_PKG = "com.eltavine.duckdetector"` in `kernel/rkpvb.c` (and is
hardcoded in the Zygisk module for the manufacturer spoof); the loader fills in
`duck_uid` from it (its line in `/data/system/packages.list`, else the owner of
its data folder). Nothing switches Duck off: the WebUI shows its switch on and
greyed out.

**Plus the apps picked in the WebUI** (Apps tab, switch at the top on *Boot
state*), saved one package per line in `/data/adb/rkp_mfr_auto.vb_apps`. The
loader turns the installed ones into `uid:package` pairs from `packages.list`
and passes them in the `apps` parameter (`kernel/rkpvb_apps.h`, at most 32,
root-only `0600`). The value is parsed whole or refused whole (a uid outside the
app range, a package name with anything but letters, digits, `.` and `_`, more
than 32), so a bad write leaves the list in use as it was. Writing the parameter
while loaded (`rkpvb_lkm.sh sync`, which the WebUI runs after each change) swaps
the list live: threads of apps taken off it are disarmed, and running processes
of new ones are found and armed by the same scan a hot load does.

The uids are only a filter for which processes are worth arming. The authority
is in the handler: before patching a process it reads that process's own
`argv[0]` (`mm->arg_start`). For Duck it must be exactly `TARGET_PKG` — the 25
bytes **and** the NUL after them: Duck's own helper processes
(`com.eltavine.duckdetector:ksu_timing`, `:srcu_timing`, `:zygisk_fd_detector`,
its app zygote) share its uid but never match, and neither does a look-alike
package that merely starts with the name. For a picked app it is the package, or
the package followed by `:` for its own other processes. An unconfirmed process
is re-checked on each hit, since the zygote renames `argv[0]` only in
`bindApplication`; a match is remembered as `Y`. Every hit also re-checks that
the process's app is still on the list, so an app taken off it is never patched
again, even before its threads are disarmed.

Processes are tracked as **(tgid, group leader's `start_time`)** in a 32-slot
table with least-recently-seen eviction. Duck starts 4–5 processes with its uid
per launch; the first build had 8 slots that were never freed, so after about
two launches new Duck processes went untracked and the patch silently stopped
working. Keying on the start time also means a later process that reuses an old
Duck pid can never inherit Duck's `Y`.

### Lifecycle (hot load / unload)

| hook | purpose |
|------|---------|
| kprobe `commit_creds` | a zygote child (or USAP) took a target's app uid (Duck's or a picked app's) from another uid: track the process, queue a task_work that arms the (main) thread before it runs more user code. A commit that keeps the uid (every `execve()` of Duck's many shell helpers) is ignored |
| kprobe `wake_up_new_task` | a new thread (not a new process) of a tracked process: queue a task_work so it self-arms before it runs |
| module init | hot load while Duck is already running: track every live process with Duck's appid and arm each of their threads (up to 512) |
| arm time | dead armed entries are reaped here (process context), bounding memory without an exit hook; a thread is never armed twice |
| module exit | drop both kprobes, wait for queued task_works (module code) to run, then unregister every breakpoint — `rmmod` works at runtime |

Breakpoints are deliberately **not** perf-inherited (`attr.inherit`): a fork
child that Duck traces to read and write its debug slots
(`hwdebug_observation.cpp`, six `NT_ARM_HW_BREAK` slots via `PTRACE_SETREGSET`)
must find all of them free, or the sixth write fails with `ENOSPC` and Duck
reports an anomaly.

**Context safety:** the breakpoint handler and both kprobe pre-handlers run in
atomic context, so they only touch a small spinlock-guarded tgid-state table and
do nofault user copies; everything that can sleep (register/unregister of
breakpoints) runs in process or task_work context under a mutex.

### Breakpoint address

The VA of `i2d_ASN1_OCTET_STRING` is identical in every zygote child (APEX libs
are mapped once in zygote and inherited copy-on-write), so the userspace helper
`helper/jni/rkpvb_va.c` reads **zygote64**'s own maps + the ELF dynsym of the
conscrypt `libcrypto.so` (or `libjavacrypto.so` when BoringSSL is linked static)
and prints the VA. The loader passes it as `bp_addr`. The helper must run after
zygote is up, i.e. not at `post-fs-data` — which is why loading is done after
boot, on demand (and is also why hot load is natural here).

### Load at boot

`service.sh` runs `rkpvb_lkm.sh boot` in the background, only when
`/data/adb/rkp_mfr_auto.vb_lkm_auto` exists. It runs shortly after
`sys.boot_completed`, which on a phone with a lock screen is **before the first
unlock**: credential-encrypted storage (`/data/data` = `/data/user/0`) is still
locked and package folder names there do not resolve. The first build read
Duck's uid from `/data/data/<pkg>`, so at boot it always got `no-duck` and quit
silently. The uid now comes from `/data/system/packages.list` (then
`/data/user_de/0/<pkg>`, device-encrypted), both readable at the lock screen.

Boot mode retries every 5 s for about a minute on `no-duck`/`no-va`, writes its
result to `/data/adb/rkp_mfr_auto.vb_lkm_boot` (`status` prints it as
`RKPVB_BOOT`, the WebUI as *At last boot*), and keeps a guard file
(`rkp_mfr_auto.vb_lkm_guard`) from just before `insmod` until 15 s after a
successful load. Finding the guard at the next boot means that boot died while
loading: boot mode deletes the opt-in flag instead of loading, and reports
`boot-guard`.

## Build / CI

Objects are built on GitHub-hosted runners (this repo is public):

- `lkm` matrix job — one `rkpvb.ko` per GKI KMI in `ghcr.io/ylarod/ddk-min:<kmi>-<tag>`, cached on `lkm/kernel/**`; a KMI without an image or that fails to compile is skipped;
- `loader` job — `maxsteeel/lkmloader` built with `zig cc`;
- `build` job — builds the VA helper with the runner's NDK and stages the objects, loader and helper into `module/lkm/` for the flashable zip.

Nothing is committed prebuilt; the committed tree carries only sources and
`module/lkm/ko/.gitkeep`.

### Custom GKI kernels (KMI by hand, or made from the boot image)

A custom kernel from a GKI branch whose `uname -r` leaves out the KMI gets no object
from the automatic choice. `rkpvb_lkm.sh setkmi <kmi>` pins one of the built-in
objects instead (`/data/adb/rkp_mfr_auto.vb_lkm_kmi`). `rkpvb_lkm.sh make <partition|file>`
reads the kernel out of the boot image (header v0 to v4; LZ4 unpacked by the helper,
gzip by the phone's zcat; init_boot carries none, so its slot's boot is read), takes
its release and the module vermagic string from the kernel image, refuses a kernel
that is not the running one, and writes the KMI's built-in object again with that
exact vermagic (`rkpvb_va --ko-vermagic`, the same .modinfo rewrite lkmloader does)
at every load, so the made object never goes stale across module updates.

### Other kernels (a fork builds its own)

Every other kernel (non-GKI 4.9 to 5.4, custom configs, KMIs newer than the
module) gets an object built against its own source in the user's fork:
`rkpvb_lkm.sh dump` writes the kernel's release, compiler, kallsyms-derived
capabilities and `/proc/config.gz` to Download; `.github/workflows/custom-lkm.yml`
runs `tools/custom-lkm/build.sh` on it (matching AOSP clang or GCC 4.9, the
phone's config, `modules_prepare` only, so no symbol CRCs; `UTS_RELEASE` set to
the phone's `uname -r`); `rkpvb_lkm.sh install` takes the result only when it is
an arm64 `rkpvb` object whose vermagic starts with that `uname -r`, keeps it in
`/data/adb/rkp_mfr_auto_lkm/custom.ko`, and refuses to load it again once the
kernel changes. For those kernels the source compiles from 4.9 on (headers that
moved in 4.11, `task_work_add`'s bool before 5.10, no `untagged_addr` before
5.4), hooks through tracepoints (`task_rename`, `sched_process_fork`) when
kprobes are missing, and refuses to start when `task_struct` fields read back
inconsistently (`layout_ok`), so a build from the wrong source fails to load
instead of misbehaving. User guide: `docs/custom-lkm.md`.

## Credits

Kernel-module loading uses [maxsteeel/lkmloader](https://github.com/maxsteeel/lkmloader),
which patches vermagic and resolves unexported symbols from `/proc/kallsyms` so a
generic GKI object inserts on an OEM kernel; see that project for its license.
DDK containers are [ylarod/ddk](https://github.com/ylarod/ddk).
