# RKP-Mfr-Auto-Match v0.4.8 (RKP vb_state kernel patch)

The `template/rkpvb/` kernel objects, VA helper and lkmloader binary are taken
from the upstream release `v0.4.8` of
[Najip/RKP-Mfr-Auto-Match](https://github.com/Najip/RKP-Mfr-Auto-Match),
commit `5ecd4641fe77a75a74fbfe10b681d999bf6454cd`.

`template/rkpvb/rkpvb_lkm.sh` is the OMK-specific adaptation of the upstream
loader script: it keeps state under `/data/misc/keystore/omk/data/rkp_vb/`,
exposes the WebUI protocol (`status`, `enable`, `disable`, `apps-*`) and the
boot hook (`boot`). The adaptation contains GPL-3.0 code from the upstream
script.

## Shipped assets

- `template/rkpvb/ko/android{K}-{ver}.ko`: per-KMI GKI objects built in the
  upstream `ddk-min` containers from `lkm/kernel/` at `v0.4.8`.
- `template/rkpvb/helper/arm64-v8a/rkpvb_va`: built from
  `lkm/helper/jni/` with the Android NDK (`ndk-build`).
- `template/rkpvb/lkmloader`: built from
  [maxsteeel/lkmloader](https://github.com/maxsteeel/lkmloader) at commit
  `3eb5767fb6c74c2a0cac92cf44111bbdb8b8df55` with `zig cc`, following the
  upstream workflow.
- `template/rkpvb/LICENSE`: GPL-3.0 text.

## Vendored sources

- `lkm/kernel/`, `lkm/helper/jni/`, `lkm/DESIGN.md`: exact `v0.4.8` sources.
- `lkmloader/`: upstream lkmloader source and license at the commit above.

## Licenses

RKP-Mfr-Auto-Match is distributed as GPL-3.0-only. The kernel module sources
(`lkm/kernel/*`) carry `SPDX-License-Identifier: GPL-2.0`; lkmloader is
GPL-3.0. The adapted OMK script is distributed under GPL-3.0. See
`LICENSE` (RKP-Mfr-Auto-Match) and `lkmloader/LICENSE`.
