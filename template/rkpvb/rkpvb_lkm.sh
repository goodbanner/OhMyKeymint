#!/system/bin/sh
# rkpvb_lkm.sh - integrate RKP-Mfr-Auto-Match's vb_state kernel patch into
# CustomMyKeymint (OMK).
#
# The kernel object in ko/ sets a per-task CPU hardware breakpoint on the
# threads of Duck Detector and the apps picked in the OMK WebUI, and rewrites
# the RKP ProvisioningInfo map[8] (vb_state) they read to "green" without
# changing the signed certificate. The signed value is untouched; only what
# these apps read in their own process changes.
#
# State lives under the OMK data directory:
#   /data/misc/keystore/omk/data/rkp_vb/
#     auto        load at every boot (WebUI switch)
#     apps        packages picked in the OMK app management page
#     boot        last boot attempt result
#     guard       bootloop guard while a load is in flight
#     loaded      checksum/path of the object currently loaded
#     lkm/        installed/made objects (kept across module updates)
#
# Commands used by the WebUI:
#   status                     RKPVB_* lines
#   enable | disable           kernel patch switch (hotloads/unloads)
#   apps-list                  picked packages, one per line
#   apps-add <pkg>             add a package and sync the loaded object
#   apps-remove <pkg>          remove a package and sync the loaded object
#   apps-clear                 clear the picked list
# And by service.sh:
#   boot                       load when the switch is on (bootloop guarded)
#
# Portions come from RKP-Mfr-Auto-Match (GPL-3.0), see
# third_party/rkpvb/README.md. Keep this script POSIX sh: it runs under the
# root manager's busybox sh at boot and Android's sh from the WebUI.

MODDIR="${0%/*}"
[ "$MODDIR" = "$0" ] && MODDIR="."
KODIR="$MODDIR/ko"
LOADER="$MODDIR/lkmloader"
HELPERDIR="$MODDIR/helper"

DUCK_PKG="com.eltavine.duckdetector"
MODNAME="rkpvb"

STATE_DIR="${RKPVB_TEST_STATE:-/data/misc/keystore/omk/data/rkp_vb}"
AUTOFLAG="$STATE_DIR/auto"
BOOTSTATE="$STATE_DIR/boot"
GUARD="$STATE_DIR/guard"
VB_APPS="$STATE_DIR/apps"
LKMDIR="$STATE_DIR/lkm"
CUSTOM_KO="$LKMDIR/custom.ko"
KMI_PICK="$STATE_DIR/kmi"
LOADED="$STATE_DIR/loaded"
LOADED_KO="$LKMDIR/loaded.ko"

PROC_MODULES="${RKPVB_TEST_PROC_MODULES:-/proc/modules}"
PARAMS="${RKPVB_TEST_PARAMS:-/sys/module/$MODNAME/parameters}"

kmi_of() {
  _ver=$(printf '%s' "$1" | grep -oE '^[0-9]+\.[0-9]+' | head -n 1)
  _and=$(printf '%s' "$1" | grep -oE 'android[0-9]+' | head -n 1)
  [ -n "$_ver" ] && [ -n "$_and" ] && printf '%s-%s' "$_and" "$_ver"
}
kernel_release() { printf '%s' "${RKPVB_TEST_RELEASE:-$(uname -r)}"; }
detect_kmi() { kmi_of "$(kernel_release)"; }
valid_kmi() {
  case "$1" in android[0-9]*-[0-9]*.[0-9]*) ;; *) return 1 ;; esac
  case "$1" in *[!a-z0-9.-]*|*..*) return 1 ;; esac
}
builtin_kmis() { for _f in "$KODIR"/*.ko; do [ -f "$_f" ] && { _n=${_f##*/}; printf '%s\n' "${_n%.ko}"; }; done | sort | tr '\n' ' ' | sed 's/ $//'; }
pinned_kmi() {
  _p=$(head -n 1 "$KMI_PICK" 2>/dev/null)
  valid_kmi "$_p" && [ -f "$KODIR/$_p.ko" ] && printf '%s' "$_p"
}
effective_kmi() { _e=$(pinned_kmi); [ -n "$_e" ] && { printf '%s' "$_e"; return; }; detect_kmi; }

detect_abi() {
  case "$(uname -m)" in
    aarch64|arm64) echo arm64-v8a ;;
    armv8l|armv7l|arm) echo armeabi-v7a ;;
    *) echo "$(uname -m)" ;;
  esac
}

run_helper() {
  _h="${RKPVB_TEST_HELPER:-$HELPERDIR/$(detect_abi)/rkpvb_va}"
  [ -x "$_h" ] || chmod 0755 "$_h" 2>/dev/null
  [ -f "$_h" ] || return 1
  "$_h" "$@"
}
ko_get() { run_helper --ko "$1" 2>/dev/null | sed -n "s/^KO_$2=//p" | head -n 1; }
ko_release() { _v=$(ko_get "$1" VERMAGIC); printf '%s' "${_v%% *}"; }

is_loaded() { grep -q "^$MODNAME " "$PROC_MODULES" 2>/dev/null; }
ko_sum() { cksum < "$1" 2>/dev/null | awk '{ print $1 "-" $2 }'; }
do_rmmod() { if [ -n "${RKPVB_TEST_INSMOD:-}" ]; then "$RKPVB_TEST_INSMOD" rmmod; else rmmod "$MODNAME" 2>/dev/null; fi; }
guard_off_later() { ( sleep "${RKPVB_GUARD_SECS:-15}"; rm -f "$GUARD" ) </dev/null >/dev/null 2>&1 & }

# Duck's uid. Empty when Duck is not installed. packages.list and the
# device-encrypted folder are readable before the first unlock.
resolve_uid() {
  [ -n "${RKPVB_TEST_UID:-}" ] && { printf '%s' "$RKPVB_TEST_UID"; return; }
  _list="${RKPVB_TEST_PKGLIST:-/data/system/packages.list}"
  if [ -n "${RKPVB_TEST_PKGDIR:-}" ]; then
    _dirs="$RKPVB_TEST_PKGDIR"
  else
    _dirs="/data/user_de/0/$DUCK_PKG /data/data/$DUCK_PKG"
  fi
  if [ -n "$_list" ] && [ -r "$_list" ]; then
    while read -r _p _u _rest; do
      if [ "$_p" = "$DUCK_PKG" ]; then
        case "$_u" in ''|*[!0-9]*) ;; *) printf '%s' "$_u"; return 0 ;; esac
      fi
    done < "$_list"
  fi
  for _dir in $_dirs; do
    [ -d "$_dir" ] || continue
    _u=$(stat -c '%u' "$_dir" 2>/dev/null)
    case "$_u" in ''|*[!0-9]*) ;; *) printf '%s' "$_u"; return 0 ;; esac
  done
  return 1
}

# uid:package pairs for the picked packages, at most 32, from packages.list.
apps_param() {
  _list="${RKPVB_TEST_PKGLIST:-/data/system/packages.list}"
  [ -f "$VB_APPS" ] && [ -r "$_list" ] || return 0
  _want=" "
  while read -r _p _rest; do
    case "$_p" in ''|"$DUCK_PKG"|*[!A-Za-z0-9._]*) continue ;; esac
    _want="$_want$_p "
  done < "$VB_APPS"
  [ "$_want" = " " ] && return 0
  _out=""; _n=0
  while read -r _p _u _rest; do
    case "$_want" in *" $_p "*) ;; *) continue ;; esac
    case "$_u" in ''|*[!0-9]*) continue ;; esac
    _out="$_out${_out:+,}$_u:$_p"; _n=$((_n + 1))
    [ "$_n" -ge 32 ] && break
  done < "$_list"
  printf '%s' "$_out"
}

resolve_va() {
  [ -n "${RKPVB_TEST_VA:-}" ] && { printf '%s' "$RKPVB_TEST_VA"; return; }
  _z=$(pidof zygote64 2>/dev/null); [ -n "$_z" ] || _z=$(pidof zygote 2>/dev/null)
  _z=${_z%% *}
  [ -n "$_z" ] || return 1
  run_helper "$_z" 2>/dev/null
}

pick_ko() {
  if [ -f "$CUSTOM_KO" ]; then
    _ko="$CUSTOM_KO"
    if [ "$(ko_release "$_ko")" != "$(kernel_release)" ]; then echo "RKPVB_STATE=custom-mismatch"; return 1; fi
    return 0
  fi
  _kmi=$(effective_kmi)
  if [ -z "$_kmi" ]; then echo "RKPVB_STATE=no-kmi"; return 1; fi
  _ko="$KODIR/$_kmi.ko"
  if [ ! -f "$_ko" ]; then echo "RKPVB_STATE=no-ko"; return 1; fi
}

cmd_load() {
  _dbg=${1:-0}
  if [ -n "${RKPVB_TEST:-}" ] && [ -z "${RKPVB_TEST_INSMOD:-}" ]; then echo "RKPVB_STATE=test-skip"; return 0; fi

  _uid=$(resolve_uid)
  _apps=$(apps_param)
  if [ -z "${_anyway:-}" ] && [ -z "$_uid" ] && [ -z "$_apps" ]; then
    echo "RKPVB_STATE=no-duck"; return 1
  fi

  pick_ko || return 1

  _va=$(resolve_va)
  if [ -z "$_va" ]; then echo "RKPVB_STATE=no-va"; return 1; fi
  if [ -n "${RKPVB_TEST_DRYLOAD:-}" ]; then echo "RKPVB_STATE=would-load"; echo "RKPVB_KO=$_ko"; return 0; fi

  [ -f "$LOADER" ] && chmod 0755 "$LOADER" 2>/dev/null
  if is_loaded; then do_rmmod; fi

  _args="bp_addr=$_va duck_uid=${_uid:--1} debug=$_dbg"
  # lkmloader passes at most ~1000 bytes of parameters: a long list loads with
  # the entries that fit, and the whole list follows through the parameter
  # file right after the load (as sync does).
  _first=$_apps
  while [ "${#_first}" -gt 900 ]; do _first=${_first%,*}; done
  [ -n "$_first" ] && _args="$_args apps=$_first"

  if [ -n "${RKPVB_TEST_INSMOD:-}" ]; then
    if "$RKPVB_TEST_INSMOD" insmod "$_ko" $_args && is_loaded; then echo "RKPVB_STATE=loaded"; else echo "RKPVB_STATE=load-failed"; return 1; fi
  elif [ -x "$LOADER" ] && "$LOADER" "$_ko" $_args >/dev/null 2>&1 && is_loaded; then
    echo "RKPVB_STATE=loaded"
  elif insmod "$_ko" $_args 2>/dev/null && is_loaded; then
    echo "RKPVB_STATE=loaded-insmod"
  else
    echo "RKPVB_STATE=load-failed"
    return 1
  fi
  [ "$_first" != "$_apps" ] && printf '%s\n' "$_apps" > "$PARAMS/apps" 2>/dev/null
  mkdir -p "$LKMDIR" 2>/dev/null
  echo "$(ko_sum "$_ko") $_ko" > "$LOADED"; chmod 0600 "$LOADED" 2>/dev/null
  [ "$_ko" = "$LOADED_KO" ] || cp -f "$_ko" "$LOADED_KO" 2>/dev/null
  echo "RKPVB_UID=${_uid:-none}"
  echo "RKPVB_VA=$_va"
}

cmd_sync() {
  if ! is_loaded; then echo "RKPVB_SYNC=off"; return 0; fi
  if [ ! -e "$PARAMS/apps" ]; then
    _st=$(cmd_load 0 | sed -n 's/^RKPVB_STATE=//p' | head -n 1)
    case "$_st" in loaded*) echo "RKPVB_SYNC=reloaded" ;; *) echo "RKPVB_SYNC=failed"; return 1 ;; esac
    return 0
  fi
  if printf '%s\n' "$(apps_param)" > "$PARAMS/apps" 2>/dev/null; then
    echo "RKPVB_SYNC=ok"
  else
    echo "RKPVB_SYNC=failed"; return 1
  fi
}

cmd_boot() {
  if [ -f "$GUARD" ]; then
    rm -f "$GUARD" "$AUTOFLAG"
    echo "boot-guard" > "$BOOTSTATE"; chmod 0600 "$BOOTSTATE" 2>/dev/null
    echo "RKPVB_STATE=boot-guard"
    return 1
  fi
  echo "pending" > "$BOOTSTATE"; chmod 0600 "$BOOTSTATE" 2>/dev/null
  _try=0
  while :; do
    touch "$GUARD"
    _st=$(cmd_load 0 | sed -n 's/^RKPVB_STATE=//p' | head -n 1)
    _st=${_st:-load-failed}
    case "$_st" in
      loaded|loaded-insmod)
        echo "$_st" > "$BOOTSTATE"; chmod 0600 "$BOOTSTATE" 2>/dev/null
        echo "RKPVB_STATE=$_st"
        sleep "${RKPVB_GUARD_SECS:-15}"
        rm -f "$GUARD"
        return 0
        ;;
    esac
    rm -f "$GUARD"
    _try=$((_try + 1))
    case "$_st" in
      no-duck|no-va)
        if [ "$_try" -lt "${RKPVB_BOOT_TRIES:-12}" ]; then
          sleep "${RKPVB_RETRY_SECS:-5}"
          continue
        fi
        ;;
    esac
    echo "$_st" > "$BOOTSTATE"; chmod 0600 "$BOOTSTATE" 2>/dev/null
    echo "RKPVB_STATE=$_st"
    return 1
  done
}

cmd_unload() {
  if [ -n "${RKPVB_TEST:-}" ] && [ -z "${RKPVB_TEST_INSMOD:-}" ]; then echo "RKPVB_STATE=test-skip"; return 0; fi
  do_rmmod
  if is_loaded; then echo "RKPVB_STATE=still-loaded"; return 1; fi
  rm -f "$LOADED" "$LOADED_KO"
  echo "RKPVB_STATE=unloaded"
}

cmd_hotload() {
  touch "$GUARD"
  _out=$(cmd_load "${1:-0}"); _rc=$?
  printf '%s\n' "$_out"
  if [ "$_rc" = 0 ] && is_loaded; then guard_off_later; else rm -f "$GUARD"; fi
  return "$_rc"
}

cmd_enable() {
  case "$(detect_abi)" in
    arm64-v8a) ;;
    *) echo "RKPVB_STATE=unsupported-abi"; echo "RKPVB_ENABLE=failed"; return 1 ;;
  esac
  mkdir -p "$STATE_DIR" 2>/dev/null; chmod 0700 "$STATE_DIR" 2>/dev/null
  touch "$AUTOFLAG"; chmod 0600 "$AUTOFLAG" 2>/dev/null
  _anyway=1
  _out=$(cmd_hotload 0); _rc=$?
  _anyway=""
  printf '%s\n' "$_out"
  if [ "$_rc" = 0 ] && is_loaded; then
    echo "RKPVB_ENABLE=ok"
    return 0
  fi
  rm -f "$AUTOFLAG" "$GUARD"
  echo "RKPVB_ENABLE=failed"
  return 1
}

cmd_disable() {
  rm -f "$AUTOFLAG" "$GUARD"
  cmd_unload
  echo "RKPVB_DISABLE=ok"
}

cmd_probe() {
  if is_loaded; then
    echo "RKPVB_PROBE=ok"; echo "RKPVB_PROBE_HOW=loaded"
  else
    _anyway=1
    _st=$(cmd_hotload 0 | sed -n 's/^RKPVB_STATE=//p' | head -n 1)
    _anyway=""
    case "$_st" in
      loaded|loaded-insmod) echo "RKPVB_PROBE=ok"; echo "RKPVB_PROBE_HOW=hotload" ;;
      *) echo "RKPVB_PROBE=fail"; echo "RKPVB_PROBE_WHY=${_st:-load-failed}"; return 1 ;;
    esac
  fi
  touch "$AUTOFLAG"; rm -f "$BOOTSTATE"
  echo "RKPVB_PROBE_AUTO=1"
}

cmd_status() {
  _kmi=$(effective_kmi)
  _kmi_auto=$(detect_kmi)
  echo "RKPVB_KMI=$_kmi"
  echo "RKPVB_KMI_AUTO=$_kmi_auto"
  echo "RKPVB_KMIS=$(builtin_kmis)"
  echo "RKPVB_RELEASE=$(kernel_release)"
  echo "RKPVB_ABI=$(detect_abi)"
  if [ -f "$CUSTOM_KO" ]; then
    echo "RKPVB_KO=$CUSTOM_KO"
    echo "RKPVB_SRC=custom"
  elif [ -n "$_kmi" ] && [ -f "$KODIR/$_kmi.ko" ]; then
    echo "RKPVB_KO=$KODIR/$_kmi.ko"
    echo "RKPVB_SRC=builtin"
  else
    echo "RKPVB_KO="
    echo "RKPVB_SRC=none"
  fi
  if [ -f "$AUTOFLAG" ]; then echo "RKPVB_AUTO=1"; else echo "RKPVB_AUTO=0"; fi
  if [ "$(detect_abi)" = arm64-v8a ] && [ -n "$_kmi" ] && { [ -f "$CUSTOM_KO" ] || [ -f "$KODIR/$_kmi.ko" ]; }; then
    echo "RKPVB_SUPPORTED=1"
  else
    echo "RKPVB_SUPPORTED=0"
  fi
  if [ -f "$BOOTSTATE" ]; then
    _b=$(head -n 1 "$BOOTSTATE" 2>/dev/null)
    echo "RKPVB_BOOT=${_b:-none}"
  else
    echo "RKPVB_BOOT=none"
  fi
  if [ -n "${RKPVB_TEST:-}" ]; then echo "RKPVB_STATE=test"; return 0; fi
  _uid=$(resolve_uid); echo "RKPVB_UID=${_uid:-none}"
  _apps=$(apps_param); _n=0
  [ -n "$_apps" ] && _n=$(printf '%s' "$_apps" | tr ',' '\n' | grep -c .)
  echo "RKPVB_APPS=$_n"
  if is_loaded; then
    echo "RKPVB_STATE=loaded"
    if [ -r "$PARAMS/patched" ]; then echo "RKPVB_PATCHED=$(cat "$PARAMS/patched" 2>/dev/null)"; fi
  else
    echo "RKPVB_STATE=off"
  fi
}

plain_package() {
  case "$1" in
    ''|.*|*..*|*[!A-Za-z0-9._]*) return 1 ;;
    *.*) return 0 ;;
    *) return 1 ;;
  esac
}

cmd_apps_list() {
  [ -f "$VB_APPS" ] || return 0
  while read -r _p _rest; do
    plain_package "$_p" && printf '%s\n' "$_p"
  done < "$VB_APPS"
}

cmd_apps_add() {
  _p=$1
  plain_package "$_p" || { echo "RKPVB_APPS_SAVE=bad-package"; return 1; }
  mkdir -p "$STATE_DIR" 2>/dev/null; chmod 0700 "$STATE_DIR" 2>/dev/null
  if [ -f "$VB_APPS" ] && grep -qx "$_p" "$VB_APPS" 2>/dev/null; then
    cmd_sync >/dev/null
    echo "RKPVB_APPS_SAVE=ok"
    return 0
  fi
  _n=0
  [ -f "$VB_APPS" ] && _n=$(grep -c . "$VB_APPS" 2>/dev/null)
  case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
  if [ "$_n" -ge 32 ]; then echo "RKPVB_APPS_SAVE=too-many"; return 1; fi
  _tmp="$VB_APPS.new.$$"
  { [ -f "$VB_APPS" ] && grep . "$VB_APPS"; printf '%s\n' "$_p"; } > "$_tmp" && chmod 0600 "$_tmp" && mv -f "$_tmp" "$VB_APPS" || {
    rm -f "$_tmp"; echo "RKPVB_APPS_SAVE=write-failed"; return 1
  }
  cmd_sync >/dev/null
  echo "RKPVB_APPS_SAVE=ok"
}

cmd_apps_remove() {
  _p=$1
  plain_package "$_p" || { echo "RKPVB_APPS_SAVE=bad-package"; return 1; }
  if [ -f "$VB_APPS" ]; then
    _tmp="$VB_APPS.new.$$"
    awk -v p="$_p" '$0 != p' "$VB_APPS" > "$_tmp" && chmod 0600 "$_tmp" && mv -f "$_tmp" "$VB_APPS" || {
      rm -f "$_tmp"; echo "RKPVB_APPS_SAVE=write-failed"; return 1
    }
  fi
  cmd_sync >/dev/null
  echo "RKPVB_APPS_SAVE=ok"
}

cmd_apps_clear() {
  mkdir -p "$STATE_DIR" 2>/dev/null
  : > "$VB_APPS" && chmod 0600 "$VB_APPS"
  cmd_sync >/dev/null
  echo "RKPVB_APPS_SAVE=ok"
}

case "$1" in
  kmi)    detect_kmi ;;
  va)     resolve_va ;;
  load)   cmd_load "$2" ;;
  hotload) cmd_hotload "$2" ;;
  boot)   cmd_boot ;;
  enable) cmd_enable ;;
  disable) cmd_disable ;;
  unload) cmd_unload ;;
  status) cmd_status ;;
  sync)   cmd_sync ;;
  probe)  cmd_probe ;;
  apps-list) cmd_apps_list ;;
  apps-add) cmd_apps_add "$2" ;;
  apps-remove) cmd_apps_remove "$2" ;;
  apps-clear) cmd_apps_clear ;;
  *) echo "usage: rkpvb_lkm.sh status|enable|disable|sync|boot|hotload|unload|apps-list|apps-add <pkg>|apps-remove <pkg>|apps-clear" >&2; exit 2 ;;
esac
exit 0
