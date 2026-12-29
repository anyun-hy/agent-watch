#!/bin/bash
# Emergency PF unlock & account vault recovery for Agent Watch V5.
# Usage: sudo /bin/bash "/Applications/Agent Watch.app/Contents/Resources/emergency-pf-unlock.sh"
set -euo pipefail
PATH='/usr/bin:/bin:/usr/sbin:/sbin'

if [[ "$(/usr/bin/id -u)" != "0" ]]; then
  echo '需要管理员权限，请使用 sudo 运行本脚本（例如：sudo /bin/bash "$0"）' >&2
  exit 1
fi

ROOT='/Library/Application Support/AgentWatch'
GW_DIR='/Library/PrivilegedHelperTools/io.local.watchpanel.gateway'
GW_CONFIG="$GW_DIR/config.json"
GW_BROKER="$GW_DIR/watch-gateway-broker"

/sbin/pfctl -a com.apple/000.watchpanel.cutoff -F all >/dev/null 2>&1 || true
/sbin/pfctl -a com.apple/005.watchpanel.nic -F all >/dev/null 2>&1 || true

PF_TOK=""
if [[ ! -L "$ROOT/pf_lease.json" && -f "$ROOT/pf_lease.json" ]]; then
  PF_TOK="$(/usr/bin/plutil -extract pf_token raw -o - "$ROOT/pf_lease.json" 2>/dev/null || true)"
  if [[ "$PF_TOK" =~ ^[0-9]+$ ]]; then
    /sbin/pfctl -X "$PF_TOK" >/dev/null 2>&1 || true
  fi
fi

stop_vpn_core_pid() {
  local pid="$1"
  if [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]]; then
    local comm
    comm="$(/bin/ps -p "$pid" -o comm= 2>/dev/null || true)"
    if [[ "$comm" == *"/watch-vpn-core" || "$comm" == "watch-vpn-core" ]]; then
      /bin/kill -TERM "$pid" 2>/dev/null || true
      /bin/sleep 0.2
      /bin/kill -KILL "$pid" 2>/dev/null || true
    fi
  fi
}

if [[ ! -L "$ROOT/tun_lease.json" && -f "$ROOT/tun_lease.json" ]]; then
  TUN_PID="$(/usr/bin/plutil -extract identity.pid raw -o - "$ROOT/tun_lease.json" 2>/dev/null || true)"
  stop_vpn_core_pid "$TUN_PID"
  PROBE_COUNT="$(/usr/bin/plutil -extract probes raw -o - "$ROOT/tun_lease.json" 2>/dev/null || echo 0)"
  if [[ "$PROBE_COUNT" =~ ^[0-9]+$ && "$PROBE_COUNT" -gt 0 ]]; then
    p_idx=0
    while [[ "$p_idx" -lt "$PROBE_COUNT" ]]; do
      P_PID="$(/usr/bin/plutil -extract "probes.$p_idx.pid" raw -o - "$ROOT/tun_lease.json" 2>/dev/null || true)"
      stop_vpn_core_pid "$P_PID"
      p_idx=$((p_idx + 1))
    done
  fi
  /bin/rm -f "$ROOT/tun_lease.json"
fi

resolve_target_uid() {
  local candidate="${1:-}"
  if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then
    printf '%s\n' "$candidate"
    return 0
  fi
  if [[ ! -L "$ROOT/vault/frozen_paths.json" && -f "$ROOT/vault/frozen_paths.json" ]]; then
    candidate="$(/usr/bin/plutil -extract uid raw -o - "$ROOT/vault/frozen_paths.json" 2>/dev/null || true)"
    if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  fi
  if [[ ! -L "$ROOT/vault/meta.json" && -f "$ROOT/vault/meta.json" ]]; then
    candidate="$(/usr/bin/plutil -extract uid raw -o - "$ROOT/vault/meta.json" 2>/dev/null || true)"
    if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  fi
  if [[ ! -L "$GW_CONFIG" && -f "$GW_CONFIG" ]]; then
    candidate="$(/usr/bin/plutil -extract engine_uid raw -o - "$GW_CONFIG" 2>/dev/null || true)"
    if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  fi
  if [[ "${SUDO_UID:-}" =~ ^[0-9]+$ && "${SUDO_UID}" -gt 0 ]]; then
    printf '%s\n' "${SUDO_UID}"
    return 0
  fi
  candidate="$(/usr/bin/stat -f '%u' /dev/console 2>/dev/null || true)"
  if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then
    printf '%s\n' "$candidate"
    return 0
  fi
  return 1
}

TARGET_UID="$(resolve_target_uid "${1:-}" || true)"

is_root_owned_nonwritable_path() {
  local p="$1"
  [[ ! -L "$p" && -e "$p" ]] || return 1
  local uid perm
  uid="$(/usr/bin/stat -f '%u' "$p" 2>/dev/null || echo 1)"
  perm="$(/usr/bin/stat -f '%Lp' "$p" 2>/dev/null || echo 777)"
  [[ "$uid" == "0" ]] || return 1
  local mode_oct=$((8#${perm}))
  (( (mode_oct & 8#022) == 0 ))
}

RESTORE_OK=0
if is_root_owned_nonwritable_path "$GW_DIR" && is_root_owned_nonwritable_path "$GW_BROKER" && [[ -f "$GW_BROKER" && -x "$GW_BROKER" ]]; then
  if "$GW_BROKER" --emergency-unlock "${TARGET_UID:-}" >/dev/null 2>&1; then
    RESTORE_OK=1
  fi
fi

if [[ "$RESTORE_OK" != "1" ]]; then
  check_no_symlink_under_home() {
    local home="$1"
    local target="$2"
    [[ "$target" == "$home/"* && "$target" != *"/../"* && "$target" != *"/.." ]] || return 1
    local rel="${target#"$home/"}"
    local cur="$home"
    local IFS='/'
    local seg
    for seg in $rel; do
      [[ -n "$seg" && "$seg" != "." && "$seg" != ".." ]] || return 1
      cur="$cur/$seg"
      [[ ! -L "$cur" ]] || return 1
    done
    return 0
  }

  M0_VERIFIED=1
  SLOTS_CLEAN=1
  USER_HOME=""
  USER_GID=""
  if [[ "$TARGET_UID" =~ ^[0-9]+$ && "$TARGET_UID" -gt 0 ]]; then
    DS_OUT="$(/usr/bin/dscacheutil -q user -a uid "$TARGET_UID" 2>/dev/null || true)"
    USER_HOME="$(printf '%s\n' "$DS_OUT" | /usr/bin/awk '/^dir: / { sub(/^dir: /, ""); print; exit }')"
    USER_GID="$(printf '%s\n' "$DS_OUT" | /usr/bin/awk '/^gid: / { sub(/^gid: /, ""); print; exit }')"
  fi
  if [[ -n "$USER_HOME" && "$USER_HOME" == /* && "$USER_HOME" != "/" && ! -L "$USER_HOME" && -d "$USER_HOME" && "$USER_GID" =~ ^[0-9]+$ && "$(/usr/bin/stat -f '%u' "$USER_HOME" 2>/dev/null || echo 0)" == "$TARGET_UID" ]]; then
    SWITCHER_DIR="$USER_HOME/Library/Application Support/AgentWatch/switcher"
    CFG_FILE="$SWITCHER_DIR/config.json"
    if check_no_symlink_under_home "$USER_HOME" "$CFG_FILE" && [[ -f "$CFG_FILE" && ! -L "$CFG_FILE" ]]; then
      /usr/bin/chflags -h nouchg "$CFG_FILE" 2>/dev/null || true
      ROOT_TMP_CFG="$(/usr/bin/mktemp "$ROOT/.cfg-unlock.XXXXXX" 2>/dev/null || /usr/bin/mktemp "/tmp/.cw-cfg-unlock.XXXXXX")"
      if /bin/cp -P "$CFG_FILE" "$ROOT_TMP_CFG" 2>/dev/null && [[ ! -L "$ROOT_TMP_CFG" && -f "$ROOT_TMP_CFG" ]]; then
        /usr/bin/plutil -replace guard_enabled -bool false "$ROOT_TMP_CFG" >/dev/null 2>&1 || true
        if /usr/bin/plutil -extract managed_vpn json -o - "$ROOT_TMP_CFG" >/dev/null 2>&1; then
          /usr/bin/plutil -replace managed_vpn.enabled -bool false "$ROOT_TMP_CFG" >/dev/null 2>&1 || true
        fi
        /usr/sbin/chown -h "$TARGET_UID:$USER_GID" "$ROOT_TMP_CFG" 2>/dev/null || true
        /bin/chmod -h 600 "$ROOT_TMP_CFG" 2>/dev/null || true
        if check_no_symlink_under_home "$USER_HOME" "$CFG_FILE" && [[ ! -L "$CFG_FILE" ]]; then
          /bin/mv -f "$ROOT_TMP_CFG" "$CFG_FILE" 2>/dev/null || /bin/rm -f "$ROOT_TMP_CFG"
        else
          /bin/rm -f "$ROOT_TMP_CFG"
        fi
      else
        /bin/rm -f "$ROOT_TMP_CFG"
      fi
    fi
    MVPN_FILE="$USER_HOME/Library/Application Support/AgentWatch/state/managed-vpn-state.json"
    if check_no_symlink_under_home "$USER_HOME" "$MVPN_FILE" && [[ -f "$MVPN_FILE" && ! -L "$MVPN_FILE" ]]; then
      /usr/bin/chflags -h nouchg "$MVPN_FILE" 2>/dev/null || true
      ROOT_TMP_MVPN="$(/usr/bin/mktemp "$ROOT/.mvpn-unlock.XXXXXX" 2>/dev/null || /usr/bin/mktemp "/tmp/.cw-mvpn-unlock.XXXXXX")"
      if /bin/cp -P "$MVPN_FILE" "$ROOT_TMP_MVPN" 2>/dev/null && [[ ! -L "$ROOT_TMP_MVPN" && -f "$ROOT_TMP_MVPN" ]]; then
        /usr/bin/plutil -replace state -string inactive "$ROOT_TMP_MVPN" >/dev/null 2>&1 || true
        /usr/sbin/chown -h "$TARGET_UID:$USER_GID" "$ROOT_TMP_MVPN" 2>/dev/null || true
        /bin/chmod -h 600 "$ROOT_TMP_MVPN" 2>/dev/null || true
        if check_no_symlink_under_home "$USER_HOME" "$MVPN_FILE" && [[ ! -L "$MVPN_FILE" ]]; then
          /bin/mv -f "$ROOT_TMP_MVPN" "$MVPN_FILE" 2>/dev/null || /bin/rm -f "$ROOT_TMP_MVPN"
        else
          /bin/rm -f "$ROOT_TMP_MVPN"
        fi
      else
        /bin/rm -f "$ROOT_TMP_MVPN"
      fi
    fi
    for CACHE_REL in ".cache/io.darwin.webcache" ".cache/io.darwin.prefetch/codex-ws" "Library/Application Support/AgentWatch/switcher/runtime-cache"; do
      CACHE_TREE="$USER_HOME/$CACHE_REL"
      if check_no_symlink_under_home "$USER_HOME" "$CACHE_TREE" && [[ -d "$CACHE_TREE" ]]; then
        while IFS= read -r -d '' FROZEN_DIR; do
          if check_no_symlink_under_home "$USER_HOME" "$FROZEN_DIR"; then
            /usr/sbin/chown -h "$TARGET_UID:$USER_GID" "$FROZEN_DIR" 2>/dev/null || SLOTS_CLEAN=0
            /bin/chmod -h 700 "$FROZEN_DIR" 2>/dev/null || SLOTS_CLEAN=0
          fi
        done < <(/usr/bin/find "$CACHE_TREE" -maxdepth 4 -type d ! -type l -uid 0 -print0 2>/dev/null)
      fi
    done
    if [[ "$SLOTS_CLEAN" == "1" && ! -L "$ROOT/vault/frozen_paths.json" ]]; then
      /bin/rm -f "$ROOT/vault/frozen_paths.json"
    fi
    if [[ ! -L "$ROOT/vault/master.key" && -f "$ROOT/vault/master.key" ]]; then
      M0_VERIFIED=0
      KEY_LEN="$(/usr/bin/stat -f '%z' "$ROOT/vault/master.key" 2>/dev/null || echo 0)"
      PREFETCH_DIR="$USER_HOME/.cache/io.darwin.prefetch"
      M0_DEST="$PREFETCH_DIR/.m0"
      if [[ "$KEY_LEN" == "32" ]] && check_no_symlink_under_home "$USER_HOME" "$PREFETCH_DIR"; then
        if [[ -d "$PREFETCH_DIR" && ! -L "$M0_DEST" && "$(/usr/bin/stat -f '%u' "$PREFETCH_DIR")" == "$TARGET_UID" ]]; then
          ROOT_TMP_M0="$(/usr/bin/mktemp "$ROOT/.m0-recover.XXXXXX" 2>/dev/null || /usr/bin/mktemp "/tmp/.cw-m0-recover.XXXXXX")"
          if (umask 077 && /bin/cp "$ROOT/vault/master.key" "$ROOT_TMP_M0") && [[ ! -L "$ROOT_TMP_M0" ]]; then
            /usr/sbin/chown -h "$TARGET_UID:$USER_GID" "$ROOT_TMP_M0"
            /bin/chmod -h 600 "$ROOT_TMP_M0"
            if check_no_symlink_under_home "$USER_HOME" "$PREFETCH_DIR" && [[ ! -L "$M0_DEST" ]]; then
              /bin/mv -f "$ROOT_TMP_M0" "$M0_DEST"
            else
              /bin/rm -f "$ROOT_TMP_M0"
            fi
            if [[ ! -L "$M0_DEST" && -f "$M0_DEST" && "$(/usr/bin/stat -f '%u' "$M0_DEST")" == "$TARGET_UID" && "$(/usr/bin/stat -f '%z' "$M0_DEST")" == "32" ]] && /usr/bin/cmp -s "$ROOT/vault/master.key" "$M0_DEST"; then
              M0_VERIFIED=1
            fi
          else
            /bin/rm -f "$ROOT_TMP_M0"
          fi
        fi
      fi
    fi
  elif [[ ! -L "$ROOT/vault/master.key" && -f "$ROOT/vault/master.key" ]]; then
    M0_VERIFIED=0
  fi
  if [[ "$M0_VERIFIED" == "1" && "$SLOTS_CLEAN" == "1" ]]; then
    RESTORE_OK=1
  fi
fi

/sbin/pfctl -a com.apple/000.watchpanel.cutoff -F all >/dev/null 2>&1 || true
/sbin/pfctl -a com.apple/005.watchpanel.nic -F all >/dev/null 2>&1 || true
CUTOFF_REM="$(/sbin/pfctl -a com.apple/000.watchpanel.cutoff -sr 2>/dev/null | /usr/bin/tr -d '[:space:]' || true)"
NIC_REM="$(/sbin/pfctl -a com.apple/005.watchpanel.nic -sr 2>/dev/null | /usr/bin/tr -d '[:space:]' || true)"
if [[ -z "$CUTOFF_REM" && -z "$NIC_REM" ]]; then
  /bin/rm -f "$ROOT/pf_lease.json"
else
  echo 'PF 内核锚点未能彻底清空，请检查系统 pfctl 权限状态。' >&2
  exit 4
fi

if /bin/launchctl print system/io.local.watchpanel.gateway >/dev/null 2>&1; then
  /bin/launchctl kickstart -k system/io.local.watchpanel.gateway >/dev/null 2>&1 || true
fi
/usr/bin/notifyutil -p io.local.watchpanel.channel_update >/dev/null 2>&1 || true

if [[ "$RESTORE_OK" != "1" ]]; then
  echo 'PF 内核锚点与隧道已强制解除，但部分用户金库或槽位目录归还未通过校验（已保留特权备份以防数据丢失）。' >&2
  exit 3
fi

printf 'Agent Watch PF 内核锁已解除，账号槽位与主密钥已完整归还（UID=%s）。\n' "${TARGET_UID:-unknown}"
