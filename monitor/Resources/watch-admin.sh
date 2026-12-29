#!/bin/bash
# Fixed privileged operations. Installed root:wheel, 0755; never source user files.
set -euo pipefail
PATH='/usr/bin:/bin:/usr/sbin:/sbin'
[[ "$(id -u)" == 0 ]] || { echo 'Administrator authorization required' >&2; exit 1; }
ROOT='/Library/Application Support/AgentWatch'
PLIST='/Library/LaunchDaemons/io.local.watchpanel.timezone.plist'
LEGACY_ROOT='/Library/Application Support/ClaudeWatch'
LEGACY_PLIST='/Library/LaunchDaemons/io.local.claudewatch.timezone.plist'
TARGET="$ROOT/timezone.target"
[[ ! -L "$ROOT" && ! -L "$TARGET" && ! -L "$PLIST" ]] || exit 1
zone_valid() {
    [[ -n "$1" && "$1" != *..* && "$1" != /* && "$1" != *[!A-Za-z0-9_+/-]* &&
       -f "/var/db/timezone/zoneinfo/$1" ]]
}
retire_legacy_timezone() {
    if /bin/launchctl print system/io.local.claudewatch.timezone >/dev/null 2>&1; then
      /bin/launchctl bootout system/io.local.claudewatch.timezone || true
    fi
    if [[ ! -L "$LEGACY_PLIST" && -f "$LEGACY_PLIST" ]]; then
      /bin/rm -f "$LEGACY_PLIST"
    fi
    if [[ ! -L "$LEGACY_ROOT" && -d "$LEGACY_ROOT" ]]; then
      /bin/rm -f "$LEGACY_ROOT/timezone.target" "$LEGACY_ROOT/timezone.last-success" "$LEGACY_ROOT/claude-watch-admin.sh"
      /bin/rmdir "$LEGACY_ROOT" 2>/dev/null || true
    fi
}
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
resolve_target_uid() {
    local candidate="${1:-}"
    local gw_cfg='/Library/PrivilegedHelperTools/io.local.watchpanel.gateway/config.json'
    if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then printf '%s\n' "$candidate"; return 0; fi
    if [[ ! -L "$ROOT/vault/frozen_paths.json" && -f "$ROOT/vault/frozen_paths.json" ]]; then
      candidate="$(/usr/bin/plutil -extract uid raw -o - "$ROOT/vault/frozen_paths.json" 2>/dev/null || true)"
      if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then printf '%s\n' "$candidate"; return 0; fi
    fi
    if [[ ! -L "$ROOT/vault/meta.json" && -f "$ROOT/vault/meta.json" ]]; then
      candidate="$(/usr/bin/plutil -extract uid raw -o - "$ROOT/vault/meta.json" 2>/dev/null || true)"
      if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then printf '%s\n' "$candidate"; return 0; fi
    fi
    if [[ ! -L "$gw_cfg" && -f "$gw_cfg" ]]; then
      candidate="$(/usr/bin/plutil -extract engine_uid raw -o - "$gw_cfg" 2>/dev/null || true)"
      if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then printf '%s\n' "$candidate"; return 0; fi
    fi
    if [[ "${SUDO_UID:-}" =~ ^[0-9]+$ && "${SUDO_UID}" -gt 0 ]]; then printf '%s\n' "${SUDO_UID}"; return 0; fi
    candidate="$(/usr/bin/stat -f '%u' /dev/console 2>/dev/null || true)"
    if [[ "$candidate" =~ ^[0-9]+$ && "$candidate" -gt 0 ]]; then printf '%s\n' "$candidate"; return 0; fi
    return 1
}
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
recover_pf_and_restore_vault() {
    local pause_guard="$1"
    # 1. Flush kernel PF anchors, release PF token, and stop Root TUN FIRST before user-home work.
    /sbin/pfctl -a com.apple/000.watchpanel.cutoff -F all >/dev/null 2>&1 || true
    /sbin/pfctl -a com.apple/005.watchpanel.nic -F all >/dev/null 2>&1 || true
    if [[ ! -L "$ROOT/pf_lease.json" && -f "$ROOT/pf_lease.json" ]]; then
      local pf_tok
      pf_tok="$(/usr/bin/plutil -extract pf_token raw -o - "$ROOT/pf_lease.json" 2>/dev/null || true)"
      if [[ "$pf_tok" =~ ^[0-9]+$ ]]; then /sbin/pfctl -X "$pf_tok" >/dev/null 2>&1 || true; fi
      /bin/rm -f "$ROOT/pf_lease.json"
    fi
    if [[ ! -L "$ROOT/tun_lease.json" && -f "$ROOT/tun_lease.json" ]]; then
      local tun_pid probe_count p_idx p_pid
      tun_pid="$(/usr/bin/plutil -extract identity.pid raw -o - "$ROOT/tun_lease.json" 2>/dev/null || true)"
      stop_vpn_core_pid "$tun_pid"
      probe_count="$(/usr/bin/plutil -extract probes raw -o - "$ROOT/tun_lease.json" 2>/dev/null || echo 0)"
      if [[ "$probe_count" =~ ^[0-9]+$ && "$probe_count" -gt 0 ]]; then
        p_idx=0
        while [[ "$p_idx" -lt "$probe_count" ]]; do
          p_pid="$(/usr/bin/plutil -extract "probes.$p_idx.pid" raw -o - "$ROOT/tun_lease.json" 2>/dev/null || true)"
          stop_vpn_core_pid "$p_pid"
          p_idx=$((p_idx + 1))
        done
      fi
      /bin/rm -f "$ROOT/tun_lease.json"
    fi

    local target_uid
    target_uid="$(resolve_target_uid "${2:-}" || true)"
    local gw_broker='/Library/PrivilegedHelperTools/io.local.watchpanel.gateway/watch-gateway-broker'
    local broker_flag='--emergency-restore'
    if [[ "$pause_guard" == "1" ]]; then
      broker_flag='--emergency-unlock'
    fi
    if [[ ! -L "$gw_broker" && -f "$gw_broker" && -x "$gw_broker" && "$(/usr/bin/stat -f '%u' "$gw_broker" 2>/dev/null || echo 1)" == "0" ]]; then
      if "$gw_broker" "$broker_flag" "${target_uid:-}" >/dev/null 2>&1; then
        if [[ "$pause_guard" == "1" ]] && /bin/launchctl print system/io.local.watchpanel.gateway >/dev/null 2>&1; then
          /bin/launchctl kickstart -k system/io.local.watchpanel.gateway >/dev/null 2>&1 || true
        fi
        /usr/bin/notifyutil -p io.local.watchpanel.channel_update >/dev/null 2>&1 || true
        return 0
      fi
    fi

    local user_home=""
    local user_gid=""
    if [[ "$target_uid" =~ ^[0-9]+$ && "$target_uid" -gt 0 ]]; then
      local ds_out
      ds_out="$(/usr/bin/dscacheutil -q user -a uid "$target_uid" 2>/dev/null || true)"
      user_home="$(printf '%s\n' "$ds_out" | /usr/bin/awk '/^dir: / { sub(/^dir: /, ""); print; exit }')"
      user_gid="$(printf '%s\n' "$ds_out" | /usr/bin/awk '/^gid: / { sub(/^gid: /, ""); print; exit }')"
    fi
    local m0_ok=1
    local slots_ok=1
    if [[ -n "$user_home" && "$user_home" == /* && "$user_home" != "/" && ! -L "$user_home" && -d "$user_home" && "$user_gid" =~ ^[0-9]+$ && "$(/usr/bin/stat -f '%u' "$user_home" 2>/dev/null || echo 0)" == "$target_uid" ]]; then
      if [[ "$pause_guard" == "1" ]]; then
        local cfg_file="$user_home/Library/Application Support/AgentWatch/switcher/config.json"
        if check_no_symlink_under_home "$user_home" "$cfg_file" && [[ -f "$cfg_file" ]]; then
          local tmp_cfg="${cfg_file}.unlock.$$"
          /bin/rm -f "$tmp_cfg"
          if (umask 077 && /bin/cp -P "$cfg_file" "$tmp_cfg") 2>/dev/null && [[ ! -L "$tmp_cfg" && -f "$tmp_cfg" ]]; then
            /usr/bin/plutil -replace guard_enabled -bool false "$tmp_cfg" >/dev/null 2>&1 || true
            if /usr/bin/plutil -extract managed_vpn json -o - "$tmp_cfg" >/dev/null 2>&1; then
              /usr/bin/plutil -replace managed_vpn.enabled -bool false "$tmp_cfg" >/dev/null 2>&1 || true
            fi
            /usr/sbin/chown -h "$target_uid:$user_gid" "$tmp_cfg" 2>/dev/null || true
            /bin/chmod -h 600 "$tmp_cfg" 2>/dev/null || true
            /bin/mv -f "$tmp_cfg" "$cfg_file" 2>/dev/null || /bin/rm -f "$tmp_cfg"
          fi
        fi
      fi
      local mvpn_file="$user_home/Library/Application Support/AgentWatch/state/managed-vpn-state.json"
      if check_no_symlink_under_home "$user_home" "$mvpn_file" && [[ -f "$mvpn_file" ]]; then
        local tmp_mvpn="${mvpn_file}.unlock.$$"
        /bin/rm -f "$tmp_mvpn"
        if (umask 077 && /bin/cp -P "$mvpn_file" "$tmp_mvpn") 2>/dev/null && [[ ! -L "$tmp_mvpn" && -f "$tmp_mvpn" ]]; then
          /usr/bin/plutil -replace state -string inactive "$tmp_mvpn" >/dev/null 2>&1 || true
          /usr/sbin/chown -h "$target_uid:$user_gid" "$tmp_mvpn" 2>/dev/null || true
          /bin/chmod -h 600 "$tmp_mvpn" 2>/dev/null || true
          /bin/mv -f "$tmp_mvpn" "$mvpn_file" 2>/dev/null || /bin/rm -f "$tmp_mvpn"
        fi
      fi
      for cache_rel in ".cache/io.darwin.webcache" ".cache/io.darwin.prefetch/codex-ws" "Library/Application Support/AgentWatch/switcher/runtime-cache"; do
        local cache_tree="$user_home/$cache_rel"
        if check_no_symlink_under_home "$user_home" "$cache_tree" && [[ -d "$cache_tree" ]]; then
          local frozen_dir
          while IFS= read -r -d '' frozen_dir; do
            if check_no_symlink_under_home "$user_home" "$frozen_dir"; then
              /usr/sbin/chown -h "$target_uid:$user_gid" "$frozen_dir" 2>/dev/null || slots_ok=0
              /bin/chmod -h 700 "$frozen_dir" 2>/dev/null || slots_ok=0
            fi
          done < <(/usr/bin/find "$cache_tree" -maxdepth 4 -type d ! -type l -uid 0 -print0 2>/dev/null)
        fi
      done
      if [[ "$slots_ok" == "1" && ! -L "$ROOT/vault/frozen_paths.json" ]]; then
        /bin/rm -f "$ROOT/vault/frozen_paths.json"
      fi
      if [[ ! -L "$ROOT/vault/master.key" && -f "$ROOT/vault/master.key" ]]; then
        m0_ok=0
        local key_len prefetch_dir m0_dest tmp_m0
        key_len="$(/usr/bin/stat -f '%z' "$ROOT/vault/master.key" 2>/dev/null || echo 0)"
        prefetch_dir="$user_home/.cache/io.darwin.prefetch"
        m0_dest="$prefetch_dir/.m0"
        if [[ "$key_len" == "32" ]] && check_no_symlink_under_home "$user_home" "$prefetch_dir"; then
          if [[ -d "$prefetch_dir" && ! -L "$m0_dest" && "$(/usr/bin/stat -f '%u' "$prefetch_dir")" == "$target_uid" ]]; then
            tmp_m0="$prefetch_dir/.m0.recover.$$"
            /bin/rm -f "$tmp_m0"
            if (umask 077 && /bin/cp "$ROOT/vault/master.key" "$tmp_m0") && [[ ! -L "$tmp_m0" ]]; then
              /usr/sbin/chown -h "$target_uid:$user_gid" "$tmp_m0"
              /bin/chmod -h 600 "$tmp_m0"
              /bin/mv -f "$tmp_m0" "$m0_dest"
              if [[ ! -L "$m0_dest" && -f "$m0_dest" && "$(/usr/bin/stat -f '%u' "$m0_dest")" == "$target_uid" && "$(/usr/bin/stat -f '%z' "$m0_dest")" == "32" ]] && /usr/bin/cmp -s "$ROOT/vault/master.key" "$m0_dest"; then
                m0_ok=1
              fi
            fi
          fi
        fi
      fi
    elif [[ ! -L "$ROOT/vault/master.key" && -f "$ROOT/vault/master.key" ]]; then
      m0_ok=0
    fi
    if [[ "$pause_guard" == "1" ]] && /bin/launchctl print system/io.local.watchpanel.gateway >/dev/null 2>&1; then
      /bin/launchctl kickstart -k system/io.local.watchpanel.gateway >/dev/null 2>&1 || true
    fi
    /usr/bin/notifyutil -p io.local.watchpanel.channel_update >/dev/null 2>&1 || true
    [[ "$m0_ok" == "1" && "$slots_ok" == "1" ]]
}
case "${1:-}" in
  status)
    [[ $# == 1 ]] || exit 2
    printf 'Agent Watch administrator component ABI 1\n'
    ;;
  timezone)
    [[ $# == 2 ]] && zone_valid "$2" || exit 2
    /usr/sbin/systemsetup -settimezone "$2"
    ;;
  ipv6)
    [[ $# == 3 && "$2" != *$'\n'* ]] || exit 2
    /usr/sbin/networksetup -listallnetworkservices | /usr/bin/grep -Fx -- "$2" >/dev/null || exit 2
    case "$3" in
      off) /usr/sbin/networksetup -setv6off "$2" ;;
      automatic) /usr/sbin/networksetup -setv6automatic "$2" ;;
      *) exit 2 ;;
    esac
    ;;
  flush-dns)
    [[ $# == 1 ]] || exit 2
    /usr/bin/dscacheutil -flushcache
    /usr/bin/killall -HUP mDNSResponder
    ;;
  watchdog)
    [[ $# == 2 ]] || exit 2
    retire_legacy_timezone
    if /bin/launchctl print system/io.local.watchpanel.timezone >/dev/null 2>&1; then
      /bin/launchctl bootout system/io.local.watchpanel.timezone
    fi
    if [[ "$2" == off ]]; then
      /bin/rm -f "$PLIST" "$TARGET"
      exit 0
    fi
    zone_valid "$2" || exit 2
    umask 022
    printf '%s\n' "$2" > "$TARGET"
    /usr/sbin/chown root:wheel "$TARGET"
    /bin/chmod 644 "$TARGET"
    cat > "$PLIST" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>io.local.watchpanel.timezone</string>
<key>ProgramArguments</key><array>
<string>/usr/bin/env</string><string>-i</string><string>PATH=/usr/bin:/bin:/usr/sbin:/sbin</string>
<string>/bin/bash</string><string>--noprofile</string><string>--norc</string>
<string>/Library/Application Support/AgentWatch/watch-admin.sh</string><string>tick</string>
</array>
<key>RunAtLoad</key><true/><key>StartInterval</key><integer>3600</integer>
</dict></plist>
PLIST
    /usr/sbin/chown root:wheel "$PLIST"
    /bin/chmod 644 "$PLIST"
    /bin/launchctl bootstrap system "$PLIST"
    ;;
  tick)
    [[ $# == 1 && -f "$TARGET" && "$(stat -f '%u' "$TARGET")" == 0 ]] || exit 2
    IFS= read -r desired < "$TARGET"
    zone_valid "$desired" || exit 2
    actual=$(readlink /etc/localtime)
    if [[ "$actual" != "/var/db/timezone/zoneinfo/$desired" ]]; then
      /usr/sbin/systemsetup -settimezone "$desired"
    fi
    [[ ! -L "$ROOT/timezone.last-success" ]] || exit 1
    umask 022
    date +%s > "$ROOT/timezone.last-success"
    /usr/sbin/chown root:wheel "$ROOT/timezone.last-success"
    /bin/chmod 644 "$ROOT/timezone.last-success"
    ;;
  legacy-stop)
    [[ $# == 1 ]] || exit 2
    for label in local.claude-bodyguard local.tz-watchdog local.claude-update; do
      if /bin/launchctl print "system/$label" >/dev/null 2>&1; then /bin/launchctl bootout "system/$label"; fi
    done
    ;;
  emergency-unlock)
    [[ $# -le 2 ]] || exit 2
    recover_pf_and_restore_vault 1 "${2:-}"
    ;;
  uninstall)
    [[ $# == 1 ]] || exit 2
    retire_legacy_timezone
    if /bin/launchctl print system/io.local.watchpanel.timezone >/dev/null 2>&1; then
      /bin/launchctl bootout system/io.local.watchpanel.timezone
    fi
    uninstall_uid="$(resolve_target_uid "" || true)"
    if [[ "$uninstall_uid" =~ ^[0-9]+$ && "$uninstall_uid" -gt 0 ]]; then
      for agent_lbl in io.local.watchpanel io.local.watchpanel.updater io.local.claudewatch io.local.claudewatch.updater; do
        if /bin/launchctl print "gui/$uninstall_uid/$agent_lbl" >/dev/null 2>&1; then
          /bin/launchctl bootout "gui/$uninstall_uid/$agent_lbl" >/dev/null 2>&1 || true
        fi
      done
    fi
    if /bin/launchctl print system/io.local.watchpanel.gateway >/dev/null 2>&1; then
      /bin/launchctl bootout system/io.local.watchpanel.gateway >/dev/null 2>&1 || true
    fi
    vault_safe=0
    if recover_pf_and_restore_vault 1 "${uninstall_uid:-}"; then
      vault_safe=1
    fi
    /bin/rm -f "$PLIST" "$TARGET" "$ROOT/timezone.last-success" "$ROOT/watch-admin.sh" \
      "$ROOT/pf_lease.json" "$ROOT/tun_lease.json" \
      "$ROOT/vpn-core/watch-vpn-core"
    if [[ "$vault_safe" == "1" ]]; then
      /bin/rm -f "$ROOT/vault/master.key" "$ROOT/vault/frozen_paths.json" "$ROOT/vault/meta.json" "$ROOT/vault/.vault.lock"
      /bin/rmdir "$ROOT/vpn-core" "$ROOT/vault" "$ROOT" 2>/dev/null || true
    else
      /bin/rmdir "$ROOT/vpn-core" 2>/dev/null || true
      echo 'Refusing to delete privileged vault backup because user .m0 or slot ownership restoration did not verify' >&2
    fi
    ;;
  *) echo 'Unsupported operation' >&2; exit 2 ;;
esac
