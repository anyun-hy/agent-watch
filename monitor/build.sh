#!/bin/bash
# Build a local native app; does not install or change the monitor service.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd -P)
CW_MACOS_MINIMUM=$(/bin/cat "$ROOT/macos-minimum.txt")
REPOSITORY_ROOT=$(cd "$ROOT/.." && pwd -P)
CW_BUILD_ARCH="${CW_BUILD_ARCH:-arm64}"
CW_BACKEND_VARIANT="${CW_BACKEND_VARIANT:-rust-candidate}"
CW_TARGETS="$CW_BUILD_ARCH"
# Accept existing and older signing spellings without silently resolving conflicts.
cw_resolve_signing_aliases() {
  local cw_alias_name cw_alias_value cw_resolved_value=''
  for cw_alias_name in "$@"; do
    cw_alias_value="${!cw_alias_name-}"
    [[ -n "$cw_alias_value" ]] || continue
    if [[ -n "$cw_resolved_value" && "$cw_resolved_value" != "$cw_alias_value" ]]; then
      echo 'Conflicting signing identity/profile aliases.' >&2
      return 1
    fi
    cw_resolved_value="$cw_alias_value"
  done
  printf '%s' "$cw_resolved_value"
}
CW_SIGNING_IDENTITY=$(cw_resolve_signing_aliases CW_SIGNING_IDENTITY CW_CODESIGN_IDENTITY CW_SIGN_IDENTITY)
CW_SIGNING_IDENTITY="${CW_SIGNING_IDENTITY:--}"
# Only the nono/Seatbelt backend is supported. Reject retired command lines
# before building anything; never silently switch a requested network backend.
source "$ROOT/network-backend.sh"
cw_require_seatbelt_backend
CW_SIGN_OPTIONS=()
if [[ "$CW_SIGNING_IDENTITY" != - ]]; then
  CW_SIGN_OPTIONS=(--timestamp --options runtime)
fi
# The Python backend is retired: the app ships the Rust engine only. A build
# that asks for anything else is a stale command line, not a supported target.
if [[ "$CW_BACKEND_VARIANT" != rust-candidate ]]; then
  printf 'The legacy Python backend is retired; only rust-candidate can be built (got %s).\n' "$CW_BACKEND_VARIANT" >&2
  exit 1
fi
if [[ "$CW_BUILD_ARCH" != arm64 ]]; then
  echo 'The Rust build is arm64-only; use CW_BUILD_ARCH=arm64.' >&2
  exit 1
fi
if [[ -n "${CW_APP_OUTPUT:-}" ]]; then
  APP=$CW_APP_OUTPUT
else
  APP="$ROOT/build/Agent Watch.app"
fi
case "$APP" in
  /Applications/*) echo 'Refusing to build into an installed application path.' >&2; exit 1;;
esac

# Version and build number always come from the caller (the engine's reinstall
# command or an explicit command line); no built-in default may go stale.
: "${APP_VERSION:?Set APP_VERSION (for example 3.0.0)}"
: "${BUILD_NUMBER:?Set BUILD_NUMBER (for example 367)}"
if [[ ! "$APP_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  printf 'APP_VERSION must be semantic version (for example 2.2.0): %s\n' "$APP_VERSION" >&2
  exit 1
fi
# Capture source before compilation; never label mixed/changed inputs as one build.
mkdir -p "$ROOT/build"
CW_SOURCE_RECEIPT=$(mktemp "$ROOT/build/source-identity.XXXXXX")
trap 'rm -f "$CW_SOURCE_RECEIPT"' EXIT
python3 "$REPOSITORY_ROOT/tools/write-build-identity.py" capture --root "$REPOSITORY_ROOT" --snapshot "$CW_SOURCE_RECEIPT" --version "$APP_VERSION" --build "$BUILD_NUMBER"
# The UI policy rows are generated from Rust. A stale checked-in table must fail
# before we compile or sign an app with mismatched action defaults.
python3 "$REPOSITORY_ROOT/tools/generate-ai-policy-swift.py" --check
python3 "$REPOSITORY_ROOT/tools/generate-i18n.py" --check
# The engine's own manifest carries the version and digest of each component.
RUST_COMPONENTS_DIR="$ROOT/build/rust-components"
"$REPOSITORY_ROOT/tools/build-rust-components.sh" --output "$RUST_COMPONENTS_DIR"
RUST_COMPONENTS_MANIFEST="$RUST_COMPONENTS_DIR/components.json"
[[ -f "$RUST_COMPONENTS_MANIFEST" ]] || { echo 'Rust component manifest is missing.' >&2; exit 1; }
python3 - "$RUST_COMPONENTS_DIR" "$RUST_COMPONENTS_MANIFEST" <<'PY'
import hashlib, json, sys
from pathlib import Path
root, manifest = map(Path, sys.argv[1:])
try:
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["schema"] == 1 and data["architecture"] == "arm64" and data["kind"] == "rust-candidate"
    components = data["components"]
    expected = {"engine", "native_observer", "process_control", "sandbox_launcher", "gateway_broker"}
    assert set(components) == expected
    for key in expected:
        item = components[key]
        name = item["bundle_name"]
        path = root / name
        assert name and '/' not in name and path.is_file() and not path.is_symlink()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]
except (AssertionError, KeyError, OSError, ValueError, TypeError) as error:
    raise SystemExit(f"Invalid Rust component staging: {error}")
PY
if [[ "$(uname -m)" == 'arm64' ]]; then
  BACKEND_VERSION=$("$RUST_COMPONENTS_DIR/watch-engine" --version | python3 -c 'import json,sys; print(json.load(sys.stdin)["backend_version"])')
else
  BACKEND_VERSION=$(python3 - "$REPOSITORY_ROOT/crates/watch-runtime/src/monitor_snapshot.rs" <<'PY'
import re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(encoding="utf-8")
match = re.search(r'pub\s+const\s+VERSION:\s*&str\s*=\s*"([^"]+)"\s*;', text)
if not match:
    raise SystemExit("Unable to read monitor_snapshot::VERSION")
print(match.group(1))
PY
  )
fi
BACKEND_SHA256=$(/usr/bin/shasum -a 256 "$RUST_COMPONENTS_DIR/watch-engine" | /usr/bin/awk '{print $1}')
RUNTIME_SCHEMA=2

mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$ROOT/build/module-cache"
SWIFTC=$(xcrun --find swiftc)
CW_DEVELOPER=$(xcode-select -p)
SDK="$CW_DEVELOPER/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
if [[ ! -d "$SDK" ]]; then SDK=$(xcrun --sdk macosx --show-sdk-path); fi
for CW_TARGET_ARCH in $CW_TARGETS; do
  "$SWIFTC" -swift-version 5 -O -parse-as-library -target "$CW_TARGET_ARCH-apple-macosx$CW_MACOS_MINIMUM" \
    -sdk "$SDK" -module-cache-path "$ROOT/build/module-cache" \
    -framework SwiftUI -framework AppKit -framework WebKit -framework MapKit "$ROOT"/Sources/*.swift \
    -o "$ROOT/build/AgentWatch.$CW_TARGET_ARCH"

  # Build the ControlledEntry desktop wrapper binary
  "$SWIFTC" -swift-version 5 -O -parse-as-library \
    -target "$CW_TARGET_ARCH-apple-macosx$CW_MACOS_MINIMUM" -sdk "$SDK" -module-cache-path "$ROOT/build/module-cache" \
    -framework AppKit -framework Foundation "$ROOT/Sources/BoundedDiagnosticLog.swift" "$ROOT/Sources/MonitorPublicationObserver.swift" "$ROOT/ControlledEntry/ControlledEntryApp.swift" \
    -o "$ROOT/build/ControlledEntry.$CW_TARGET_ARCH"
done
cp "$ROOT/build/AgentWatch.$CW_BUILD_ARCH" "$APP/Contents/MacOS/AgentWatch"
cp "$ROOT/build/ControlledEntry.$CW_BUILD_ARCH" "$APP/Contents/Resources/ControlledEntry"
for CW_BIN in "$APP/Contents/MacOS/AgentWatch" "$APP/Contents/Resources/ControlledEntry"; do
  [[ "$(/usr/bin/lipo -archs "$CW_BIN" | /usr/bin/xargs)" == "arm64" ]] || { echo "Built binary must be arm64: $CW_BIN" >&2; exit 1; }
done

# Remove retired components from a reused candidate output.
rm -rf "$APP/Contents/Library/SystemExtensions"
rm -f "$APP/Contents/embedded.provisionprofile"
rm -f "$APP/Contents/Resources/webrtc_probe.html" "$APP/Contents/Resources/webrtc_probe.js"
rm -f "$APP/Contents/Resources/watch-leak-worker" "$APP/Contents/Resources/netcoffee_probe."* "$APP/Contents/Resources/ipleak_probe."*
cp "$ROOT/Resources/watch-admin.sh" "$APP/Contents/Resources/"
mkdir -p "$APP/Contents/Resources/ThirdParty/ClaudeSwitcher" "$APP/Contents/Resources/ThirdParty/nono"
cp "$ROOT/Resources/watch-native-collector.zsh" "$APP/Contents/Resources/"
chmod 700 "$APP/Contents/Resources/watch-native-collector.zsh"
cp "$ROOT/ThirdParty/ClaudeSwitcher/LICENSE" "$ROOT/ThirdParty/ClaudeSwitcher/UPSTREAM.json" "$APP/Contents/Resources/ThirdParty/ClaudeSwitcher/"
cp "$ROOT/ThirdParty/ClaudeSwitcher/RUST_NOTICE.txt" "$APP/Contents/Resources/ThirdParty/ClaudeSwitcher/NOTICE.txt"
cp "$ROOT/ThirdParty/nono/LICENSE" "$ROOT/ThirdParty/nono/UPSTREAM.json" "$APP/Contents/Resources/ThirdParty/nono/"
python3 - "$RUST_COMPONENTS_DIR" "$RUST_COMPONENTS_MANIFEST" "$APP/Contents/Resources" <<'PY'
import json, shutil, sys
from pathlib import Path
root, manifest, resources = map(Path, sys.argv[1:])
components = json.loads(manifest.read_text(encoding="utf-8"))["components"]
for key in ("engine", "native_observer", "process_control", "sandbox_launcher", "gateway_broker"):
    item = components[key]
    source = root / item["bundle_name"]
    destination = resources / item["bundle_name"]
    shutil.copy2(source, destination)
    destination.chmod(0o700)
PY
chmod 700 "$APP/Contents/Resources/watch-process-control" "$APP/Contents/Resources/watch-sandbox-launcher" "$APP/Contents/Resources/ControlledEntry" "$APP/Contents/Resources/watch-admin.sh"
if [[ -n "${CW_VPN_CORE_BIN:-}" ]]; then
  [[ -f "$CW_VPN_CORE_BIN" && ! -L "$CW_VPN_CORE_BIN" ]] || { echo "Invalid CW_VPN_CORE_BIN: $CW_VPN_CORE_BIN" >&2; exit 1; }
  [[ "$(/usr/bin/lipo -archs "$CW_VPN_CORE_BIN" | /usr/bin/xargs)" == "arm64" ]] || { echo "CW_VPN_CORE_BIN must be arm64: $CW_VPN_CORE_BIN" >&2; exit 1; }
  cp "$CW_VPN_CORE_BIN" "$APP/Contents/Resources/watch-vpn-core"
  chmod 700 "$APP/Contents/Resources/watch-vpn-core"
fi
if [[ "$CW_SIGNING_IDENTITY" != - ]]; then
  for CW_COMPONENT in watch-engine watch-native-observer watch-process-control watch-sandbox-launcher watch-gateway-broker ControlledEntry; do
    CW_COMPONENT_ID="io.local.watchpanel.$CW_COMPONENT"
    if [[ "$CW_COMPONENT" == watch-engine ]]; then CW_COMPONENT_ID=io.local.watchpanel.engine; fi
    /usr/bin/codesign --force --sign "$CW_SIGNING_IDENTITY" "${CW_SIGN_OPTIONS[@]}" --identifier "$CW_COMPONENT_ID" "$APP/Contents/Resources/$CW_COMPONENT"
  done
  if [[ -f "$APP/Contents/Resources/watch-vpn-core" ]]; then
    /usr/bin/codesign --force --sign "$CW_SIGNING_IDENTITY" "${CW_SIGN_OPTIONS[@]}" --identifier io.local.watchpanel.watch-vpn-core "$APP/Contents/Resources/watch-vpn-core"
  fi
  BACKEND_SHA256=$(/usr/bin/shasum -a 256 "$APP/Contents/Resources/watch-engine" | /usr/bin/awk '{print $1}')
else
  /usr/bin/codesign --force --sign - "$APP/Contents/Resources/watch-process-control"
  /usr/bin/codesign --force --sign - "$APP/Contents/Resources/ControlledEntry"
  if [[ -f "$APP/Contents/Resources/watch-vpn-core" ]]; then
    /usr/bin/codesign --force --sign - "$APP/Contents/Resources/watch-vpn-core"
  fi
fi
# The free local endpoint broker authenticates live engine code, including
# hardened runtime/library validation. This is an ad-hoc-capable code signature,
# not a Developer ID or NetworkExtension entitlement. Pinning happens later,
# when --prepare reads these FINAL component signatures for admin review.
if [[ "$CW_NETWORK_BACKEND" == seatbelt ]]; then
  for CW_COMPONENT in watch-engine watch-gateway-broker watch-sandbox-launcher; do
    /usr/bin/codesign --force --sign "$CW_SIGNING_IDENTITY" --options runtime,library "$APP/Contents/Resources/$CW_COMPONENT"
  done
  BACKEND_SHA256=$(/usr/bin/shasum -a 256 "$APP/Contents/Resources/watch-engine" | /usr/bin/awk '{print $1}')
fi
cp "$ROOT/Resources/AppIcon.icns" "$APP/Contents/Resources/"
mkdir -p "$APP/Contents/Resources/Icons"
mkdir -p "$APP/Contents/Resources/Identity"
cp -R "$ROOT/Resources/Identity/brands" "$ROOT/Resources/Identity/flags" "$ROOT/Resources/Identity/SOURCES.json" "$ROOT/Resources/Identity/FLAG-ICONS-LICENSE.txt" "$APP/Contents/Resources/Identity/"
cp "$ROOT"/Resources/Icons/graph-*.png "$ROOT/Resources/Icons/LICENSE" "$ROOT/Resources/Icons/SOURCES.txt" "$APP/Contents/Resources/Icons/"
for CW_LPROJ in "$ROOT"/Resources/*.lproj; do
  if [[ -d "$CW_LPROJ" ]]; then
    cp -R "$CW_LPROJ" "$APP/Contents/Resources/"
  fi
done
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.local.watchpanel</string>
<key>CFBundleName</key><string>Agent Watch</string>
<key>CFBundleDisplayName</key><string>Agent Watch</string>
<key>CFBundleExecutable</key><string>AgentWatch</string>
<key>CFBundleIconFile</key><string>AppIcon.icns</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleDevelopmentRegion</key><string>zh-Hans</string>
<key>CFBundleLocalizations</key>
<array>
  <string>zh-Hans</string>
  <string>zh-Hant</string>
  <string>en</string>
  <string>ja</string>
  <string>ko</string>
</array>
<key>CFBundleShortVersionString</key><string>$APP_VERSION</string>
<key>CFBundleVersion</key><string>$BUILD_NUMBER</string>
<key>LSMinimumSystemVersion</key><string>$CW_MACOS_MINIMUM</string>
<key>NSHumanReadableCopyright</key><string>Copyright © 2026 Anyun. All rights reserved.</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
cat > "$APP/Contents/Resources/BuildInfo.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>ProductVersion</key><string>$APP_VERSION</string>
<key>BackendVersion</key><string>$BACKEND_VERSION</string>
<key>BackendSHA256</key><string>$BACKEND_SHA256</string>
<key>MinimumSystemVersion</key><string>$CW_MACOS_MINIMUM</string>
<key>Architecture</key><string>$CW_BUILD_ARCH</string>
<key>BackendVariant</key><string>$CW_BACKEND_VARIANT</string>
<key>NetworkBackend</key><string>$CW_NETWORK_BACKEND</string>
<key>SwitcherSchema</key><integer>1</integer>
<key>RuntimeSchema</key><integer>$RUNTIME_SCHEMA</integer>
</dict></plist>
PLIST
python3 "$REPOSITORY_ROOT/tools/write-build-identity.py" verify --root "$REPOSITORY_ROOT" --snapshot "$CW_SOURCE_RECEIPT" --version "$APP_VERSION" --build "$BUILD_NUMBER" --resources "$APP/Contents/Resources"
python3 - "$APP/Contents/Resources" <<'PY'
from pathlib import Path
import hashlib, plistlib, subprocess, sys
root = Path(sys.argv[1])
manifest = root / "BuildInfo.plist"
value = plistlib.loads(manifest.read_bytes())
forbidden = [p for p in root.rglob("*") if p.suffix == ".py" or p.name in ("claude-watch.sh", "snapshot.sh", "switcher.py", "watch-leak-worker")]
if forbidden: raise SystemExit("The bundle still contains retired backend resources")
files = [root / n for n in ("watch-engine", "watch-native-observer", "watch-admin.sh", "watch-process-control", "watch-sandbox-launcher", "watch-gateway-broker", "ControlledEntry", "watch-native-collector.zsh", "BuildIdentity.json")]
value["RuntimeHashes"] = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
vpn_core = root / "watch-vpn-core"
if vpn_core.is_file() and not vpn_core.is_symlink():
    value["ManagedVpnCoreHash"] = hashlib.sha256(vpn_core.read_bytes()).hexdigest()
helper = root / "watch-sandbox-launcher"
signature = subprocess.run(["/usr/bin/codesign", "--display", "--verbose=4", helper], capture_output=True, text=True, check=True).stderr
cdhash = next((line[7:] for line in signature.splitlines() if line.startswith("CDHash=")), "")
if len(cdhash) != 40 or any(c not in "0123456789abcdef" for c in cdhash):
    raise SystemExit("Missing final signed sandbox helper CDHash")
value["RuntimeCDHashes"] = {"watch-sandbox-launcher": cdhash}
manifest.write_bytes(plistlib.dumps(value))
PY
if [[ "$CW_SIGNING_IDENTITY" != - ]]; then
  /usr/bin/codesign --force --sign "$CW_SIGNING_IDENTITY" "${CW_SIGN_OPTIONS[@]}" "$APP"
else
  /usr/bin/codesign --force --sign - "$APP"
fi
/usr/bin/codesign --verify --strict "$APP"
printf 'Built: %s (app %s; backend %s)\n' "$APP" "$APP_VERSION" "$BACKEND_VERSION"
