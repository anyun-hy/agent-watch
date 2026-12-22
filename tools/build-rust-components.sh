#!/bin/bash
# Build the arm64 Rust candidate runtime into an explicit local staging directory.
# This never installs, launches, or modifies an existing Agent Watch application.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: tools/build-rust-components.sh --output <directory>
       tools/build-rust-components.sh --build-only

Builds the local arm64 Rust candidate runtime and writes components.json plus:
  watch-engine, watch-native-observer, watch-process-control, watch-sandbox-launcher,
  watch-gateway-broker (staged only; no system service installation)
--build-only compiles the same component set without staging or running it.
USAGE
}

OUTPUT=''
BUILD_ONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      [[ $# -ge 2 ]] || { echo 'Missing value for --output' >&2; exit 2; }
      OUTPUT=$2
      shift 2
      ;;
    --build-only)
      BUILD_ONLY=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$BUILD_ONLY" == 1 ]]; then
  [[ -z "$OUTPUT" ]] || { echo '--build-only cannot be combined with --output.' >&2; exit 2; }
else
  [[ -n "$OUTPUT" ]] || { usage >&2; exit 2; }
fi
if [[ "$(uname -m)" != 'arm64' ]]; then
  if [[ "${CW_ALLOW_CROSS_ARM64:-0}" != '1' || "$(uname -s)" != 'Darwin' ]]; then
    echo 'Rust candidate packaging requires an arm64 host.' >&2
    exit 1
  fi
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)
REPOSITORY_ROOT=$(cd "$SCRIPT_DIR/.." && pwd -P)
CW_MACOS_MINIMUM=$(/bin/cat "$REPOSITORY_ROOT/monitor/macos-minimum.txt")
CW_CARGO_BIN=${CW_CARGO_BIN:-cargo}
command -v "$CW_CARGO_BIN" >/dev/null 2>&1 || { echo 'Cargo is required to build the Rust candidate components.' >&2; exit 1; }

# Select both from the active developer toolchain. An inherited CLT SDK can
# contain newer TBD architectures that the selected Xcode linker cannot read.
CW_APPLE_CLANG=$(/usr/bin/xcrun --sdk macosx --find clang)
CW_APPLE_SDK=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
[[ -x "$CW_APPLE_CLANG" && -d "$CW_APPLE_SDK" ]] || { echo 'The selected Apple compiler or macOS SDK is unavailable.' >&2; exit 1; }
printf 'Rust compiler driver: %s\nmacOS SDK: %s\n' "$CW_APPLE_CLANG" "$CW_APPLE_SDK"

# Cargo's package/bin name is verified in crates/watch-engine/Cargo.toml. The
# native component locations are queried from the built engine, never guessed.
SDKROOT="$CW_APPLE_SDK" CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$CW_APPLE_CLANG" \
CC_aarch64_apple_darwin="$CW_APPLE_CLANG" MACOSX_DEPLOYMENT_TARGET="$CW_MACOS_MINIMUM" \
"$CW_CARGO_BIN" build --manifest-path "$REPOSITORY_ROOT/Cargo.toml" --locked --release --target aarch64-apple-darwin \
  --package agent-watch-engine --bin agent-watch-engine \
  --package agent-watch-sandbox-launcher --bin watch-sandbox-launcher \
  --package agent-watch-gateway-broker --bin watch-gateway-broker

[[ "$BUILD_ONLY" == 0 ]] || exit 0

ENGINE="$REPOSITORY_ROOT/target/aarch64-apple-darwin/release/agent-watch-engine"
[[ -x "$ENGINE" ]] || { echo "Cargo did not produce executable engine: $ENGINE" >&2; exit 1; }
if [[ "$(uname -m)" == 'arm64' ]]; then
  COMPONENT_PATHS=$("$ENGINE" --component-paths) || { echo 'Rust engine could not report component paths.' >&2; exit 1; }
else
  COMPONENT_PATHS=$(python3 - "$REPOSITORY_ROOT/target/aarch64-apple-darwin/release" <<'PY'
import json
import sys
from pathlib import Path

rel = Path(sys.argv[1]).resolve()
candidates = sorted(
    (rel / "build").glob("agent-watch-runtime-*/output"),
    key=lambda p: p.stat().st_mtime,
    reverse=True,
)
observer_path = None
control_path = None
for out_file in candidates:
    obs = None
    ctl = None
    for line in out_file.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("cargo:rustc-env=CW_NATIVE_OBSERVER_BUILD_PATH="):
            obs = line.split("=", 1)[1].strip()
        elif line.startswith("cargo:rustc-env=CW_PROCESS_CONTROL_BUILD_PATH="):
            ctl = line.split("=", 1)[1].strip()
    if obs and ctl and Path(obs).is_file() and Path(ctl).is_file():
        observer_path = obs
        control_path = ctl
        break
if not observer_path or not control_path:
    raise SystemExit("Could not locate cross-compiled native_observer / process_control in Cargo build outputs")
print(json.dumps({
    "native_observer": observer_path,
    "process_control": control_path,
    "sandbox_launcher": str(rel / "watch-sandbox-launcher"),
    "gateway_broker": str(rel / "watch-gateway-broker"),
}))
PY
  ) || { echo 'Cross-compiled Rust engine component paths could not be resolved.' >&2; exit 1; }
fi

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/agent-watch-rust-components.XXXXXX")
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

python3 - "$COMPONENT_PATHS" "$ENGINE" "$STAGE" <<'PY'
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

reported = json.loads(sys.argv[1])
engine = Path(sys.argv[2])
stage = Path(sys.argv[3])
if not isinstance(reported, dict):
    raise SystemExit("Rust engine returned an invalid component-paths document")
components = {"engine": engine}
for field in ("native_observer", "process_control", "sandbox_launcher", "gateway_broker"):
    raw = reported.get(field)
    if not isinstance(raw, str) or not raw:
        raise SystemExit(f"Rust engine did not report required component path: {field}")
    candidate = Path(raw)
    if not candidate.is_absolute() or not candidate.is_file() or candidate.is_symlink():
        raise SystemExit(f"Rust engine reported unsafe or missing component path: {field}")
    if not os.access(candidate, os.X_OK):
        raise SystemExit(f"Rust engine reported non-executable component: {field}")
    components[field] = candidate
stage.mkdir(parents=True, exist_ok=True)
bundle_names = {"engine": "watch-engine"}
for field in ("native_observer", "process_control", "sandbox_launcher", "gateway_broker"):
    bundle_names[field] = components[field].name
if len(set(bundle_names.values())) != len(bundle_names):
    raise SystemExit("Rust engine reported colliding component filenames")
manifest = {"schema": 1, "architecture": "arm64", "kind": "rust-candidate", "components": {}}
for field, source in components.items():
    archs = subprocess.check_output(["/usr/bin/lipo", "-archs", str(source)], text=True).strip()
    if archs != "arm64":
        raise SystemExit(f"Component {field} ({source}) is not pure arm64 (got: {archs})")
    target = stage / bundle_names[field]
    shutil.copy2(source, target)
    target.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    manifest["components"][field] = {"bundle_name": target.name, "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}
(stage / "components.json").write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
PY

mkdir -p "$OUTPUT"
for item in "$STAGE"/*; do cp "$item" "$OUTPUT/"; done
printf 'Staged Rust candidate components: %s\n' "$OUTPUT"
