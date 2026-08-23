#!/usr/bin/env bash
#
# patch-gadget.sh — inject the Frida Gadget into an APK so it can be instrumented
# on a non-rooted device over USB (no frida-server needed).
#
set -euo pipefail

# ------------------------------------------------------------------ defaults
OUT=""
FRIDA_VERSION="auto"
ARCHS="arm64-v8a"      # comma list, or "all" for every ABI already in the APK
PORT="27042"
MODE="listen"          # listen | wait  (both resume the app on load)
SCRIPT_JS=""           # if set -> gadget "script" mode, autoloads this JS
ACTIVITY=""            # override auto-detected launcher activity
KEYSTORE=""            # reuse a keystore; else a debug one is generated
KS_PASS="android"
KEY_ALIAS="androiddebugkey"
CACHE="${GADGET_CACHE:-$PWD/.gadget-cache}"
GADGET_LIB="frida-gadget"   # -> libfrida-gadget.so / libfrida-gadget.config.so

usage() {
  cat <<EOF
Inject the Frida Gadget into an APK for instrumentation on a non-rooted device.

Usage: patch-gadget.sh <input.apk> [options]
  -o, --out FILE           output APK (default: <input>-frida.apk)
  --frida-version VER      gadget version; 'auto' = host \`frida --version\`,
                           else latest GitHub release  (default: auto)
  --arch LIST              ABIs to inject: comma list or 'all' (default: arm64-v8a)
  --port N                 gadget listen port (default: 27042)
  --mode listen|wait       on_load behaviour (default: listen = resume immediately;
                           wait = block at load so you can hook earliest startup)
  --script FILE.js         gadget 'script' mode: autoload this JS, no attach needed
  --activity NAME          override launcher activity (fully-qualified)
  --keystore FILE          sign with this keystore instead of a generated debug key
  --ks-pass PASS           keystore/key password (default: android)
  --key-alias ALIAS        key alias (default: androiddebugkey)
EOF
}

# ------------------------------------------------------------------ args
[[ $# -ge 1 ]] || { usage; exit 1; }
case "$1" in -h|--help) usage; exit 0;; esac
INPUT="$1"; shift
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--out)          OUT="$2"; shift 2;;
    --frida-version)   FRIDA_VERSION="$2"; shift 2;;
    --arch)            ARCHS="$2"; shift 2;;
    --port)            PORT="$2"; shift 2;;
    --mode)            MODE="$2"; shift 2;;
    --script)          SCRIPT_JS="$2"; shift 2;;
    --activity)        ACTIVITY="$2"; shift 2;;
    --keystore)        KEYSTORE="$2"; shift 2;;
    --ks-pass)         KS_PASS="$2"; shift 2;;
    --key-alias)       KEY_ALIAS="$2"; shift 2;;
    -h|--help)         usage; exit 0;;
    *) echo "unknown option: $1" >&2; usage; exit 1;;
  esac
done

[[ -f "$INPUT" ]] || { echo "input APK not found: $INPUT" >&2; exit 1; }
[[ -n "$OUT" ]]   || OUT="${INPUT%.apk}-frida.apk"
HERE="$(cd "$(dirname "$0")" && pwd)"

log() { printf '\033[1;36m[*]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[!]\033[0m %s\n' "$*" >&2; exit 1; }

for t in apktool zipalign apksigner zip unzip curl xz python3; do
  command -v "$t" >/dev/null 2>&1 || die "missing tool: $t"
done

# aapt/aapt2 read the launcher + package straight from the binary manifest of the
# original APK. Needed because `apktool -r` leaves AndroidManifest.xml as binary
# AXML (a text parse would choke on it).
AAPT=""
for c in aapt aapt2; do command -v "$c" >/dev/null 2>&1 && { AAPT="$c"; break; }; done

badging() { "$AAPT" dump badging "$INPUT" 2>/dev/null; }
apk_launcher() { badging | sed -n "s/^launchable-activity: name='\([^']*\)'.*/\1/p" | head -1; }
apk_package()  { badging | sed -n "s/^package: name='\([^']*\)'.*/\1/p" | head -1; }

# ------------------------------------------------------------------ version
if [[ "$FRIDA_VERSION" == "auto" ]]; then
  if command -v frida >/dev/null 2>&1; then
    FRIDA_VERSION="$(frida --version | tr -d '[:space:]')"
    log "matched host Frida: $FRIDA_VERSION"
  else
    FRIDA_VERSION="$(curl -fsSL https://api.github.com/repos/frida/frida/releases/latest \
                     | python3 -c 'import json,sys;print(json.load(sys.stdin)["tag_name"])')"
    log "no host frida; using latest release: $FRIDA_VERSION"
  fi
fi
[[ -n "$FRIDA_VERSION" ]] || die "could not determine Frida version"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
DEC="$WORK/dec"

# ------------------------------------------------------------------ decode
# `-r`: DO NOT decode/recompile resources. Dodges the aapt2 linker error on
# newer material attributes (e.g. state_dragged) with an older framework.
log "decoding (resources kept raw)"
apktool d -r -f -o "$DEC" "$INPUT" >/dev/null

# ------------------------------------------------------------------ arch set
mapfile -t PRESENT < <(find "$DEC/lib" -maxdepth 1 -mindepth 1 -type d -printf '%f\n' 2>/dev/null || true)
if [[ "$ARCHS" == "all" ]]; then
  [[ ${#PRESENT[@]} -gt 0 ]] || die "APK has no lib/ ABIs; specify --arch explicitly"
  TARGETS=("${PRESENT[@]}")
else
  IFS=',' read -r -a TARGETS <<< "$ARCHS"
fi
log "target ABIs: ${TARGETS[*]}"

# ------------------------------------------------------------------ manifest / activity
if [[ -z "$ACTIVITY" ]]; then
  [[ -n "$AAPT" ]] || die "no aapt/aapt2 found and --activity not given"
  ACTIVITY="$(apk_launcher)"
  [[ -n "$ACTIVITY" ]] || die "no launchable-activity in badging; pass --activity"
fi
log "launcher activity: $ACTIVITY"

REL="${ACTIVITY//.//}"       # dk.brunnerne.cakesearch.LoginActivity -> dk/.../LoginActivity
SMALI=""
for d in "$DEC"/smali "$DEC"/smali_classes*; do
  [[ -f "$d/$REL.smali" ]] && { SMALI="$d/$REL.smali"; break; }
done
[[ -n "$SMALI" ]] || die "smali for $ACTIVITY not found in any smali_classes dir"
log "patching loader into: ${SMALI#$DEC/}"
python3 "$HERE/inject_loader.py" "$SMALI" "$GADGET_LIB"

# The gadget's listen socket needs INTERNET. Apps without it die with
# "Unable to create socket: Operation not permitted". Patch the binary manifest
# in place (keeps the safe `-r` decode) when the permission is missing.
if [[ -n "$AAPT" ]] && "$AAPT" dump permissions "$INPUT" 2>/dev/null \
     | grep -q 'android.permission.INTERNET'; then
  log "INTERNET permission already declared"
else
  log "adding INTERNET permission (binary manifest)"
  python3 "$HERE/inject_internet.py" "$DEC/AndroidManifest.xml"
fi

# ------------------------------------------------------------------ gadget config
if [[ -n "$SCRIPT_JS" ]]; then
  [[ -f "$SCRIPT_JS" ]] || die "--script file not found: $SCRIPT_JS"
  CONFIG=$(cat <<JSON
{
  "interaction": {
    "type": "script",
    "path": "libfrida-gadget.script.so",
    "on_change": "reload"
  }
}
JSON
)
  log "gadget mode: script ($(basename "$SCRIPT_JS"))"
else
  ONLOAD="resume"; [[ "$MODE" == "wait" ]] && ONLOAD="wait"
  CONFIG=$(cat <<JSON
{
  "interaction": {
    "type": "listen",
    "address": "127.0.0.1",
    "port": $PORT,
    "on_port_conflict": "fail",
    "on_load": "$ONLOAD"
  }
}
JSON
)
  log "gadget mode: listen 127.0.0.1:$PORT (on_load=$ONLOAD)"
fi

# ------------------------------------------------------------------ fetch gadget + place files
# Android ABI directory name -> Frida release asset arch token.
frida_arch() {
  case "$1" in
    arm64-v8a)   echo arm64;;
    armeabi-v7a) echo arm;;
    x86_64)      echo x86_64;;
    x86)         echo x86;;
    *) die "unknown ABI '$1' (no Frida arch mapping)";;
  esac
}

mkdir -p "$CACHE"
for ABI in "${TARGETS[@]}"; do
  FARCH="$(frida_arch "$ABI")"
  XZ="$CACHE/frida-gadget-$FRIDA_VERSION-android-$FARCH.so.xz"
  SO="${XZ%.xz}"
  if [[ ! -f "$SO" ]]; then
    URL="https://github.com/frida/frida/releases/download/$FRIDA_VERSION/frida-gadget-$FRIDA_VERSION-android-$FARCH.so.xz"
    log "downloading gadget: $ABI"
    curl -fSL --retry 3 -o "$XZ" "$URL" || die "download failed for $ABI ($URL)"
    xz -dk -f "$XZ"
  else
    log "gadget cached: $ABI"
  fi
  LIBDIR="$DEC/lib/$ABI"
  mkdir -p "$LIBDIR"
  cp "$SO" "$LIBDIR/libfrida-gadget.so"
  printf '%s\n' "$CONFIG" > "$LIBDIR/libfrida-gadget.config.so"
  [[ -n "$SCRIPT_JS" ]] && cp "$SCRIPT_JS" "$LIBDIR/libfrida-gadget.script.so"
done

# ------------------------------------------------------------------ build
log "rebuilding APK"
BUILT="$WORK/built.apk"
apktool b -o "$BUILT" "$DEC" >/dev/null

# ------------------------------------------------------------------ store .so uncompressed
# extractNativeLibs="false" requires native libs STORED (not deflated). apktool
# compresses them, so strip and re-add every gadget file with `zip -0`.
log "storing native libs uncompressed"
STAGE="$WORK/stage.apk"; cp "$BUILT" "$STAGE"
zip "$STAGE" -d 'lib/*/libfrida-gadget.so' 'lib/*/libfrida-gadget.config.so' \
    'lib/*/libfrida-gadget.script.so' >/dev/null 2>&1 || true
( cd "$DEC" && \
  find lib -type f \( -name 'libfrida-gadget.so' -o -name 'libfrida-gadget.config.so' \
       -o -name 'libfrida-gadget.script.so' \) -print0 \
  | xargs -0 zip -0 -X "$STAGE" >/dev/null )

# ------------------------------------------------------------------ align (page-align .so)
log "zipalign (page-aligned .so)"
ALIGNED="$WORK/aligned.apk"
zipalign -p -f 4 "$STAGE" "$ALIGNED"

# ------------------------------------------------------------------ sign (v2/v3)
if [[ -z "$KEYSTORE" ]]; then
  KEYSTORE="$CACHE/debug.keystore"
  if [[ ! -f "$KEYSTORE" ]]; then
    log "generating debug keystore"
    keytool -genkeypair -v -keystore "$KEYSTORE" -alias "$KEY_ALIAS" \
      -keyalg RSA -keysize 2048 -validity 10000 \
      -storepass "$KS_PASS" -keypass "$KS_PASS" -dname "CN=frida-gadget" >/dev/null 2>&1
  fi
fi
log "signing (v2/v3)"
apksigner sign --ks "$KEYSTORE" --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
  --ks-key-alias "$KEY_ALIAS" --out "$OUT" "$ALIGNED" >/dev/null 2>&1 \
  || apksigner sign --ks "$KEYSTORE" --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
       --out "$OUT" "$ALIGNED" >/dev/null 2>&1
apksigner verify "$OUT" >/dev/null 2>&1 || die "signature verification failed"
