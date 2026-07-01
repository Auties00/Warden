#!/usr/bin/env bash
#
# Regenerates the macOS helper FFM bindings for Warden via jextract. Output lands in
# src/main/java/com/github/auties00/warden/internal/bindings/macos/.
#
# macOS exposes passkeys only through AuthenticationServices, an Objective-C framework. The ceremony
# is therefore driven through the Objective-C runtime by hand in ObjC.java (objc_msgSend cannot be
# jextracted: its prototype is variadic and specialised per call site). This script emits only the
# plain C helpers that bridge builds upon -- the Objective-C runtime lookups, the dynamic loader, and
# the CoreFoundation run loop the ceremony is pumped on. These resolve against the system frameworks
# at runtime (MacosPasskeyAuthenticator dlopen's AuthenticationServices), so nothing is vendored.
#
# MUST be run on macOS with the Xcode command line tools installed.
#
# Prerequisites: jextract 22+ on PATH (or JEXTRACT_HOME set).
#
# Re-run this whenever warden_macos.h changes. Note: ObjC.java (the objc_msgSend bridge) is
# hand-maintained and is NOT overwritten by this script.
#

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
if [ -n "${JEXTRACT_HOME:-}" ]; then
  JEXTRACT="$JEXTRACT_HOME/bin/jextract"
else
  JEXTRACT="$(command -v jextract || true)"
fi
[ -n "$JEXTRACT" ] && [ -f "$JEXTRACT" ] || { echo "jextract not found; set JEXTRACT_HOME or add to PATH" >&2; exit 1; }

SDK="$(xcrun --show-sdk-path)"
OUT="$ROOT/src/main/java"
PKG="com.github.auties00.warden.internal.bindings.macos"

"$JEXTRACT" \
  -t "$PKG" \
  --header-class-name CoreRuntime \
  --output "$OUT" \
  -F "$SDK/System/Library/Frameworks" \
  -I "$SDK/usr/include" \
  -l :libobjc.A.dylib \
  --include-function objc_getClass \
  --include-function sel_registerName \
  --include-function dlopen \
  --include-function CFRunLoopGetCurrent \
  --include-function CFRunLoopRun \
  --include-function CFRunLoopStop \
  --include-function CFRelease \
  --include-var kCFRunLoopDefaultMode \
  "$DIR/warden_macos.h"

echo "wrote $OUT/${PKG//.//}/CoreRuntime.java (ObjC.java is hand-maintained)"
