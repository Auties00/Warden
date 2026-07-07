#!/usr/bin/env bash
#
# Regenerates the macOS helper FFM bindings for Warden via jextract. Output lands in
# src/main/java/com/github/auties00/warden/backend/macos/bindings/.
#
# macOS exposes passkeys only through AuthenticationServices, an Objective-C framework. The ceremony
# is therefore driven through the Objective-C runtime by hand in ObjC.java (objc_msgSend cannot be
# jextracted: its prototype is variadic and specialised per call site). This script emits only the
# plain C helpers that bridge builds upon -- the Objective-C runtime lookups, the dynamic loader, and
# the CoreFoundation run loop the ceremony is pumped on. These resolve against the system frameworks
# at runtime (MacosAuthenticator dlopen's AuthenticationServices), so nothing is vendored.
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
PKG="com.github.auties00.warden.backend.macos.bindings"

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

# IOKit HID + the CoreFoundation slice used to reach roaming FIDO2 security keys (usage page 0xF1D0).
# MacosSecurityKeys builds the higher-level helpers (matching dictionary, string/number conversions) on top of
# these raw bindings.
"$JEXTRACT" \
  -t "$PKG" \
  --header-class-name IoKit \
  --output "$OUT" \
  -F "$SDK/System/Library/Frameworks" \
  -I "$SDK/usr/include" \
  -l :/System/Library/Frameworks/IOKit.framework/IOKit \
  --include-function IOHIDManagerCreate \
  --include-function IOHIDManagerSetDeviceMatching \
  --include-function IOHIDManagerOpen \
  --include-function IOHIDManagerClose \
  --include-function IOHIDManagerCopyDevices \
  --include-function IOHIDDeviceGetProperty \
  --include-function IOHIDDeviceOpen \
  --include-function IOHIDDeviceClose \
  --include-function IOHIDDeviceSetReport \
  --include-function IOHIDDeviceRegisterInputReportCallback \
  --include-function IOHIDDeviceScheduleWithRunLoop \
  --include-function IOHIDDeviceUnscheduleFromRunLoop \
  --include-function CFRelease \
  --include-function CFStringCreateWithCString \
  --include-function CFStringGetCString \
  --include-function CFNumberCreate \
  --include-function CFNumberGetValue \
  --include-function CFDictionaryCreateMutable \
  --include-function CFDictionarySetValue \
  --include-function CFSetGetCount \
  --include-function CFSetGetValues \
  --include-function CFRunLoopGetCurrent \
  --include-function CFRunLoopRunInMode \
  --include-struct CFDictionaryKeyCallBacks \
  --include-struct CFDictionaryValueCallBacks \
  --include-var kCFTypeDictionaryKeyCallBacks \
  --include-var kCFTypeDictionaryValueCallBacks \
  --include-var kCFRunLoopDefaultMode \
  --include-constant kCFStringEncodingUTF8 \
  --include-constant kCFNumberSInt32Type \
  --include-constant kIOHIDReportTypeOutput \
  --include-constant kIOReturnSuccess \
  --include-constant kIOHIDOptionsTypeNone \
  "$DIR/warden_macos.h"

echo "wrote $OUT/${PKG//.//}/IoKit.java"
