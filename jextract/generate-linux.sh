#!/usr/bin/env bash
#
# Regenerates the Linux FFM bindings for Warden via jextract. Output lands in
# src/main/java/com/github/auties00/warden/backend/linux/bindings/.
#
# These bind to libfido2 (roaming security keys) and libdbus (BlueZ, for the hybrid
# transport's BLE advertisement scan), so nothing is vendored: the generated
# SymbolLookup.libraryLookup(...) resolves the exports at runtime. libfido2's handle
# types (fido_dev_t, fido_assert_t, fido_dev_info_t) are opaque, so only functions are
# emitted for it; no struct layouts are needed.
#
# MUST be run on Linux with the libfido2 and libdbus development headers installed
# (Debian/Ubuntu: libfido2-dev libdbus-1-dev).
#
# Prerequisites: jextract 22+ on PATH (or JEXTRACT_HOME set).
#
# Re-run this whenever warden_linux.h or the include set below changes.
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

OUT="$ROOT/src/main/java"
PKG="com.github.auties00.warden.backend.linux.bindings"

"$JEXTRACT" \
  -t "$PKG" \
  --header-class-name Fido2 \
  --output "$OUT" \
  -l :libfido2.so.1 \
  --include-function fido_init \
  --include-function fido_strerr \
  --include-function fido_assert_new \
  --include-function fido_assert_free \
  --include-function fido_assert_set_rp \
  --include-function fido_assert_set_clientdata_hash \
  --include-function fido_assert_allow_cred \
  --include-function fido_assert_set_uv \
  --include-function fido_assert_set_extensions \
  --include-function fido_assert_set_hmac_salt \
  --include-function fido_assert_count \
  --include-function fido_assert_authdata_raw_ptr \
  --include-function fido_assert_authdata_raw_len \
  --include-function fido_assert_sig_ptr \
  --include-function fido_assert_sig_len \
  --include-function fido_assert_id_ptr \
  --include-function fido_assert_id_len \
  --include-function fido_assert_user_id_ptr \
  --include-function fido_assert_user_id_len \
  --include-function fido_assert_hmac_secret_ptr \
  --include-function fido_assert_hmac_secret_len \
  --include-function fido_dev_new \
  --include-function fido_dev_free \
  --include-function fido_dev_open \
  --include-function fido_dev_close \
  --include-function fido_dev_get_assert \
  --include-function fido_dev_info_new \
  --include-function fido_dev_info_free \
  --include-function fido_dev_info_manifest \
  --include-function fido_dev_info_ptr \
  --include-function fido_dev_info_path \
  --include-function fido_dev_info_product \
  --include-constant FIDO_OK \
  --include-constant FIDO_OPT_OMIT \
  --include-constant FIDO_OPT_FALSE \
  --include-constant FIDO_OPT_TRUE \
  --include-constant FIDO_EXT_HMAC_SECRET \
  --include-constant FIDO_ERR_OPERATION_DENIED \
  --include-constant FIDO_ERR_KEEPALIVE_CANCEL \
  --include-constant FIDO_ERR_NO_CREDENTIALS \
  --include-constant FIDO_ERR_USER_ACTION_TIMEOUT \
  --include-constant FIDO_ERR_PIN_INVALID \
  --include-constant FIDO_ERR_PIN_BLOCKED \
  --include-constant FIDO_ERR_PIN_AUTH_BLOCKED \
  --include-constant FIDO_ERR_PIN_REQUIRED \
  --include-constant FIDO_ERR_ACTION_TIMEOUT \
  --include-constant FIDO_ERR_UV_BLOCKED \
  --include-constant FIDO_ERR_UV_INVALID \
  "$DIR/warden_linux.h"

echo "wrote $OUT/${PKG//.//}/Fido2.java"

# libdbus, for the hybrid transport's BLE advertisement scan through BlueZ (LinuxBleScanner).
# The dbus include dirs come from pkg-config; DBusError / DBusMessageIter are emitted as structs
# (LinuxBleScanner treats them as opaque fixed-size buffers, so either form works).
DBUS_CFLAGS="$(pkg-config --cflags dbus-1 2>/dev/null || true)"
"$JEXTRACT" \
  -t "$PKG" \
  --header-class-name Dbus \
  --output "$OUT" \
  -l :libdbus-1.so.3 \
  $DBUS_CFLAGS \
  --include-function dbus_bus_get \
  --include-function dbus_error_init \
  --include-function dbus_error_is_set \
  --include-function dbus_error_free \
  --include-function dbus_message_new_method_call \
  --include-function dbus_connection_send_with_reply_and_block \
  --include-function dbus_message_unref \
  --include-function dbus_message_iter_init \
  --include-function dbus_message_iter_get_arg_type \
  --include-function dbus_message_iter_recurse \
  --include-function dbus_message_iter_next \
  --include-function dbus_message_iter_get_basic \
  --include-function dbus_message_iter_get_fixed_array \
  --include-constant DBUS_BUS_SYSTEM \
  --include-struct DBusError \
  --include-struct DBusMessageIter \
  "$DIR/warden_dbus.h"

echo "wrote $OUT/${PKG//.//}/Dbus.java"
