#!/usr/bin/env bash
#
# Regenerates the Linux FFM bindings for Warden via jextract. Output lands in
# src/main/java/com/github/auties00/warden/internal/bindings/linux/.
#
# These bind to libfido2, so nothing is vendored: LinuxPasskeyAuthenticator calls
# System.loadLibrary("fido2") and the generated SymbolLookup.loaderLookup() resolves
# the exports. libfido2's handle types (fido_dev_t, fido_assert_t, fido_dev_info_t) are
# opaque, so only functions are emitted; no struct layouts are needed.
#
# MUST be run on Linux with the libfido2 development headers installed
# (Debian/Ubuntu: libfido2-dev).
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
PKG="com.github.auties00.warden.internal.bindings.linux"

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
