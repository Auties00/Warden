# Regenerates the Windows FFM bindings for Warden via jextract. Output lands in
# src/main/java/com/github/auties00/warden/backend/windows/bindings/, where
# WindowsAuthenticator consumes it.
#
# These bind to the OS-provided webauthn.dll, so nothing is downloaded or vendored:
# WindowsAuthenticator calls System.loadLibrary("webauthn") so the generated
# SymbolLookup.loaderLookup() resolves the exports.
#
# MUST be run on Windows via PowerShell: jextract reads the local Windows SDK headers,
# the emitted layouts are platform specific, and jextract.bat must be invoked directly
# (the bash launcher mishandles the spaces in the SDK path).
#
# Note: the wide-string macros (WEBAUTHN_HASH_ALGORITHM_SHA_256, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY)
# are emitted truncated by jextract, which cannot parse L"..." literals; the backend allocates those
# UTF-16LE strings itself rather than using the generated accessors.
#
# Prerequisites:
#   - jextract 22+ on PATH (jextract.bat), or $env:JEXTRACT_HOME set.
#   - A Windows 10/11 SDK under "C:\Program Files (x86)\Windows Kits\10\Include"
#     (override the root with $env:WINDOWS_SDK_INCLUDE).
#
# Re-run this whenever warden_windows.h or the include set below changes.

$ErrorActionPreference = 'Stop'

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path (Join-Path $dir '..')).Path
$out = Join-Path $root 'src/main/java'
$pkg = 'com.github.auties00.warden.backend.windows.bindings'

if ($env:JEXTRACT_HOME) {
    $jextract = Join-Path $env:JEXTRACT_HOME 'bin/jextract.bat'
} else {
    $cmd = Get-Command jextract.bat -ErrorAction SilentlyContinue
    $jextract = if ($cmd) { $cmd.Source } else { $null }
}
if (-not $jextract -or -not (Test-Path $jextract)) {
    throw 'jextract.bat not found; set $env:JEXTRACT_HOME or add jextract to PATH'
}

$sdkRoot = if ($env:WINDOWS_SDK_INCLUDE) { $env:WINDOWS_SDK_INCLUDE } else { 'C:/Program Files (x86)/Windows Kits/10/Include' }
$sdkVersion = Get-ChildItem $sdkRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^10\.' } | Sort-Object Name | Select-Object -Last 1
if (-not $sdkVersion) {
    throw "no Windows SDK Include directory found under $sdkRoot"
}
$sdk = $sdkVersion.FullName

& $jextract `
    -t $pkg `
    --header-class-name WebAuthn `
    --output $out `
    -I "$sdk\um" -I "$sdk\shared" -I "$sdk\ucrt" -I "$sdk\winrt" `
    --include-function WebAuthNAuthenticatorGetAssertion `
    --include-function WebAuthNFreeAssertion `
    --include-function WebAuthNGetErrorName `
    --include-function WebAuthNGetApiVersionNumber `
    --include-function WebAuthNGetCancellationId `
    --include-function WebAuthNCancelCurrentOperation `
    --include-function WebAuthNGetAuthenticatorList `
    --include-function WebAuthNFreeAuthenticatorList `
    --include-struct _WEBAUTHN_CLIENT_DATA `
    --include-struct _WEBAUTHN_ASSERTION `
    --include-struct _WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS `
    --include-struct _WEBAUTHN_CREDENTIAL `
    --include-struct _WEBAUTHN_CREDENTIALS `
    --include-struct _WEBAUTHN_CREDENTIAL_EX `
    --include-struct _WEBAUTHN_CREDENTIAL_LIST `
    --include-struct _WEBAUTHN_EXTENSION `
    --include-struct _WEBAUTHN_EXTENSIONS `
    --include-struct _WEBAUTHN_HMAC_SECRET_SALT `
    --include-struct _WEBAUTHN_HMAC_SECRET_SALT_VALUES `
    --include-struct _WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT `
    --include-struct _WEBAUTHN_AUTHENTICATOR_DETAILS `
    --include-struct _WEBAUTHN_AUTHENTICATOR_DETAILS_LIST `
    --include-struct _GUID `
    --include-constant WEBAUTHN_HASH_ALGORITHM_SHA_256 `
    --include-constant WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY `
    --include-constant WEBAUTHN_CLIENT_DATA_CURRENT_VERSION `
    --include-constant WEBAUTHN_CREDENTIAL_CURRENT_VERSION `
    --include-constant WEBAUTHN_ASSERTION_CURRENT_VERSION `
    --include-constant WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION `
    --include-constant WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4 `
    --include-constant WEBAUTHN_USER_VERIFICATION_REQUIREMENT_ANY `
    --include-constant WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED `
    --include-constant WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED `
    --include-constant WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED `
    --include-constant NTE_INVALID_PARAMETER `
    (Join-Path $dir 'warden_windows.h')
if ($LASTEXITCODE -ne 0) {
    throw "jextract failed with exit code $LASTEXITCODE"
}
Write-Host "wrote $out/com/github/auties00/warden/backend/windows/bindings/"
