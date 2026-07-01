/*
 * jextract translation unit for Warden's Windows WebAuthn binding.
 *
 * It pulls in the Windows WebAuthn API declared in <webauthn.h> (shipped with the
 * Windows 10/11 SDK) so jextract can emit the WebAuthNAuthenticatorGetAssertion
 * downcall and the struct layouts the Windows backend marshals. The bindings resolve
 * against the OS-provided webauthn.dll at runtime, so nothing is vendored: the backend
 * calls System.loadLibrary("webauthn") and the generated SymbolLookup.loaderLookup()
 * finds the exports.
 *
 * Regenerate with jextract/generate-windows.ps1 whenever the include set below changes.
 */
#include <windows.h>
#include <webauthn.h>
