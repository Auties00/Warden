/*
 * jextract translation unit for Warden's Linux FIDO2 binding.
 *
 * It pulls in libfido2's public API declared in <fido.h> so jextract can emit the
 * fido_assert / fido_dev downcalls the Linux backend drives. The bindings resolve against
 * the system libfido2.so at runtime (LinuxPasskeyAuthenticator calls
 * System.loadLibrary("fido2")), so nothing is vendored.
 *
 * Requires the libfido2 development headers (Debian/Ubuntu: libfido2-dev).
 * Regenerate with jextract/generate-linux.sh whenever the include set changes.
 */
#include <fido.h>
