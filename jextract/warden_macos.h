/*
 * jextract translation unit for Warden's macOS bindings.
 *
 * macOS exposes passkeys only through AuthenticationServices, an Objective-C framework with no C
 * entry point, so the AuthenticationServices ceremony itself is driven through the Objective-C
 * runtime (objc_msgSend and friends) by hand in ObjC.java -- jextract cannot model objc_msgSend,
 * whose prototype is variadic and call-site specific. What jextract *can* emit, and what this unit
 * pulls in, are the plain C helpers the runtime bridge builds upon: the Objective-C runtime
 * (objc_getClass, sel_registerName), the dynamic loader (dlopen, used to load the
 * AuthenticationServices framework), and the CoreFoundation run loop the ceremony is pumped on.
 *
 * MUST be run on macOS with the Xcode command line tools installed.
 * Regenerate with jextract/generate-macos.sh whenever the include set changes.
 */
#include <dlfcn.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/hid/IOHIDManager.h>
