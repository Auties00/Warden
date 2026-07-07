/*
Just to play around :)
 */
import com.github.auties00.warden.Authenticator;
import com.github.auties00.warden.HybridAssertionListener;
import com.github.auties00.warden.PasskeyAssertion;
import com.github.auties00.warden.PasskeyRequest;
import com.github.auties00.warden.WardenAuthenticator;
import com.github.auties00.warden.exception.PasskeyConstraintException;
import com.github.auties00.warden.exception.PasskeyException;
import com.github.auties00.warden.exception.PasskeyFailedException;
import com.github.auties00.warden.exception.PasskeyNotAllowedException;
import com.github.auties00.warden.exception.PasskeyUnavailableException;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import com.github.auties00.qr.QrTerminal;

import java.lang.System.Logger.Level;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.EnumMap;
import java.util.List;
import java.util.Scanner;

import static java.nio.charset.StandardCharsets.UTF_8;

/** The relying party to assert against. Change this to a domain you have a passkey registered with. */
static final String RELYING_PARTY_ID = "webauthn.io";

/** The origin the {@code clientDataJSON} declares. Usually {@code https://<relyingPartyId>}. */
static final String ORIGIN = "https://webauthn.io";

void main() {
    WardenAuthenticator.setLoggingLevel(Level.ALL);

    WardenAuthenticator authenticator;
    try {
        authenticator = WardenAuthenticator.create();
    } catch (UnsupportedOperationException noBackend) {
        System.out.println("This platform has no passkey backend: " + noBackend.getMessage());
        return;
    } catch (PasskeyException unavailable) {
        System.out.println("Could not initialise the backend: "
                           + unavailable.getClass().getSimpleName() + ": " + unavailable.getMessage());
        return;
    }

    System.out.println("Relying party: " + RELYING_PARTY_ID + "   origin: " + ORIGIN);

    try (var scanner = new Scanner(System.in)) {
        while (true) {
            System.out.println();
            System.out.println("Choose what to try:");
            System.out.println("  1) OS picker          (getAssertion)");
            System.out.println("  2) pick an authenticator (getAuthenticators + getAssertion)");
            System.out.println("  3) nearby device       (getHybridAssertion)");
            System.out.println("  q) quit");
            System.out.print("> ");
            if (!scanner.hasNextLine()) {
                return;
            }
            switch (scanner.nextLine().trim()) {
                case "1" -> run("OS picker", () -> authenticator.getAssertion(newRequest()));
                case "2" -> tryAuthenticator(authenticator, scanner);
                case "3" -> tryHybrid(authenticator);
                case "q", "Q" -> {
                    return;
                }
                case "" -> {
                    // ignore empty input
                }
                default -> System.out.println("Unknown choice.");
            }
        }
    }
}

private static void tryAuthenticator(WardenAuthenticator authenticator, Scanner scanner) {
    List<Authenticator> authenticators;
    try {
        authenticators = authenticator.getAuthenticators();
    } catch (PasskeyException failure) {
        printFailure(failure);
        return;
    }
    if (authenticators.isEmpty()) {
        System.out.println("  no authenticators available");
        return;
    }
    for (var i = 0; i < authenticators.size(); i++) {
        System.out.println("  [" + i + "] " + authenticators.get(i).name()
                           + "   (" + authenticators.get(i).handle() + ")");
    }
    System.out.print("  choose an index> ");
    if (!scanner.hasNextLine()) {
        return;
    }
    int index;
    try {
        index = Integer.parseInt(scanner.nextLine().trim());
    } catch (NumberFormatException notANumber) {
        System.out.println("  not a number");
        return;
    }
    if (index < 0 || index >= authenticators.size()) {
        System.out.println("  out of range");
        return;
    }
    var chosen = authenticators.get(index);
    run("authenticator " + chosen.name(), () -> authenticator.getAssertion(newRequest(), chosen));
}

private static void tryHybrid(WardenAuthenticator authenticator) {
    var listener = new HybridAssertionListener() {
        @Override
        public void onQrCode(String fidoUrl) {
            System.out.println("  scan this with your phone (camera or the system passkey prompt):");
            printQr(fidoUrl);
            System.out.println("  payload: " + fidoUrl);
        }

        @Override
        public void onDeviceDetected() {
            System.out.println("  device detected");
        }

        @Override
        public void onConnecting() {
            System.out.println("  connecting...");
        }

        @Override
        public void onAssertion(PasskeyAssertion assertion) {
            System.out.println("  SUCCESS (nearby device)");
            printAssertion(assertion);
        }

        @Override
        public void onFailure(PasskeyException failure) {
            printFailure(failure);
        }
    };
    try {
        var task = authenticator.getHybridAssertion(newRequest(), listener);
        System.out.println("  started; the result will arrive via the listener (cancel with task.close())");
        // A real caller would keep `task` to cancel the ceremony; here we just let it run.
        assert task != null;
    } catch (PasskeyException failure) {
        printFailure(failure);
    }
}

private static void printQr(String fidoUrl) {
    try {
        var hints = new EnumMap<>(EncodeHintType.class);
        hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.H);
        hints.put(EncodeHintType.MARGIN, 2);
        var writer = new QRCodeWriter();
        var qr = writer.encode(fidoUrl, BarcodeFormat.QR_CODE, 0, 0, hints);
        QrTerminal.print(qr, false);
    } catch (Throwable failure) {
        System.out.println("  (could not render the QR: " + failure.getMessage() + ")");
    }
}

private static PasskeyRequest newRequest() {
    var challenge = new byte[32];
    new SecureRandom().nextBytes(challenge);
    return new PasskeyRequest(RELYING_PARTY_ID, challenge, ORIGIN);
}

private static void run(String label, Ceremony ceremony) {
    System.out.println("Running the " + label + " ceremony ...");
    try {
        printAssertion(ceremony.run());
    } catch (PasskeyException failure) {
        printFailure(failure);
    }
}

private static void printAssertion(PasskeyAssertion a) {
    System.out.println("  SUCCESS");
    System.out.println("    credentialId      : " + b64(a.credentialId()));
    System.out.println("    authenticatorData : " + b64(a.authenticatorData()));
    System.out.println("    signature         : " + b64(a.signature()));
    System.out.println("    userHandle        : " + (a.userHandle() == null ? "(none)" : b64(a.userHandle())));
    System.out.println("    prfOutput         : " + (a.prfOutput() == null ? "(none)" : b64(a.prfOutput())));
    System.out.println("    clientDataJson    : " + new String(a.clientDataJson(), UTF_8));
}

private static void printFailure(PasskeyException failure) {
    var kind = switch (failure) {
        case PasskeyNotAllowedException _ -> "NOT ALLOWED (cancelled, timed out, or no usable credential)";
        case PasskeyConstraintException _ -> "CONSTRAINT (user verification could not be satisfied)";
        case PasskeyUnavailableException _ -> "UNAVAILABLE (operation not available on this platform)";
        case PasskeyFailedException _ -> "FAILED (platform error)";
    };
    System.out.println("  " + kind);
    System.out.println("    " + failure.getClass().getSimpleName() + ": " + failure.getMessage());
    for (var cause = failure.getCause(); cause != null; cause = cause.getCause()) {
        System.out.println("    caused by: " + cause);
    }
}

private static String b64(byte[] bytes) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) + "  (" + bytes.length + " bytes)";
}

@FunctionalInterface
private interface Ceremony {
    PasskeyAssertion run() throws PasskeyException;
}