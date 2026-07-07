package com.github.auties00.warden.util;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.util.Locale;
import java.util.logging.ConsoleHandler;
import java.util.logging.Formatter;
import java.util.logging.Handler;
import java.util.logging.LogRecord;

import static java.util.logging.Logger.*;

/**
 * Internal logging support for Warden.
 *
 * <p>Every Warden class logs through a {@link System.Logger} obtained from {@link #get(Class)}, so an
 * application that installs a {@link System.LoggerFinder} (an SLF4J, Log4j, or {@code java.util.logging}
 * bridge) captures Warden's records under the {@value #NAMESPACE} namespace and governs their level and
 * destination through its own configuration, the idiomatic behaviour for a library.
 *
 * <p>This class only provides the out-of-the-box default for the plain JDK. Acquiring the first logger runs
 * its static initialiser, which reads the {@code warden.log.level} system property or the
 * {@code WARDEN_LOG_LEVEL} environment variable and, when set, {@linkplain #configure(Level) configures} the
 * default {@code java.util.logging} backend so the requested level is actually visible without the caller
 * touching {@code java.util.logging}. Continuous-integration builds set the property to {@code TRACE}.
 *
 * <p>{@link com.github.auties00.warden.WardenAuthenticator#setLoggingLevel} forwards here so applications can
 * flip the level programmatically.
 */
public final class Log {
    /** The logger namespace every Warden logger sits under. */
    public static final String NAMESPACE = "com.github.auties00.warden";

    private static Handler consoleHandler;
    private static volatile Level level = Level.OFF;

    static {
        var configured = configuredLevel();
        if (configured != null) {
            configure(configured);
        } else {
            // Off by default: on the JDK's own java.util.logging backend the root console handler sits at
            // INFO, so without this Warden's INFO and above would print unbidden. Only quiet the tree when the
            // application has not already given it an explicit level (and never when it routes System.Logger
            // through its own framework, where this java.util.logging logger is simply unused).
            var backend = getLogger(NAMESPACE);
            if (backend.getLevel() == null) {
                backend.setLevel(java.util.logging.Level.OFF);
            }
        }
    }

    private Log() {
        throw new AssertionError("No instances");
    }

    /**
     * Returns the {@link System.Logger} for {@code owner}. Referencing this method also bootstraps Warden's
     * logging from the environment, so every class should acquire its logger here rather than calling
     * {@link System#getLogger(String)} directly.
     *
     * @param owner the class the logger is named after; must not be {@code null}
     * @return the logger for {@code owner}; never {@code null}
     */
    public static Logger get(Class<?> owner) {
        return System.getLogger(owner.getName());
    }

    /**
     * Returns Warden's current log level, or {@link Level#OFF} when logging is disabled.
     */
    public static Level level() {
        return level;
    }

    /**
     * Sets the level of Warden's logger tree.
     *
     * <p>On the JDK's default {@code java.util.logging} backend this also attaches a console handler the first
     * time a level above {@link Level#OFF} is requested, so the level is visible without the caller
     * configuring {@code java.util.logging}. When the application installs its own {@link System.LoggerFinder},
     * that framework decides where records go and this merely adjusts the {@code java.util.logging} view of the
     * {@value #NAMESPACE} tree.
     *
     * @param newLevel the level to apply; must not be {@code null}
     */
    public static synchronized void configure(Level newLevel) {
        level = newLevel;
        var logger = getLogger(NAMESPACE);
        logger.setLevel(toJul(newLevel));
        if (newLevel == Level.OFF) {
            return;
        }
        if (consoleHandler == null) {
            consoleHandler = new ConsoleHandler();
            consoleHandler.setLevel(java.util.logging.Level.ALL);
            consoleHandler.setFormatter(new WardenFormatter());
            logger.addHandler(consoleHandler);
            logger.setUseParentHandlers(false);
        }
    }

    private static Level configuredLevel() {
        var raw = System.getProperty("warden.log.level");
        if (raw == null || raw.isBlank()) {
            raw = System.getenv("WARDEN_LOG_LEVEL");
        }
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Level.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private static java.util.logging.Level toJul(Level level) {
        return switch (level) {
            case ALL -> java.util.logging.Level.ALL;
            case TRACE -> java.util.logging.Level.FINER;
            case DEBUG -> java.util.logging.Level.FINE;
            case INFO -> java.util.logging.Level.INFO;
            case WARNING -> java.util.logging.Level.WARNING;
            case ERROR -> java.util.logging.Level.SEVERE;
            case OFF -> java.util.logging.Level.OFF;
        };
    }

    /**
     * A compact single-line formatter: {@code HH:mm:ss.SSS LEVEL [subsystem.Class] message}, with any thrown
     * exception's stack trace appended.
     */
    private static final class WardenFormatter extends Formatter {
        @Override
        public String format(LogRecord record) {
            var builder = new StringBuilder(String.format("%1$tH:%1$tM:%1$tS.%1$tL %2$-5s [%3$s] %4$s%n",
                    record.getMillis(),
                    displayLevel(record.getLevel()),
                    shorten(record.getLoggerName()),
                    formatMessage(record)));
            var thrown = record.getThrown();
            if (thrown != null) {
                var writer = new StringWriter();
                thrown.printStackTrace(new PrintWriter(writer));
                builder.append(writer);
            }
            return builder.toString();
        }

        private static String displayLevel(java.util.logging.Level level) {
            if (level == java.util.logging.Level.FINER) {
                return "TRACE";
            }
            if (level == java.util.logging.Level.FINE) {
                return "DEBUG";
            }
            if (level == java.util.logging.Level.SEVERE) {
                return "ERROR";
            }
            if (level == java.util.logging.Level.WARNING) {
                return "WARN";
            }
            return level.getName();
        }

        private static String shorten(String logger) {
            if (logger == null) {
                return "";
            }
            return logger.startsWith(NAMESPACE + ".") ? logger.substring(NAMESPACE.length() + 1) : logger;
        }
    }
}
