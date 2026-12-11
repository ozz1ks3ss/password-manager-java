package ru.spbgut.passwordmanager.ui;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.spbgut.passwordmanager.service.VaultException;

/** Provides one error boundary and log policy for both interfaces. */
public final class UiErrors {
    private static final Logger LOGGER = LogManager.getLogger(UiErrors.class);

    /** Prevents construction of a stateless presentation helper. */
    private UiErrors() {}

    /**
     * Logs a failed command and supplies the corresponding user message.
     *
     * @param exception failure to report
     * @return message safe for the console or a JavaFX label
     */
    public static String report(Exception exception) {
        if (exception instanceof VaultException) {
            if (exception.getCause() == null) {
                LOGGER.warn(exception.getMessage());
            } else {
                LOGGER.error(exception.getMessage(), exception);
            }
            return exception.getMessage();
        }
        LOGGER.error("Неожиданная ошибка приложения", exception);
        return "Не удалось выполнить операцию. Подробности в logs/app.log.";
    }
}
