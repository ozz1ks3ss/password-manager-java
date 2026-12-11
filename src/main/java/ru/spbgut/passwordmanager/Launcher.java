package ru.spbgut.passwordmanager;

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import javafx.application.Application;
import ru.spbgut.passwordmanager.service.AccountService;
import ru.spbgut.passwordmanager.service.VaultException;
import ru.spbgut.passwordmanager.storage.VaultRepository;
import ru.spbgut.passwordmanager.ui.ConsoleApp;
import ru.spbgut.passwordmanager.ui.UiErrors;
import ru.spbgut.passwordmanager.ui.VaultApplication;

/** Entry point kept separate from the JavaFX application for executable JAR launches. */
public final class Launcher {
    private static final String GUI_FLAG = "--gui";

    /** Prevents construction of the entry point. */
    private Launcher() {}

    /**
     * Selects the console or JavaFX interface.
     *
     * @param args no arguments for the console, or the single flag {@code --gui}
     */
    public static void main(String[] args) {
        try {
            if (args.length == 0) {
                new ConsoleApp(new AccountService(VaultRepository.openDefault())).run();
            } else if (args.length == 1 && GUI_FLAG.equals(args[0])) {
                Application.launch(VaultApplication.class);
            } else {
                throw new VaultException(
                        "Использование: java -jar password-manager-1.0.0-all.jar [--gui]");
            }
        } catch (VaultException | RuntimeException exception) {
            new PrintWriter(System.err, true, StandardCharsets.UTF_8)
                    .println(UiErrors.report(exception));
        }
    }
}
