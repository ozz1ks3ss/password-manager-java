package ru.spbgut.passwordmanager.ui;

import java.io.BufferedReader;
import java.io.Console;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import ru.spbgut.passwordmanager.model.StorageMode;
import ru.spbgut.passwordmanager.service.AccountService;
import ru.spbgut.passwordmanager.service.VaultException;
import ru.spbgut.passwordmanager.service.VaultSession;
import ru.spbgut.passwordmanager.service.VaultSession.EntrySummary;
import ru.spbgut.passwordmanager.service.VaultSession.RevealedFields;

/** Reads console commands and passes record operations to the authenticated session. */
public final class ConsoleApp {
    private static final String ACCOUNT_MENU =
            """

            Менеджер паролей
            1. Регистрация
            2. Вход
            0. Выход
            """;
    private static final String VAULT_MENU =
            """

            Хранилище
            1. Список записей
            2. Поиск по названию
            3. Добавить запись
            4. Показать логин и пароль
            5. Проверить логин и пароль
            6. Изменить запись
            7. Удалить запись
            0. Закрыть хранилище
            """;

    private final AccountService accounts;
    private final Console terminal = System.console();
    private final BufferedReader input;
    private final PrintWriter output;

    /**
     * Configures a terminal or a UTF-8 input pipe for the console interface.
     *
     * @param accounts service shared by the console and graphical entry points
     */
    public ConsoleApp(AccountService accounts) {
        this.accounts = accounts;
        input =
                terminal == null
                        ? new BufferedReader(
                                new InputStreamReader(System.in, StandardCharsets.UTF_8))
                        : null;
        output =
                terminal == null
                        ? new PrintWriter(System.out, true, StandardCharsets.UTF_8)
                        : terminal.writer();
    }

    /** Runs the account menu until the user exits or closes the input stream. */
    public void run() {
        try {
            while (true) {
                output.print(ACCOUNT_MENU);
                String option = line("Действие: ").strip();
                if ("0".equals(option)) {
                    return;
                }
                try {
                    accountCommand(option);
                } catch (VaultException | RuntimeException exception) {
                    output.println(UiErrors.report(exception));
                }
            }
        } catch (EOFException exception) {
            output.println("Ввод завершён.");
        } catch (IOException exception) {
            output.println(UiErrors.report(exception));
        }
    }

    /**
     * Processes a registration or login command.
     *
     * @param option menu selection
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if the command or credential data is invalid
     */
    private void accountCommand(String option) throws IOException, VaultException {
        if (!"1".equals(option) && !"2".equals(option)) {
            throw new VaultException("Выберите пункт меню 0, 1 или 2.");
        }
        String login = line("Логин: ");
        char[] master = secret("Мастер-пароль: ");
        try {
            if ("1".equals(option)) {
                accounts.register(login, master);
                output.println("Регистрация завершена. Выберите вход.");
            } else {
                enterVault(login, master);
            }
        } finally {
            Arrays.fill(master, '\0');
        }
    }

    /**
     * Runs the commands available in an open vault.
     *
     * @param login supplied username
     * @param master entered master password
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if authentication fails
     */
    private void enterVault(String login, char[] master) throws IOException, VaultException {
        try (VaultSession session = accounts.login(login, master)) {
            Arrays.fill(master, '\0');
            while (true) {
                output.print(VAULT_MENU);
                String option = line("Действие: ").strip();
                if ("0".equals(option)) {
                    break;
                }
                try {
                    vaultCommand(option, session);
                } catch (VaultException | RuntimeException exception) {
                    output.println(UiErrors.report(exception));
                }
            }
        }
    }

    /**
     * Dispatches a vault menu selection.
     *
     * @param option menu selection
     * @param session authenticated vault
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if the option or selected operation fails
     */
    private void vaultCommand(String option, VaultSession session)
            throws IOException, VaultException {
        switch (option) {
            case "1" -> printRecords(session.search(""));
            case "2" -> printRecords(session.search(line("Часть названия: ")));
            case "3" -> saveRecord(session, null);
            case "4" -> revealRecord(session);
            case "5" -> verifyRecord(session);
            case "6" -> saveRecord(session, selectRecord(session));
            case "7" -> deleteRecord(session);
            default -> throw new VaultException("Выберите пункт меню от 0 до 7.");
        }
    }

    /**
     * Reads new record values and persists an addition or replacement.
     *
     * @param session authenticated vault
     * @param id existing record identifier or null for a new record
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if input or saving fails
     */
    private void saveRecord(VaultSession session, UUID id) throws IOException, VaultException {
        String title = line("Название сайта или сервиса: ");
        String login = line("Логин записи: ");
        String password = readWebsitePassword();
        StorageMode mode = selectMode();
        if (id == null) {
            session.add(title, login, password, mode);
            output.println("Запись добавлена.");
        } else {
            session.update(id, title, login, password, mode);
            output.println("Запись обновлена.");
        }
    }

    /**
     * Prints original website values after an explicit selection.
     *
     * @param session authenticated vault
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if selection or recovery fails
     */
    private void revealRecord(VaultSession session) throws IOException, VaultException {
        RevealedFields fields = session.reveal(selectRecord(session));
        output.println("Логин записи: " + fields.login());
        output.println("Пароль записи: " + fields.password());
    }

    /**
     * Reads a candidate pair and prints the comparison result.
     *
     * @param session authenticated vault
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if selection, validation, or comparison fails
     */
    private void verifyRecord(VaultSession session) throws IOException, VaultException {
        UUID id = selectRecord(session);
        boolean matches = session.verify(id, line("Логин для проверки: "), readWebsitePassword());
        output.println(matches ? "Введённые данные совпадают." : "Введённые данные не совпадают.");
    }

    /**
     * Requests confirmation before deleting a record.
     *
     * @param session authenticated vault
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if selection, confirmation, or deletion fails
     */
    private void deleteRecord(VaultSession session) throws IOException, VaultException {
        UUID id = selectRecord(session);
        switch (line("Удалить запись? Введите да или нет: ")
                .strip()
                .toLowerCase(java.util.Locale.ROOT)) {
            case "да" -> {
                session.delete(id);
                output.println("Запись удалена.");
            }
            case "нет" -> output.println("Удаление отменено.");
            default -> throw new VaultException("Введите «да» или «нет» для подтверждения.");
        }
    }

    /**
     * Displays a numbered list without disclosing website credentials.
     *
     * @param records visible metadata
     */
    private void printRecords(List<EntrySummary> records) {
        if (records.isEmpty()) {
            output.println("Записи не найдены.");
        }
        java.util.stream.IntStream.range(0, records.size())
                .forEach(
                        index -> {
                            EntrySummary record = records.get(index);
                            output.printf(
                                    "%d. %s — %s%n", index + 1, record.title(), record.mode());
                        });
    }

    /**
     * Maps a displayed ordinal to a persistent record identifier.
     *
     * @param session authenticated vault
     * @return identifier selected by the user
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if the list is empty or the ordinal is invalid
     */
    private UUID selectRecord(VaultSession session) throws IOException, VaultException {
        List<EntrySummary> records = session.search("");
        if (records.isEmpty()) {
            throw new VaultException("В хранилище пока нет записей.");
        }
        printRecords(records);
        return records.get(selectedIndex("Номер записи: ", records.size())).id();
    }

    /**
     * Prints the available representations and reads the selected one.
     *
     * @return chosen representation
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if the mode number is invalid
     */
    private StorageMode selectMode() throws IOException, VaultException {
        StorageMode[] modes = StorageMode.values();
        for (int index = 0; index < modes.length; index++) {
            output.printf("%d. %s%n", index + 1, modes[index]);
        }
        return modes[selectedIndex("Режим хранения: ", modes.length)];
    }

    /**
     * Reads and validates a menu index.
     *
     * @param prompt prompt describing the selection
     * @param size number of available options
     * @return zero-based index
     * @throws IOException if terminal input ends or fails
     * @throws VaultException if the input is outside the numbered options
     */
    private int selectedIndex(String prompt, int size) throws IOException, VaultException {
        String text = line(prompt).strip();
        String message = "Введите целое число от 1 до " + size + ".";
        try {
            int number = Integer.parseInt(text);
            if (number >= 1 && number <= size) {
                return number - 1;
            }
        } catch (NumberFormatException exception) {
            throw new VaultException(message);
        }
        throw new VaultException(message);
    }

    /**
     * Reads one line while preserving the original field content.
     *
     * @param prompt text shown before reading
     * @return entered line
     * @throws IOException if terminal input ends or fails
     */
    private String line(String prompt) throws IOException {
        output.print(prompt);
        output.flush();
        String value = terminal == null ? input.readLine() : terminal.readLine();
        if (value == null) {
            throw new EOFException();
        }
        return value;
    }

    /**
     * Reads a secret without echo when the application is connected to a terminal.
     *
     * @param prompt text shown before reading
     * @return temporary character buffer owned by the caller
     * @throws IOException if terminal input ends or fails
     */
    private char[] secret(String prompt) throws IOException {
        if (terminal == null) {
            return line(prompt).toCharArray();
        }
        char[] value = terminal.readPassword("%s", prompt);
        if (value == null) {
            throw new EOFException();
        }
        return value;
    }

    /**
     * Reads the website password and clears the temporary terminal buffer.
     *
     * @return website password to pass to the current operation
     * @throws IOException if terminal input ends or fails
     */
    private String readWebsitePassword() throws IOException {
        char[] buffer = secret("Пароль записи: ");
        try {
            return new String(buffer);
        } finally {
            Arrays.fill(buffer, '\0');
        }
    }
}
