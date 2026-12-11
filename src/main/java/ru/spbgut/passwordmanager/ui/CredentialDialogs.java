package ru.spbgut.passwordmanager.ui;

import java.util.UUID;
import javafx.event.ActionEvent;
import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Control;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.GridPane;
import javafx.stage.Stage;
import ru.spbgut.passwordmanager.model.StorageMode;
import ru.spbgut.passwordmanager.service.VaultException;
import ru.spbgut.passwordmanager.service.VaultSession;
import ru.spbgut.passwordmanager.service.VaultSession.EntrySummary;
import ru.spbgut.passwordmanager.service.VaultSession.RevealedFields;

/** Dialogs for explicit input, checking, and disclosure of website values. */
final class CredentialDialogs {
    private static final int SPACING = 10;
    private static final int MESSAGE_WIDTH = 360;
    private static final int MESSAGE_HEIGHT = 42;
    private static final String LOGIN_LABEL = "Логин записи";
    private static final String PASSWORD_LABEL = "Пароль записи";

    /** Prevents construction of a stateless dialog factory. */
    private CredentialDialogs() {}

    /**
     * Prompts for a complete replacement set of website values.
     *
     * @param owner main window
     * @param session current vault
     * @param existing record to edit or null for a new record
     */
    static void edit(Stage owner, VaultSession session, EntrySummary existing) {
        TextField title = new TextField(existing == null ? "" : existing.title());
        TextField login = new TextField();
        PasswordField password = new PasswordField();
        ComboBox<StorageMode> mode = new ComboBox<>();
        mode.getItems().setAll(StorageMode.values());
        mode.setValue(existing == null ? StorageMode.FEISTEL : existing.mode());
        GridPane form = form();
        row(form, 0, "Название", title);
        row(form, 1, LOGIN_LABEL, login);
        row(form, 2, PASSWORD_LABEL, password);
        row(form, 3, "Режим хранения", mode);
        Label status = messageLabel();
        form.add(status, 0, 4, 2, 1);
        Dialog<ButtonType> dialog =
                dialog(owner, existing == null ? "Новая запись" : "Изменение записи", form);
        saveButton(
                dialog,
                "Сохранить",
                status,
                () -> {
                    if (existing == null) {
                        session.add(
                                title.getText(),
                                login.getText(),
                                password.getText(),
                                mode.getValue());
                    } else {
                        session.update(
                                existing.id(),
                                title.getText(),
                                login.getText(),
                                password.getText(),
                                mode.getValue());
                    }
                });
        dialog.showAndWait();
        password.clear();
    }

    /**
     * Prompts for a candidate pair and presents the result without closing the form.
     *
     * @param owner main window
     * @param session current vault
     * @param id record to check
     */
    static void verify(Stage owner, VaultSession session, UUID id) {
        TextField login = new TextField();
        PasswordField password = new PasswordField();
        GridPane form = form();
        row(form, 0, LOGIN_LABEL, login);
        row(form, 1, PASSWORD_LABEL, password);
        Label status = messageLabel();
        form.add(status, 0, 2, 2, 1);
        Dialog<ButtonType> dialog = dialog(owner, "Проверка записи", form);
        ButtonType check = new ButtonType("Проверить", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addFirst(check);
        dialog.getDialogPane()
                .lookupButton(check)
                .addEventFilter(
                        ActionEvent.ACTION,
                        event -> {
                            event.consume();
                            try {
                                boolean matches =
                                        session.verify(id, login.getText(), password.getText());
                                status.setText(
                                        matches
                                                ? "Введённые данные совпадают."
                                                : "Введённые данные не совпадают.");
                            } catch (VaultException | RuntimeException exception) {
                                status.setText(UiErrors.report(exception));
                            } finally {
                                password.clear();
                            }
                        });
        dialog.showAndWait();
        password.clear();
    }

    /**
     * Shows recovered fields in a user-requested dialog.
     *
     * @param owner main window
     * @param values recovered login and password
     */
    static void reveal(Stage owner, RevealedFields values) {
        GridPane form = form();
        TextField login = new TextField(values.login());
        TextField password = new TextField(values.password());
        login.setEditable(false);
        password.setEditable(false);
        row(form, 0, LOGIN_LABEL, login);
        row(form, 1, PASSWORD_LABEL, password);
        dialog(owner, "Данные записи", form).showAndWait();
        login.clear();
        password.clear();
    }

    /**
     * Sets up a dialog with localized dismissal and the given controls.
     *
     * @param owner main window
     * @param title window title
     * @param content form content
     * @return configured dialog
     */
    private static Dialog<ButtonType> dialog(Stage owner, String title, Node content) {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.initOwner(owner);
        dialog.setTitle(title);
        dialog.setResizable(true);
        dialog.getDialogPane().setContent(content);
        dialog.getDialogPane()
                .getButtonTypes()
                .add(new ButtonType("Закрыть", ButtonBar.ButtonData.CANCEL_CLOSE));
        return dialog;
    }

    /**
     * Sets up a submit button that keeps the form open after an error.
     *
     * @param dialog current dialog
     * @param label visible submit label
     * @param status error message location
     * @param action operation run before allowing the dialog to close
     */
    private static void saveButton(
            Dialog<ButtonType> dialog, String label, Label status, SaveAction action) {
        ButtonType submit = new ButtonType(label, ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addFirst(submit);
        dialog.getDialogPane()
                .lookupButton(submit)
                .addEventFilter(
                        ActionEvent.ACTION,
                        event -> {
                            try {
                                action.run();
                            } catch (VaultException | RuntimeException exception) {
                                status.setText(UiErrors.report(exception));
                                event.consume();
                            }
                        });
    }

    /**
     * Prepares a grid with uniform spacing.
     *
     * @return new dialog form
     */
    private static GridPane form() {
        GridPane grid = new GridPane();
        grid.setPadding(new Insets(SPACING));
        grid.setHgap(SPACING);
        grid.setVgap(SPACING);
        return grid;
    }

    /**
     * Adds a visible, associated label and a control to one row.
     *
     * @param grid form containing the row
     * @param index row number
     * @param text descriptive field label
     * @param input field or selector associated with the label
     */
    private static void row(GridPane grid, int index, String text, Control input) {
        Label label = new Label(text);
        label.setLabelFor(input);
        grid.addRow(index, label, input);
    }

    /**
     * Creates a feedback label that wraps longer messages.
     *
     * @return label for the form's status
     */
    private static Label messageLabel() {
        Label label = new Label();
        label.setPrefWidth(MESSAGE_WIDTH);
        label.setMaxWidth(MESSAGE_WIDTH);
        label.setMinHeight(MESSAGE_HEIGHT);
        label.setWrapText(true);
        return label;
    }

    /** Operation using the values supplied in the dialog. */
    @FunctionalInterface
    private interface SaveAction {
        /**
         * Saves data before the dialog is allowed to close.
         *
         * @throws VaultException if validation or persistence fails
         */
        void run() throws VaultException;
    }
}
