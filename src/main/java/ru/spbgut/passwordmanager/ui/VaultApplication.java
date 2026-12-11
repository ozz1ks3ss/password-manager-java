package ru.spbgut.passwordmanager.ui;

import java.util.Arrays;
import javafx.application.Application;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import ru.spbgut.passwordmanager.service.AccountService;
import ru.spbgut.passwordmanager.service.VaultException;
import ru.spbgut.passwordmanager.service.VaultSession;
import ru.spbgut.passwordmanager.storage.VaultRepository;

/** JavaFX entry point for the desktop interface. */
public final class VaultApplication extends Application {
    private static final String TITLE = "Менеджер паролей";
    private static final int WIDTH = 880;
    private static final int HEIGHT = 520;
    private static final int SPACING = 12;
    private static final int FORM_WIDTH = 410;

    private Stage stage;
    private AccountService accounts;
    private VaultSession session;

    /** Creates the JavaFX application. */
    public VaultApplication() {}

    /**
     * Displays the desktop window.
     *
     * @param stage the main window supplied by JavaFX
     */
    @Override
    public void start(Stage stage) {
        this.stage = stage;
        stage.setTitle(TITLE);
        stage.setMinWidth(WIDTH);
        stage.setMinHeight(HEIGHT);
        try {
            accounts = new AccountService(VaultRepository.openDefault());
            showAccountForm();
        } catch (VaultException | RuntimeException exception) {
            Label error = new Label(UiErrors.report(exception));
            error.setWrapText(true);
            stage.setScene(new Scene(new VBox(error), WIDTH, HEIGHT));
        }
        stage.show();
    }

    /** Releases the open session when the application window is closed. */
    @Override
    public void stop() {
        closeSession();
    }

    /** Displays the login and registration form. */
    private void showAccountForm() {
        TextField login = new TextField();
        PasswordField password = new PasswordField();
        Label status = new Label();
        status.setWrapText(true);
        Label heading = new Label(TITLE);
        heading.setStyle("-fx-font-size: 24px; -fx-font-weight: bold;");
        Button enter = new Button("Войти");
        enter.setDefaultButton(true);
        Button register = new Button("Зарегистрироваться");
        enter.setOnAction(event -> submit(login, password, status, false));
        register.setOnAction(event -> submit(login, password, status, true));

        VBox form =
                new VBox(
                        SPACING,
                        heading,
                        label("Логин", login),
                        login,
                        label("Мастер-пароль", password),
                        password,
                        new HBox(SPACING, enter, register),
                        status);
        form.setMaxWidth(FORM_WIDTH);
        VBox center = new VBox(form);
        center.setAlignment(Pos.CENTER);
        center.setPadding(new Insets(SPACING * 2));
        stage.setScene(new Scene(center, WIDTH, HEIGHT));
    }

    /**
     * Registers an account or opens its vault and reports errors on the form.
     *
     * @param login username field
     * @param password masked master-password field
     * @param status form feedback
     * @param register true for registration and false for authentication
     */
    private void submit(TextField login, PasswordField password, Label status, boolean register) {
        char[] master = password.getText().toCharArray();
        password.clear();
        try {
            if (register) {
                accounts.register(login.getText(), master);
                status.setText("Регистрация завершена. Введите мастер-пароль и нажмите «Войти».");
            } else {
                session = accounts.login(login.getText(), master);
                stage.getScene().setRoot(new VaultView(stage, session, this::logout));
            }
        } catch (VaultException | RuntimeException exception) {
            closeSession();
            status.setText(UiErrors.report(exception));
        } finally {
            Arrays.fill(master, '\0');
        }
    }

    /** Clears the session and brings back the login form. */
    private void logout() {
        closeSession();
        showAccountForm();
    }

    /** Drops the application reference to the current session after closing it. */
    private void closeSession() {
        if (session != null) {
            session.close();
            session = null;
        }
    }

    /**
     * Associates a visible label with the input control it describes.
     *
     * @param text user-facing label
     * @param field field associated with the label
     * @return configured label
     */
    private static Label label(String text, TextField field) {
        Label label = new Label(text);
        label.setLabelFor(field);
        return label;
    }
}
