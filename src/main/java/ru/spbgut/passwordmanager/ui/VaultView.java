package ru.spbgut.passwordmanager.ui;

import javafx.geometry.Insets;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import ru.spbgut.passwordmanager.service.VaultException;
import ru.spbgut.passwordmanager.service.VaultSession;
import ru.spbgut.passwordmanager.service.VaultSession.EntrySummary;

/** JavaFX workspace for finding, selecting, and maintaining saved records. */
final class VaultView extends VBox {
    private static final int SPACING = 12;
    private static final String SELECT_RECORD = "Выберите запись из списка.";

    private final Stage owner;
    private final VaultSession session;
    private final TextField search = new TextField();
    private final ListView<EntrySummary> list = new ListView<>();
    private final Label status = new Label();

    /**
     * Creates controls for an authenticated user's vault.
     *
     * @param owner main window used as the owner of dialogs
     * @param session current authenticated vault
     * @param logout handler that closes the vault and opens the login form
     */
    VaultView(Stage owner, VaultSession session, Runnable logout) {
        super(SPACING);
        this.owner = owner;
        this.session = session;
        setPadding(new Insets(SPACING * 2));
        configureList();
        Label heading = new Label("Хранилище");
        heading.setStyle("-fx-font-size: 24px; -fx-font-weight: bold;");
        Label searchLabel = new Label("Поиск по названию");
        searchLabel.setLabelFor(search);
        status.setWrapText(true);
        getChildren().addAll(heading, searchLabel, search, list, buttons(logout), status);
        refresh();
    }

    /** Connects the search field and defines list cells that show only record metadata. */
    private void configureList() {
        list.setPlaceholder(new Label("Записи не найдены."));
        list.setCellFactory(
                view ->
                        new ListCell<>() {
                            /**
                             * Displays the selected cell's title and storage mode.
                             *
                             * @param record summary displayed in the cell
                             * @param empty whether this cell represents no item
                             */
                            @Override
                            protected void updateItem(EntrySummary record, boolean empty) {
                                super.updateItem(record, empty);
                                setText(
                                        empty || record == null
                                                ? null
                                                : record.title() + " — " + record.mode());
                            }
                        });
        setVgrow(list, Priority.ALWAYS);
        search.textProperty().addListener((observable, oldValue, newValue) -> refresh());
    }

    /**
     * Creates the controls for record operations and session exit.
     *
     * @param logout callback to close the current session
     * @return row of action buttons
     */
    private HBox buttons(Runnable logout) {
        return new HBox(
                SPACING,
                button("Добавить", () -> edit(null)),
                button("Показать", () -> withSelection(this::reveal)),
                button("Проверить", () -> withSelection(this::verify)),
                button("Изменить", () -> withSelection(this::edit)),
                button("Удалить", () -> withSelection(this::delete)),
                button("Выйти", logout));
    }

    /**
     * Creates a button with its controller action.
     *
     * @param label visible button text
     * @param action operation to run on activation
     * @return configured button
     */
    private static Button button(String label, Runnable action) {
        Button button = new Button(label);
        button.setOnAction(event -> action.run());
        return button;
    }

    /** Refreshes the list using the current query. */
    private void refresh() {
        try {
            list.getItems().setAll(session.search(search.getText()));
            status.setText("Записей в списке: " + list.getItems().size());
        } catch (VaultException | RuntimeException exception) {
            status.setText(UiErrors.report(exception));
        }
    }

    /**
     * Runs an action only when a record is selected.
     *
     * @param action operation that uses the selected record
     */
    private void withSelection(RecordAction action) {
        try {
            EntrySummary record = list.getSelectionModel().getSelectedItem();
            if (record == null) {
                throw new VaultException(SELECT_RECORD);
            }
            action.run(record);
        } catch (VaultException | RuntimeException exception) {
            status.setText(UiErrors.report(exception));
        }
    }

    /**
     * Opens a form for adding or replacing website values.
     *
     * @param record metadata of the existing record or null to add one
     */
    private void edit(EntrySummary record) {
        try {
            CredentialDialogs.edit(owner, session, record);
            refresh();
        } catch (RuntimeException exception) {
            status.setText(UiErrors.report(exception));
        }
    }

    /**
     * Displays a record's original values in a modal dialog.
     *
     * @param record selected metadata
     * @throws VaultException if the values cannot be revealed
     */
    private void reveal(EntrySummary record) throws VaultException {
        CredentialDialogs.reveal(owner, session.reveal(record.id()));
    }

    /**
     * Shows the comparison form for a selected record.
     *
     * @param record selected metadata
     */
    private void verify(EntrySummary record) {
        CredentialDialogs.verify(owner, session, record.id());
    }

    /**
     * Confirms and performs deletion of the selected record.
     *
     * @param record selected metadata
     * @throws VaultException if the session cannot save the removal
     */
    private void delete(EntrySummary record) throws VaultException {
        Alert confirmation =
                new Alert(
                        Alert.AlertType.CONFIRMATION,
                        "Удалить выбранную запись?",
                        ButtonType.YES,
                        ButtonType.NO);
        confirmation.initOwner(owner);
        confirmation.setTitle("Удаление записи");
        confirmation.setHeaderText(null);
        if (confirmation.showAndWait().orElse(ButtonType.NO) == ButtonType.YES) {
            session.delete(record.id());
            refresh();
            status.setText("Запись удалена.");
        }
    }

    /** Operation applied to the record selected by the user. */
    @FunctionalInterface
    private interface RecordAction {
        /**
         * Executes an operation that can fail with a recoverable error.
         *
         * @param selected metadata of the selected record
         * @throws VaultException if the operation cannot complete
         */
        void run(EntrySummary selected) throws VaultException;
    }
}
