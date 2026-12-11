package ru.spbgut.passwordmanager.storage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.spbgut.passwordmanager.service.VaultException;

/** Provides SQLite access to the metadata and ciphertext of each account. */
public final class VaultRepository {
    private static final Logger LOGGER = LogManager.getLogger(VaultRepository.class);
    private static final String DATA_FILE_PROPERTY = "passwordmanager.data";
    private static final String FOLDER_NAME = ".course-password-manager";
    private static final String DATABASE_NAME = "vault.db";
    private static final String CREATE_TABLE =
            """
            CREATE TABLE IF NOT EXISTS vaults (
                account_id TEXT PRIMARY KEY NOT NULL,
                salt BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                revision INTEGER NOT NULL DEFAULT 0
            )
            """;
    private static final String FIND =
            """
            SELECT salt, ciphertext, revision FROM vaults WHERE account_id = ?
            """;
    private static final String INSERT =
            """
            INSERT INTO vaults (account_id, salt, ciphertext) VALUES (?, ?, ?)
            ON CONFLICT(account_id) DO NOTHING
            """;
    private static final String SAVE =
            """
            UPDATE vaults SET ciphertext = ?, revision = revision + 1
            WHERE account_id = ? AND revision = ?
            """;

    private final String url;

    /**
     * Opens or initializes a database at the specified path.
     *
     * @param path path of the database file
     * @throws VaultException if the parent directory or database is inaccessible
     */
    public VaultRepository(Path path) throws VaultException {
        Path absolutePath = path.toAbsolutePath().normalize();
        url = "jdbc:sqlite:" + absolutePath;
        try {
            Files.createDirectories(absolutePath.getParent());
            try (Connection connection = connect();
                    Statement statement = connection.createStatement()) {
                statement.execute(CREATE_TABLE);
            }
        } catch (IOException | SQLException exception) {
            throw databaseError(exception);
        }
    }

    /**
     * Resolves the database path from a JVM option or the current user's home directory.
     *
     * @return repository for the chosen file
     * @throws VaultException if the path or database cannot be used
     */
    public static VaultRepository openDefault() throws VaultException {
        String override = System.getProperty(DATA_FILE_PROPERTY);
        try {
            Path path =
                    override == null
                            ? Path.of(System.getProperty("user.home"), FOLDER_NAME, DATABASE_NAME)
                            : Path.of(override);
            return new VaultRepository(path);
        } catch (IllegalArgumentException exception) {
            throw new VaultException("Некорректный путь к базе данных.", exception);
        }
    }

    /**
     * Locates the stored block for a username identifier.
     *
     * @param accountId digest used as the primary key
     * @return persisted account metadata, if it exists
     * @throws VaultException if SQLite cannot read the row
     */
    public Optional<StoredVault> find(String accountId) throws VaultException {
        try (Connection connection = connect();
                PreparedStatement statement = connection.prepareStatement(FIND)) {
            statement.setString(1, accountId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next()
                        ? Optional.of(
                                new StoredVault(
                                        row.getBytes("salt"),
                                        row.getBytes("ciphertext"),
                                        row.getLong("revision")))
                        : Optional.empty();
            }
        } catch (SQLException exception) {
            throw databaseError(exception);
        }
    }

    /**
     * Persists a new account without replacing an account with the same identifier.
     *
     * @param accountId digest used as the primary key
     * @param salt salt for the master password
     * @param ciphertext encrypted initial vault
     * @return true if the account was created
     * @throws VaultException if the insert fails
     */
    public boolean insert(String accountId, byte[] salt, byte[] ciphertext) throws VaultException {
        try (Connection connection = connect();
                PreparedStatement statement = connection.prepareStatement(INSERT)) {
            statement.setString(1, accountId);
            statement.setBytes(2, salt);
            statement.setBytes(3, ciphertext);
            return statement.executeUpdate() == 1;
        } catch (SQLException exception) {
            throw databaseError(exception);
        }
    }

    /**
     * Saves an updated vault if the session still holds the current revision.
     *
     * @param accountId account to update
     * @param revision revision loaded by this session
     * @param ciphertext encrypted replacement
     * @throws VaultException if SQLite fails or another session has updated the vault
     */
    public void save(String accountId, long revision, byte[] ciphertext) throws VaultException {
        try (Connection connection = connect();
                PreparedStatement statement = connection.prepareStatement(SAVE)) {
            statement.setBytes(1, ciphertext);
            statement.setString(2, accountId);
            statement.setLong(3, revision);
            if (statement.executeUpdate() != 1) {
                throw new VaultException(
                        "Хранилище изменилось в другом окне. Выйдите и войдите снова.");
            }
        } catch (SQLException exception) {
            throw databaseError(exception);
        }
    }

    /**
     * Opens a SQLite connection for one operation.
     *
     * @return a connection that the caller must close
     * @throws SQLException if the driver cannot connect
     */
    private Connection connect() throws SQLException {
        LOGGER.debug("Открытие подключения SQLite");
        return DriverManager.getConnection(url);
    }

    /**
     * Produces a consistent database failure message for the user.
     *
     * @param cause database or filesystem exception
     * @return recoverable application error
     */
    private static VaultException databaseError(Exception cause) {
        return new VaultException("Не удалось выполнить операцию с базой данных.", cause);
    }

    /**
     * An encrypted snapshot of one user's records.
     *
     * @param salt unique salt of the account
     * @param ciphertext encrypted records and GCM metadata
     * @param revision optimistic concurrency counter
     */
    public record StoredVault(byte[] salt, byte[] ciphertext, long revision) {}
}
