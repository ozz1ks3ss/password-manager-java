package ru.spbgut.passwordmanager.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.spbgut.passwordmanager.model.StorageMode;
import ru.spbgut.passwordmanager.service.VaultSession.EntrySummary;
import ru.spbgut.passwordmanager.service.VaultSession.RevealedFields;
import ru.spbgut.passwordmanager.storage.VaultRepository;

/** Exercises the common application service against SQLite files in isolated test directories. */
final class VaultSessionTest {
    private static final String LOGIN = "demo";
    private static final String MASTER = "test-master-42";
    private static final String WEBSITE_LOGIN = "sample-login";
    private static final String WEBSITE_PASSWORD = "sample-secret-42";
    private static final String TITLE = "Демо-почта";

    @TempDir Path temp;

    /**
     * Validates registration, re-entry, duplicate login, and an incorrect master password.
     *
     * @throws VaultException if test setup or an expected successful action fails
     */
    @Test
    void accountCanBeRegisteredAndAuthenticated() throws VaultException {
        AccountService accounts = accounts();
        accounts.register(" " + LOGIN + " ", MASTER.toCharArray());
        assertThrows(VaultException.class, () -> accounts.register(LOGIN, MASTER.toCharArray()));
        assertThrows(
                VaultException.class, () -> accounts.login(LOGIN, "wrong-master".toCharArray()));
        assertThrows(VaultException.class, () -> accounts.login("absent", MASTER.toCharArray()));
        try (VaultSession session = accounts().login(LOGIN, MASTER.toCharArray())) {
            assertTrue(session.search("").isEmpty());
        }
    }

    /**
     * Verifies input boundaries for account creation.
     *
     * @throws VaultException if database initialization fails
     */
    @Test
    void rejectsUndersizedPasswordsAndMalformedLogins() throws VaultException {
        AccountService accounts = accounts();
        assertThrows(VaultException.class, () -> accounts.register(LOGIN, "short".toCharArray()));
        assertThrows(VaultException.class, () -> accounts.register("  ", MASTER.toCharArray()));
        assertThrows(
                VaultException.class,
                () -> accounts.register("a".repeat(65), MASTER.toCharArray()));
        assertThrows(
                VaultException.class, () -> accounts.register(LOGIN, " ".repeat(8).toCharArray()));
        accounts.register("a".repeat(64), "a".repeat(8).toCharArray());
    }

    /**
     * Adds, searches, edits, and deletes a record across reopened sessions.
     *
     * @throws VaultException if setup or a tested operation fails
     */
    @Test
    void changesPersistAcrossSessions() throws VaultException {
        UUID id;
        try (VaultSession session = registeredSession()) {
            session.add(TITLE, WEBSITE_LOGIN, WEBSITE_PASSWORD, StorageMode.FEISTEL);
            id = session.search("ПОЧТА").getFirst().id();
            assertEquals(new RevealedFields(WEBSITE_LOGIN, WEBSITE_PASSWORD), session.reveal(id));
        }
        try (VaultSession reopened = accounts().login(LOGIN, MASTER.toCharArray())) {
            reopened.update(id, "Архив", WEBSITE_LOGIN, WEBSITE_PASSWORD, StorageMode.MD5);
            assertEquals(
                    List.of(new EntrySummary(id, "Архив", StorageMode.MD5)), reopened.search(""));
            assertThrows(VaultException.class, () -> reopened.reveal(id));
            assertTrue(reopened.verify(id, WEBSITE_LOGIN, WEBSITE_PASSWORD));
            assertFalse(reopened.verify(id, WEBSITE_LOGIN, "wrong"));
            reopened.delete(id);
        }
        try (VaultSession reopened = accounts().login(LOGIN, MASTER.toCharArray())) {
            assertTrue(reopened.search("").isEmpty());
        }
    }

    /**
     * Checks that another account cannot list or select the original account's records.
     *
     * @throws VaultException if test setup fails
     */
    @Test
    void separatesAccountsAndRejectsClosedSessions() throws VaultException {
        UUID id;
        VaultSession first = registeredSession();
        try (first) {
            first.add(TITLE, WEBSITE_LOGIN, WEBSITE_PASSWORD, StorageMode.BASE64);
            id = first.search("").getFirst().id();
        }
        assertThrows(VaultException.class, () -> first.search(""));
        AccountService accounts = accounts();
        accounts.register("other", MASTER.toCharArray());
        try (VaultSession second = accounts.login("other", MASTER.toCharArray())) {
            assertTrue(second.search("").isEmpty());
            assertThrows(VaultException.class, () -> second.reveal(id));
        }
    }

    /**
     * Checks preservation of committed data when two sessions edit the same vault.
     *
     * @throws VaultException if setup or reading fails
     */
    @Test
    void staleSessionDoesNotOverwriteNewData() throws VaultException {
        try (VaultSession current = registeredSession();
                VaultSession stale = accounts().login(LOGIN, MASTER.toCharArray())) {
            current.add(TITLE, WEBSITE_LOGIN, WEBSITE_PASSWORD, StorageMode.PLAIN);
            assertThrows(
                    VaultException.class,
                    () ->
                            stale.add(
                                    "Устаревший",
                                    WEBSITE_LOGIN,
                                    WEBSITE_PASSWORD,
                                    StorageMode.PLAIN));
            assertTrue(stale.search("").isEmpty());
        }
        try (VaultSession reopened = accounts().login(LOGIN, MASTER.toCharArray())) {
            assertEquals(TITLE, reopened.search("").getFirst().title());
        }
    }

    /**
     * Checks rejection of invalid input and the acceptance of allowed boundary lengths.
     *
     * @throws VaultException if test setup or storing boundary values fails
     */
    @Test
    void validatesRecordFieldsBeforeSaving() throws VaultException {
        try (VaultSession session = registeredSession()) {
            assertThrows(
                    VaultException.class,
                    () -> session.add(" ", WEBSITE_LOGIN, "pass", StorageMode.PLAIN));
            assertThrows(
                    VaultException.class,
                    () -> session.add(TITLE, "login", "bad\n", StorageMode.PLAIN));
            assertThrows(
                    VaultException.class,
                    () -> session.add(TITLE, "login", "x".repeat(1025), StorageMode.PLAIN));
            assertThrows(VaultException.class, () -> session.add(TITLE, "login", "pass", null));
            assertTrue(session.search("").isEmpty());
            session.add("t".repeat(128), "l".repeat(256), "p".repeat(1024), StorageMode.BASE64);
            assertEquals(1, session.search("").size());
        }
    }

    /**
     * Confirms that even the open representation is encrypted in the SQLite file.
     *
     * @throws Exception if a fixture cannot be written or read
     */
    @Test
    void plainModeDoesNotPutRawValuesInDatabase() throws Exception {
        try (VaultSession session = registeredSession()) {
            session.add(TITLE, WEBSITE_LOGIN, WEBSITE_PASSWORD, StorageMode.PLAIN);
            assertEquals(
                    WEBSITE_PASSWORD,
                    session.reveal(session.search("").getFirst().id()).password());
        }
        String database = Files.readString(temp.resolve("vault.db"), StandardCharsets.ISO_8859_1);
        assertFalse(database.contains(WEBSITE_LOGIN));
        assertFalse(database.contains(WEBSITE_PASSWORD));
        assertFalse(database.contains(MASTER));
    }

    /**
     * Opens a service using the test's own database.
     *
     * @return account service pointing to the fixture file
     * @throws VaultException if the fixture database cannot be initialized
     */
    private AccountService accounts() throws VaultException {
        return new AccountService(new VaultRepository(temp.resolve("vault.db")));
    }

    /**
     * Creates an account and returns its authenticated session.
     *
     * @return open session for the test account
     * @throws VaultException if registration or login fails
     */
    private VaultSession registeredSession() throws VaultException {
        AccountService accounts = accounts();
        accounts.register(LOGIN, MASTER.toCharArray());
        return accounts.login(LOGIN, MASTER.toCharArray());
    }
}
