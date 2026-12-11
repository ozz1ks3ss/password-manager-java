package ru.spbgut.passwordmanager.service;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import javax.crypto.SecretKey;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.spbgut.passwordmanager.crypto.CredentialProtection;
import ru.spbgut.passwordmanager.crypto.VaultCrypto;
import ru.spbgut.passwordmanager.model.Credential;
import ru.spbgut.passwordmanager.model.StorageMode;
import ru.spbgut.passwordmanager.storage.CredentialCodec;
import ru.spbgut.passwordmanager.storage.VaultRepository;

/** Applies record operations to the authenticated user's snapshot and persists each change. */
public final class VaultSession implements AutoCloseable {
    private static final Logger LOGGER = LogManager.getLogger(VaultSession.class);
    private static final int MAX_TITLE_LENGTH = 128;
    private static final int MAX_SITE_LOGIN_LENGTH = 256;
    private static final int MAX_SITE_PASSWORD_LENGTH = 1024;
    private static final String PROCESSING_FAILURE = "Не удалось обработать запись.";

    private final VaultRepository repository;
    private final String accountId;
    private SecretKey key;
    private CredentialProtection protection;
    private long revision;
    private List<Credential> records;

    /**
     * Creates a session from an authenticated snapshot.
     *
     * @param repository persistence of subsequent changes
     * @param accountId identifier associated with the encrypted data
     * @param key AES key of the account
     * @param revision snapshot revision
     * @param records validated records of this account
     * @throws GeneralSecurityException if a key for Feistel operations cannot be derived
     */
    VaultSession(
            VaultRepository repository,
            String accountId,
            SecretKey key,
            long revision,
            List<Credential> records)
            throws GeneralSecurityException {
        this.repository = repository;
        this.accountId = accountId;
        this.key = key;
        this.protection = new CredentialProtection(key);
        this.revision = revision;
        this.records = List.copyOf(records);
    }

    /**
     * Finds records by a case-independent part of their title.
     *
     * @param query title fragment or an empty string for all records
     * @return records sorted by title, with their secrets omitted
     * @throws VaultException if the session has been closed
     */
    public List<EntrySummary> search(String query) throws VaultException {
        requireOpen();
        String needle = query.strip().toLowerCase(Locale.ROOT);
        return records.stream()
                .filter(record -> record.title().toLowerCase(Locale.ROOT).contains(needle))
                .sorted(Comparator.comparing(Credential::title, String.CASE_INSENSITIVE_ORDER))
                .map(record -> new EntrySummary(record.id(), record.title(), record.mode()))
                .toList();
    }

    /**
     * Adds a complete record and saves the resulting snapshot.
     *
     * @param title name of the website or service
     * @param login value to store as the website login
     * @param password value to store as the website password
     * @param mode representation applied to both values
     * @throws VaultException if input is invalid or persistence fails
     */
    public void add(String title, String login, String password, StorageMode mode)
            throws VaultException {
        requireOpen();
        if (records.size() >= CredentialCodec.MAX_RECORDS) {
            throw new VaultException(
                    "Достигнут предел записей: " + CredentialCodec.MAX_RECORDS + ".");
        }
        List<Credential> updated = new ArrayList<>(records);
        updated.add(createRecord(UUID.randomUUID(), title, login, password, mode));
        persist(updated);
        LOGGER.info("Запись добавлена");
    }

    /**
     * Replaces the values and mode of an existing record while retaining its identifier.
     *
     * @param id identifier of the record to edit
     * @param title replacement website title
     * @param login replacement login
     * @param password replacement password
     * @param mode representation applied to both values
     * @throws VaultException if the record is unavailable or the change fails
     */
    public void update(UUID id, String title, String login, String password, StorageMode mode)
            throws VaultException {
        Credential original = find(id);
        Credential replacement = createRecord(id, title, login, password, mode);
        List<Credential> updated =
                records.stream().map(record -> record == original ? replacement : record).toList();
        persist(updated);
        LOGGER.info("Запись обновлена");
    }

    /**
     * Removes an existing record and saves the updated snapshot.
     *
     * @param id identifier of the record to remove
     * @throws VaultException if the record is unavailable or the change fails
     */
    public void delete(UUID id) throws VaultException {
        Credential selected = find(id);
        persist(records.stream().filter(record -> record != selected).toList());
        LOGGER.info("Запись удалена");
    }

    /**
     * Restores both website fields when the selected mode is reversible.
     *
     * @param id identifier of the record to reveal
     * @return original login and password
     * @throws VaultException if the record cannot be revealed
     */
    public RevealedFields reveal(UUID id) throws VaultException {
        Credential record = find(id);
        if (!record.mode().isReversible()) {
            throw new VaultException("Для этого режима доступна проверка пары логин и пароль.");
        }
        try {
            RevealedFields fields =
                    new RevealedFields(
                            protection.reveal(record.login(), record.mode()),
                            protection.reveal(record.password(), record.mode()));
            LOGGER.info("Выполнен просмотр записи");
            return fields;
        } catch (GeneralSecurityException exception) {
            throw new VaultException(PROCESSING_FAILURE, exception);
        }
    }

    /**
     * Compares a submitted pair of values with the selected record.
     *
     * @param id identifier of the record to compare
     * @param login candidate website login
     * @param password candidate website password
     * @return true if both values match
     * @throws VaultException if input or stored values cannot be processed
     */
    public boolean verify(UUID id, String login, String password) throws VaultException {
        Credential record = find(id);
        validateField(login, "Логин записи", MAX_SITE_LOGIN_LENGTH);
        validateField(password, "Пароль записи", MAX_SITE_PASSWORD_LENGTH);
        try {
            boolean loginMatches = protection.matches(login, record.login(), record.mode());
            boolean passwordMatches =
                    protection.matches(password, record.password(), record.mode());
            LOGGER.info("Выполнена проверка записи");
            return loginMatches && passwordMatches;
        } catch (GeneralSecurityException exception) {
            throw new VaultException(PROCESSING_FAILURE, exception);
        }
    }

    /** Closes the session and releases its references to decrypted records and key material. */
    @Override
    public void close() {
        if (key != null) {
            key = null;
            protection = null;
            records = List.of();
            LOGGER.info("Хранилище закрыто");
        }
    }

    /**
     * Checks that an operation still belongs to an authenticated session.
     *
     * @throws VaultException if the session has been closed
     */
    private void requireOpen() throws VaultException {
        if (key == null) {
            throw new VaultException("Хранилище закрыто. Войдите снова.");
        }
    }

    /**
     * Looks up a record in the current account.
     *
     * @param id stable record identifier
     * @return the corresponding record
     * @throws VaultException if the session or record is unavailable
     */
    private Credential find(UUID id) throws VaultException {
        requireOpen();
        return records.stream()
                .filter(record -> record.id().equals(id))
                .findFirst()
                .orElseThrow(() -> new VaultException("Запись не найдена в этом хранилище."));
    }

    /**
     * Validates and transforms a full set of website fields.
     *
     * @param id identifier of the new or updated record
     * @param title display title
     * @param login original website login
     * @param password original website password
     * @param mode requested representation
     * @return record ready for serialization
     * @throws VaultException if validation or transformation fails
     */
    private Credential createRecord(
            UUID id, String title, String login, String password, StorageMode mode)
            throws VaultException {
        validateField(title, "Название", MAX_TITLE_LENGTH);
        validateField(login, "Логин записи", MAX_SITE_LOGIN_LENGTH);
        validateField(password, "Пароль записи", MAX_SITE_PASSWORD_LENGTH);
        if (mode == null) {
            throw new VaultException("Выберите режим хранения.");
        }
        try {
            return new Credential(
                    id,
                    title.strip(),
                    mode,
                    protection.store(login, mode),
                    protection.store(password, mode));
        } catch (GeneralSecurityException exception) {
            throw new VaultException(PROCESSING_FAILURE, exception);
        }
    }

    /**
     * Checks user-supplied record text before accepting it.
     *
     * @param value supplied text
     * @param label readable field name for error messages
     * @param maxLength upper length bound in UTF-16 code units
     * @throws VaultException if text is blank, oversized, or contains controls
     */
    private static void validateField(String value, String label, int maxLength)
            throws VaultException {
        if (value == null
                || value.isBlank()
                || value.length() > maxLength
                || value.codePoints().anyMatch(Character::isISOControl)) {
            throw new VaultException(
                    label
                            + " — введите от 1 до "
                            + maxLength
                            + " символов без управляющих символов.");
        }
    }

    /**
     * Encrypts and saves the updated snapshot before committing the in-memory state.
     *
     * @param updated complete replacement snapshot
     * @throws VaultException if encoding, encryption, or saving fails
     */
    private void persist(List<Credential> updated) throws VaultException {
        LOGGER.debug("Сохранение зашифрованного снимка хранилища");
        try {
            byte[] plaintext = CredentialCodec.encode(updated);
            try {
                repository.save(accountId, revision, VaultCrypto.seal(plaintext, key, accountId));
            } finally {
                Arrays.fill(plaintext, (byte) 0);
            }
            records = List.copyOf(updated);
            revision++;
        } catch (IOException | GeneralSecurityException exception) {
            throw new VaultException("Не удалось сохранить хранилище.", exception);
        }
    }

    /**
     * Public metadata used to present and select a record.
     *
     * @param id stable selection identifier
     * @param title display name of the website
     * @param mode representation applied to the secret fields
     */
    public record EntrySummary(UUID id, String title, StorageMode mode) {}

    /**
     * Values revealed for an explicit user request.
     *
     * @param login original website login
     * @param password original website password
     */
    public record RevealedFields(String login, String password) {
        /**
         * Supplies a diagnostic representation without the original fields.
         *
         * @return fixed description of the result
         */
        @Override
        public String toString() {
            return "RevealedFields";
        }
    }
}
