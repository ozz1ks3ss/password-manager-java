package ru.spbgut.passwordmanager.service;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.spbgut.passwordmanager.crypto.VaultCrypto;
import ru.spbgut.passwordmanager.model.Credential;
import ru.spbgut.passwordmanager.storage.CredentialCodec;
import ru.spbgut.passwordmanager.storage.VaultRepository;
import ru.spbgut.passwordmanager.storage.VaultRepository.StoredVault;

/** Registers local accounts and opens a vault only after authenticating the master password. */
public final class AccountService {
    private static final Logger LOGGER = LogManager.getLogger(AccountService.class);
    private static final int MIN_MASTER_LENGTH = 8;
    private static final int MAX_MASTER_LENGTH = 256;
    private static final int MAX_LOGIN_LENGTH = 64;
    private static final String INVALID_CREDENTIALS =
            "Не удалось открыть хранилище. Проверьте логин и мастер-пароль.";

    private final VaultRepository repository;

    /**
     * Shares one repository implementation between the two interfaces.
     *
     * @param repository storage of persisted accounts
     */
    public AccountService(VaultRepository repository) {
        this.repository = repository;
    }

    /**
     * Persists an encrypted empty vault for a new account.
     *
     * @param login supplied username
     * @param password supplied master password
     * @throws VaultException if input is invalid, an account exists, or persistence fails
     */
    public void register(String login, char[] password) throws VaultException {
        String normalized = validatedLogin(login);
        validatePassword(password);
        LOGGER.debug("Подготовка пустого хранилища");
        try {
            String accountId = VaultCrypto.accountId(normalized);
            byte[] salt = VaultCrypto.randomBytes(VaultCrypto.SALT_BYTES);
            SecretKey key = VaultCrypto.deriveKey(password, salt);
            byte[] sealed = VaultCrypto.seal(CredentialCodec.encode(List.of()), key, accountId);
            if (!repository.insert(accountId, salt, sealed)) {
                throw new VaultException("Этот логин уже зарегистрирован.");
            }
            LOGGER.info("Учётная запись зарегистрирована");
        } catch (IOException | GeneralSecurityException exception) {
            throw new VaultException("Не удалось создать хранилище.", exception);
        }
    }

    /**
     * Opens the account's vault and returns an isolated session.
     *
     * @param login supplied username
     * @param password supplied master password
     * @return session that must be closed after use
     * @throws VaultException if authentication, decoding, or storage access fails
     */
    public VaultSession login(String login, char[] password) throws VaultException {
        String normalized = validatedLogin(login);
        validatePassword(password);
        try {
            String accountId = VaultCrypto.accountId(normalized);
            StoredVault stored =
                    repository
                            .find(accountId)
                            .orElseThrow(() -> new VaultException(INVALID_CREDENTIALS));
            VaultSession session = openSession(accountId, password, stored);
            LOGGER.info("Хранилище открыто");
            return session;
        } catch (AEADBadTagException exception) {
            throw new VaultException(INVALID_CREDENTIALS);
        } catch (IOException | GeneralSecurityException exception) {
            throw new VaultException("Не удалось прочитать хранилище.", exception);
        }
    }

    /**
     * Opens and decodes an authenticated snapshot with a key derived for this account.
     *
     * @param accountId identifier bound to the encrypted data
     * @param password supplied master password
     * @param stored database row to open
     * @return session with decoded records and current revision
     * @throws IOException if the snapshot format is invalid
     * @throws GeneralSecurityException if authentication or key derivation fails
     */
    private VaultSession openSession(String accountId, char[] password, StoredVault stored)
            throws IOException, GeneralSecurityException {
        if (stored.salt().length != VaultCrypto.SALT_BYTES) {
            throw new GeneralSecurityException("Invalid master salt size");
        }
        SecretKey key = VaultCrypto.deriveKey(password, stored.salt());
        byte[] plaintext = VaultCrypto.open(stored.ciphertext(), key, accountId);
        try {
            List<Credential> credentials = CredentialCodec.decode(plaintext);
            return new VaultSession(repository, accountId, key, stored.revision(), credentials);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * Cleans whitespace around a login and checks the permitted length and characters.
     *
     * @param login supplied username
     * @return trimmed case-sensitive login
     * @throws VaultException if the login is empty, oversized, or contains control characters
     */
    private static String validatedLogin(String login) throws VaultException {
        if (login == null
                || login.isBlank()
                || login.length() > MAX_LOGIN_LENGTH
                || login.codePoints().anyMatch(Character::isISOControl)) {
            throw new VaultException(
                    "Введите логин длиной до "
                            + MAX_LOGIN_LENGTH
                            + " символов без управляющих символов.");
        }
        return login.strip();
    }

    /**
     * Validates the length and rejects master passwords made entirely of spaces.
     *
     * @param password supplied master password
     * @throws VaultException if the password does not meet the input constraints
     */
    private static void validatePassword(char[] password) throws VaultException {
        if (password == null
                || password.length < MIN_MASTER_LENGTH
                || password.length > MAX_MASTER_LENGTH
                || java.nio.CharBuffer.wrap(password).chars().allMatch(Character::isWhitespace)) {
            throw new VaultException(
                    "Мастер-пароль должен содержать от "
                            + MIN_MASTER_LENGTH
                            + " до "
                            + MAX_MASTER_LENGTH
                            + " символов, включая хотя бы один непробельный.");
        }
    }
}
