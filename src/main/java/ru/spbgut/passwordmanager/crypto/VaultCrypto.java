package ru.spbgut.passwordmanager.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Derives session keys and authenticates a user's serialized vault with AES-GCM. */
public final class VaultCrypto {
    /** Byte count of the salt carried by each account and each salted value. */
    public static final int SALT_BYTES = 16;

    /** Byte count of each PBKDF2 output. */
    public static final int KEY_BYTES = 32;

    private static final String KDF = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 600_000;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Prevents construction of a class that holds no session state. */
    private VaultCrypto() {}

    /**
     * Maps a validated username to its lookup identifier.
     *
     * @param login normalized login
     * @return hexadecimal SHA-256 digest
     * @throws GeneralSecurityException if the JDK digest is unavailable
     */
    public static String accountId(String login) throws GeneralSecurityException {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(sha256.digest(login.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Creates independent random bytes.
     *
     * @param size requested number of bytes
     * @return newly allocated random bytes
     */
    public static byte[] randomBytes(int size) {
        byte[] bytes = new byte[size];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    /**
     * Derives the AES key that opens an account's vault.
     *
     * @param password entered master password
     * @param salt account-specific salt
     * @return a key for AES-GCM
     * @throws GeneralSecurityException if key derivation fails
     */
    public static SecretKey deriveKey(char[] password, byte[] salt)
            throws GeneralSecurityException {
        byte[] derived = deriveBytes(password, salt);
        try {
            return new SecretKeySpec(derived, "AES");
        } finally {
            Arrays.fill(derived, (byte) 0);
        }
    }

    /**
     * Runs PBKDF2 using the format's fixed work factor.
     *
     * @param value input characters
     * @param salt unique random salt associated with the input
     * @return derived bytes
     * @throws GeneralSecurityException if the provider cannot derive the value
     */
    static byte[] deriveBytes(char[] value, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(value, salt, ITERATIONS, KEY_BYTES * Byte.SIZE);
        try {
            return SecretKeyFactory.getInstance(KDF).generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * Encrypts and authenticates a vault with a fresh nonce.
     *
     * @param plaintext serialized records
     * @param key session key
     * @param accountId identifier bound to the encrypted data
     * @return nonce followed by ciphertext and authentication tag
     * @throws GeneralSecurityException if encryption fails
     */
    public static byte[] seal(byte[] plaintext, SecretKey key, String accountId)
            throws GeneralSecurityException {
        byte[] nonce = randomBytes(NONCE_BYTES);
        byte[] ciphertext =
                vaultCipher(Cipher.ENCRYPT_MODE, key, accountId, nonce).doFinal(plaintext);
        byte[] sealed = Arrays.copyOf(nonce, nonce.length + ciphertext.length);
        System.arraycopy(ciphertext, 0, sealed, nonce.length, ciphertext.length);
        return sealed;
    }

    /**
     * Decrypts a vault only after successful integrity verification.
     *
     * @param sealed nonce, ciphertext and tag
     * @param key candidate session key
     * @param accountId account identifier bound to the encrypted data
     * @return authenticated serialized records
     * @throws GeneralSecurityException if the ciphertext is invalid or decryption fails
     */
    public static byte[] open(byte[] sealed, SecretKey key, String accountId)
            throws GeneralSecurityException {
        if (sealed.length < NONCE_BYTES + TAG_BITS / Byte.SIZE) {
            throw new GeneralSecurityException("Invalid vault ciphertext size");
        }
        byte[] nonce = Arrays.copyOf(sealed, NONCE_BYTES);
        return vaultCipher(Cipher.DECRYPT_MODE, key, accountId, nonce)
                .doFinal(sealed, NONCE_BYTES, sealed.length - NONCE_BYTES);
    }

    /**
     * Configures authenticated encryption for one account and nonce.
     *
     * @param operation encryption or decryption
     * @param key session key
     * @param accountId account identifier used as associated data
     * @param nonce unique nonce for this encrypted block
     * @return initialized cipher
     * @throws GeneralSecurityException if the cipher cannot be initialized
     */
    private static Cipher vaultCipher(int operation, SecretKey key, String accountId, byte[] nonce)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(AES_GCM);
        cipher.init(operation, key, new GCMParameterSpec(TAG_BITS, nonce));
        cipher.updateAAD(accountId.getBytes(StandardCharsets.US_ASCII));
        return cipher;
    }
}
