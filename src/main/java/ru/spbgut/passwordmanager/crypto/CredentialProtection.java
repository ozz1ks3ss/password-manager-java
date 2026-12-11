package ru.spbgut.passwordmanager.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import ru.spbgut.passwordmanager.model.StorageMode;

/** Applies the selected representation before values are written into the vault. */
public final class CredentialProtection {
    private static final int FEISTEL_IV_BYTES = 8;
    private static final String FEISTEL_CIPHER = "Blowfish/CBC/PKCS5Padding";
    private static final String FEISTEL_KEY_CONTEXT = "password-manager:website:blowfish:v1";
    private static final String HMAC = "HmacSHA256";

    private final SecretKey feistelKey;

    /**
     * Derives a key specific to Feistel operations from the unlocked session key.
     *
     * @param vaultKey AES key associated with the current vault
     * @throws GeneralSecurityException if the provider cannot derive the subkey
     */
    public CredentialProtection(SecretKey vaultKey) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC);
        byte[] keyBytes = vaultKey.getEncoded();
        try {
            mac.init(new SecretKeySpec(keyBytes, HMAC));
            byte[] subkey = mac.doFinal(FEISTEL_KEY_CONTEXT.getBytes(StandardCharsets.US_ASCII));
            try {
                feistelKey = new SecretKeySpec(subkey, "Blowfish");
            } finally {
                Arrays.fill(subkey, (byte) 0);
            }
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    /**
     * Transforms a value according to the selected mode.
     *
     * @param value original login or password
     * @param mode effective representation
     * @return representation written to the vault
     * @throws GeneralSecurityException if the selected transformation fails
     */
    public String store(String value, StorageMode mode) throws GeneralSecurityException {
        return switch (mode) {
            case PLAIN -> value;
            case BASE64 -> encode(value.getBytes(StandardCharsets.UTF_8));
            case MD5 -> encode(md5(value));
            case FEISTEL -> encryptFeistel(value);
            case SALTED -> {
                byte[] salt = VaultCrypto.randomBytes(VaultCrypto.SALT_BYTES);
                yield encode(
                        ByteBuffer.allocate(salt.length + VaultCrypto.KEY_BYTES)
                                .put(salt)
                                .put(saltedHash(value, salt))
                                .array());
            }
        };
    }

    /**
     * Restores a value from a reversible representation.
     *
     * @param stored representation from the vault
     * @param mode representation used when storing the value
     * @return original text
     * @throws GeneralSecurityException if recovery is unsupported or the data is invalid
     */
    public String reveal(String stored, StorageMode mode) throws GeneralSecurityException {
        return switch (mode) {
            case PLAIN -> stored;
            case BASE64 -> new String(decode(stored), StandardCharsets.UTF_8);
            case FEISTEL -> decryptFeistel(stored);
            case MD5, SALTED -> throw new GeneralSecurityException("Value is a digest");
        };
    }

    /**
     * Checks whether a candidate matches a stored representation.
     *
     * @param candidate submitted login or password
     * @param stored representation from the vault
     * @param mode representation used when storing the value
     * @return true when the candidate matches
     * @throws GeneralSecurityException if the representation cannot be processed
     */
    public boolean matches(String candidate, String stored, StorageMode mode)
            throws GeneralSecurityException {
        return switch (mode) {
            case MD5 -> MessageDigest.isEqual(decode(stored), md5(candidate));
            case SALTED -> matchesSalted(candidate, decode(stored));
            default ->
                    MessageDigest.isEqual(
                            reveal(stored, mode).getBytes(StandardCharsets.UTF_8),
                            candidate.getBytes(StandardCharsets.UTF_8));
        };
    }

    /**
     * Encrypts a UTF-8 value with the Feistel cipher and a random IV.
     *
     * @param value text to encrypt
     * @return Base64 representation of the IV and ciphertext
     * @throws GeneralSecurityException if encryption fails
     */
    private String encryptFeistel(String value) throws GeneralSecurityException {
        byte[] iv = VaultCrypto.randomBytes(FEISTEL_IV_BYTES);
        byte[] encrypted =
                feistelCipher(Cipher.ENCRYPT_MODE, iv)
                        .doFinal(value.getBytes(StandardCharsets.UTF_8));
        return encode(
                ByteBuffer.allocate(iv.length + encrypted.length).put(iv).put(encrypted).array());
    }

    /**
     * Decrypts a previously stored Feistel value.
     *
     * @param stored Base64 representation of the IV and ciphertext
     * @return original text
     * @throws GeneralSecurityException if the encoded content cannot be decrypted
     */
    private String decryptFeistel(String stored) throws GeneralSecurityException {
        byte[] packet = decode(stored);
        if (packet.length <= FEISTEL_IV_BYTES) {
            throw new GeneralSecurityException("Invalid Feistel ciphertext size");
        }
        byte[] iv = Arrays.copyOf(packet, FEISTEL_IV_BYTES);
        byte[] plaintext =
                feistelCipher(Cipher.DECRYPT_MODE, iv)
                        .doFinal(packet, iv.length, packet.length - iv.length);
        try {
            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * Initializes a Feistel cipher for the given IV.
     *
     * @param operation encryption or decryption
     * @param iv initialization vector for CBC
     * @return configured cipher
     * @throws GeneralSecurityException if Java Cryptography Architecture rejects the parameters
     */
    private Cipher feistelCipher(int operation, byte[] iv) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(FEISTEL_CIPHER);
        cipher.init(operation, feistelKey, new IvParameterSpec(iv));
        return cipher;
    }

    /**
     * Computes the educational MD5 representation of a value.
     *
     * @param value original text
     * @return digest bytes
     * @throws GeneralSecurityException if MD5 is unavailable
     */
    private static byte[] md5(String value) throws GeneralSecurityException {
        return MessageDigest.getInstance("MD5").digest(value.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Derives a salted value while clearing the temporary character array.
     *
     * @param value original or candidate text
     * @param salt random salt stored with the result
     * @return derived output
     * @throws GeneralSecurityException if key derivation fails
     */
    private static byte[] saltedHash(String value, byte[] salt) throws GeneralSecurityException {
        char[] chars = value.toCharArray();
        try {
            return VaultCrypto.deriveBytes(chars, salt);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    /**
     * Splits a stored packet into its salt and derived output and compares a candidate.
     *
     * @param candidate submitted text
     * @param packet bytes containing the salt followed by its corresponding digest
     * @return true when the candidate matches
     * @throws GeneralSecurityException if the packet is malformed or derivation fails
     */
    private static boolean matchesSalted(String candidate, byte[] packet)
            throws GeneralSecurityException {
        int saltBytes = VaultCrypto.SALT_BYTES;
        if (packet.length != saltBytes + VaultCrypto.KEY_BYTES) {
            throw new GeneralSecurityException("Invalid salted value size");
        }
        byte[] salt = Arrays.copyOf(packet, saltBytes);
        byte[] expected = Arrays.copyOfRange(packet, saltBytes, packet.length);
        return MessageDigest.isEqual(expected, saltedHash(candidate, salt));
    }

    /**
     * Encodes bytes in standard Base64.
     *
     * @param bytes input bytes
     * @return encoded text
     */
    private static String encode(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    /**
     * Decodes standard Base64 and maps format errors to cryptographic failures.
     *
     * @param value encoded text from an authenticated vault
     * @return original bytes
     * @throws GeneralSecurityException if the value is malformed
     */
    private static byte[] decode(String value) throws GeneralSecurityException {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException exception) {
            throw new GeneralSecurityException("Invalid stored Base64 value", exception);
        }
    }
}
