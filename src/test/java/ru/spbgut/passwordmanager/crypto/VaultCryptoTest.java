package ru.spbgut.passwordmanager.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

/** Covers encryption and integrity checks at the vault boundary. */
final class VaultCryptoTest {
    private static final String OWNER = "demo-account-id";
    private static final byte[] DATA = "Учебная запись".getBytes(StandardCharsets.UTF_8);
    private static final SecretKey KEY = new SecretKeySpec(new byte[VaultCrypto.KEY_BYTES], "AES");

    /**
     * Checks that the same payload encrypts differently and both versions can be opened.
     *
     * @throws GeneralSecurityException if the JDK provider fails
     */
    @Test
    void roundTripUsesFreshNonces() throws GeneralSecurityException {
        byte[] first = VaultCrypto.seal(DATA, KEY, OWNER);
        byte[] second = VaultCrypto.seal(DATA, KEY, OWNER);
        assertFalse(Arrays.equals(first, second));
        assertArrayEquals(DATA, VaultCrypto.open(first, KEY, OWNER));
        assertArrayEquals(DATA, VaultCrypto.open(second, KEY, OWNER));
    }

    /**
     * Checks rejection of a corrupted snapshot and an incorrect account identifier.
     *
     * @throws GeneralSecurityException if the test snapshot cannot be created
     */
    @Test
    void rejectsTamperedAndMisassociatedData() throws GeneralSecurityException {
        byte[] sealed = VaultCrypto.seal(DATA, KEY, OWNER);
        assertThrows(
                AEADBadTagException.class, () -> VaultCrypto.open(sealed, KEY, "other-account"));
        sealed[sealed.length - 1] ^= 1;
        assertThrows(AEADBadTagException.class, () -> VaultCrypto.open(sealed, KEY, OWNER));
    }

    /** Checks rejection of a ciphertext shorter than the envelope. */
    @Test
    void rejectsAnIncompleteEnvelope() {
        assertThrows(
                GeneralSecurityException.class, () -> VaultCrypto.open(new byte[0], KEY, OWNER));
    }
}
