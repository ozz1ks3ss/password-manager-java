package ru.spbgut.passwordmanager.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.GeneralSecurityException;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import ru.spbgut.passwordmanager.model.StorageMode;

/** Covers the round trips and comparison behavior of the five study modes. */
final class CredentialProtectionTest {
    private static final String ORIGINAL = "  Пароль 🔑  ";
    private static final String WRONG = "Пароль 🔑";

    /**
     * Checks that reversible modes preserve Unicode and surrounding spaces.
     *
     * @param mode the tested reversible mode
     * @throws GeneralSecurityException if the JDK provider fails
     */
    @ParameterizedTest
    @EnumSource(
            value = StorageMode.class,
            names = {"PLAIN", "BASE64", "FEISTEL"})
    void reversibleModesRestoreOriginal(StorageMode mode) throws GeneralSecurityException {
        CredentialProtection protection = protection();
        String stored = protection.store(ORIGINAL, mode);
        assertEquals(ORIGINAL, protection.reveal(stored, mode));
        assertTrue(protection.matches(ORIGINAL, stored, mode));
        assertFalse(protection.matches(WRONG, stored, mode));
    }

    /**
     * Checks comparisons for a digest and rejection of attempts to reveal it.
     *
     * @param mode the tested digest mode
     * @throws GeneralSecurityException if the JDK provider fails
     */
    @ParameterizedTest
    @EnumSource(
            value = StorageMode.class,
            names = {"MD5", "SALTED"})
    void digestModesCheckValuesWithoutRevealingThem(StorageMode mode)
            throws GeneralSecurityException {
        CredentialProtection protection = protection();
        String stored = protection.store(ORIGINAL, mode);
        assertNotEquals(ORIGINAL, stored);
        assertTrue(protection.matches(ORIGINAL, stored, mode));
        assertFalse(protection.matches(WRONG, stored, mode));
        assertThrows(GeneralSecurityException.class, () -> protection.reveal(stored, mode));
    }

    /**
     * Checks independently generated salts and initialization vectors.
     *
     * @param mode mode requiring fresh random bytes
     * @throws GeneralSecurityException if the JDK provider fails
     */
    @ParameterizedTest
    @EnumSource(
            value = StorageMode.class,
            names = {"SALTED", "FEISTEL"})
    void randomizedModesProduceDifferentRepresentations(StorageMode mode)
            throws GeneralSecurityException {
        CredentialProtection protection = protection();
        assertNotEquals(protection.store(ORIGINAL, mode), protection.store(ORIGINAL, mode));
    }

    /**
     * Checks known outputs for the two deterministic study transformations.
     *
     * @throws GeneralSecurityException if the JDK provider fails
     */
    @Test
    void deterministicModesMatchKnownRepresentations() throws GeneralSecurityException {
        CredentialProtection protection = protection();
        assertEquals("YWJj", protection.store("abc", StorageMode.BASE64));
        assertEquals("kAFQmDzST7DWlj99KOF/cg==", protection.store("abc", StorageMode.MD5));
    }

    /**
     * Ensures stored values with an invalid format fail through the checked error path.
     *
     * @throws GeneralSecurityException if the Feistel test key cannot be derived
     */
    @Test
    void malformedRepresentationsAreRejected() throws GeneralSecurityException {
        CredentialProtection protection = protection();
        assertThrows(
                GeneralSecurityException.class, () -> protection.reveal("%", StorageMode.BASE64));
        assertThrows(
                GeneralSecurityException.class,
                () -> protection.reveal("YQ==", StorageMode.FEISTEL));
        assertThrows(
                GeneralSecurityException.class,
                () -> protection.matches(ORIGINAL, "YQ==", StorageMode.SALTED));
    }

    /**
     * Builds a fixture with a fixed key that is used only in unit tests.
     *
     * @return configured record protection
     * @throws GeneralSecurityException if the key cannot be initialized
     */
    private static CredentialProtection protection() throws GeneralSecurityException {
        return new CredentialProtection(new SecretKeySpec(new byte[VaultCrypto.KEY_BYTES], "AES"));
    }
}
