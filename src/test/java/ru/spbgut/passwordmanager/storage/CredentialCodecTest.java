package ru.spbgut.passwordmanager.storage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import ru.spbgut.passwordmanager.model.Credential;
import ru.spbgut.passwordmanager.model.StorageMode;

/** Covers the versioned representation inside an authenticated vault. */
final class CredentialCodecTest {
    private static final Credential SAMPLE =
            new Credential(
                    UUID.randomUUID(), "Учётная запись", StorageMode.PLAIN, "тест", "пароль🔑");

    /**
     * Checks persistence of all fields and an empty collection.
     *
     * @throws IOException if the test fixtures cannot be serialized
     */
    @Test
    void roundTripKeepsUnicodeAndIds() throws IOException {
        assertEquals(
                List.of(SAMPLE), CredentialCodec.decode(CredentialCodec.encode(List.of(SAMPLE))));
        assertEquals(List.of(), CredentialCodec.decode(CredentialCodec.encode(List.of())));
    }

    /**
     * Checks format version, upper count bound, and unexpected trailing content.
     *
     * @throws IOException if the empty fixture cannot be serialized
     */
    @Test
    void rejectsInvalidHeadersAndLength() throws IOException {
        byte[] empty = CredentialCodec.encode(List.of());
        assertThrows(
                IOException.class,
                () -> CredentialCodec.decode(Arrays.copyOf(empty, empty.length + 1)));
        ByteBuffer.wrap(empty).putInt(0, 2);
        assertThrows(IOException.class, () -> CredentialCodec.decode(empty));
        byte[] tooMany =
                ByteBuffer.allocate(Integer.BYTES * 2)
                        .putInt(1)
                        .putInt(CredentialCodec.MAX_RECORDS + 1)
                        .array();
        assertThrows(IOException.class, () -> CredentialCodec.decode(tooMany));
    }

    /**
     * Checks that record selection cannot become ambiguous after decoding.
     *
     * @throws IOException if the duplicate fixture cannot be serialized
     */
    @Test
    void rejectsDuplicateIdentifiers() throws IOException {
        byte[] duplicate = CredentialCodec.encode(List.of(SAMPLE, SAMPLE));
        assertThrows(IOException.class, () -> CredentialCodec.decode(duplicate));
    }
}
