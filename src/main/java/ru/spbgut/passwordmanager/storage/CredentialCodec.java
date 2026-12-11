package ru.spbgut.passwordmanager.storage;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import ru.spbgut.passwordmanager.model.Credential;
import ru.spbgut.passwordmanager.model.StorageMode;

/** Serializes authenticated snapshots in a bounded, versioned binary format. */
public final class CredentialCodec {
    /** Maximum allowed number of website records per user. */
    public static final int MAX_RECORDS = 1000;

    private static final int FORMAT_VERSION = 1;

    /** Prevents construction of a stateless converter. */
    private CredentialCodec() {}

    /**
     * Serializes a list of credentials for subsequent encryption.
     *
     * @param records credentials to persist
     * @return bytes starting with the format version and record count
     * @throws IOException if a value cannot be written
     */
    public static byte[] encode(List<Credential> records) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeInt(FORMAT_VERSION);
            output.writeInt(records.size());
            for (Credential record : records) {
                writeRecord(output, record);
            }
        }
        return bytes.toByteArray();
    }

    /**
     * Reads a list from an already authenticated plaintext block.
     *
     * @param data decrypted bytes
     * @return credentials in file order
     * @throws IOException if the format, identifiers, or record count are invalid
     */
    public static List<Credential> decode(byte[] data) throws IOException {
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(data))) {
            if (input.readInt() != FORMAT_VERSION) {
                throw new IOException("Unsupported vault format version");
            }
            int count = input.readInt();
            if (count < 0 || count > MAX_RECORDS) {
                throw new IOException("Invalid vault record count");
            }
            return readRecords(input, count);
        } catch (IllegalArgumentException exception) {
            throw new IOException("Unknown credential storage mode", exception);
        }
    }

    /**
     * Writes stable fields of one record in format order.
     *
     * @param output binary output
     * @param record credential to serialize
     * @throws IOException if a field cannot be written
     */
    private static void writeRecord(DataOutputStream output, Credential record) throws IOException {
        output.writeLong(record.id().getMostSignificantBits());
        output.writeLong(record.id().getLeastSignificantBits());
        output.writeUTF(record.title());
        output.writeUTF(record.mode().name());
        output.writeUTF(record.login());
        output.writeUTF(record.password());
    }

    /**
     * Reads the declared records and validates their boundaries.
     *
     * @param input binary stream positioned after the header
     * @param count declared number of records
     * @return complete list
     * @throws IOException if data is truncated, duplicated, or followed by extra bytes
     */
    private static List<Credential> readRecords(DataInputStream input, int count)
            throws IOException {
        List<Credential> records = new ArrayList<>(count);
        Set<UUID> identifiers = new HashSet<>();
        for (int index = 0; index < count; index++) {
            Credential record = readRecord(input);
            if (!identifiers.add(record.id())) {
                throw new IOException("Duplicate record identifier");
            }
            records.add(record);
        }
        if (input.read() != -1) {
            throw new IOException("Unexpected bytes after the last record");
        }
        return records;
    }

    /**
     * Reads the fields of one complete record.
     *
     * @param input binary input positioned at the record
     * @return parsed record
     * @throws IOException if any field could not be read
     */
    private static Credential readRecord(DataInputStream input) throws IOException {
        UUID id = new UUID(input.readLong(), input.readLong());
        return new Credential(
                id,
                input.readUTF(),
                StorageMode.valueOf(input.readUTF()),
                input.readUTF(),
                input.readUTF());
    }
}
