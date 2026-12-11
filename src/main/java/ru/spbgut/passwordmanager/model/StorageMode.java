package ru.spbgut.passwordmanager.model;

/** Transformations supported for a saved website's login and password. */
public enum StorageMode {
    /** Keeps the original text within the protected vault. */
    PLAIN("Открытый текст", true),
    /** Encodes the text as Base64 within the protected vault. */
    BASE64("Base64", true),
    /** Stores an MD5 digest for demonstration and comparison. */
    MD5("MD5", false),
    /** Encrypts the text with Blowfish, a Feistel cipher. */
    FEISTEL("Шифр Фейстеля (Blowfish)", true),
    /** Stores a PBKDF2-derived value with a random salt. */
    SALTED("PBKDF2 с солью", false);

    private final String label;
    private final boolean reversible;

    /**
     * Defines the display label and recovery behavior of a mode.
     *
     * @param label label shared by both interfaces
     * @param reversible whether original text can be restored
     */
    StorageMode(String label, boolean reversible) {
        this.label = label;
        this.reversible = reversible;
    }

    /**
     * Indicates whether a record can be revealed.
     *
     * @return true for reversible modes
     */
    public boolean isReversible() {
        return reversible;
    }

    /**
     * Supplies a label for menus and tables.
     *
     * @return the Russian display label
     */
    @Override
    public String toString() {
        return label;
    }
}
