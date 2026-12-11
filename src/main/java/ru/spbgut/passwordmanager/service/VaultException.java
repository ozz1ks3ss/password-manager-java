package ru.spbgut.passwordmanager.service;

/** A recoverable failure with a message suitable for both user interfaces. */
public final class VaultException extends Exception {
    /**
     * Creates a failure caused by the input or state of an operation.
     *
     * @param message human-readable explanation
     */
    public VaultException(String message) {
        super(message);
    }

    /**
     * Creates a failure caused by another component.
     *
     * @param message human-readable explanation
     * @param cause underlying failure for internal diagnostics
     */
    public VaultException(String message, Throwable cause) {
        super(message, cause);
    }
}
