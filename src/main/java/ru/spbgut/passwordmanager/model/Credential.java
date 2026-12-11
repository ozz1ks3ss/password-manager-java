package ru.spbgut.passwordmanager.model;

import java.util.UUID;

/**
 * One stored record with values in the representation selected by its owner.
 *
 * @param id stable record identifier
 * @param title name of the website or service
 * @param mode transformation applied to both fields
 * @param login stored representation of the login
 * @param password stored representation of the password
 */
public record Credential(UUID id, String title, StorageMode mode, String login, String password) {
    /**
     * Produces a diagnostic string that omits user-supplied values.
     *
     * @return a description containing only the identifier and storage mode
     */
    @Override
    public String toString() {
        return "Credential[id=" + id + ", mode=" + mode.name() + "]";
    }
}
