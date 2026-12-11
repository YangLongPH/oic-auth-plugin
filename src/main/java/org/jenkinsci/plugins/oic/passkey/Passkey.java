package org.jenkinsci.plugins.oic.passkey;

import edu.umd.cs.findbugs.annotations.NonNull;
import java.util.Date;

/**
 * A passkey registered by a user. Only what is needed to verify its signatures is kept:
 * the credential ID, the COSE public key and the signature counter, all base64url encoded.
 */
public class Passkey {

    private final String credentialId;

    private final String publicKey;

    private String name;

    private long signCount;

    private final long created;

    private long lastUsed;

    public Passkey(
            @NonNull String name,
            @NonNull String credentialId,
            @NonNull String publicKey,
            long signCount,
            long created) {
        this.name = name;
        this.credentialId = credentialId;
        this.publicKey = publicKey;
        this.signCount = signCount;
        this.created = created;
    }

    @NonNull
    public String getName() {
        return name;
    }

    void setName(@NonNull String name) {
        this.name = name;
    }

    @NonNull
    public String getCredentialId() {
        return credentialId;
    }

    @NonNull
    public String getPublicKey() {
        return publicKey;
    }

    public long getSignCount() {
        return signCount;
    }

    public Date getCreated() {
        return new Date(created);
    }

    /**
     * @return when the passkey was last used to log in, {@code null} if never.
     */
    public Date getLastUsed() {
        return lastUsed == 0 ? null : new Date(lastUsed);
    }

    void used(long signCount, long when) {
        this.signCount = signCount;
        this.lastUsed = when;
    }
}
