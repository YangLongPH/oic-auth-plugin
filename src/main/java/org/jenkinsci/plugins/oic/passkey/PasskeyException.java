package org.jenkinsci.plugins.oic.passkey;

import java.io.Serial;

/**
 * A passkey ceremony failed. The message is shown to the user.
 */
public class PasskeyException extends Exception {

    @Serial
    private static final long serialVersionUID = 1L;

    public PasskeyException(String message) {
        super(message);
    }

    public PasskeyException(String message, Throwable cause) {
        super(message, cause);
    }
}
