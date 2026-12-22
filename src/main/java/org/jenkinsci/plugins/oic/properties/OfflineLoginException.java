package org.jenkinsci.plugins.oic.properties;

import java.io.Serial;
import org.springframework.security.authentication.BadCredentialsException;

/**
 * Rejection of an offline password login with a reason worth showing on the login page
 * (missing second factor, SSO available...), unlike a plain wrong password.
 * @see org.jenkinsci.plugins.oic.OicLoginFragment#getLoginError()
 */
public class OfflineLoginException extends BadCredentialsException {

    @Serial
    private static final long serialVersionUID = 1L;

    public OfflineLoginException(String message) {
        super(message);
    }
}
