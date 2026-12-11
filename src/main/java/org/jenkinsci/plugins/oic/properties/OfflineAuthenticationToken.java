package org.jenkinsci.plugins.oic.properties;

import java.io.Serial;
import java.util.Collection;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

/**
 * Authentication of a session opened with a password ({@link OfflineLogin}) instead of the OpenID provider.
 * Such a session has no OIDC token of its own, so token expiration must not end it.
 */
public class OfflineAuthenticationToken extends UsernamePasswordAuthenticationToken {

    @Serial
    private static final long serialVersionUID = 1L;

    public OfflineAuthenticationToken(String principal, Collection<? extends GrantedAuthority> authorities) {
        super(principal, "", authorities);
    }
}
