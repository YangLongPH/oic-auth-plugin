package org.jenkinsci.plugins.oic.properties;

import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.model.User;
import hudson.security.SecurityRealm;
import java.io.Serial;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import jenkins.security.LastGrantedAuthoritiesProperty;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

/**
 * Authentication of a session opened without the OpenID provider:
 * with a password ({@link OfflineLogin}) or a passkey ({@link PasskeyLogin}).
 * Such a session has no OIDC token of its own, so token expiration must not end it.
 */
public class OfflineAuthenticationToken extends UsernamePasswordAuthenticationToken {

    @Serial
    private static final long serialVersionUID = 1L;

    public OfflineAuthenticationToken(String principal, Collection<? extends GrantedAuthority> authorities) {
        super(principal, "", authorities);
    }

    /**
     * @return a token for the user with the groups of their last login.
     */
    @NonNull
    public static OfflineAuthenticationToken withLastGroups(@NonNull User user) {
        List<GrantedAuthority> grantedAuthorities = new ArrayList<>();
        grantedAuthorities.add(SecurityRealm.AUTHENTICATED_AUTHORITY2);
        LastGrantedAuthoritiesProperty last = user.getProperty(LastGrantedAuthoritiesProperty.class);
        if (last != null) {
            for (GrantedAuthority authority : last.getAuthorities2()) {
                if (!grantedAuthorities.contains(authority)) {
                    grantedAuthorities.add(authority);
                }
            }
        }
        return new OfflineAuthenticationToken(user.getId(), grantedAuthorities);
    }
}
