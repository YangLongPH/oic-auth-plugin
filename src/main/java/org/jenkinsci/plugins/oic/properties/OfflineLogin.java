package org.jenkinsci.plugins.oic.properties;

import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.User;
import hudson.security.HudsonPrivateSecurityRealm;
import hudson.security.SecurityRealm;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import jenkins.security.LastGrantedAuthoritiesProperty;
import jenkins.security.SecurityListener;
import org.jenkinsci.plugins.oic.Messages;
import org.jenkinsci.plugins.oic.OfflinePasswordProperty;
import org.jenkinsci.plugins.oic.OicUserDetails;
import org.jenkinsci.plugins.oic.OidcProperty;
import org.jenkinsci.plugins.oic.OidcPropertyDescriptor;
import org.jenkinsci.plugins.oic.ProviderHealth;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Lets Jenkins keep working while the OpenID provider is down:
 * users log in with their own offline password and get the groups of their last SSO login,
 * and already logged-in users keep their session instead of being sent to the dead provider.
 */
public class OfflineLogin extends OidcProperty {

    private boolean onlyWhenProviderDown = true;

    private boolean keepSessionWhenProviderDown = true;

    @DataBoundConstructor
    public OfflineLogin() {}

    public boolean isOnlyWhenProviderDown() {
        return onlyWhenProviderDown;
    }

    @DataBoundSetter
    public void setOnlyWhenProviderDown(boolean onlyWhenProviderDown) {
        this.onlyWhenProviderDown = onlyWhenProviderDown;
    }

    public boolean isKeepSessionWhenProviderDown() {
        return keepSessionWhenProviderDown;
    }

    @DataBoundSetter
    public void setKeepSessionWhenProviderDown(boolean keepSessionWhenProviderDown) {
        this.keepSessionWhenProviderDown = keepSessionWhenProviderDown;
    }

    private static final Random RANDOM = new Random();

    private void randomWait() {
        try {
            Thread.sleep(1000L + RANDOM.nextLong(1000L));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @NonNull
    @Override
    public Optional<Authentication> authenticate(@NonNull Authentication authentication) {
        if (!(authentication instanceof UsernamePasswordAuthenticationToken)) {
            return Optional.empty();
        }
        User user = User.getById(authentication.getPrincipal().toString(), false);
        OfflinePasswordProperty password = user == null ? null : user.getProperty(OfflinePasswordProperty.class);
        // password of the former Jenkins own user database, kept by users created before SSO
        HudsonPrivateSecurityRealm.Details legacy =
                user == null ? null : user.getProperty(HudsonPrivateSecurityRealm.Details.class);
        boolean hasOfflinePassword = password != null && password.isSet();
        if (!hasOfflinePassword && legacy == null) {
            // not an offline user, let other properties (e.g. escape hatch) decide
            return Optional.empty();
        }
        randomWait(); // to slowdown brute forcing
        String candidate = String.valueOf(authentication.getCredentials());
        if (!(hasOfflinePassword && password.matches(candidate))
                && !(legacy != null && legacy.isPasswordCorrect(candidate))) {
            throw new BadCredentialsException("Wrong offline password for " + user.getId());
        }
        if (onlyWhenProviderDown && ProviderHealth.isUp()) {
            throw new BadCredentialsException(Messages.OfflineLogin_ProviderUp());
        }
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
        UsernamePasswordAuthenticationToken token =
                new UsernamePasswordAuthenticationToken(user.getId(), "", grantedAuthorities);
        SecurityContextHolder.getContext().setAuthentication(token);
        SecurityListener.fireAuthenticated2(new OicUserDetails(user.getId(), grantedAuthorities));
        return Optional.of(token);
    }

    @Extension
    public static class DescriptorImpl extends OidcPropertyDescriptor {
        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.OfflineLogin_DisplayName();
        }
    }
}
