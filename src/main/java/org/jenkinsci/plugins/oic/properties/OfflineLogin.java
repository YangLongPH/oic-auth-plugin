package org.jenkinsci.plugins.oic.properties;

import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.User;
import hudson.security.HudsonPrivateSecurityRealm;
import java.io.IOException;
import java.util.Optional;
import java.util.Random;
import jenkins.security.SecurityListener;
import org.jenkinsci.plugins.oic.LoginRequestFilter;
import org.jenkinsci.plugins.oic.Messages;
import org.jenkinsci.plugins.oic.OfflinePasswordProperty;
import org.jenkinsci.plugins.oic.OicUserDetails;
import org.jenkinsci.plugins.oic.OidcProperty;
import org.jenkinsci.plugins.oic.OidcPropertyDescriptor;
import org.jenkinsci.plugins.oic.ProviderHealth;
import org.jenkinsci.plugins.oic.totp.TotpUserProperty;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Lets Jenkins keep working while the OpenID provider is down:
 * users log in with their own offline password and get the groups of their last SSO login,
 * and already logged-in users keep their session instead of being sent to the dead provider.
 * Users who set up a second factor ({@link TotpUserProperty}) also enter a one-time code;
 * {@link #isRequireTwoFactor()} makes it mandatory.
 */
public class OfflineLogin extends OidcProperty {

    /** Name of the one-time code field of the login form (added by {@code otp.js}). */
    public static final String CODE_PARAMETER = "j_otp";

    private boolean onlyWhenProviderDown = true;

    private boolean keepSessionWhenProviderDown = true;

    private boolean requireTwoFactor;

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

    public boolean isRequireTwoFactor() {
        return requireTwoFactor;
    }

    @DataBoundSetter
    public void setRequireTwoFactor(boolean requireTwoFactor) {
        this.requireTwoFactor = requireTwoFactor;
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
        checkSecondFactor(user);
        if (onlyWhenProviderDown && ProviderHealth.isUp()) {
            throw new OfflineLoginException(Messages.OfflineLogin_ProviderUp());
        }
        UsernamePasswordAuthenticationToken token = OfflineAuthenticationToken.withLastGroups(user);
        SecurityContextHolder.getContext().setAuthentication(token);
        SecurityListener.fireAuthenticated2(new OicUserDetails(user.getId(), token.getAuthorities()));
        return Optional.of(token);
    }

    /**
     * Checks the one-time code of the login form for users who set up a second factor.
     */
    private void checkSecondFactor(@NonNull User user) {
        TotpUserProperty totp = user.getProperty(TotpUserProperty.class);
        if (totp == null || !totp.isEnabled()) {
            if (requireTwoFactor) {
                throw new OfflineLoginException(Messages.OfflineLogin_TwoFactorRequired());
            }
            return;
        }
        var request = LoginRequestFilter.current();
        boolean ok = totp.verify(request == null ? null : request.getParameter(CODE_PARAMETER));
        try {
            user.save(); // used code
        } catch (IOException e) {
            throw new AuthenticationServiceException("Could not save " + user.getId(), e);
        }
        if (!ok) {
            throw new OfflineLoginException(Messages.OfflineLogin_BadCode());
        }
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
