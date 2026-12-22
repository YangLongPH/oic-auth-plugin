package org.jenkinsci.plugins.oic.properties;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.User;
import hudson.security.HudsonPrivateSecurityRealm;
import hudson.util.ListBoxModel;
import java.util.Optional;
import java.util.Random;
import jenkins.security.SecurityListener;
import org.jenkinsci.plugins.oic.LoginRequestFilter;
import org.jenkinsci.plugins.oic.Messages;
import org.jenkinsci.plugins.oic.OfflinePasswordProperty;
import org.jenkinsci.plugins.oic.OicLoginFragment;
import org.jenkinsci.plugins.oic.OicUserDetails;
import org.jenkinsci.plugins.oic.OidcProperty;
import org.jenkinsci.plugins.oic.OidcPropertyDescriptor;
import org.jenkinsci.plugins.oic.ProviderHealth;
import org.jenkinsci.plugins.oic.totp.TotpUserProperty;
import org.jenkinsci.plugins.oic.totp.TwoFactorLogin;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Lets Jenkins keep working while the OpenID provider is down:
 * users log in with their own offline password and get the groups of their last SSO login,
 * and already logged-in users keep their session instead of being sent to the dead provider.
 * With {@link #getTwoFactor()} on, users who set up a second factor ({@link TotpUserProperty}) enter a one-time
 * code on a second page after their password; {@link #TWO_FACTOR_REQUIRED} refuses users without one.
 */
public class OfflineLogin extends OidcProperty {

    /** Users cannot set up a second factor. */
    public static final String TWO_FACTOR_OFF = "off";
    /** Users may set up a second factor, it is checked once set up. */
    public static final String TWO_FACTOR_OPTIONAL = "optional";
    /** The offline password only works with a second factor. */
    public static final String TWO_FACTOR_REQUIRED = "required";

    private boolean onlyWhenProviderDown = true;

    private boolean keepSessionWhenProviderDown = true;

    private String twoFactor = TWO_FACTOR_OPTIONAL;

    /** @deprecated replaced by {@link #twoFactor}, read from older configurations */
    @Deprecated
    private Boolean requireTwoFactor;

    @DataBoundConstructor
    public OfflineLogin() {}

    protected Object readResolve() {
        if (requireTwoFactor != null) {
            twoFactor = requireTwoFactor ? TWO_FACTOR_REQUIRED : TWO_FACTOR_OPTIONAL;
            requireTwoFactor = null;
        }
        if (twoFactor == null) {
            twoFactor = TWO_FACTOR_OPTIONAL;
        }
        return this;
    }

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

    @NonNull
    public String getTwoFactor() {
        return twoFactor;
    }

    @DataBoundSetter
    public void setTwoFactor(@CheckForNull String twoFactor) {
        this.twoFactor = TWO_FACTOR_OFF.equals(twoFactor) || TWO_FACTOR_REQUIRED.equals(twoFactor)
                ? twoFactor
                : TWO_FACTOR_OPTIONAL;
    }

    /**
     * @return {@code true} if users may have a second factor.
     */
    public boolean isTwoFactorEnabled() {
        return !TWO_FACTOR_OFF.equals(twoFactor);
    }

    /**
     * @return {@code true} if the offline password is refused without a second factor.
     */
    public boolean isRequireTwoFactor() {
        return TWO_FACTOR_REQUIRED.equals(twoFactor);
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
            throw new OfflineLoginException(Messages.OfflineLogin_ProviderUp());
        }
        checkSecondFactor(user);
        UsernamePasswordAuthenticationToken token = OfflineAuthenticationToken.withLastGroups(user);
        SecurityContextHolder.getContext().setAuthentication(token);
        SecurityListener.fireAuthenticated2(new OicUserDetails(user.getId(), token.getAuthorities()));
        return Optional.of(token);
    }

    /**
     * Sends users who set up a second factor to the code page: the password is right, the login goes on there
     * ({@link org.jenkinsci.plugins.oic.OicLoginFragment#doTwoFactorVerify}).
     */
    private void checkSecondFactor(@NonNull User user) {
        if (!isTwoFactorEnabled()) {
            return;
        }
        TotpUserProperty totp = user.getProperty(TotpUserProperty.class);
        if (totp == null || !totp.isEnabled()) {
            if (isRequireTwoFactor()) {
                throw new OfflineLoginException(Messages.OfflineLogin_TwoFactorRequired());
            }
            return;
        }
        var request = LoginRequestFilter.current();
        if (request == null || request.getParameter("j_password") == null) {
            // not the login form (e.g. basic authentication): no second step possible
            throw new OfflineLoginException(Messages.OfflineLogin_TwoFactorFormOnly());
        }
        TwoFactorLogin.start(request, user.getId());
        request.setAttribute(
                LoginRequestFilter.REDIRECT_ATTRIBUTE,
                request.getContextPath() + "/" + OicLoginFragment.TWO_FACTOR_URL);
        throw new OfflineLoginException(Messages.OfflineLogin_TwoFactorPending());
    }

    @Extension
    public static class DescriptorImpl extends OidcPropertyDescriptor {
        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.OfflineLogin_DisplayName();
        }

        public ListBoxModel doFillTwoFactorItems() {
            ListBoxModel items = new ListBoxModel();
            items.add(Messages.OfflineLogin_TwoFactorOff(), TWO_FACTOR_OFF);
            items.add(Messages.OfflineLogin_TwoFactorOptional(), TWO_FACTOR_OPTIONAL);
            items.add(Messages.OfflineLogin_TwoFactorRequired_Option(), TWO_FACTOR_REQUIRED);
            return items;
        }
    }
}
