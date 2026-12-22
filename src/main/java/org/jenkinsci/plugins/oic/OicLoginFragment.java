package org.jenkinsci.plugins.oic;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.User;
import hudson.security.FederatedLoginService;
import hudson.security.FederatedLoginServiceUserProperty;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.Collection;
import jenkins.model.Jenkins;
import jenkins.security.SecurityListener;
import net.sf.json.JSONObject;
import org.jenkinsci.plugins.oic.passkey.PasskeyException;
import org.jenkinsci.plugins.oic.passkey.PasskeyService;
import org.jenkinsci.plugins.oic.properties.OfflineAuthenticationToken;
import org.jenkinsci.plugins.oic.properties.OfflineLogin;
import org.jenkinsci.plugins.oic.properties.OfflineLoginException;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.Stapler;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.StaplerResponse2;
import org.kohsuke.stapler.interceptor.RequirePOST;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Adds the "Log in with SSO" and "Log in with a passkey" buttons and the provider status
 * under the password form of the standard login page
 * when {@link org.jenkinsci.plugins.oic.properties.OfflineLogin} or
 * {@link org.jenkinsci.plugins.oic.properties.PasskeyLogin} is enabled.
 * It does not federate identities: the login page includes {@code loginFragment.jelly} of every
 * {@link FederatedLoginService}, which is the only extension point of that page.
 */
@Extension
@Restricted(NoExternalUse.class)
public class OicLoginFragment extends FederatedLoginService {

    @Override
    public String getUrlName() {
        return "oic-login";
    }

    @Override
    public Class<? extends FederatedLoginServiceUserProperty> getUserPropertyClass() {
        return UnusedProperty.class;
    }

    public boolean isActive() {
        return Jenkins.get().getSecurityRealm() instanceof OicSecurityRealm realm
                && (realm.getOfflineLogin() != null || realm.getPasskeyLogin() != null);
    }

    public boolean isPasskeyActive() {
        return PasskeyService.config() != null;
    }

    public boolean isProviderUp() {
        return ProviderHealth.isUp();
    }

    /**
     * @return {@code true} if the login form gets a one-time code field (offline passwords may have a second factor).
     */
    public boolean isTwoFactorActive() {
        return offlineLogin() != null;
    }

    /**
     * @return {@code true} if every offline password login needs the one-time code.
     */
    public boolean isTwoFactorRequired() {
        OfflineLogin offlineLogin = offlineLogin();
        return offlineLogin != null && offlineLogin.isRequireTwoFactor();
    }

    @CheckForNull
    private static OfflineLogin offlineLogin() {
        return Jenkins.get().getSecurityRealm() instanceof OicSecurityRealm realm ? realm.getOfflineLogin() : null;
    }

    /**
     * @return why the last offline password login of this session was rejected, if it is worth telling the user
     * (wrong second factor code...); {@code null} for a plain wrong password. Spring Security leaves the
     * exception in the session when it redirects to the error page.
     */
    @CheckForNull
    public String getLoginError() {
        StaplerRequest2 req = Stapler.getCurrentRequest2();
        HttpSession session = req == null ? null : req.getSession(false);
        Object exception = session == null ? null : session.getAttribute("SPRING_SECURITY_LAST_EXCEPTION");
        return exception instanceof OfflineLoginException e ? e.getMessage() : null;
    }

    /**
     * @return {@code true} if the form above also accepts offline passwords while SSO works.
     */
    public boolean isOfflineAnytime() {
        if (Jenkins.get().getSecurityRealm() instanceof OicSecurityRealm realm) {
            var offlineLogin = realm.getOfflineLogin();
            return offlineLogin != null && !offlineLogin.isOnlyWhenProviderDown();
        }
        return false;
    }

    /**
     * Starts a passkey login: returns the options for {@code navigator.credentials.get()}.
     */
    @RequirePOST
    public void doPasskeyOptions(StaplerRequest2 req, StaplerResponse2 rsp) throws IOException {
        if (!isPasskeyActive()) {
            rsp.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        try {
            PasskeyService.json(rsp, PasskeyService.startLogin(req.getSession()));
        } catch (PasskeyException e) {
            PasskeyService.error(rsp, HttpServletResponse.SC_BAD_REQUEST, e.getMessage());
        }
    }

    /**
     * Finishes a passkey login: the body is the credential returned by the browser.
     * The user gets the groups of their last login, like an offline password login.
     */
    @RequirePOST
    public void doPasskeyLogin(StaplerRequest2 req, StaplerResponse2 rsp, @QueryParameter String from)
            throws IOException {
        if (!isPasskeyActive()) {
            rsp.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        User user;
        try {
            user = PasskeyService.finishLogin(PasskeyService.readBody(req), req.getSession(false));
        } catch (PasskeyException e) {
            PasskeyService.error(rsp, HttpServletResponse.SC_UNAUTHORIZED, e.getMessage());
            return;
        }
        // new session against session fixation, as the core login does
        HttpSession session = req.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        req.getSession(true);
        OfflineAuthenticationToken token = OfflineAuthenticationToken.withLastGroups(user);
        SecurityContextHolder.getContext().setAuthentication(token);
        SecurityListener.fireAuthenticated2(new OicUserDetails(user.getId(), token.getAuthorities()));
        SecurityListener.fireLoggedIn(user.getId());
        String redirect = from != null && Util.isSafeToRedirectTo(from) ? from : req.getContextPath() + "/";
        PasskeyService.json(rsp, new JSONObject().element("redirect", redirect).toString());
    }

    /** Never instantiated, required by {@link FederatedLoginService}. */
    public static class UnusedProperty extends FederatedLoginServiceUserProperty {
        protected UnusedProperty(Collection<String> identifiers) {
            super(identifiers);
        }
    }
}
