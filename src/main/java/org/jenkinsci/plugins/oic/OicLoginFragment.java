package org.jenkinsci.plugins.oic;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.User;
import hudson.security.FederatedLoginService;
import hudson.security.FederatedLoginServiceUserProperty;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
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
import org.jenkinsci.plugins.oic.properties.OfflineLoginException;
import org.jenkinsci.plugins.oic.totp.TotpUserProperty;
import org.jenkinsci.plugins.oic.totp.TwoFactorLogin;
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

    /** URL of the code page of a password login whose user has a second factor, relative to the Jenkins root. */
    public static final String TWO_FACTOR_URL = "federatedLoginService/oic-login/twoFactor";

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
     * @return why the last offline password login of this session was rejected, if it is worth telling the user
     * (second factor required, SSO available...); {@code null} for a plain wrong password. Spring Security leaves
     * the exception in the session when it redirects to the error page.
     */
    @CheckForNull
    public String getLoginError() {
        StaplerRequest2 req = Stapler.getCurrentRequest2();
        HttpSession session = req == null ? null : req.getSession(false);
        Object exception = session == null ? null : session.getAttribute("SPRING_SECURITY_LAST_EXCEPTION");
        return exception instanceof OfflineLoginException e ? e.getMessage() : null;
    }

    /**
     * @return the password login waiting for its one-time code ({@code twoFactor.jelly}), {@code null} if none.
     */
    @CheckForNull
    public TwoFactorLogin getTwoFactorLogin() {
        StaplerRequest2 req = Stapler.getCurrentRequest2();
        return req == null ? null : TwoFactorLogin.get(req.getSession(false));
    }

    /**
     * Second step of the password login: checks the one-time code (or recovery code) and opens the session.
     * A wrong code goes back to the code page; too many wrong codes go back to the login form.
     */
    @RequirePOST
    public void doTwoFactorVerify(StaplerRequest2 req, StaplerResponse2 rsp, @QueryParameter String code)
            throws IOException {
        HttpSession session = req.getSession(false);
        TwoFactorLogin pending = TwoFactorLogin.get(session);
        String loginUrl = req.getContextPath() + "/login";
        if (pending == null) {
            rsp.sendRedirect2(loginUrl);
            return;
        }
        User user = User.getById(pending.getUserId(), false);
        TotpUserProperty totp = user == null ? null : user.getProperty(TotpUserProperty.class);
        boolean ok = totp != null && totp.verify(code);
        if (user != null) {
            user.save(); // used code
        }
        if (!ok) {
            if (pending.failed()) {
                rsp.sendRedirect2(req.getContextPath() + "/" + TWO_FACTOR_URL + "?error=1");
            } else {
                TwoFactorLogin.clear(session);
                // shown on the login page by getLoginError()
                session.setAttribute(
                        "SPRING_SECURITY_LAST_EXCEPTION",
                        new OfflineLoginException(Messages.OfflineLogin_TooManyCodes()));
                rsp.sendRedirect2(req.getContextPath() + "/loginError");
            }
            return;
        }
        TwoFactorLogin.clear(session);
        // new session against session fixation, as the core login does
        session.invalidate();
        req.getSession(true);
        OfflineAuthenticationToken token = OfflineAuthenticationToken.withLastGroups(user);
        SecurityContextHolder.getContext().setAuthentication(token);
        SecurityListener.fireAuthenticated2(new OicUserDetails(user.getId(), token.getAuthorities()));
        SecurityListener.fireLoggedIn(user.getId());
        if (pending.isRememberMe()) {
            // the remember-me service reads the checkbox of the login form from the request
            HttpServletRequest withCheckbox = new HttpServletRequestWrapper(req) {
                @Override
                public String getParameter(String name) {
                    return "remember_me".equals(name) ? "on" : super.getParameter(name);
                }
            };
            Jenkins.get().getSecurityRealm().getSecurityComponents().rememberMe2.loginSuccess(withCheckbox, rsp, token);
        }
        String from = pending.getFrom();
        rsp.sendRedirect2(from != null && Util.isSafeToRedirectTo(from) ? from : req.getContextPath() + "/");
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
