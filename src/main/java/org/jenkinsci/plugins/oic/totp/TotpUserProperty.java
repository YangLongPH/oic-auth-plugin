package org.jenkinsci.plugins.oic.totp;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.User;
import hudson.model.UserProperty;
import hudson.model.UserPropertyDescriptor;
import hudson.model.userproperty.UserPropertyCategory;
import hudson.util.Secret;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.io.Serializable;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import jenkins.model.Jenkins;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.jenkinsci.plugins.oic.Messages;
import org.jenkinsci.plugins.oic.OicSecurityRealm;
import org.jenkinsci.plugins.oic.passkey.PasskeyService;
import org.jenkinsci.plugins.oic.properties.OfflineLogin;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.Stapler;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.StaplerResponse2;
import org.kohsuke.stapler.interceptor.RequirePOST;

/**
 * Second factor of the offline password ({@link OfflineLogin}): a one-time code from an authenticator app,
 * or one of the recovery codes given when it was set up. Set up and turned off from the account page.
 * The secret is stored encrypted, the recovery codes as SHA-256 hashes.
 */
public class TotpUserProperty extends UserProperty {

    static final int RECOVERY_CODES = 8;
    private static final int RECOVERY_CODE_LENGTH = 10;
    /** No 0/o, 1/l/i: recovery codes get typed from paper. */
    private static final String RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";
    /** How long a started setup (secret not yet confirmed) stays valid. */
    static final long PENDING_MILLIS = 10 * 60_000;

    private static final SecureRandom RANDOM = new SecureRandom();

    @CheckForNull
    private final Secret secret;

    private final long enabledAt;

    /** Time step of the last accepted code: a code is accepted once. */
    private long lastCounter = -1;

    private List<String> recoveryCodeHashes = new ArrayList<>();

    public TotpUserProperty(@CheckForNull Secret secret, long enabledAt) {
        this.secret = secret;
        this.enabledAt = enabledAt;
    }

    /** Marks the time step of the code that confirmed the setup as used. */
    private synchronized void setLastCounter(long lastCounter) {
        this.lastCounter = lastCounter;
    }

    /**
     * @return the property of a user who turned the second factor off.
     */
    @NonNull
    public static TotpUserProperty disabled() {
        return new TotpUserProperty(null, 0);
    }

    protected synchronized Object readResolve() {
        if (recoveryCodeHashes == null) {
            recoveryCodeHashes = new ArrayList<>();
        }
        return this;
    }

    public boolean isEnabled() {
        return secret != null && !Secret.toString(secret).isEmpty();
    }

    @NonNull
    public Date getEnabledAt() {
        return new Date(enabledAt);
    }

    public synchronized int getRecoveryCodesLeft() {
        return recoveryCodeHashes.size();
    }

    /**
     * Checks a one-time code or a recovery code. On success the property changed (used step or recovery code)
     * and the user must be saved.
     */
    public synchronized boolean verify(@CheckForNull String input) {
        if (!isEnabled() || input == null) {
            return false;
        }
        if (Totp.looksLikeCode(input)) {
            return verifyCode(input);
        }
        String hash = hash(input);
        for (String known : recoveryCodeHashes) {
            if (MessageDigest.isEqual(
                    known.getBytes(StandardCharsets.US_ASCII), hash.getBytes(StandardCharsets.US_ASCII))) {
                recoveryCodeHashes.remove(known);
                return true;
            }
        }
        return false;
    }

    /**
     * Checks a one-time code of the authenticator app only (not a recovery code).
     */
    public synchronized boolean verifyCode(@CheckForNull String input) {
        if (!isEnabled()) {
            return false;
        }
        long counter = Totp.matchingCounter(
                Totp.decodeBase32(Secret.toString(secret)), input, System.currentTimeMillis() / 1000, lastCounter);
        if (counter < 0) {
            return false;
        }
        lastCounter = counter;
        return true;
    }

    /**
     * Replaces the recovery codes.
     * @return the new codes, shown to the user once
     */
    @NonNull
    synchronized List<String> newRecoveryCodes() {
        List<String> codes = new ArrayList<>();
        recoveryCodeHashes.clear();
        for (int i = 0; i < RECOVERY_CODES; i++) {
            StringBuilder code = new StringBuilder();
            for (int j = 0; j < RECOVERY_CODE_LENGTH; j++) {
                if (j == RECOVERY_CODE_LENGTH / 2) {
                    code.append('-');
                }
                code.append(RECOVERY_ALPHABET.charAt(RANDOM.nextInt(RECOVERY_ALPHABET.length())));
            }
            codes.add(code.toString());
            recoveryCodeHashes.add(hash(code.toString()));
        }
        return codes;
    }

    @NonNull
    static String hash(@NonNull String recoveryCode) {
        String normalized = recoveryCode.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256").digest(normalized.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A setup in progress: the secret shown to the user, waiting for a first code to confirm it. */
    static final class Pending implements Serializable {
        private static final long serialVersionUID = 1L;
        final String secret;
        final long started;

        Pending(String secret) {
            this.secret = secret;
            this.started = System.currentTimeMillis();
        }

        boolean expired() {
            return System.currentTimeMillis() - started > PENDING_MILLIS;
        }
    }

    @Extension
    public static class DescriptorImpl extends UserPropertyDescriptor {

        static final String PENDING = TotpUserProperty.class.getName() + ".pending";

        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.TotpUserProperty_DisplayName();
        }

        @Override
        public UserProperty newInstance(User user) {
            // created when the user confirms the setup
            return null;
        }

        @Override
        public UserProperty newInstance(StaplerRequest2 req, @NonNull JSONObject formData) {
            // changed by the endpoints below, never by saving the account form
            User user = req == null ? null : req.findAncestorObject(User.class);
            return user == null ? null : user.getProperty(TotpUserProperty.class);
        }

        @Override
        public boolean isEnabled() {
            OfflineLogin offlineLogin = offlineLogin();
            return offlineLogin != null && offlineLogin.isTwoFactorEnabled();
        }

        @NonNull
        @Override
        public UserPropertyCategory getUserPropertyCategory() {
            return UserPropertyCategory.get(UserPropertyCategory.Security.class);
        }

        @CheckForNull
        private static OfflineLogin offlineLogin() {
            Jenkins jenkins = Jenkins.getInstanceOrNull();
            if (jenkins != null && jenkins.getSecurityRealm() instanceof OicSecurityRealm realm) {
                return realm.getOfflineLogin();
            }
            return null;
        }

        /**
         * @return the URL of this descriptor below the user being configured, for the account page.
         */
        @CheckForNull
        public String getEndpoint() {
            StaplerRequest2 req = Stapler.getCurrentRequest2();
            User user = req == null ? null : req.findAncestorObject(User.class);
            return user == null ? null : req.getContextPath() + "/" + user.getUrl() + "/descriptorByName/" + getId();
        }

        /**
         * @return {@code true} if the account page shown is the one of the logged-in user.
         */
        public boolean isOwner() {
            StaplerRequest2 req = Stapler.getCurrentRequest2();
            User user = req == null ? null : req.findAncestorObject(User.class);
            return user != null && user.equals(User.current());
        }

        public boolean isAdministrator() {
            return Jenkins.get().hasPermission(Jenkins.ADMINISTER);
        }

        /**
         * Starts the setup: a new secret, kept in the session until a code confirms it.
         */
        @RequirePOST
        public void doSetup(StaplerRequest2 req, StaplerResponse2 rsp) throws IOException {
            User user = ownUser(req, rsp);
            if (user == null) {
                return;
            }
            Pending pending = new Pending(Totp.newSecret());
            req.getSession().setAttribute(PENDING, pending);
            String host = Util.fixNull(Jenkins.get().getRootUrl()).isEmpty()
                    ? req.getServerName()
                    : URI.create(Jenkins.get().getRootUrl()).getHost();
            PasskeyService.json(
                    rsp,
                    new JSONObject()
                            .element("secret", pending.secret.replaceAll("(.{4})(?=.)", "$1 "))
                            .element("uri", Totp.otpauthUri("Jenkins", user.getId() + "@" + host, pending.secret))
                            .toString());
        }

        /**
         * Confirms the setup with a first code and turns the second factor on.
         * @return the recovery codes
         */
        @RequirePOST
        public void doEnable(StaplerRequest2 req, StaplerResponse2 rsp, @QueryParameter String code)
                throws IOException {
            User user = ownUser(req, rsp);
            if (user == null) {
                return;
            }
            HttpSession session = req.getSession(false);
            Pending pending = session == null ? null : (Pending) session.getAttribute(PENDING);
            if (pending == null || pending.expired()) {
                PasskeyService.error(rsp, HttpServletResponse.SC_BAD_REQUEST, Messages.TotpUserProperty_Expired());
                return;
            }
            long counter = Totp.matchingCounter(
                    Totp.decodeBase32(pending.secret), code, System.currentTimeMillis() / 1000, -1);
            if (counter < 0) {
                badCode(rsp);
                return;
            }
            session.removeAttribute(PENDING);
            TotpUserProperty property =
                    new TotpUserProperty(Secret.fromString(pending.secret), System.currentTimeMillis());
            property.setLastCounter(counter);
            List<String> codes = property.newRecoveryCodes();
            user.addProperty(property);
            codes(rsp, codes);
        }

        /**
         * Replaces the recovery codes, after a code of the authenticator app.
         */
        @RequirePOST
        public void doRecoveryCodes(StaplerRequest2 req, StaplerResponse2 rsp, @QueryParameter String code)
                throws IOException {
            User user = ownUser(req, rsp);
            if (user == null) {
                return;
            }
            TotpUserProperty property = user.getProperty(TotpUserProperty.class);
            if (property == null || !property.isEnabled()) {
                PasskeyService.error(rsp, HttpServletResponse.SC_BAD_REQUEST, Messages.TotpUserProperty_NotEnabled());
                return;
            }
            if (!property.verifyCode(code)) {
                user.save(); // used step
                badCode(rsp);
                return;
            }
            List<String> codes = property.newRecoveryCodes();
            user.save();
            codes(rsp, codes);
        }

        /**
         * Turns the second factor off: the owner with a one-time or recovery code, an administrator without
         * (for a user who lost their phone and recovery codes).
         */
        @RequirePOST
        public void doDisable(StaplerRequest2 req, StaplerResponse2 rsp, @QueryParameter String code)
                throws IOException {
            User user = req.findAncestorObject(User.class);
            if (user == null) {
                rsp.sendError(HttpServletResponse.SC_NOT_FOUND);
                return;
            }
            TotpUserProperty property = user.getProperty(TotpUserProperty.class);
            if (property == null || !property.isEnabled()) {
                PasskeyService.error(rsp, HttpServletResponse.SC_BAD_REQUEST, Messages.TotpUserProperty_NotEnabled());
                return;
            }
            if (user.equals(User.current())) {
                if (!property.verify(code)) {
                    user.save();
                    badCode(rsp);
                    return;
                }
            } else {
                Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            }
            user.addProperty(disabled());
            PasskeyService.json(rsp, "{}");
        }

        private static void codes(StaplerResponse2 rsp, List<String> codes) throws IOException {
            PasskeyService.json(
                    rsp,
                    new JSONObject()
                            .element("codes", JSONArray.fromObject(codes))
                            .toString());
        }

        private static void badCode(StaplerResponse2 rsp) throws IOException {
            try {
                Thread.sleep(1000); // slow down guessing
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            PasskeyService.error(rsp, HttpServletResponse.SC_BAD_REQUEST, Messages.TotpUserProperty_BadCode());
        }

        /**
         * The second factor is set up by its owner only: the secret goes to their phone.
         */
        @CheckForNull
        private static User ownUser(StaplerRequest2 req, StaplerResponse2 rsp) throws IOException {
            User user = req.findAncestorObject(User.class);
            OfflineLogin offlineLogin = offlineLogin();
            if (user == null || offlineLogin == null || !offlineLogin.isTwoFactorEnabled()) {
                rsp.sendError(HttpServletResponse.SC_NOT_FOUND);
                return null;
            }
            if (!user.equals(User.current())) {
                rsp.sendError(HttpServletResponse.SC_FORBIDDEN);
                return null;
            }
            return user;
        }
    }
}
