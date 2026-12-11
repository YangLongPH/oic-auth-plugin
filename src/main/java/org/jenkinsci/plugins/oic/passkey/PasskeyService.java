package org.jenkinsci.plugins.oic.passkey;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.data.exception.Base64UrlException;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Util;
import hudson.model.User;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.io.Reader;
import java.io.Serial;
import java.io.Serializable;
import java.security.SecureRandom;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.jenkinsci.plugins.oic.Messages;
import org.jenkinsci.plugins.oic.OicSecurityRealm;
import org.jenkinsci.plugins.oic.properties.PasskeyLogin;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.StaplerResponse2;

/**
 * WebAuthn ceremonies of {@link PasskeyLogin}, done by the Yubico library.
 * The pending request (and its challenge) is kept in the HTTP session and can be used once.
 */
@Restricted(NoExternalUse.class)
public final class PasskeyService {

    private static final Logger LOGGER = Logger.getLogger(PasskeyService.class.getName());

    static final String REGISTRATION = PasskeyService.class.getName() + ".registration";
    static final String ASSERTION = PasskeyService.class.getName() + ".assertion";

    /** How long the browser may wait for the authenticator. */
    static final long TIMEOUT_MILLIS = 120_000;

    /** How long a pending request stays valid. */
    static final long PENDING_MILLIS = 300_000;

    static final int MAX_PASSKEYS = 20;
    static final int MAX_NAME_LENGTH = 64;
    private static final int MAX_BODY_LENGTH = 64 * 1024;

    private static final SecureRandom RANDOM = new SecureRandom();

    private PasskeyService() {}

    /**
     * @return the passkey configuration of the security realm, {@code null} if passkeys are disabled.
     */
    @CheckForNull
    public static PasskeyLogin config() {
        Jenkins jenkins = Jenkins.getInstanceOrNull();
        if (jenkins != null && jenkins.getSecurityRealm() instanceof OicSecurityRealm realm) {
            return realm.getPasskeyLogin();
        }
        return null;
    }

    private static RelyingParty relyingParty() throws PasskeyException {
        PasskeyLogin config = config();
        if (config == null) {
            throw new PasskeyException(Messages.PasskeyLogin_Disabled());
        }
        return RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder()
                        .id(config.getEffectiveRpId())
                        .name("Jenkins")
                        .build())
                .credentialRepository(new Repository())
                .origins(config.getEffectiveOrigins())
                .build();
    }

    /**
     * @return the options for {@code navigator.credentials.create()}.
     */
    @NonNull
    public static String startRegistration(@NonNull User user, @NonNull HttpSession session) throws PasskeyException {
        RelyingParty rp = relyingParty();
        PasskeyUserProperty property = user.getProperty(PasskeyUserProperty.class);
        if (property == null) {
            byte[] handle = new byte[32];
            RANDOM.nextBytes(handle);
            property = new PasskeyUserProperty(new ByteArray(handle).getBase64Url());
            try {
                user.addProperty(property);
            } catch (IOException e) {
                throw new PasskeyException(e.getMessage(), e);
            }
        }
        if (property.getPasskeys().size() >= MAX_PASSKEYS) {
            throw new PasskeyException(Messages.PasskeyLogin_TooMany(MAX_PASSKEYS));
        }
        PublicKeyCredentialCreationOptions options = rp.startRegistration(StartRegistrationOptions.builder()
                .user(UserIdentity.builder()
                        .name(user.getId())
                        .displayName(user.getFullName())
                        .id(handle(property.getUserHandle()))
                        .build())
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                        .residentKey(ResidentKeyRequirement.REQUIRED)
                        .userVerification(UserVerificationRequirement.PREFERRED)
                        .build())
                .timeout(TIMEOUT_MILLIS)
                .build());
        try {
            session.setAttribute(REGISTRATION, new Pending(user.getId(), options.toJson()));
            return options.toCredentialsCreateJson();
        } catch (JsonProcessingException e) {
            throw new PasskeyException(e.getMessage(), e);
        }
    }

    /**
     * Verifies the new credential and adds it to the passkeys of the user.
     */
    @NonNull
    public static Passkey finishRegistration(
            @NonNull User user,
            @CheckForNull String name,
            @NonNull String credential,
            @CheckForNull HttpSession session)
            throws PasskeyException {
        RelyingParty rp = relyingParty();
        String passkeyName = Util.fixEmptyAndTrim(name);
        if (passkeyName == null || passkeyName.length() > MAX_NAME_LENGTH) {
            throw new PasskeyException(Messages.PasskeyLogin_BadName(MAX_NAME_LENGTH));
        }
        String pending = take(session, REGISTRATION, user.getId());
        PasskeyUserProperty property = user.getProperty(PasskeyUserProperty.class);
        if (property == null) {
            throw new PasskeyException(Messages.PasskeyLogin_Expired());
        }
        RegistrationResult result;
        try {
            PublicKeyCredentialCreationOptions request = PublicKeyCredentialCreationOptions.fromJson(pending);
            if (!request.getUser().getId().getBase64Url().equals(property.getUserHandle())) {
                throw new PasskeyException(Messages.PasskeyLogin_Expired());
            }
            result = rp.finishRegistration(FinishRegistrationOptions.builder()
                    .request(request)
                    .response(PublicKeyCredential.parseRegistrationResponseJson(credential))
                    .build());
        } catch (IOException | RegistrationFailedException e) {
            LOGGER.log(Level.FINE, "Passkey registration of " + user.getId() + " failed", e);
            throw new PasskeyException(Messages.PasskeyLogin_RegistrationFailed(), e);
        }
        Passkey passkey = new Passkey(
                passkeyName,
                result.getKeyId().getId().getBase64Url(),
                result.getPublicKeyCose().getBase64Url(),
                result.getSignatureCount(),
                System.currentTimeMillis());
        property.add(passkey);
        try {
            user.save();
        } catch (IOException e) {
            property.remove(passkey.getCredentialId());
            throw new PasskeyException(e.getMessage(), e);
        }
        LOGGER.info(() -> "Passkey '" + passkeyName + "' registered by " + user.getId());
        return passkey;
    }

    /**
     * @return the options for {@code navigator.credentials.get()}: any passkey of this Jenkins may answer.
     */
    @NonNull
    public static String startLogin(@NonNull HttpSession session) throws PasskeyException {
        AssertionRequest request = relyingParty()
                .startAssertion(StartAssertionOptions.builder()
                        .userVerification(UserVerificationRequirement.PREFERRED)
                        .timeout(TIMEOUT_MILLIS)
                        .build());
        try {
            session.setAttribute(ASSERTION, new Pending(null, request.toJson()));
            return request.toCredentialsGetJson();
        } catch (JsonProcessingException e) {
            throw new PasskeyException(e.getMessage(), e);
        }
    }

    /**
     * Verifies the signature of the passkey and records its use.
     * @return the owner of the passkey.
     */
    @NonNull
    public static User finishLogin(@NonNull String credential, @CheckForNull HttpSession session)
            throws PasskeyException {
        RelyingParty rp = relyingParty();
        String pending = take(session, ASSERTION, null);
        AssertionResult result;
        try {
            result = rp.finishAssertion(FinishAssertionOptions.builder()
                    .request(AssertionRequest.fromJson(pending))
                    .response(PublicKeyCredential.parseAssertionResponseJson(credential))
                    .build());
        } catch (IOException | AssertionFailedException e) {
            LOGGER.log(Level.FINE, "Passkey login failed", e);
            throw new PasskeyException(Messages.PasskeyLogin_LoginFailed(), e);
        }
        if (!result.isSuccess()) {
            throw new PasskeyException(Messages.PasskeyLogin_LoginFailed());
        }
        User user = User.getById(result.getUsername(), false);
        PasskeyUserProperty property = user == null ? null : user.getProperty(PasskeyUserProperty.class);
        Passkey passkey = property == null
                ? null
                : property.find(result.getCredentialId().getBase64Url()).orElse(null);
        if (passkey == null) {
            throw new PasskeyException(Messages.PasskeyLogin_LoginFailed());
        }
        passkey.used(result.getSignatureCount(), System.currentTimeMillis());
        try {
            user.save();
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "Cannot record the use of a passkey of " + user.getId(), e);
        }
        LOGGER.info(() -> user.getId() + " logged in with passkey '" + passkey.getName() + "'");
        return user;
    }

    /**
     * Removes the pending request from the session, so its challenge cannot be answered twice.
     */
    @NonNull
    private static String take(@CheckForNull HttpSession session, @NonNull String key, @CheckForNull String userId)
            throws PasskeyException {
        Object value = session == null ? null : session.getAttribute(key);
        if (session != null) {
            session.removeAttribute(key);
        }
        if (!(value instanceof Pending pending)
                || System.currentTimeMillis() - pending.created() > PENDING_MILLIS
                || (userId != null && !userId.equals(pending.userId()))) {
            throw new PasskeyException(Messages.PasskeyLogin_Expired());
        }
        return pending.json();
    }

    private static ByteArray handle(String base64Url) throws PasskeyException {
        try {
            return ByteArray.fromBase64Url(base64Url);
        } catch (Base64UrlException e) {
            throw new PasskeyException(e.getMessage(), e);
        }
    }

    @NonNull
    public static String readBody(@NonNull StaplerRequest2 req) throws IOException, PasskeyException {
        StringBuilder body = new StringBuilder();
        char[] buffer = new char[4096];
        try (Reader reader = req.getReader()) {
            int read;
            while ((read = reader.read(buffer)) != -1) {
                body.append(buffer, 0, read);
                if (body.length() > MAX_BODY_LENGTH) {
                    throw new PasskeyException(Messages.PasskeyLogin_LoginFailed());
                }
            }
        }
        return body.toString();
    }

    public static void json(@NonNull StaplerResponse2 rsp, @NonNull String json) throws IOException {
        rsp.setContentType("application/json;charset=UTF-8");
        rsp.setHeader("Cache-Control", "no-store");
        rsp.getWriter().write(json);
    }

    public static void error(@NonNull StaplerResponse2 rsp, int status, String message) throws IOException {
        rsp.setStatus(status);
        json(rsp, new JSONObject().element("error", message).toString());
    }

    private record Pending(@CheckForNull String userId, @NonNull String json, long created) implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        Pending(String userId, String json) {
            this(userId, json, System.currentTimeMillis());
        }
    }

    /**
     * Looks up passkeys in the user configurations.
     * Jenkins keeps all users in memory, so scanning them is cheap enough for a login.
     */
    private static final class Repository implements CredentialRepository {

        @Override
        public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
            return passkeys(User.getById(username, false))
                    .map(property -> property.getPasskeys().stream()
                            .map(p -> PublicKeyCredentialDescriptor.builder()
                                    .id(bytes(p.getCredentialId()))
                                    .build())
                            .collect(Collectors.toSet()))
                    .orElse(Set.of());
        }

        @Override
        public Optional<ByteArray> getUserHandleForUsername(String username) {
            return passkeys(User.getById(username, false))
                    .map(PasskeyUserProperty::getUserHandle)
                    .map(Repository::bytes);
        }

        @Override
        public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
            return owner(userHandle).map(User::getId);
        }

        @Override
        public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
            return owner(userHandle)
                    .flatMap(Repository::passkeys)
                    .flatMap(property -> property.find(credentialId.getBase64Url()))
                    .map(p -> credential(p, userHandle));
        }

        @Override
        public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
            return User.getAll().stream()
                    .flatMap(user -> passkeys(user).stream())
                    .flatMap(property -> property
                            .find(credentialId.getBase64Url())
                            .map(p -> credential(p, bytes(property.getUserHandle())))
                            .stream())
                    .collect(Collectors.toSet());
        }

        private static RegisteredCredential credential(Passkey passkey, ByteArray userHandle) {
            return RegisteredCredential.builder()
                    .credentialId(bytes(passkey.getCredentialId()))
                    .userHandle(userHandle)
                    .publicKeyCose(bytes(passkey.getPublicKey()))
                    .signatureCount(passkey.getSignCount())
                    .build();
        }

        private static Optional<User> owner(ByteArray userHandle) {
            String handle = userHandle.getBase64Url();
            return User.getAll().stream()
                    .filter(user -> passkeys(user)
                            .map(property -> handle.equals(property.getUserHandle()))
                            .orElse(false))
                    .findFirst();
        }

        private static Optional<PasskeyUserProperty> passkeys(@CheckForNull User user) {
            return Optional.ofNullable(user).map(u -> u.getProperty(PasskeyUserProperty.class));
        }

        private static ByteArray bytes(String base64Url) {
            try {
                return ByteArray.fromBase64Url(base64Url);
            } catch (Base64UrlException e) {
                throw new IllegalStateException("Corrupted passkey data", e);
            }
        }
    }
}
