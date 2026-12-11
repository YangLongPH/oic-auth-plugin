package org.jenkinsci.plugins.oic.passkey;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.User;
import hudson.model.UserProperty;
import hudson.model.UserPropertyDescriptor;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.jenkinsci.plugins.oic.Messages;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.Stapler;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.StaplerResponse2;
import org.kohsuke.stapler.interceptor.RequirePOST;

/**
 * Passkeys of a user, managed on their account page.
 * The user handle is a random ID given to the authenticators instead of the Jenkins user ID.
 */
public class PasskeyUserProperty extends UserProperty {

    private final String userHandle;

    private List<Passkey> passkeys = new ArrayList<>();

    public PasskeyUserProperty(@NonNull String userHandle) {
        this.userHandle = userHandle;
    }

    protected synchronized Object readResolve() {
        if (passkeys == null) {
            passkeys = new ArrayList<>();
        }
        return this;
    }

    @NonNull
    public String getUserHandle() {
        return userHandle;
    }

    @NonNull
    public synchronized List<Passkey> getPasskeys() {
        return List.copyOf(passkeys);
    }

    @NonNull
    synchronized Optional<Passkey> find(@NonNull String credentialId) {
        return passkeys.stream()
                .filter(p -> p.getCredentialId().equals(credentialId))
                .findFirst();
    }

    synchronized void add(@NonNull Passkey passkey) {
        passkeys.add(passkey);
    }

    synchronized boolean remove(@NonNull String credentialId) {
        return passkeys.removeIf(p -> p.getCredentialId().equals(credentialId));
    }

    @Extension
    public static class DescriptorImpl extends UserPropertyDescriptor {

        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.PasskeyUserProperty_DisplayName();
        }

        @Override
        public UserProperty newInstance(User user) {
            // created on the first registration
            return null;
        }

        @Override
        public UserProperty newInstance(StaplerRequest2 req, @NonNull JSONObject formData) {
            // passkeys are changed by the endpoints below, never by the account form
            User user = req == null ? null : req.findAncestorObject(User.class);
            return user == null ? null : user.getProperty(PasskeyUserProperty.class);
        }

        @Override
        public boolean isEnabled() {
            return PasskeyService.config() != null;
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

        @RequirePOST
        public void doRegisterOptions(StaplerRequest2 req, StaplerResponse2 rsp) throws IOException {
            User user = ownUser(req, rsp);
            if (user != null) {
                try {
                    PasskeyService.json(rsp, PasskeyService.startRegistration(user, req.getSession()));
                } catch (PasskeyException e) {
                    PasskeyService.error(rsp, HttpServletResponse.SC_BAD_REQUEST, e.getMessage());
                }
            }
        }

        @RequirePOST
        public void doRegister(StaplerRequest2 req, StaplerResponse2 rsp, @QueryParameter String name)
                throws IOException {
            User user = ownUser(req, rsp);
            if (user != null) {
                try {
                    PasskeyService.finishRegistration(user, name, PasskeyService.readBody(req), req.getSession(false));
                    PasskeyService.json(rsp, "{}");
                } catch (PasskeyException e) {
                    PasskeyService.error(rsp, HttpServletResponse.SC_BAD_REQUEST, e.getMessage());
                }
            }
        }

        @RequirePOST
        public void doDelete(StaplerRequest2 req, StaplerResponse2 rsp, @QueryParameter String id) throws IOException {
            User user = req.findAncestorObject(User.class);
            if (user == null) {
                rsp.sendError(HttpServletResponse.SC_NOT_FOUND);
                return;
            }
            if (!user.equals(User.current())) {
                Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            }
            PasskeyUserProperty property = user.getProperty(PasskeyUserProperty.class);
            if (id == null || property == null || !property.remove(id)) {
                PasskeyService.error(rsp, HttpServletResponse.SC_NOT_FOUND, Messages.PasskeyLogin_NotFound());
                return;
            }
            user.save();
            PasskeyService.json(rsp, "{}");
        }

        /**
         * Passkeys are registered by their owner only: a passkey is created on the device of the logged-in user.
         */
        @CheckForNull
        private static User ownUser(StaplerRequest2 req, StaplerResponse2 rsp) throws IOException {
            User user = req.findAncestorObject(User.class);
            if (user == null || PasskeyService.config() == null) {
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
