package org.jenkinsci.plugins.oic;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.Descriptor;
import hudson.model.User;
import hudson.model.UserProperty;
import hudson.model.UserPropertyDescriptor;
import hudson.util.Secret;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.jenkinsci.plugins.oic.properties.OfflineLogin;
import org.kohsuke.stapler.StaplerRequest2;
import org.springframework.security.crypto.bcrypt.BCrypt;

/**
 * Per-user password used to log in while the OpenID provider is down.
 * Only a BCrypt hash is stored.
 */
public class OfflinePasswordProperty extends UserProperty {

    static final int MIN_LENGTH = 12;

    @CheckForNull
    private final Secret passwordHash;

    public OfflinePasswordProperty(@CheckForNull Secret passwordHash) {
        this.passwordHash = passwordHash;
    }

    public static OfflinePasswordProperty fromPlainPassword(@NonNull String password) {
        return new OfflinePasswordProperty(Secret.fromString(BCrypt.hashpw(password, BCrypt.gensalt())));
    }

    public boolean isSet() {
        return passwordHash != null && !Secret.toString(passwordHash).isEmpty();
    }

    public boolean matches(@CheckForNull String candidate) {
        return isSet() && candidate != null && BCrypt.checkpw(candidate, Secret.toString(passwordHash));
    }

    @Extension
    public static class DescriptorImpl extends UserPropertyDescriptor {

        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.OfflinePasswordProperty_DisplayName();
        }

        @Override
        public UserProperty newInstance(User user) {
            return null;
        }

        @Override
        public boolean isEnabled() {
            return Jenkins.get().getSecurityRealm() instanceof OicSecurityRealm realm
                    && realm.getProperties().get(OfflineLogin.class) != null;
        }

        @Override
        public UserProperty newInstance(StaplerRequest2 req, @NonNull JSONObject formData) throws FormException {
            User user = req == null ? null : req.findAncestorObject(User.class);
            OfflinePasswordProperty existing = user == null ? null : user.getProperty(OfflinePasswordProperty.class);
            if (formData.optBoolean("remove")) {
                return new OfflinePasswordProperty(null);
            }
            String password = Util.fixEmpty(formData.optString("password"));
            if (password == null) {
                // nothing entered: keep the current password
                return existing;
            }
            if (!password.equals(formData.optString("confirm"))) {
                throw new Descriptor.FormException(Messages.OfflinePasswordProperty_Mismatch(), "confirm");
            }
            if (password.length() < MIN_LENGTH) {
                throw new Descriptor.FormException(Messages.OfflinePasswordProperty_TooShort(MIN_LENGTH), "password");
            }
            return fromPlainPassword(password);
        }
    }
}
