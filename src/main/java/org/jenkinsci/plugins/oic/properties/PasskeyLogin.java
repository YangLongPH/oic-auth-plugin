package org.jenkinsci.plugins.oic.properties;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.Util;
import java.net.URI;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import jenkins.model.Jenkins;
import org.jenkinsci.plugins.oic.Messages;
import org.jenkinsci.plugins.oic.OidcProperty;
import org.jenkinsci.plugins.oic.OidcPropertyDescriptor;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;

/**
 * Lets users log in with a passkey (WebAuthn) registered on their account page,
 * whether the OpenID provider is up or down. They get the groups of their last login.
 * @see org.jenkinsci.plugins.oic.passkey.PasskeyUserProperty
 */
public class PasskeyLogin extends OidcProperty {

    @CheckForNull
    private String rpId;

    @CheckForNull
    private String origins;

    @DataBoundConstructor
    public PasskeyLogin() {}

    @CheckForNull
    public String getRpId() {
        return rpId;
    }

    @DataBoundSetter
    public void setRpId(@CheckForNull String rpId) {
        this.rpId = Util.fixEmptyAndTrim(rpId);
    }

    @CheckForNull
    public String getOrigins() {
        return origins;
    }

    @DataBoundSetter
    public void setOrigins(@CheckForNull String origins) {
        this.origins = Util.fixEmptyAndTrim(origins);
    }

    /**
     * @return the configured relying party ID, or the host of the Jenkins URL.
     */
    @NonNull
    public String getEffectiveRpId() {
        return rpId != null ? rpId : rootUrl().getHost();
    }

    /**
     * @return the configured origins, or the origin of the Jenkins URL.
     */
    @NonNull
    public Set<String> getEffectiveOrigins() {
        if (origins != null) {
            Set<String> result = new LinkedHashSet<>();
            Arrays.stream(origins.split("[\\s,]+"))
                    .filter(o -> !o.isEmpty())
                    .map(o -> o.replaceAll("/+$", ""))
                    .forEach(result::add);
            return result;
        }
        URI root = rootUrl();
        return Set.of(root.getScheme() + "://" + root.getRawAuthority());
    }

    private static URI rootUrl() {
        String rootUrl = Jenkins.get().getRootUrl();
        if (rootUrl == null) {
            throw new IllegalStateException("Passkeys need the Jenkins URL to be configured");
        }
        return URI.create(rootUrl);
    }

    @Extension
    public static class DescriptorImpl extends OidcPropertyDescriptor {
        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.PasskeyLogin_DisplayName();
        }
    }
}
