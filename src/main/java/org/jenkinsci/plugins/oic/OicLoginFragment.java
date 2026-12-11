package org.jenkinsci.plugins.oic;

import hudson.Extension;
import hudson.security.FederatedLoginService;
import hudson.security.FederatedLoginServiceUserProperty;
import java.util.Collection;
import jenkins.model.Jenkins;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * Adds the "Log in with SSO" button and the provider status under the password form of the standard login page
 * when {@link org.jenkinsci.plugins.oic.properties.OfflineLogin} is enabled.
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
        return Jenkins.get().getSecurityRealm() instanceof OicSecurityRealm realm && realm.getOfflineLogin() != null;
    }

    public boolean isProviderUp() {
        return ProviderHealth.isUp();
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

    /** Never instantiated, required by {@link FederatedLoginService}. */
    public static class UnusedProperty extends FederatedLoginServiceUserProperty {
        protected UnusedProperty(Collection<String> identifiers) {
            super(identifiers);
        }
    }
}
