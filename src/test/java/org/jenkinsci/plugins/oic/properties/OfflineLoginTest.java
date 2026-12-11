package org.jenkinsci.plugins.oic.properties;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import hudson.model.User;
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy;
import hudson.security.HudsonPrivateSecurityRealm;
import hudson.security.SecurityRealm;
import hudson.util.Secret;
import java.util.List;
import jenkins.security.SecurityListener;
import org.htmlunit.html.HtmlPage;
import org.jenkinsci.plugins.oic.OfflinePasswordProperty;
import org.jenkinsci.plugins.oic.ProviderHealth;
import org.jenkinsci.plugins.oic.TestRealm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

@WithJenkins
class OfflineLoginTest {

    private static final String PASSWORD = "offline-password-123";

    private JenkinsRule j;
    private TestRealm realm;
    private AuthenticationManager manager;

    @BeforeEach
    void setUp(JenkinsRule j) throws Exception {
        this.j = j;
        TestRealm.Builder builder = new TestRealm.Builder("http://localhost:1/").WithAutomanualconfigure(true);
        builder.properties.add(new EscapeHatch("breakglass", "admins", Secret.fromString("breakglass-pass")));
        builder.properties.add(new OfflineLogin());
        realm = builder.build();
        j.jenkins.setSecurityRealm(realm);
        manager = realm.getSecurityComponents().manager2;

        User alice = User.getById("alice", true);
        alice.addProperty(OfflinePasswordProperty.fromPlainPassword(PASSWORD));
        // groups of the last SSO login, recorded by core on login like OicSecurityRealm.loginAndSetUserData does
        SecurityContextHolder.getContext()
                .setAuthentication(new UsernamePasswordAuthenticationToken(
                        "alice",
                        "",
                        List.of(SecurityRealm.AUTHENTICATED_AUTHORITY2, new SimpleGrantedAuthority("rol-dev"))));
        SecurityListener.fireLoggedIn("alice");
        SecurityContextHolder.clearContext();
    }

    @AfterEach
    void tearDown() {
        ProviderHealth.setOverrideForTesting(null);
    }

    private Authentication login(String user, String password) {
        return manager.authenticate(new UsernamePasswordAuthenticationToken(user, password));
    }

    @Test
    void offlineLoginWhenProviderDownGetsLastGroups() {
        ProviderHealth.setOverrideForTesting(false);
        Authentication auth = login("alice", PASSWORD);
        assertEquals("alice", auth.getName());
        List<String> authorities = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        assertThat(authorities, hasItem("rol-dev"));
        assertThat(authorities, hasItem("authenticated"));
    }

    @Test
    void offlineLoginRejectedWhileProviderUp() {
        ProviderHealth.setOverrideForTesting(true);
        assertThrows(BadCredentialsException.class, () -> login("alice", PASSWORD));
    }

    @Test
    void offlineLoginAllowedWhileProviderUpWhenConfigured() {
        ProviderHealth.setOverrideForTesting(true);
        realm.getOfflineLogin().setOnlyWhenProviderDown(false);
        assertEquals("alice", login("alice", PASSWORD).getName());
    }

    @Test
    void wrongPasswordRejected() {
        ProviderHealth.setOverrideForTesting(false);
        assertThrows(BadCredentialsException.class, () -> login("alice", "wrong-password-123"));
        assertThrows(BadCredentialsException.class, () -> login("nobody", PASSWORD));
    }

    @Test
    void escapeHatchStillWorks() {
        ProviderHealth.setOverrideForTesting(true);
        assertEquals("breakglass", login("breakglass", "breakglass-pass").getName());
    }

    @Test
    void loginUrlIsStandardLoginPage() {
        assertEquals("login", realm.getLoginUrl());
    }

    @Test
    void loginPageShowsSsoButtonOrOutageNotice() throws Exception {
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            ProviderHealth.setOverrideForTesting(true);
            HtmlPage page = wc.goTo("login");
            assertThat(page.asXml(), containsString("securityRealm/commenceLogin"));
            assertThat(page.asNormalizedText(), not(containsString("SSO is unavailable")));

            ProviderHealth.setOverrideForTesting(false);
            page = wc.goTo("login");
            assertThat(page.asNormalizedText(), containsString("SSO is unavailable"));
        }
    }

    @Test
    void legacyJenkinsPasswordAccepted() throws Exception {
        ProviderHealth.setOverrideForTesting(false);
        // account of the former Jenkins own user database (keeps HudsonPrivateSecurityRealm.Details)
        new HudsonPrivateSecurityRealm(false).createAccount("bob", "legacy-password-1");
        assertEquals("bob", login("bob", "legacy-password-1").getName());
        assertThrows(BadCredentialsException.class, () -> login("bob", "wrong-password-123"));
    }

    @Test
    void loginPageExplainsFormWhenOfflineAllowedAnytime() throws Exception {
        realm.getOfflineLogin().setOnlyWhenProviderDown(false);
        ProviderHealth.setOverrideForTesting(true);
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            assertThat(wc.goTo("login").asNormalizedText(), containsString("Set it on your profile"));
        }
    }

    @Test
    void loginPageStylesheetLoadsForAnonymous() throws Exception {
        // anonymous users cannot read /plugin/oic-auth/ resources once security is on
        j.jenkins.setAuthorizationStrategy(new FullControlOnceLoggedInAuthorizationStrategy());
        ProviderHealth.setOverrideForTesting(true);
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = wc.goTo("login");
            var link = page.getFirstByXPath("//link[contains(@href,'OicLoginFragment/login.css')]");
            assertThat(String.valueOf(link), not(containsString("null")));
            String href = ((org.htmlunit.html.HtmlLink) link).getHrefAttribute();
            assertEquals(
                    200,
                    wc.getPage(j.getURL().toURI().resolve(href).toURL())
                            .getWebResponse()
                            .getStatusCode());
        }
    }

    @Test
    void offlinePasswordIsHashed() {
        OfflinePasswordProperty property = OfflinePasswordProperty.fromPlainPassword(PASSWORD);
        assertTrue(property.matches(PASSWORD));
        assertFalse(property.matches("other"));
        assertFalse(new OfflinePasswordProperty(null).matches(PASSWORD));
    }
}
