package org.jenkinsci.plugins.oic.passkey;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import hudson.model.User;
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy;
import hudson.security.SecurityRealm;
import hudson.util.Secret;
import java.net.URI;
import java.net.URL;
import java.util.List;
import jenkins.security.SecurityListener;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.htmlunit.HttpMethod;
import org.htmlunit.Page;
import org.htmlunit.WebRequest;
import org.htmlunit.html.HtmlButton;
import org.htmlunit.html.HtmlPage;
import org.jenkinsci.plugins.oic.OicCredentials;
import org.jenkinsci.plugins.oic.ProviderHealth;
import org.jenkinsci.plugins.oic.TestRealm;
import org.jenkinsci.plugins.oic.properties.OfflineLogin;
import org.jenkinsci.plugins.oic.properties.PasskeyLogin;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

@WithJenkins
class PasskeyLoginTest {

    private static final String DESCRIPTOR = "descriptorByName/" + PasskeyUserProperty.class.getName();

    private JenkinsRule j;
    private User alice;
    private SoftAuthenticator authenticator;

    @BeforeEach
    void setUp(JenkinsRule j) throws Exception {
        this.j = j;
        TestRealm.Builder builder = new TestRealm.Builder("http://localhost:1/").WithAutomanualconfigure(true);
        builder.properties.add(new PasskeyLogin());
        j.jenkins.setSecurityRealm(builder.build());
        j.jenkins.setAuthorizationStrategy(new FullControlOnceLoggedInAuthorizationStrategy());

        alice = User.getById("alice", true);
        // groups of the last SSO login, recorded by core on login
        SecurityContextHolder.getContext()
                .setAuthentication(new UsernamePasswordAuthenticationToken(
                        "alice",
                        "",
                        List.of(SecurityRealm.AUTHENTICATED_AUTHORITY2, new SimpleGrantedAuthority("rol-dev"))));
        SecurityListener.fireLoggedIn("alice");
        SecurityContextHolder.clearContext();

        URL root = j.getURL();
        authenticator = new SoftAuthenticator(root.getProtocol() + "://" + root.getAuthority());
    }

    @AfterEach
    void tearDown() {
        ProviderHealth.setOverrideForTesting(null);
    }

    /** Registers a passkey of alice like her account page does. */
    private void register(SoftAuthenticator authenticator, String name) throws Exception {
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(alice)) {
            String options = post(wc, "user/alice/" + DESCRIPTOR + "/registerOptions", null, "", 200);
            post(wc, "user/alice/" + DESCRIPTOR + "/register?name=" + name, null, authenticator.create(options), 200);
        }
    }

    /** Logs in from the login page like webauthn.js does, returns the HTTP status of the last step. */
    private int logIn(JenkinsRule.WebClient wc, SoftAuthenticator authenticator) throws Exception {
        HtmlPage page = wc.goTo("login");
        HtmlButton button = page.getHtmlElementById("oic-passkey-login");
        String crumbField = button.getAttribute("data-crumb-field");
        String crumb = button.getAttribute("data-crumb");
        String options = post(wc, "federatedLoginService/oic-login/passkeyOptions", crumbField + ":" + crumb, "", 200);
        return status(
                wc,
                "federatedLoginService/oic-login/passkeyLogin",
                crumbField + ":" + crumb,
                authenticator.get(options));
    }

    private String post(JenkinsRule.WebClient wc, String path, String header, String body, int expectedStatus)
            throws Exception {
        Page page = wc.getPage(request(path, header, body));
        assertEquals(
                expectedStatus,
                page.getWebResponse().getStatusCode(),
                page.getWebResponse().getContentAsString());
        return page.getWebResponse().getContentAsString();
    }

    private int status(JenkinsRule.WebClient wc, String path, String header, String body) throws Exception {
        return wc.getPage(request(path, header, body)).getWebResponse().getStatusCode();
    }

    private WebRequest request(String path, String header, String body) throws Exception {
        WebRequest request = new WebRequest(new URL(j.getURL(), path), HttpMethod.POST);
        request.setAdditionalHeader("Content-Type", "application/json");
        if (header != null) {
            String[] parts = header.split(":", 2);
            request.setAdditionalHeader(parts[0], parts[1]);
        }
        request.setRequestBody(body);
        return request;
    }

    private static JenkinsRule.WebClient lenient(JenkinsRule.WebClient wc) {
        wc.setThrowExceptionOnFailingStatusCode(false);
        return wc;
    }

    private static List<String> authorities(JenkinsRule.WebClient wc) throws Exception {
        JSONObject whoAmI = JSONObject.fromObject(
                wc.goTo("whoAmI/api/json", "application/json").getWebResponse().getContentAsString());
        assertEquals("alice", whoAmI.getString("name"));
        JSONArray authorities = whoAmI.getJSONArray("authorities");
        return authorities.stream().map(String::valueOf).toList();
    }

    @Test
    void registerThenLogInWithGroupsOfLastLogin() throws Exception {
        register(authenticator, "Laptop");
        PasskeyUserProperty property = alice.getProperty(PasskeyUserProperty.class);
        assertEquals(1, property.getPasskeys().size());
        Passkey passkey = property.getPasskeys().get(0);
        assertEquals("Laptop", passkey.getName());
        assertEquals(authenticator.credentialId(), passkey.getCredentialId());
        assertNull(passkey.getLastUsed());

        for (boolean providerUp : new boolean[] {true, false}) {
            ProviderHealth.setOverrideForTesting(providerUp);
            try (JenkinsRule.WebClient wc = j.createWebClient()) {
                assertEquals(200, logIn(wc, authenticator));
                assertThat(authorities(wc), hasItem("rol-dev"));
            }
        }
        passkey = alice.getProperty(PasskeyUserProperty.class).getPasskeys().get(0);
        assertEquals(2, passkey.getSignCount());
        assertNotNull(passkey.getLastUsed());
    }

    @Test
    void passkeysSurviveRestartInUserConfig() throws Exception {
        register(authenticator, "Laptop");
        User.reload();
        PasskeyUserProperty property = User.getById("alice", false).getProperty(PasskeyUserProperty.class);
        assertEquals(authenticator.credentialId(), property.getPasskeys().get(0).getCredentialId());
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            assertEquals(200, logIn(wc, authenticator));
        }
    }

    @Test
    void wrongOriginRejected() throws Exception {
        register(authenticator, "Laptop");
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            assertEquals(401, logIn(wc, authenticator.withOrigin("https://evil.example")));
        }
    }

    @Test
    void challengeIsUsedOnce() throws Exception {
        register(authenticator, "Laptop");
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            HtmlButton button = wc.goTo("login").getHtmlElementById("oic-passkey-login");
            String crumb = button.getAttribute("data-crumb-field") + ":" + button.getAttribute("data-crumb");
            String options = post(wc, "federatedLoginService/oic-login/passkeyOptions", crumb, "", 200);
            String credential = authenticator.get(options);
            assertEquals(200, status(wc, "federatedLoginService/oic-login/passkeyLogin", crumb, credential));
            // replayed in a new session: no pending challenge
            try (JenkinsRule.WebClient other = lenient(j.createWebClient())) {
                HtmlButton b = other.goTo("login").getHtmlElementById("oic-passkey-login");
                String c = b.getAttribute("data-crumb-field") + ":" + b.getAttribute("data-crumb");
                assertEquals(401, status(other, "federatedLoginService/oic-login/passkeyLogin", c, credential));
            }
        }
    }

    @Test
    void clonedAuthenticatorRejected() throws Exception {
        register(authenticator, "Laptop");
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            assertEquals(200, logIn(wc, authenticator));
        }
        authenticator.signCount = 0; // a copy of the key that did not see the last login
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            assertEquals(401, logIn(wc, authenticator));
        }
    }

    @Test
    void unknownPasskeyRejected() throws Exception {
        register(authenticator, "Laptop");
        SoftAuthenticator other = new SoftAuthenticator("http://unused");
        other.create(
                "{\"publicKey\":{\"rp\":{\"id\":\"localhost\"},\"user\":{\"id\":\"AAAA\"},\"challenge\":\"AAAA\"}}");
        URL root = j.getURL();
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            assertEquals(401, logIn(wc, other.withOrigin(root.getProtocol() + "://" + root.getAuthority())));
        }
    }

    @Test
    void loginRequiresCrumb() throws Exception {
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            wc.goTo("login");
            assertEquals(403, status(wc, "federatedLoginService/oic-login/passkeyOptions", null, ""));
        }
    }

    @Test
    void onlyTheOwnerRegisters() throws Exception {
        User bob = User.getById("bob", true);
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient().withBasicApiToken(bob))) {
            assertEquals(403, status(wc, "user/alice/" + DESCRIPTOR + "/registerOptions", null, ""));
        }
    }

    @Test
    void deletedPasskeyCannotLogIn() throws Exception {
        register(authenticator, "Laptop");
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient().withBasicApiToken(User.getById("bob", true)))) {
            // FullControlOnceLoggedIn makes bob an administrator, so he may delete it
            assertEquals(404, status(wc, "user/alice/" + DESCRIPTOR + "/delete?id=unknown", null, ""));
        }
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(alice)) {
            post(wc, "user/alice/" + DESCRIPTOR + "/delete?id=" + authenticator.credentialId(), null, "", 200);
        }
        assertTrue(alice.getProperty(PasskeyUserProperty.class).getPasskeys().isEmpty());
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            assertEquals(401, logIn(wc, authenticator));
        }
    }

    @Test
    void accountFormKeepsPasskeys() throws Exception {
        register(authenticator, "Laptop");
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(alice)) {
            HtmlPage page = wc.goTo("user/alice/account/");
            assertThat(page.asNormalizedText(), containsString("Laptop"));
            j.submit(page.getFormByName("config"));
        }
        assertEquals(
                1, alice.getProperty(PasskeyUserProperty.class).getPasskeys().size());
    }

    @Test
    void scriptLoadsForAnonymous() throws Exception {
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = wc.goTo("login");
            var script = page.getFirstByXPath("//script[contains(@src,'OicLoginFragment/webauthn.js')]");
            assertNotNull(script);
            String src = ((org.htmlunit.html.HtmlScript) script).getSrcAttribute();
            assertEquals(
                    200,
                    wc.getPage(j.getURL().toURI().resolve(src).toURL())
                            .getWebResponse()
                            .getStatusCode());
        }
    }

    @Test
    void disabledWithoutPasskeyLogin() throws Exception {
        TestRealm.Builder builder = new TestRealm.Builder("http://localhost:1/").WithAutomanualconfigure(true);
        builder.properties.add(new OfflineLogin());
        j.jenkins.setSecurityRealm(builder.build());
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            HtmlPage page = wc.goTo("login");
            assertThat(page.asXml(), not(containsString("oic-passkey-login")));
            j.jenkins.setCrumbIssuer(null);
            assertEquals(404, status(wc, "federatedLoginService/oic-login/passkeyOptions", null, ""));
        }
    }

    @Test
    void logoutOfPasskeySessionStaysInJenkins() throws Exception {
        TestRealm.Builder builder = new TestRealm.Builder("http://localhost:1/")
                .WithAutomanualconfigure(true).WithLogout(Boolean.TRUE, "http://provider/logout");
        builder.properties.add(new PasskeyLogin());
        j.jenkins.setSecurityRealm(builder.build());
        // token of an SSO session of alice elsewhere
        alice.addProperty(new OicCredentials(
                Secret.fromString("access"),
                Secret.fromString("id"),
                Secret.fromString("refresh"),
                System.currentTimeMillis() + 3_600_000L));
        register(authenticator, "Laptop");
        try (JenkinsRule.WebClient wc = lenient(j.createWebClient())) {
            assertEquals(200, logIn(wc, authenticator));
            wc.getOptions().setRedirectEnabled(false);
            Page page = wc.getPage(new URL(j.getURL(), "logout"));
            assertEquals(302, page.getWebResponse().getStatusCode());
            assertEquals(
                    j.contextPath + "/login",
                    URI.create(page.getWebResponse().getResponseHeaderValue("Location"))
                            .getPath());
        }
        assertEquals("id", alice.getProperty(OicCredentials.class).getIdToken());
    }

    @Test
    void relyingPartyDefaultsToJenkinsUrl() throws Exception {
        PasskeyLogin config = new PasskeyLogin();
        URL root = j.getURL();
        assertEquals(root.getHost(), config.getEffectiveRpId());
        assertEquals(java.util.Set.of(root.getProtocol() + "://" + root.getAuthority()), config.getEffectiveOrigins());
        config.setRpId("jenkins.goline.vn");
        config.setOrigins("https://jenkins.goline.vn/\nhttps://jenkins.goline.vn:8443");
        assertEquals("jenkins.goline.vn", config.getEffectiveRpId());
        assertEquals(
                java.util.Set.of("https://jenkins.goline.vn", "https://jenkins.goline.vn:8443"),
                config.getEffectiveOrigins());
    }
}
