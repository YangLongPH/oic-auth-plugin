package org.jenkinsci.plugins.oic.totp;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import hudson.model.User;
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy;
import hudson.util.Secret;
import java.net.URL;
import java.util.List;
import net.sf.json.JSONObject;
import org.htmlunit.HttpMethod;
import org.htmlunit.Page;
import org.htmlunit.WebRequest;
import org.htmlunit.html.HtmlForm;
import org.htmlunit.html.HtmlInput;
import org.htmlunit.html.HtmlPage;
import org.jenkinsci.plugins.oic.OfflinePasswordProperty;
import org.jenkinsci.plugins.oic.ProviderHealth;
import org.jenkinsci.plugins.oic.TestRealm;
import org.jenkinsci.plugins.oic.properties.EscapeHatch;
import org.jenkinsci.plugins.oic.properties.OfflineLogin;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class TwoFactorLoginTest {

    private static final String PASSWORD = "offline-password-123";
    private static final String DESCRIPTOR = "descriptorByName/" + TotpUserProperty.class.getName();

    private JenkinsRule j;
    private TestRealm realm;
    private User alice;
    private String secret;
    private List<String> recoveryCodes;

    @BeforeEach
    void setUp(JenkinsRule j) throws Exception {
        this.j = j;
        TestRealm.Builder builder = new TestRealm.Builder("http://localhost:1/").WithAutomanualconfigure(true);
        builder.properties.add(new EscapeHatch("breakglass", "admins", Secret.fromString("breakglass-pass")));
        OfflineLogin offlineLogin = new OfflineLogin();
        offlineLogin.setOnlyWhenProviderDown(false);
        builder.properties.add(offlineLogin);
        realm = builder.build();
        j.jenkins.setSecurityRealm(realm);
        j.jenkins.setAuthorizationStrategy(new FullControlOnceLoggedInAuthorizationStrategy());
        ProviderHealth.setOverrideForTesting(true);

        alice = User.getById("alice", true);
        alice.addProperty(OfflinePasswordProperty.fromPlainPassword(PASSWORD));
    }

    @AfterEach
    void tearDown() {
        ProviderHealth.setOverrideForTesting(null);
    }

    /** Turns the second factor on for alice, as her account page does. */
    private void enroll() throws Exception {
        secret = Totp.newSecret();
        TotpUserProperty property = new TotpUserProperty(Secret.fromString(secret), System.currentTimeMillis());
        recoveryCodes = property.newRecoveryCodes();
        alice.addProperty(property);
    }

    private String code() {
        return code(0);
    }

    private String code(int stepsFromNow) {
        return Totp.code(Totp.decodeBase32(secret), Totp.counter(System.currentTimeMillis() / 1000) + stepsFromNow);
    }

    /** Submits the login form of the login page, with the code field that otp.js moves into the form. */
    private HtmlPage logIn(JenkinsRule.WebClient wc, String user, String password, String code) throws Exception {
        wc.setThrowExceptionOnFailingStatusCode(false);
        HtmlPage page = wc.goTo("login");
        HtmlForm form = page.getFormByName("login");
        form.getInputByName("j_username").setValue(user);
        form.getInputByName("j_password").setValue(password);
        HtmlInput otp = form.getInputByName(OfflineLogin.CODE_PARAMETER);
        assertNotNull(otp, "code field inside the login form");
        if (code != null) {
            otp.setValue(code);
        }
        return form.getButtonByName("Submit").click();
    }

    private String whoAmI(JenkinsRule.WebClient wc) throws Exception {
        return JSONObject.fromObject(wc.goTo("whoAmI/api/json", "application/json")
                        .getWebResponse()
                        .getContentAsString())
                .getString("name");
    }

    private Page post(JenkinsRule.WebClient wc, String path) throws Exception {
        wc.setThrowExceptionOnFailingStatusCode(false);
        return wc.getPage(new WebRequest(new URL(j.getURL(), path), HttpMethod.POST));
    }

    @Test
    void codeFieldIsInsideLoginForm() throws Exception {
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = wc.goTo("login");
            HtmlInput otp = page.getFormByName("login").getInputByName(OfflineLogin.CODE_PARAMETER);
            assertThat(otp.getAttribute("placeholder"), containsString("leave empty if not set up"));
            // adjunct scripts load for anonymous users
            assertThat(page.asXml(), containsString("OicLoginFragment/otp.js"));
        }
    }

    @Test
    void loginNeedsTheCodeOnceEnrolled() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = logIn(wc, "alice", PASSWORD, null);
            assertEquals(401, page.getWebResponse().getStatusCode());
            assertThat(page.asNormalizedText(), containsString("Wrong two-factor code"));
            assertEquals("anonymous", whoAmI(wc));
        }
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, code(-5));
            assertEquals("anonymous", whoAmI(wc));
        }
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, code());
            assertEquals("alice", whoAmI(wc));
        }
    }

    @Test
    void codeIsAcceptedOnce() throws Exception {
        enroll();
        String code = code();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, code);
            assertEquals("alice", whoAmI(wc));
        }
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, code);
            assertEquals("anonymous", whoAmI(wc));
        }
        // the next step still works
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, code(1));
            assertEquals("alice", whoAmI(wc));
        }
    }

    @Test
    void recoveryCodeIsAcceptedOnce() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, recoveryCodes.get(0).toUpperCase());
            assertEquals("alice", whoAmI(wc));
        }
        assertEquals(7, alice.getProperty(TotpUserProperty.class).getRecoveryCodesLeft());
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, recoveryCodes.get(0));
            assertEquals("anonymous", whoAmI(wc));
        }
    }

    @Test
    void usersWithoutSecondFactorLogInUnlessRequired() throws Exception {
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, null);
            assertEquals("alice", whoAmI(wc));
        }
        realm.getOfflineLogin().setRequireTwoFactor(true);
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = logIn(wc, "alice", PASSWORD, null);
            assertThat(page.asNormalizedText(), containsString("needs two-factor authentication"));
            assertEquals("anonymous", whoAmI(wc));
        }
        // the emergency account of the escape hatch has no second factor
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "breakglass", "breakglass-pass", null);
            assertEquals("breakglass", whoAmI(wc));
        }
    }

    @Test
    void wrongPasswordShowsNoReason() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = logIn(wc, "alice", "wrong-password-123", code());
            assertThat(page.asNormalizedText(), containsString("Invalid username or password"));
            assertThat(page.asNormalizedText(), not(containsString("two-factor")));
        }
    }

    @Test
    void setUpFromTheAccountPage() throws Exception {
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(alice)) {
            Page setup = post(wc, "user/alice/" + DESCRIPTOR + "/setup");
            assertEquals(200, setup.getWebResponse().getStatusCode());
            JSONObject json = JSONObject.fromObject(setup.getWebResponse().getContentAsString());
            secret = json.getString("secret").replace(" ", "");
            assertThat(json.getString("uri"), containsString("otpauth://totp/Jenkins:alice%40"));
            assertThat(json.getString("uri"), containsString("secret=" + secret));

            Page wrong = post(wc, "user/alice/" + DESCRIPTOR + "/enable?code=" + code(-5));
            assertEquals(400, wrong.getWebResponse().getStatusCode());
            assertFalse(alice.getProperty(TotpUserProperty.class) != null
                    && alice.getProperty(TotpUserProperty.class).isEnabled());

            Page enabled = post(wc, "user/alice/" + DESCRIPTOR + "/enable?code=" + code());
            assertEquals(
                    200,
                    enabled.getWebResponse().getStatusCode(),
                    enabled.getWebResponse().getContentAsString());
            List<?> codes = JSONObject.fromObject(enabled.getWebResponse().getContentAsString())
                    .getJSONArray("codes");
            assertEquals(TotpUserProperty.RECOVERY_CODES, codes.size());
            assertTrue(alice.getProperty(TotpUserProperty.class).isEnabled());
            assertEquals(
                    TotpUserProperty.RECOVERY_CODES,
                    alice.getProperty(TotpUserProperty.class).getRecoveryCodesLeft());

            // the account page shows it is on
            assertThat(wc.goTo("user/alice/security/").asNormalizedText(), containsString("Turned on"));
        }
        // the code used to confirm the setup is spent, the next step logs in
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, code(1));
            assertEquals("alice", whoAmI(wc));
        }
    }

    @Test
    void onlyTheOwnerSetsUp() throws Exception {
        User bob = User.getById("bob", true);
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(bob)) {
            assertEquals(
                    403,
                    post(wc, "user/alice/" + DESCRIPTOR + "/setup")
                            .getWebResponse()
                            .getStatusCode());
        }
    }

    @Test
    void turningOffNeedsACodeUnlessAdministrator() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(alice)) {
            assertEquals(
                    400,
                    post(wc, "user/alice/" + DESCRIPTOR + "/disable")
                            .getWebResponse()
                            .getStatusCode());
            assertEquals(
                    400,
                    post(wc, "user/alice/" + DESCRIPTOR + "/disable?code=" + code(-5))
                            .getWebResponse()
                            .getStatusCode());
            assertTrue(alice.getProperty(TotpUserProperty.class).isEnabled());
            assertEquals(
                    200,
                    post(wc, "user/alice/" + DESCRIPTOR + "/disable?code=" + recoveryCodes.get(1))
                            .getWebResponse()
                            .getStatusCode());
            assertFalse(alice.getProperty(TotpUserProperty.class).isEnabled());
        }
        // password alone logs in again
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, null);
            assertEquals("alice", whoAmI(wc));
        }

        enroll();
        // every logged-in user administers Jenkins under FullControlOnceLoggedIn
        User bob = User.getById("bob", true);
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(bob)) {
            assertEquals(
                    200,
                    post(wc, "user/alice/" + DESCRIPTOR + "/disable")
                            .getWebResponse()
                            .getStatusCode());
        }
        assertFalse(alice.getProperty(TotpUserProperty.class).isEnabled());
    }

    @Test
    void newRecoveryCodesNeedAnAppCode() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(alice)) {
            // a recovery code is not enough to get new recovery codes
            assertEquals(
                    400,
                    post(wc, "user/alice/" + DESCRIPTOR + "/recoveryCodes?code=" + recoveryCodes.get(0))
                            .getWebResponse()
                            .getStatusCode());
            Page page = post(wc, "user/alice/" + DESCRIPTOR + "/recoveryCodes?code=" + code());
            assertEquals(200, page.getWebResponse().getStatusCode());
            List<?> codes = JSONObject.fromObject(page.getWebResponse().getContentAsString())
                    .getJSONArray("codes");
            assertEquals(TotpUserProperty.RECOVERY_CODES, codes.size());
            assertFalse(codes.contains(recoveryCodes.get(0)));
        }
        // the old codes are gone
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD, recoveryCodes.get(2));
            assertEquals("anonymous", whoAmI(wc));
        }
    }
}
