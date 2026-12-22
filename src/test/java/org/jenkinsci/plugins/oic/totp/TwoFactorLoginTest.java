package org.jenkinsci.plugins.oic.totp;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import org.htmlunit.html.HtmlPage;
import org.jenkinsci.plugins.oic.OfflinePasswordProperty;
import org.jenkinsci.plugins.oic.OicLoginFragment;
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

    /** Submits the password form of the login page, returns the page that follows (code page, error or target). */
    private HtmlPage logIn(JenkinsRule.WebClient wc, String user, String password) throws Exception {
        wc.setThrowExceptionOnFailingStatusCode(false);
        HtmlPage page = wc.goTo("login");
        HtmlForm form = page.getFormByName("login");
        assertNull(form.getFirstByXPath(".//input[@name='j_otp']"), "no code field on the password form");
        form.getInputByName("j_username").setValue(user);
        form.getInputByName("j_password").setValue(password);
        return form.getButtonByName("Submit").click();
    }

    /** Submits the one-time code on the code page. */
    private HtmlPage enterCode(HtmlPage codePage, String code) throws Exception {
        assertThat(codePage.getUrl().getPath(), endsWith("/" + OicLoginFragment.TWO_FACTOR_URL));
        HtmlForm form = codePage.getFormByName("twoFactor");
        form.getInputByName("code").setValue(code);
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
    void passwordThenCodeOnASecondPage() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage codePage = logIn(wc, "alice", PASSWORD);
            assertThat(codePage.getUrl().getPath(), endsWith("/" + OicLoginFragment.TWO_FACTOR_URL));
            assertThat(codePage.asNormalizedText(), containsString("alice"));
            assertEquals("anonymous", whoAmI(wc), "the password alone does not log in");
            enterCode(wc.goTo(OicLoginFragment.TWO_FACTOR_URL), code());
            assertEquals("alice", whoAmI(wc));
        }
    }

    @Test
    void wrongCodeStaysOnTheCodePage() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = enterCode(logIn(wc, "alice", PASSWORD), code(-5));
            assertThat(page.getUrl().getPath(), endsWith("/" + OicLoginFragment.TWO_FACTOR_URL));
            assertThat(page.asNormalizedText(), containsString("Wrong code. 4 attempts left."));
            assertEquals("anonymous", whoAmI(wc));
            // the right code still works afterwards
            enterCode(page, code());
            assertEquals("alice", whoAmI(wc));
        }
    }

    @Test
    void tooManyWrongCodesGoBackToTheLoginForm() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = logIn(wc, "alice", PASSWORD);
            for (int i = 0; i < TwoFactorLogin.MAX_ATTEMPTS; i++) {
                page = enterCode(page, code(-5));
            }
            assertThat(page.getUrl().getPath(), not(endsWith("/" + OicLoginFragment.TWO_FACTOR_URL)));
            assertThat(page.asNormalizedText(), containsString("Too many wrong two-factor codes"));
            assertNotNull(page.getFormByName("login"));
            // the pending login is gone: the code page sends back to the form
            assertThat(wc.goTo(OicLoginFragment.TWO_FACTOR_URL).getUrl().getPath(), endsWith("/login"));
            assertEquals("anonymous", whoAmI(wc));
        }
    }

    @Test
    void codePageWithoutPendingLoginRedirectsToLogin() throws Exception {
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            assertThat(wc.goTo(OicLoginFragment.TWO_FACTOR_URL).getUrl().getPath(), endsWith("/login"));
            // the verify endpoint needs the crumb of the code page
            assertEquals(
                    403,
                    post(wc, OicLoginFragment.TWO_FACTOR_URL + "Verify?code=123456")
                            .getWebResponse()
                            .getStatusCode());
        }
    }

    @Test
    void codeIsAcceptedOnce() throws Exception {
        enroll();
        String code = code();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            enterCode(logIn(wc, "alice", PASSWORD), code);
            assertEquals("alice", whoAmI(wc));
        }
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = enterCode(logIn(wc, "alice", PASSWORD), code);
            assertThat(page.asNormalizedText(), containsString("Wrong code"));
            assertEquals("anonymous", whoAmI(wc));
            // the next step still works
            enterCode(page, code(1));
            assertEquals("alice", whoAmI(wc));
        }
    }

    @Test
    void recoveryCodeIsAcceptedOnce() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            enterCode(logIn(wc, "alice", PASSWORD), recoveryCodes.get(0).toUpperCase());
            assertEquals("alice", whoAmI(wc));
        }
        assertEquals(7, alice.getProperty(TotpUserProperty.class).getRecoveryCodesLeft());
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            enterCode(logIn(wc, "alice", PASSWORD), recoveryCodes.get(0));
            assertEquals("anonymous", whoAmI(wc));
        }
    }

    @Test
    void returnsToThePageAskedBeforeLogin() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            wc.setThrowExceptionOnFailingStatusCode(false);
            HtmlPage page = wc.goTo("login?from=" + j.contextPath + "/whoAmI/");
            HtmlForm form = page.getFormByName("login");
            form.getInputByName("j_username").setValue("alice");
            form.getInputByName("j_password").setValue(PASSWORD);
            HtmlPage target = enterCode(form.getButtonByName("Submit").click(), code());
            assertThat(target.getUrl().getPath(), endsWith("/whoAmI/"));
            assertEquals("alice", whoAmI(wc));
        }
    }

    @Test
    void usersWithoutSecondFactorLogInUnlessRequired() throws Exception {
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD);
            assertEquals("alice", whoAmI(wc));
        }
        realm.getOfflineLogin().setTwoFactor(OfflineLogin.TWO_FACTOR_REQUIRED);
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = logIn(wc, "alice", PASSWORD);
            assertThat(page.asNormalizedText(), containsString("needs two-factor authentication"));
            assertEquals("anonymous", whoAmI(wc));
        }
        // the emergency account of the escape hatch has no second factor
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "breakglass", "breakglass-pass");
            assertEquals("breakglass", whoAmI(wc));
        }
    }

    @Test
    void twoFactorOffIgnoresExistingSetups() throws Exception {
        enroll();
        realm.getOfflineLogin().setTwoFactor(OfflineLogin.TWO_FACTOR_OFF);
        assertFalse(
                ((TotpUserProperty.DescriptorImpl) j.jenkins.getDescriptor(TotpUserProperty.class)).isEnabled(),
                "no section on the account page");
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            logIn(wc, "alice", PASSWORD);
            assertEquals("alice", whoAmI(wc));
        }
        try (JenkinsRule.WebClient wc = j.createWebClient().withBasicApiToken(alice)) {
            assertEquals(
                    404,
                    post(wc, "user/alice/" + DESCRIPTOR + "/setup")
                            .getWebResponse()
                            .getStatusCode());
        }
        // unknown values fall back to optional
        realm.getOfflineLogin().setTwoFactor("whatever");
        assertEquals(OfflineLogin.TWO_FACTOR_OPTIONAL, realm.getOfflineLogin().getTwoFactor());
    }

    @Test
    void wrongPasswordShowsNoReason() throws Exception {
        enroll();
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            HtmlPage page = logIn(wc, "alice", "wrong-password-123");
            assertThat(page.asNormalizedText(), containsString("Invalid username or password"));
            assertThat(page.asNormalizedText(), not(containsString("two-factor")));
            assertNotNull(page.getFormByName("login"));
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

            // the account page shows it is on
            assertThat(wc.goTo("user/alice/security/").asNormalizedText(), containsString("On since"));
        }
        // the code used to confirm the setup is spent, the next step logs in
        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            enterCode(logIn(wc, "alice", PASSWORD), code(1));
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
            logIn(wc, "alice", PASSWORD);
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
            enterCode(logIn(wc, "alice", PASSWORD), recoveryCodes.get(2));
            assertEquals("anonymous", whoAmI(wc));
        }
    }
}
