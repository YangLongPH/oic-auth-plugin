package org.jenkinsci.plugins.oic;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import hudson.model.User;
import hudson.security.SecurityRealm;
import hudson.util.Secret;
import jakarta.servlet.http.HttpServletResponse;
import java.util.List;
import org.jenkinsci.plugins.oic.properties.OfflineAuthenticationToken;
import org.jenkinsci.plugins.oic.properties.OfflineLogin;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * A logged-in user whose token expired keeps the session while the provider is unreachable.
 */
@WithJenkins
class OfflineSessionTest {

    private TestRealm realm;

    private final MockHttpServletRequest request = new MockHttpServletRequest() {
        @Override
        public String getRequestURI() {
            return "/job/x/";
        }
    };

    @BeforeEach
    void setUp(JenkinsRule j) throws Exception {
        TestRealm.Builder builder = new TestRealm.Builder("http://localhost:1/").WithAutomanualconfigure(true);
        builder.properties.add(new OfflineLogin());
        realm = builder.build();
        j.jenkins.setSecurityRealm(realm);

        User alice = User.getById("alice", true);
        // token expired one minute ago
        alice.addProperty(new OicCredentials(
                Secret.fromString("access"),
                Secret.fromString("id"),
                Secret.fromString("refresh"),
                System.currentTimeMillis() - 60_000L));
        SecurityContextHolder.getContext()
                .setAuthentication(new UsernamePasswordAuthenticationToken("alice", "", List.of()));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        ProviderHealth.setOverrideForTesting(null);
    }

    @Test
    void sessionKeptWhileProviderDown() throws Exception {
        ProviderHealth.setOverrideForTesting(false);
        HttpServletResponse response = mock(HttpServletResponse.class);
        assertTrue(realm.handleTokenExpiration(request, response));
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    void passwordSessionIgnoresStaleOidcToken() throws Exception {
        // provider is up, the user's token from an older SSO login is expired and has no usable refresh
        ProviderHealth.setOverrideForTesting(true);
        SecurityContextHolder.getContext()
                .setAuthentication(
                        new OfflineAuthenticationToken("alice", List.of(SecurityRealm.AUTHENTICATED_AUTHORITY2)));
        HttpServletResponse response = mock(HttpServletResponse.class);
        assertTrue(realm.handleTokenExpiration(request, response));
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    void sessionEndsWhenKeepingIsDisabled() throws Exception {
        ProviderHealth.setOverrideForTesting(false);
        realm.getOfflineLogin().setKeepSessionWhenProviderDown(false);
        HttpServletResponse response = mock(HttpServletResponse.class);
        // original behaviour: the session is not kept, either redirected to login or failing on the dead provider
        boolean kept;
        try {
            kept = realm.handleTokenExpiration(request, response);
        } catch (IllegalStateException e) {
            kept = false;
        }
        assertFalse(kept);
    }
}
