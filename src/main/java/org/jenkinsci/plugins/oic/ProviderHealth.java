package org.jenkinsci.plugins.oic;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.ProxyConfiguration;
import hudson.security.SecurityRealm;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.logging.Level;
import java.util.logging.Logger;
import jenkins.model.Jenkins;
import jenkins.util.SystemProperties;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * Tells whether the OpenID provider can currently be reached.
 * The result is cached so that an outage does not add a network timeout to every request.
 */
@Restricted(NoExternalUse.class)
public final class ProviderHealth {

    private static final Logger LOGGER = Logger.getLogger(ProviderHealth.class.getName());

    private static final long CACHE_MILLIS =
            SystemProperties.getLong(ProviderHealth.class.getName() + ".cacheMillis", 30_000L);

    private static final Duration TIMEOUT =
            Duration.ofMillis(SystemProperties.getLong(ProviderHealth.class.getName() + ".timeoutMillis", 3_000L));

    private static String checkedUrl;
    private static long checkedAt;
    private static boolean up = true;

    /** Forces the result in tests; {@code null} means a real check. */
    @CheckForNull
    private static Boolean override;

    private ProviderHealth() {}

    /**
     * @return {@code true} if the current security realm is not OIDC or its provider answers.
     */
    public static boolean isUp() {
        SecurityRealm realm = Jenkins.get().getSecurityRealm();
        if (realm instanceof OicSecurityRealm oicRealm) {
            return isUp(oicRealm.getServerConfiguration());
        }
        return true;
    }

    public static synchronized boolean isUp(@NonNull OicServerConfiguration serverConfiguration) {
        if (override != null) {
            return override;
        }
        String url;
        try {
            url = healthUrl(serverConfiguration);
        } catch (RuntimeException e) {
            // provider metadata could not even be loaded
            LOGGER.log(Level.FINE, "Cannot determine OpenID provider health URL", e);
            return false;
        }
        long now = System.currentTimeMillis();
        if (url.equals(checkedUrl) && now - checkedAt < CACHE_MILLIS) {
            return up;
        }
        boolean result = probe(url);
        if (result != up) {
            LOGGER.log(result ? Level.INFO : Level.WARNING, "OpenID provider {0} is {1}", new Object[] {
                url, result ? "reachable again" : "unreachable"
            });
        }
        up = result;
        checkedUrl = url;
        checkedAt = now;
        return up;
    }

    static String healthUrl(OicServerConfiguration serverConfiguration) {
        if (serverConfiguration instanceof OicServerWellKnownConfiguration wellKnown) {
            return wellKnown.getWellKnownOpenIDConfigurationUrl();
        }
        String issuer = serverConfiguration.toProviderMetadata().getIssuer().getValue();
        return issuer.replaceAll("/+$", "") + "/.well-known/openid-configuration";
    }

    private static boolean probe(String url) {
        HttpClient client = ProxyConfiguration.newHttpClientBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        HttpRequest request =
                HttpRequest.newBuilder(URI.create(url)).timeout(TIMEOUT).GET().build();
        try {
            HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
            return response.statusCode() < 500;
        } catch (IOException | IllegalArgumentException e) {
            LOGGER.log(Level.FINE, "OpenID provider health check failed for " + url, e);
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    @Restricted(NoExternalUse.class)
    public static synchronized void setOverrideForTesting(@CheckForNull Boolean value) {
        override = value;
        checkedUrl = null;
    }
}
