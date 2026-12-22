package org.jenkinsci.plugins.oic;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import java.io.IOException;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.Stapler;

/**
 * Keeps the request being processed by the security filter chain.
 * The password login ({@code j_security_check}) is handled by Spring Security before Stapler sees the request,
 * so {@link Stapler#getCurrentRequest2()} is {@code null} there: this is how the offline login reads the form
 * and asks for the second step of the login.
 */
@Restricted(NoExternalUse.class)
public final class LoginRequestFilter implements Filter {

    /**
     * Request attribute: where to send the browser instead of the redirect Spring Security is about to do.
     * The offline login sets it to the code page when the password was right but a one-time code is still needed.
     */
    public static final String REDIRECT_ATTRIBUTE = LoginRequestFilter.class.getName() + ".redirect";

    private static final ThreadLocal<HttpServletRequest> CURRENT = new ThreadLocal<>();

    /**
     * @return the request being processed, by the security filters or by Stapler.
     */
    @CheckForNull
    public static HttpServletRequest current() {
        HttpServletRequest request = CURRENT.get();
        return request != null ? request : Stapler.getCurrentRequest2();
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (!(request instanceof HttpServletRequest httpRequest) || !(response instanceof HttpServletResponse)) {
            chain.doFilter(request, response);
            return;
        }
        HttpServletRequest previous = CURRENT.get();
        CURRENT.set(httpRequest);
        try {
            chain.doFilter(request, new HttpServletResponseWrapper((HttpServletResponse) response) {
                @Override
                public void sendRedirect(String location) throws IOException {
                    Object override = httpRequest.getAttribute(REDIRECT_ATTRIBUTE);
                    super.sendRedirect(override instanceof String s ? s : location);
                }
            });
        } finally {
            if (previous == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(previous);
            }
        }
    }
}
