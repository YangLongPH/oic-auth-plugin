package org.jenkinsci.plugins.oic;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.Stapler;

/**
 * Keeps the request being processed by the security filter chain.
 * The password login ({@code j_security_check}) is handled by Spring Security before Stapler sees the request,
 * so {@link Stapler#getCurrentRequest2()} is {@code null} there: this is how the offline login reads the
 * second factor code of the login form.
 */
@Restricted(NoExternalUse.class)
public final class LoginRequestFilter implements Filter {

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
        if (!(request instanceof HttpServletRequest)) {
            chain.doFilter(request, response);
            return;
        }
        HttpServletRequest previous = CURRENT.get();
        CURRENT.set((HttpServletRequest) request);
        try {
            chain.doFilter(request, response);
        } finally {
            if (previous == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(previous);
            }
        }
    }
}
