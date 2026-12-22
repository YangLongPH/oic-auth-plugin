package org.jenkinsci.plugins.oic.totp;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Util;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.io.Serial;
import java.io.Serializable;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * Second step of an offline password login: the password was right, the user still has to enter a one-time code.
 * Kept in the HTTP session between the login form and the code page.
 */
@Restricted(NoExternalUse.class)
public final class TwoFactorLogin implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    static final String SESSION_ATTRIBUTE = TwoFactorLogin.class.getName();

    /** How long the user has to enter the code. */
    static final long TIMEOUT_MILLIS = 5 * 60_000;

    /** Wrong codes accepted before the user has to enter their password again. */
    static final int MAX_ATTEMPTS = 5;

    private final String userId;

    @CheckForNull
    private final String from;

    private final boolean rememberMe;

    private final long started = System.currentTimeMillis();

    private int attempts;

    private TwoFactorLogin(@NonNull String userId, @CheckForNull String from, boolean rememberMe) {
        this.userId = userId;
        this.from = from;
        this.rememberMe = rememberMe;
    }

    /**
     * Remembers that the password of the user was right, for the code page.
     */
    public static void start(@NonNull HttpServletRequest request, @NonNull String userId) {
        request.getSession()
                .setAttribute(
                        SESSION_ATTRIBUTE,
                        new TwoFactorLogin(
                                userId,
                                Util.fixEmpty(request.getParameter("from")),
                                request.getParameter("remember_me") != null));
    }

    /**
     * @return the pending login of the session, {@code null} if there is none or it expired.
     */
    @CheckForNull
    public static TwoFactorLogin get(@CheckForNull HttpSession session) {
        Object pending = session == null ? null : session.getAttribute(SESSION_ATTRIBUTE);
        if (pending instanceof TwoFactorLogin login) {
            if (System.currentTimeMillis() - login.started <= TIMEOUT_MILLIS) {
                return login;
            }
            session.removeAttribute(SESSION_ATTRIBUTE);
        }
        return null;
    }

    public static void clear(@CheckForNull HttpSession session) {
        if (session != null) {
            session.removeAttribute(SESSION_ATTRIBUTE);
        }
    }

    @NonNull
    public String getUserId() {
        return userId;
    }

    @CheckForNull
    public String getFrom() {
        return from;
    }

    public boolean isRememberMe() {
        return rememberMe;
    }

    /**
     * Counts a wrong code.
     * @return {@code true} if the user may try again
     */
    public boolean failed() {
        return ++attempts < MAX_ATTEMPTS;
    }

    public int getAttemptsLeft() {
        return MAX_ATTEMPTS - attempts;
    }
}
