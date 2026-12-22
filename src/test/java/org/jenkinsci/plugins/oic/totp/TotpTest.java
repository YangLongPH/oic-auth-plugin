package org.jenkinsci.plugins.oic.totp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class TotpTest {

    /** Test vectors of RFC 6238 appendix B (SHA1), truncated to 6 digits. */
    private static final byte[] RFC_KEY = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test
    void rfc6238Vectors() {
        assertEquals("287082", Totp.code(RFC_KEY, Totp.counter(59)));
        assertEquals("081804", Totp.code(RFC_KEY, Totp.counter(1111111109)));
        assertEquals("050471", Totp.code(RFC_KEY, Totp.counter(1111111111)));
        assertEquals("005924", Totp.code(RFC_KEY, Totp.counter(1234567890)));
        assertEquals("279037", Totp.code(RFC_KEY, Totp.counter(2000000000)));
    }

    @Test
    void base32RoundTrip() {
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Totp.encodeBase32(RFC_KEY));
        assertArrayEquals(RFC_KEY, Totp.decodeBase32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        // as typed by hand: lower case, groups, padding
        assertArrayEquals(RFC_KEY, Totp.decodeBase32("gezd gnbv gy3t qojq-gezdgnbvgy3tqojq=="));
        assertThrows(IllegalArgumentException.class, () -> Totp.decodeBase32("GEZD1"));
        String secret = Totp.newSecret();
        assertEquals(32, secret.length());
        assertEquals(secret, Totp.encodeBase32(Totp.decodeBase32(secret)));
        assertNotEquals(secret, Totp.newSecret());
    }

    @Test
    void acceptsNeighbouringStepsOnce() {
        long now = 1234567890;
        long current = Totp.counter(now);
        assertEquals(current, Totp.matchingCounter(RFC_KEY, "005924", now, -1));
        assertEquals(current, Totp.matchingCounter(RFC_KEY, " 005 924 ", now, -1));
        // clock drift of one step either way
        assertEquals(current - 1, Totp.matchingCounter(RFC_KEY, Totp.code(RFC_KEY, current - 1), now, -1));
        assertEquals(current + 1, Totp.matchingCounter(RFC_KEY, Totp.code(RFC_KEY, current + 1), now, -1));
        assertEquals(-1, Totp.matchingCounter(RFC_KEY, Totp.code(RFC_KEY, current - 2), now, -1));
        assertEquals(-1, Totp.matchingCounter(RFC_KEY, Totp.code(RFC_KEY, current + 2), now, -1));
        // a step already used is not accepted again
        assertEquals(-1, Totp.matchingCounter(RFC_KEY, "005924", now, current));
        assertEquals(current + 1, Totp.matchingCounter(RFC_KEY, Totp.code(RFC_KEY, current + 1), now, current));
        assertEquals(-1, Totp.matchingCounter(RFC_KEY, "00592", now, -1));
        assertEquals(-1, Totp.matchingCounter(RFC_KEY, "abcdef", now, -1));
        assertEquals(-1, Totp.matchingCounter(RFC_KEY, null, now, -1));
    }

    @Test
    void looksLikeCode() {
        assertTrue(Totp.looksLikeCode("123456"));
        assertTrue(Totp.looksLikeCode("123 456"));
        assertFalse(Totp.looksLikeCode("12345"));
        assertFalse(Totp.looksLikeCode("abcde-fghjk"));
        assertFalse(Totp.looksLikeCode(null));
    }

    @Test
    void otpauthUri() {
        assertEquals(
                "otpauth://totp/Jenkins:alice%40jenkins.example.com?secret=GEZDGNBV&issuer=Jenkins"
                        + "&algorithm=SHA1&digits=6&period=30",
                Totp.otpauthUri("Jenkins", "alice@jenkins.example.com", "GEZDGNBV"));
    }

    @Test
    void recoveryCodeHashIgnoresFormatting() {
        assertEquals(TotpUserProperty.hash("abcde-fghjk"), TotpUserProperty.hash("ABCDE FGHJK"));
        assertNotEquals(TotpUserProperty.hash("abcde-fghjk"), TotpUserProperty.hash("abcde-fghjm"));
    }
}
