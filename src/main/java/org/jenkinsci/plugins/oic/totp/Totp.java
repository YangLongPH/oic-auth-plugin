package org.jenkinsci.plugins.oic.totp;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * Time-based one-time passwords (RFC 6238) as used by authenticator apps:
 * HMAC-SHA1, 6 digits, 30 second steps.
 */
@Restricted(NoExternalUse.class)
public final class Totp {

    public static final int DIGITS = 6;
    public static final int PERIOD_SECONDS = 30;

    /** Steps accepted before and after the current one (clock drift). */
    static final int WINDOW = 1;

    private static final int SECRET_BYTES = 20;
    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RANDOM = new SecureRandom();

    private Totp() {}

    /**
     * @return a new random secret, Base32 encoded as authenticator apps expect it.
     */
    @NonNull
    public static String newSecret() {
        byte[] bytes = new byte[SECRET_BYTES];
        RANDOM.nextBytes(bytes);
        return encodeBase32(bytes);
    }

    @NonNull
    public static String encodeBase32(@NonNull byte[] bytes) {
        StringBuilder out = new StringBuilder((bytes.length * 8 + 4) / 5);
        int buffer = 0;
        int bits = 0;
        for (byte b : bytes) {
            buffer = (buffer << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out.append(BASE32.charAt((buffer >> bits) & 0x1f));
            }
        }
        if (bits > 0) {
            out.append(BASE32.charAt((buffer << (5 - bits)) & 0x1f));
        }
        return out.toString();
    }

    /**
     * Decodes Base32, ignoring case, padding, spaces and dashes.
     * @throws IllegalArgumentException on any other character
     */
    @NonNull
    public static byte[] decodeBase32(@NonNull String text) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (char c : text.toUpperCase(Locale.ROOT).toCharArray()) {
            if (c == '=' || c == ' ' || c == '-') {
                continue;
            }
            int value = BASE32.indexOf(c);
            if (value < 0) {
                throw new IllegalArgumentException("Not a Base32 character: " + c);
            }
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.write((buffer >> bits) & 0xff);
            }
        }
        return out.toByteArray();
    }

    /**
     * @return the code of the given time step, zero padded to {@link #DIGITS} digits.
     */
    @NonNull
    public static String code(@NonNull byte[] key, long counter) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array());
            int offset = hash[hash.length - 1] & 0x0f;
            int binary = ((hash[offset] & 0x7f) << 24)
                    | ((hash[offset + 1] & 0xff) << 16)
                    | ((hash[offset + 2] & 0xff) << 8)
                    | (hash[offset + 3] & 0xff);
            int code = binary % (int) Math.pow(10, DIGITS);
            return String.format(Locale.ROOT, "%0" + DIGITS + "d", code);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA1 unavailable", e);
        }
    }

    public static long counter(long epochSeconds) {
        return epochSeconds / PERIOD_SECONDS;
    }

    /**
     * @return {@code true} if the input looks like a one-time code (as opposed to a recovery code).
     */
    public static boolean looksLikeCode(@CheckForNull String input) {
        return input != null && input.replaceAll("\\s", "").matches("\\d{" + DIGITS + "}");
    }

    /**
     * Checks a code against the steps around the given time.
     * @param afterCounter the last step already used by this user: earlier steps are rejected so a code works once
     * @return the step the code belongs to, or {@code -1} if it is wrong or was already used
     */
    public static long matchingCounter(
            @NonNull byte[] key, @CheckForNull String input, long epochSeconds, long afterCounter) {
        if (!looksLikeCode(input)) {
            return -1;
        }
        byte[] candidate = input.replaceAll("\\s", "").getBytes(StandardCharsets.US_ASCII);
        long current = counter(epochSeconds);
        long match = -1;
        for (long c = current - WINDOW; c <= current + WINDOW; c++) {
            // no early exit, every step costs the same
            if (c > afterCounter
                    && MessageDigest.isEqual(code(key, c).getBytes(StandardCharsets.US_ASCII), candidate)) {
                match = c;
            }
        }
        return match;
    }

    /**
     * @return the {@code otpauth://} URI that authenticator apps scan as a QR code.
     */
    @NonNull
    public static String otpauthUri(@NonNull String issuer, @NonNull String account, @NonNull String secret) {
        String label = encode(issuer) + ":" + encode(account);
        return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + encode(issuer) + "&algorithm=SHA1&digits="
                + DIGITS + "&period=" + PERIOD_SECONDS;
    }

    private static String encode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
