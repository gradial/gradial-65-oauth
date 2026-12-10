package com.gradial.core.errors;

import java.util.regex.Pattern;

/**
 * Removes credentials and query strings. Prefers removing too much. Input is cut first and every quantifier that can
 * backtrack is bounded, so the cost per event is bounded too.
 */
final class Redactor {
    private static final String GONE = "[redacted]";
    private static final String KEY = "(?:token|api[-_ ]?key|access[-_]?key|private[-_]?key|credentials?|session[-_]?id|jsessionid"
            + "|signature|assertion|nonce|verifier|auth[-_]?code|client[-_]?id)";
    private static final String SECRET = "(?:password|passwd|passphrase|pwd|secret)";
    private static final String SEPARATOR = "[\\w.-]{0,40}[\"'\\\\]{0,4}\\s{0,3}[:=>]";

    private static final Pattern[] PATTERNS = {
        Pattern.compile("-----BEGIN[\\s\\S]*"),
        // Headers and passwords can contain spaces: drop the rest of the line.
        Pattern.compile("(?i)(?:authorization|cookies?)[\"'\\\\]{0,4}\\s{0,3}[:=>][^\\n]*"),
        Pattern.compile("(?i)" + SECRET + SEPARATOR + "[^\\n]*"),
        Pattern.compile("(?i)\\b(?:bearer|basic|digest|gradialobo)\\s{1,3}[^\\s,;]{6,}"),
        Pattern.compile("oauth-[\\w.%-]{20,}"),
        Pattern.compile("eyJ[\\w-]{6,}(?:\\.[\\w-]*){0,4}"),
        Pattern.compile("(?<![\\w-])[\\w-]{10,}+\\.[\\w.-]{10,}Jye\\b"),
        Pattern.compile("://[^\\s@]{1,300}@"),
        Pattern.compile("\\?[^\\s\"'<>]+"),
        Pattern.compile("[\\w.%:@/-]{1,60}+=[^\\s&]{0,500}&[^\\s]*"),
        Pattern.compile("(?i)" + KEY + SEPARATOR + "\\s{0,3}(?:\"[^\"\\n]*|'[^'\\n]*|[^\\s,;]+)"),
        Pattern.compile("(?i)(?:" + KEY + "|" + SECRET + ")\\s{1,3}(?:is\\s|was\\s)?(?=\\S{0,64}\\d)\\S{6,}"),
        Pattern.compile("\\b(?:AKIA|ASIA)[0-9A-Z]{12,}|\\bgh[pousr]_\\w{10,}|\\bxox[a-z]-[\\w-]{10,}"),
        // Any long opaque run with a digit (session ids, hex digests, base64 keys).
        Pattern.compile("(?<![\\w+-])(?=[A-Za-z_+-]{0,80}\\d)[\\w+-]{32,}={0,2}"),
    };

    private Redactor() { }

    static String redact(String raw, int limit) {
        if (raw == null) return null;
        String text = raw;
        if (text.length() > limit) {
            // Cut at whitespace, so no half of a secret is left in a form the patterns miss.
            int cut = limit;
            while (cut > 0 && !Character.isWhitespace(text.charAt(cut))) cut--;
            text = text.substring(0, cut) + " [cut]";
        }
        StringBuilder clean = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            // Control, bidi, zero-width and unpaired characters can hide text from a person reading it.
            int type = Character.getType(c);
            if (c == '\n') clean.append(c);
            else if (type == Character.CONTROL) clean.append(' ');
            else if (type != Character.FORMAT && type != Character.SURROGATE && type != Character.LINE_SEPARATOR
                    && type != Character.PARAGRAPH_SEPARATOR) clean.append(c);
        }
        String result = clean.toString();
        for (Pattern pattern : PATTERNS) result = pattern.matcher(result).replaceAll(GONE);
        return result;
    }
}
