package com.fortytwo.guard;

import java.net.URI;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** Offline URL warning heuristics; not a reputation feed or a malware verdict. */
public final class LinkRiskAnalyzer {
    public enum Level { LOW, REVIEW, HIGH }

    public static final class Assessment {
        private final Level level;
        private final List<String> reasons;
        private Assessment(Level level, List<String> reasons) {
            this.level = level;
            this.reasons = Collections.unmodifiableList(new ArrayList<>(reasons));
        }
        public Level getLevel() { return level; }
        public List<String> getReasons() { return reasons; }
    }

    private LinkRiskAnalyzer() { }

    public static Assessment analyze(String rawUrl) {
        List<String> reasons = new ArrayList<>();
        if (rawUrl == null || rawUrl.trim().isEmpty()) {
            reasons.add("No link was provided");
            return new Assessment(Level.HIGH, reasons);
        }
        try {
            URI uri = new URI(rawUrl.trim()).normalize();
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || host == null ||
                    !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))) {
                reasons.add("Link format or web address could not be safely understood");
                return new Assessment(Level.HIGH, reasons);
            }
            if (uri.getUserInfo() != null) {
                reasons.add("The address contains user information before the host, which can disguise the real destination");
            }
            if (!"https".equalsIgnoreCase(scheme)) {
                reasons.add("The link does not use encrypted HTTPS");
            }
            String lowerHost = host.toLowerCase(Locale.ROOT);
            if (lowerHost.startsWith("xn--") || lowerHost.contains(".xn--")) {
                reasons.add("The hostname uses internationalized punycode and needs closer inspection");
            }
            if (isIpAddress(lowerHost)) {
                reasons.add("The link uses a raw IP address instead of a normal domain name");
            }
            if (lowerHost.indexOf('.') < 1) {
                reasons.add("The hostname is unusual or incomplete");
            }
            Level level = uri.getUserInfo() != null || reasons.size() >= 3
                ? Level.HIGH : (reasons.isEmpty() ? Level.LOW : Level.REVIEW);
            return new Assessment(level, reasons);
        } catch (Exception ignored) {
            reasons.add("Link format could not be parsed");
            return new Assessment(Level.HIGH, reasons);
        }
    }

    private static boolean isIpAddress(String host) {
        if (host.indexOf(':') >= 0) return true;
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        for (String part : parts) {
            try {
                int value = Integer.parseInt(part);
                if (value < 0 || value > 255 || !part.equals(String.valueOf(value))) return false;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }
}
