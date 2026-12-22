package com.fortytwo.guard;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Lightweight permission-risk triage. This is not an antivirus engine and
 * deliberately reports review signals rather than declaring apps malicious.
 */
public final class AppRiskAnalyzer {
    public enum Level { LOW, REVIEW, HIGH }

    public static final class Assessment {
        private final Level level;
        private final int score;
        private final List<String> reasons;

        private Assessment(Level level, int score, List<String> reasons) {
            this.level = level;
            this.score = score;
            this.reasons = Collections.unmodifiableList(new ArrayList<>(reasons));
        }

        public Level getLevel() { return level; }
        public int getScore() { return score; }
        public List<String> getReasons() { return reasons; }
    }

    private AppRiskAnalyzer() { }

    public static Assessment analyze(String[] requestedPermissions) {
        Set<String> permissions = new HashSet<>();
        if (requestedPermissions != null) {
            for (String permission : requestedPermissions) {
                if (permission != null) permissions.add(permission);
            }
        }

        int score = 0;
        List<String> reasons = new ArrayList<>();
        boolean internet = permissions.contains("android.permission.INTERNET");

        if (internet && hasAny(permissions,
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.SEND_SMS")) {
            score += 5;
            reasons.add("Can access SMS while also having internet access");
        }
        if (internet && permissions.contains("android.permission.RECORD_AUDIO")) {
            score += 2;
            reasons.add("Can record audio and communicate over the internet");
        }
        if (internet && permissions.contains("android.permission.CAMERA")) {
            score += 1;
            reasons.add("Can use the camera and communicate over the internet");
        }
        if (internet && permissions.contains("android.permission.ACCESS_FINE_LOCATION")) {
            score += 1;
            reasons.add("Can access precise location and communicate over the internet");
        }
        if (permissions.contains("android.permission.REQUEST_INSTALL_PACKAGES")) {
            score += 2;
            reasons.add("Can request installation of other apps");
        }
        if (permissions.contains("android.permission.SYSTEM_ALERT_WINDOW")) {
            score += 2;
            reasons.add("Can draw over other apps");
        }
        if (permissions.contains("android.permission.BIND_ACCESSIBILITY_SERVICE")) {
            score += 2;
            reasons.add("Declares an accessibility-service binding permission");
        }

        Level level = score >= 5 ? Level.HIGH : (score >= 2 ? Level.REVIEW : Level.LOW);
        return new Assessment(level, score, reasons);
    }

    private static boolean hasAny(Set<String> permissions, String... candidates) {
        for (String candidate : candidates) {
            if (permissions.contains(candidate)) return true;
        }
        return false;
    }
}
