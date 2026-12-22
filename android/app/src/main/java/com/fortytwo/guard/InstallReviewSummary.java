package com.fortytwo.guard;

/** Formats cautious, human-readable app-install permission review information. */
public final class InstallReviewSummary {
    private InstallReviewSummary() { }

    public static String format(String appLabel, String packageName,
                                AppRiskAnalyzer.Assessment assessment) {
        String name = appLabel == null || appLabel.trim().isEmpty()
            ? packageName : appLabel.trim();
        StringBuilder out = new StringBuilder();
        out.append("NEW APP INSTALLED\n").append(name).append("\n")
            .append(packageName).append("\n");
        if (assessment == null) {
            out.append("Review unavailable. Run a manual app scan.");
            return out.toString();
        }
        out.append(assessment.getLevel()).append(" REVIEW");
        if (assessment.getReasons().isEmpty()) {
            out.append("\nNo current permission review flags. This is not a malware-clean certification.");
        } else {
            for (String reason : assessment.getReasons()) {
                out.append("\n• ").append(reason);
            }
        }
        return out.toString();
    }
}
