package com.fortytwo.guard;

import org.junit.Test;
import static org.junit.Assert.*;

public class InstallReviewSummaryTest {
    @Test public void summaryNamesNewAppAndReviewLevel() {
        AppRiskAnalyzer.Assessment assessment = AppRiskAnalyzer.analyze(new String[]{
            "android.permission.INTERNET",
            "android.permission.READ_SMS"
        });
        String summary = InstallReviewSummary.format("Sample App", "example.sample", assessment);
        assertTrue(summary.contains("Sample App"));
        assertTrue(summary.contains("example.sample"));
        assertTrue(summary.contains("HIGH REVIEW PRIORITY"));
        assertTrue(summary.contains("SMS"));
    }

    @Test public void nullLabelsFallBackToPackageName() {
        AppRiskAnalyzer.Assessment assessment = AppRiskAnalyzer.analyze(null);
        String summary = InstallReviewSummary.format(null, "example.sample", assessment);
        assertTrue(summary.contains("example.sample"));
        assertTrue(summary.contains("LOW"));
    }
}
