package com.fortytwo.guard;

import org.junit.Test;
import static org.junit.Assert.*;

public class AppRiskAnalyzerTest {
    @Test public void ordinaryInternetPermissionIsLowRisk() {
        AppRiskAnalyzer.Assessment result = AppRiskAnalyzer.analyze(
            new String[]{"android.permission.INTERNET"});
        assertEquals(AppRiskAnalyzer.Level.LOW, result.getLevel());
        assertTrue(result.getReasons().isEmpty());
    }

    @Test public void smsAndInternetCombinationIsHighRiskForReview() {
        AppRiskAnalyzer.Assessment result = AppRiskAnalyzer.analyze(new String[]{
            "android.permission.INTERNET",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS"
        });
        assertEquals(AppRiskAnalyzer.Level.HIGH, result.getLevel());
        assertFalse(result.getReasons().isEmpty());
    }

    @Test public void sideloadAndOverlaySignalsRequireReview() {
        AppRiskAnalyzer.Assessment result = AppRiskAnalyzer.analyze(new String[]{
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SYSTEM_ALERT_WINDOW"
        });
        assertEquals(AppRiskAnalyzer.Level.REVIEW, result.getLevel());
    }

    @Test public void nullPermissionsAreHandledSafely() {
        AppRiskAnalyzer.Assessment result = AppRiskAnalyzer.analyze(null);
        assertEquals(AppRiskAnalyzer.Level.LOW, result.getLevel());
    }
}
