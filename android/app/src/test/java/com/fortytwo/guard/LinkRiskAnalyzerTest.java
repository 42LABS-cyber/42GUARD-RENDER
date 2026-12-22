package com.fortytwo.guard;

import org.junit.Test;
import static org.junit.Assert.*;

public class LinkRiskAnalyzerTest {
    @Test public void secureOrdinaryUrlHasNoImmediateWarning() {
        LinkRiskAnalyzer.Assessment result =
            LinkRiskAnalyzer.analyze("https://www.example.com/account");
        assertEquals(LinkRiskAnalyzer.Level.LOW, result.getLevel());
    }

    @Test public void plainHttpIsFlaggedForReview() {
        LinkRiskAnalyzer.Assessment result =
            LinkRiskAnalyzer.analyze("http://example.com/login");
        assertEquals(LinkRiskAnalyzer.Level.REVIEW, result.getLevel());
    }

    @Test public void urlWithUserInfoIsHighRisk() {
        LinkRiskAnalyzer.Assessment result =
            LinkRiskAnalyzer.analyze("https://trusted.example@evil.example/login");
        assertEquals(LinkRiskAnalyzer.Level.HIGH, result.getLevel());
    }

    @Test public void punycodeHostIsFlagged() {
        LinkRiskAnalyzer.Assessment result =
            LinkRiskAnalyzer.analyze("https://xn--pple-43d.example/");
        assertEquals(LinkRiskAnalyzer.Level.REVIEW, result.getLevel());
    }

    @Test public void malformedOrHostlessUrlIsHighRisk() {
        assertEquals(LinkRiskAnalyzer.Level.HIGH,
            LinkRiskAnalyzer.analyze("not a valid link").getLevel());
    }
}
