package io.trustaudit.service;

import io.trustaudit.model.AuditResult;
import io.trustaudit.model.AuditResult.TlsInfo;
import io.trustaudit.service.NetworkAuditFetcher.FetchedSiteData;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditAnalyzerTest {

    private final AuditAnalyzer analyzer = new AuditAnalyzer(new TrackerCatalog());

    @Test
    void scoresHardenedHttpsSiteAsGradeAPlus() {
        FetchedSiteData data = new FetchedSiteData();
        data.setRequestedUrl("https://hardened.example");
        data.setFinalUrl("https://hardened.example/");
        data.setDomain("hardened.example");
        data.setHttpStatus(200);
        data.setRedirectChain(Collections.singletonList("https://hardened.example/"));
        data.setRobotsTxtPresent(true);
        data.setSecurityTxtPresent(true);

        TlsInfo tls = new TlsInfo();
        tls.setHttpsActive(true);
        tls.setProtocol("TLSv1.3");
        tls.setCipherSuite("TLS_AES_256_GCM_SHA384");
        tls.setValidNow(true);
        tls.setDaysRemaining(120);
        data.setTlsInfo(tls);

        Map<String, List<String>> headers = new LinkedHashMap<String, List<String>>();
        headers.put("strict-transport-security", Collections.singletonList("max-age=31536000; includeSubDomains; preload"));
        headers.put("content-security-policy", Collections.singletonList("default-src 'self'; frame-ancestors 'none'"));
        headers.put("x-content-type-options", Collections.singletonList("nosniff"));
        headers.put("x-frame-options", Collections.singletonList("DENY"));
        headers.put("referrer-policy", Collections.singletonList("strict-origin-when-cross-origin"));
        headers.put("permissions-policy", Collections.singletonList("camera=(), microphone=()"));
        data.setHeaders(headers);

        data.setHtmlBody("<html><head><title>Hardened</title></head><body><a href=\"/privacy\">Privacy Policy</a></body></html>");

        AuditResult result = analyzer.analyze(data, 42L);
        assertEquals(100, result.getScore());
        assertEquals("A+", result.getGrade());
        assertEquals(0, result.getTrackers().size());
        assertTrue(result.getPrivacySignals().isPrivacyPolicyLinkFound());
    }

    @Test
    void detectsTrackersWeakCookiesMissingHeadersAndGeneratesRemediations() {
        FetchedSiteData data = new FetchedSiteData();
        data.setRequestedUrl("https://leaky.example");
        data.setFinalUrl("https://leaky.example/");
        data.setDomain("leaky.example");
        data.setHttpStatus(200);
        data.setRedirectChain(Collections.singletonList("https://leaky.example/"));

        TlsInfo tls = new TlsInfo();
        tls.setHttpsActive(true);
        tls.setProtocol("TLSv1.2");
        tls.setValidNow(true);
        tls.setDaysRemaining(10);
        data.setTlsInfo(tls);

        Map<String, List<String>> headers = new LinkedHashMap<String, List<String>>();
        headers.put("x-powered-by", Collections.singletonList("Express"));
        headers.put("set-cookie", Collections.singletonList("session_id=abc123; Path=/"));
        data.setHeaders(headers);

        data.setHtmlBody("<html><body>"
                + "<script src=\"https://www.googletagmanager.com/gtm.js?id=GTM-123\"></script>"
                + "<script src=\"https://connect.facebook.net/en_US/fbevents.js\"></script>"
                + "<img src=\"http://cdn.insecure.example/pixel.gif\">"
                + "</body></html>");

        AuditResult result = analyzer.analyze(data, 55L);
        assertTrue(result.getScore() < 60, "Expected low score for unhardened tracking-heavy site");
        assertEquals(2, result.getTrackers().size());
        assertEquals(1, result.getCookies().size());
        assertTrue(result.getCookies().get(0).getRisk().contains("Missing Secure"));
        assertEquals(1, result.getSupplyChain().getMixedContentAssets());
        assertTrue(result.getRemediations().getNginx().contains("Strict-Transport-Security"));
        assertTrue(result.getRemediations().getSpringBoot().contains("contentSecurityPolicy"));
    }
}
