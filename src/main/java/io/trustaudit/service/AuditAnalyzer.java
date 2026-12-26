package io.trustaudit.service;

import io.trustaudit.model.AuditResult;
import io.trustaudit.model.AuditResult.CookieFinding;
import io.trustaudit.model.AuditResult.HeaderCheck;
import io.trustaudit.model.AuditResult.PrivacySignals;
import io.trustaudit.model.AuditResult.RemediationBundle;
import io.trustaudit.model.AuditResult.ScoreBreakdown;
import io.trustaudit.model.AuditResult.SupplyChainInfo;
import io.trustaudit.model.AuditResult.TlsInfo;
import io.trustaudit.model.AuditResult.TrackerFinding;
import io.trustaudit.service.NetworkAuditFetcher.FetchedSiteData;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Deterministic scoring engine that evaluates TLS hygiene, HTTP security headers,
 * third-party privacy trackers, cookie attributes, DOM supply-chain security, and remediations.
 */
@Service
public class AuditAnalyzer {

    private final TrackerCatalog trackerCatalog;

    public AuditAnalyzer(TrackerCatalog trackerCatalog) {
        this.trackerCatalog = trackerCatalog;
    }

    /**
     * Converts raw fetched HTTP/TLS/HTML telemetry into a complete {@link AuditResult}.
     */
    public AuditResult analyze(FetchedSiteData data, long durationMs) {
        AuditResult result = new AuditResult();
        result.setId("aud_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12));
        result.setDomain(data.getDomain());
        result.setTargetUrl(data.getRequestedUrl());
        result.setFinalUrl(data.getFinalUrl());
        result.setHttpStatus(data.getHttpStatus());
        result.setRedirectChain(data.getRedirectChain());
        result.setRedirectCount(Math.max(0, data.getRedirectChain().size() - 1));
        result.setTls(data.getTlsInfo());
        result.setDurationMs(durationMs);
        result.setCreatedAt(Instant.now().toString());

        List<HeaderCheck> headerChecks = evaluateHeaders(data.getHeaders(), data.getTlsInfo());
        result.setHeaders(headerChecks);

        List<CookieFinding> cookieFindings = evaluateCookies(data.getHeaders(), data.getTlsInfo());
        result.setCookies(cookieFindings);

        Document doc = Jsoup.parse(data.getHtmlBody() == null ? "" : data.getHtmlBody(), data.getFinalUrl());
        List<String> resourceUrls = new ArrayList<String>();
        StringBuilder inlineScripts = new StringBuilder();
        SupplyChainInfo supplyChain = analyzeDomSupplyChain(doc, data.getDomain(), data.getTlsInfo().isHttpsActive(),
                resourceUrls, inlineScripts);
        result.setSupplyChain(supplyChain);

        List<TrackerFinding> trackers = trackerCatalog.detect(resourceUrls, inlineScripts.toString());
        result.setTrackers(trackers);

        PrivacySignals privacySignals = analyzePrivacySignals(doc, data.isRobotsTxtPresent(), data.isSecurityTxtPresent(), trackers);
        result.setPrivacySignals(privacySignals);

        ScoreBreakdown breakdown = computeScores(data.getTlsInfo(), headerChecks, trackers, cookieFindings, privacySignals, supplyChain);
        result.setBreakdown(breakdown);

        int totalScore = breakdown.getTlsScore()
                + breakdown.getHeadersScore()
                + breakdown.getPrivacyScore()
                + breakdown.getSupplyChainScore();
        result.setScore(totalScore);
        result.setGrade(toGrade(totalScore));
        result.setRemediations(buildRemediations(headerChecks));

        return result;
    }

    private List<HeaderCheck> evaluateHeaders(Map<String, List<String>> headers, TlsInfo tls) {
        List<HeaderCheck> checks = new ArrayList<HeaderCheck>();

        String hsts = firstHeader(headers, "strict-transport-security");
        if (!tls.isHttpsActive()) {
            checks.add(new HeaderCheck("Strict-Transport-Security", "FAIL", null, 8, 0,
                    "Enable HTTPS first, then send max-age=31536000; includeSubDomains; preload."));
        } else if (hsts != null && hsts.toLowerCase(Locale.ROOT).contains("max-age=")) {
            boolean strong = hsts.toLowerCase(Locale.ROOT).contains("includesubdomains");
            checks.add(new HeaderCheck("Strict-Transport-Security", strong ? "PASS" : "WARN", hsts, 8, strong ? 8 : 6,
                    strong ? "HSTS enforces HTTPS cleanly." : "Add includeSubDomains and preload to strengthen HSTS."));
        } else {
            checks.add(new HeaderCheck("Strict-Transport-Security", "FAIL", null, 8, 0,
                    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains."));
        }

        String csp = firstHeader(headers, "content-security-policy");
        if (csp != null && !csp.trim().isEmpty()) {
            boolean hasUnsafe = csp.toLowerCase(Locale.ROOT).contains("'unsafe-inline'")
                    || csp.toLowerCase(Locale.ROOT).contains("'unsafe-eval'");
            checks.add(new HeaderCheck("Content-Security-Policy", hasUnsafe ? "WARN" : "PASS", csp, 9, hasUnsafe ? 6 : 9,
                    hasUnsafe ? "Replace 'unsafe-inline'/'unsafe-eval' with nonces or hashes." : "Strong CSP mitigates XSS."));
        } else {
            checks.add(new HeaderCheck("Content-Security-Policy", "FAIL", null, 9, 0,
                    "Define a Content-Security-Policy restricting script-src and frame-ancestors."));
        }

        String xcto = firstHeader(headers, "x-content-type-options");
        boolean xctoOk = xcto != null && "nosniff".equalsIgnoreCase(xcto.trim());
        checks.add(new HeaderCheck("X-Content-Type-Options", xctoOk ? "PASS" : "FAIL", xcto, 4, xctoOk ? 4 : 0,
                xctoOk ? "MIME-sniffing protection enabled." : "Set X-Content-Type-Options: nosniff."));

        String xfo = firstHeader(headers, "x-frame-options");
        boolean cspFrameAncestors = csp != null && csp.toLowerCase(Locale.ROOT).contains("frame-ancestors");
        if ((xfo != null && !xfo.trim().isEmpty()) || cspFrameAncestors) {
            checks.add(new HeaderCheck("X-Frame-Options / Frame-Ancestors", "PASS",
                    xfo != null ? xfo : "Covered by CSP frame-ancestors", 4, 4,
                    "Clickjacking protection active."));
        } else {
            checks.add(new HeaderCheck("X-Frame-Options / Frame-Ancestors", "FAIL", null, 4, 0,
                    "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'self'."));
        }

        String rp = firstHeader(headers, "referrer-policy");
        if (rp != null && !rp.trim().isEmpty()) {
            checks.add(new HeaderCheck("Referrer-Policy", "PASS", rp, 4, 4,
                    "Referrer leakage is controlled."));
        } else {
            checks.add(new HeaderCheck("Referrer-Policy", "FAIL", null, 4, 0,
                    "Set Referrer-Policy: strict-origin-when-cross-origin."));
        }

        String pp = firstHeader(headers, "permissions-policy");
        if (pp != null && !pp.trim().isEmpty()) {
            checks.add(new HeaderCheck("Permissions-Policy", "PASS", pp, 4, 4,
                    "Browser hardware/feature permissions restricted."));
        } else {
            checks.add(new HeaderCheck("Permissions-Policy", "WARN", null, 4, 0,
                    "Restrict unused APIs (camera=(), microphone=(), geolocation=())."));
        }

        String poweredBy = firstHeader(headers, "x-powered-by");
        String acao = firstHeader(headers, "access-control-allow-origin");
        String acac = firstHeader(headers, "access-control-allow-credentials");
        boolean badCors = "*".equals(acao != null ? acao.trim() : "") && "true".equalsIgnoreCase(acac != null ? acac.trim() : "");
        if (poweredBy == null && !badCors) {
            checks.add(new HeaderCheck("Header Leakage & CORS", "PASS", "Clean (no X-Powered-By leak)", 2, 2,
                    "No framework fingerprint or wildcard-credential CORS exposure."));
        } else {
            checks.add(new HeaderCheck("Header Leakage & CORS", "WARN",
                    poweredBy != null ? "X-Powered-By: " + poweredBy : "CORS wildcard with credentials", 2, 0,
                    "Strip X-Powered-By / Server version banners and tighten CORS origins."));
        }

        return checks;
    }

    private List<CookieFinding> evaluateCookies(Map<String, List<String>> headers, TlsInfo tls) {
        List<CookieFinding> findings = new ArrayList<CookieFinding>();
        List<String> setCookies = headers.get("set-cookie");
        if (setCookies == null) {
            return findings;
        }
        for (String rawCookie : setCookies) {
            if (rawCookie == null || rawCookie.trim().isEmpty()) {
                continue;
            }
            String[] parts = rawCookie.split(";");
            String namePart = parts[0].trim();
            int eq = namePart.indexOf('=');
            String name = eq > 0 ? namePart.substring(0, eq).trim() : namePart;

            String lower = rawCookie.toLowerCase(Locale.ROOT);
            boolean secure = lower.contains("; secure") || lower.endsWith(";secure") || lower.contains(";secure;");
            boolean httpOnly = lower.contains("; httponly") || lower.endsWith(";httponly") || lower.contains(";httponly;");
            String sameSite = "Unset";
            for (int i = 1; i < parts.length; i++) {
                String attr = parts[i].trim();
                if (attr.toLowerCase(Locale.ROOT).startsWith("samesite=")) {
                    sameSite = attr.substring("samesite=".length()).trim();
                }
            }

            List<String> issues = new ArrayList<String>();
            if (tls.isHttpsActive() && !secure) {
                issues.add("Missing Secure");
            }
            if (!httpOnly) {
                issues.add("Missing HttpOnly");
            }
            if ("Unset".equals(sameSite)) {
                issues.add("Missing SameSite");
            }
            String risk = issues.isEmpty() ? "LOW" : (issues.size() >= 2 ? "HIGH" : "MEDIUM");
            findings.add(new CookieFinding(name, secure, httpOnly, sameSite,
                    issues.isEmpty() ? "Hardened" : String.join(", ", issues) + " (" + risk + ")"));
        }
        return findings;
    }

    private SupplyChainInfo analyzeDomSupplyChain(
            Document doc,
            String baseDomain,
            boolean httpsPage,
            List<String> resourceUrls,
            StringBuilder inlineScripts) {

        SupplyChainInfo info = new SupplyChainInfo();
        Set<String> thirdPartyDomains = new LinkedHashSet<String>();
        List<String> mixedSamples = new ArrayList<String>();

        Elements scripts = doc.select("script");
        int totalScripts = scripts.size();
        int externalScripts = 0;
        int sriCount = 0;

        for (Element script : scripts) {
            String src = script.absUrl("src");
            if (src == null || src.isEmpty()) {
                src = script.attr("src");
            }
            if (src != null && !src.trim().isEmpty()) {
                resourceUrls.add(src);
                String host = extractHost(src);
                if (host != null && !isSameSite(host, baseDomain)) {
                    externalScripts++;
                    thirdPartyDomains.add(host);
                    String integrity = script.attr("integrity");
                    if (integrity != null && !integrity.trim().isEmpty()) {
                        sriCount++;
                    }
                }
                if (httpsPage && src.toLowerCase(Locale.ROOT).startsWith("http://")) {
                    if (mixedSamples.size() < 5) {
                        mixedSamples.add(src);
                    }
                }
            } else {
                String inline = script.data();
                if (inline != null && !inline.isEmpty() && inlineScripts.length() < 65536) {
                    inlineScripts.append(inline).append('\n');
                }
            }
        }

        Elements otherAssets = doc.select("iframe[src], img[src], link[href]");
        for (Element el : otherAssets) {
            String attr = el.hasAttr("src") ? el.absUrl("src") : el.absUrl("href");
            if (attr == null || attr.isEmpty()) {
                attr = el.hasAttr("src") ? el.attr("src") : el.attr("href");
            }
            if (attr != null && !attr.isEmpty()) {
                resourceUrls.add(attr);
                String host = extractHost(attr);
                if (host != null && !isSameSite(host, baseDomain)) {
                    thirdPartyDomains.add(host);
                }
                if (httpsPage && attr.toLowerCase(Locale.ROOT).startsWith("http://")) {
                    if (mixedSamples.size() < 5) {
                        mixedSamples.add(attr);
                    }
                }
            }
        }

        info.setTotalScripts(totalScripts);
        info.setExternalScripts(externalScripts);
        info.setExternalScriptsWithSri(sriCount);
        info.setMixedContentAssets(mixedSamples.size());
        info.setMixedContentSamples(mixedSamples);
        info.setThirdPartyDomains(new ArrayList<String>(thirdPartyDomains));
        return info;
    }

    private PrivacySignals analyzePrivacySignals(
            Document doc,
            boolean robotsPresent,
            boolean securityTxtPresent,
            List<TrackerFinding> trackers) {

        PrivacySignals signals = new PrivacySignals();
        signals.setPageTitle(doc.title());
        signals.setRobotsTxtPresent(robotsPresent);
        signals.setSecurityTxtPresent(securityTxtPresent);

        Elements links = doc.select("a[href]");
        for (Element link : links) {
            String href = link.absUrl("href");
            if (href == null || href.isEmpty()) {
                href = link.attr("href");
            }
            String text = link.text() == null ? "" : link.text().toLowerCase(Locale.ROOT);
            String lowerHref = href == null ? "" : href.toLowerCase(Locale.ROOT);
            if (text.contains("privacy") || lowerHref.contains("privacy-policy") || lowerHref.contains("/privacy")) {
                signals.setPrivacyPolicyLinkFound(true);
                signals.setPrivacyPolicyUrl(href);
                break;
            }
        }

        boolean cmpFound = false;
        for (TrackerFinding tracker : trackers) {
            if ("CONSENT_MANAGER".equals(tracker.getRiskLevel())) {
                cmpFound = true;
                break;
            }
        }
        if (!cmpFound) {
            String bodyText = doc.body() != null ? doc.body().text().toLowerCase(Locale.ROOT) : "";
            if (bodyText.contains("cookie preferences") || bodyText.contains("accept cookies") || bodyText.contains("cookie settings")) {
                cmpFound = true;
            }
        }
        signals.setConsentBannerDetected(cmpFound);
        return signals;
    }

    private ScoreBreakdown computeScores(
            TlsInfo tls,
            List<HeaderCheck> headerChecks,
            List<TrackerFinding> trackers,
            List<CookieFinding> cookies,
            PrivacySignals privacySignals,
            SupplyChainInfo supplyChain) {

        ScoreBreakdown breakdown = new ScoreBreakdown();

        // 1. TLS & Transport (max 25)
        int tlsScore = 0;
        if (tls.isHttpsActive()) {
            tlsScore += 12;
            if (tls.isValidNow()) {
                tlsScore += 5;
            }
            if (tls.getDaysRemaining() != null && tls.getDaysRemaining() >= 14) {
                tlsScore += 4;
            } else if (tls.getDaysRemaining() != null && tls.getDaysRemaining() > 0) {
                tlsScore += 2;
            }
            if (tls.getProtocol() != null && tls.getProtocol().contains("1.3")) {
                tlsScore += 4;
            } else if (tls.getProtocol() != null && tls.getProtocol().contains("1.2")) {
                tlsScore += 3;
            }
        }
        breakdown.setTlsScore(Math.min(25, tlsScore));

        // 2. Security Headers (max 35)
        int headerScore = 0;
        for (HeaderCheck check : headerChecks) {
            headerScore += check.getEarned();
        }
        breakdown.setHeadersScore(Math.min(35, headerScore));

        // 3. Privacy & Trackers (max 25)
        int privacyScore = 25;
        int highRiskTrackers = 0;
        int medRiskTrackers = 0;
        for (TrackerFinding t : trackers) {
            if ("HIGH".equals(t.getRiskLevel())) {
                highRiskTrackers++;
            } else if ("MEDIUM".equals(t.getRiskLevel())) {
                medRiskTrackers++;
            }
        }
        privacyScore -= Math.min(12, highRiskTrackers * 4 + medRiskTrackers * 2);
        if (!privacySignals.isPrivacyPolicyLinkFound() && (highRiskTrackers + medRiskTrackers) > 0) {
            privacyScore -= 5;
        }
        int weakCookies = 0;
        for (CookieFinding c : cookies) {
            if (!"Hardened".equals(c.getRisk())) {
                weakCookies++;
            }
        }
        privacyScore -= Math.min(6, weakCookies * 2);
        if (privacySignals.isSecurityTxtPresent()) {
            privacyScore = Math.min(25, privacyScore + 2);
        }
        breakdown.setPrivacyScore(Math.max(0, Math.min(25, privacyScore)));

        // 4. DOM & Supply-Chain Hygiene (max 15)
        int supplyScore = 15;
        supplyScore -= Math.min(7, supplyChain.getMixedContentAssets() * 4);
        int externalWithoutSri = Math.max(0, supplyChain.getExternalScripts() - supplyChain.getExternalScriptsWithSri());
        if (externalWithoutSri > 0) {
            supplyScore -= Math.min(5, externalWithoutSri);
        }
        if (supplyChain.getThirdPartyDomains().size() > 8) {
            supplyScore -= 3;
        }
        breakdown.setSupplyChainScore(Math.max(0, Math.min(15, supplyScore)));

        return breakdown;
    }

    private String toGrade(int score) {
        if (score >= 95) return "A+";
        if (score >= 88) return "A";
        if (score >= 80) return "B+";
        if (score >= 70) return "B";
        if (score >= 58) return "C";
        if (score >= 42) return "D";
        return "F";
    }

    private RemediationBundle buildRemediations(List<HeaderCheck> checks) {
        Set<String> failing = new LinkedHashSet<String>();
        for (HeaderCheck check : checks) {
            if (!"PASS".equals(check.getStatus())) {
                failing.add(check.getName());
            }
        }

        StringBuilder nginx = new StringBuilder("# Add inside your Nginx server { } block\n");
        StringBuilder apache = new StringBuilder("# Add to .htaccess or Apache VirtualHost\n");
        StringBuilder spring = new StringBuilder("// Java 8 Spring Security WebSecurityConfigurerAdapter\nhttp.headers()\n");
        StringBuilder cloudflare = new StringBuilder("// Cloudflare Transform Rule / Worker Response Headers\n");

        if (failing.isEmpty()) {
            String ok = "# All core HTTP security headers are configured cleanly!";
            RemediationBundle bundle = new RemediationBundle();
            bundle.setNginx(ok);
            bundle.setApache(ok);
            bundle.setSpringBoot("// All core Spring Security response headers look great!");
            bundle.setCloudflare("// No missing headers detected.");
            return bundle;
        }

        if (failing.contains("Strict-Transport-Security")) {
            nginx.append("add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n");
            apache.append("Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"\n");
            spring.append("    .httpStrictTransportSecurity().includeSubDomains(true).maxAgeInSeconds(31536000).and()\n");
            cloudflare.append("headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');\n");
        }
        if (failing.contains("Content-Security-Policy")) {
            nginx.append("add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'self';\" always;\n");
            apache.append("Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'self';\"\n");
            spring.append("    .contentSecurityPolicy(\"default-src 'self'; object-src 'none'; frame-ancestors 'self'\").and()\n");
            cloudflare.append("headers.set('Content-Security-Policy', \"default-src 'self'; object-src 'none'; frame-ancestors 'self';\");\n");
        }
        if (failing.contains("X-Content-Type-Options")) {
            nginx.append("add_header X-Content-Type-Options \"nosniff\" always;\n");
            apache.append("Header always set X-Content-Type-Options \"nosniff\"\n");
            spring.append("    .contentTypeOptions().and()\n");
            cloudflare.append("headers.set('X-Content-Type-Options', 'nosniff');\n");
        }
        if (failing.contains("X-Frame-Options / Frame-Ancestors")) {
            nginx.append("add_header X-Frame-Options \"SAMEORIGIN\" always;\n");
            apache.append("Header always set X-Frame-Options \"SAMEORIGIN\"\n");
            spring.append("    .frameOptions().sameOrigin().and()\n");
            cloudflare.append("headers.set('X-Frame-Options', 'SAMEORIGIN');\n");
        }
        if (failing.contains("Referrer-Policy")) {
            nginx.append("add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n");
            apache.append("Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n");
            spring.append("    .referrerPolicy().policy(ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN).and()\n");
            cloudflare.append("headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');\n");
        }
        if (failing.contains("Permissions-Policy")) {
            nginx.append("add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;\n");
            apache.append("Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\"\n");
            spring.append("    .permissionsPolicy().policy(\"camera=(), microphone=(), geolocation=()\").and()\n");
            cloudflare.append("headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');\n");
        }
        if (failing.contains("Header Leakage & CORS")) {
            nginx.append("proxy_hide_header X-Powered-By;\n");
            apache.append("Header unset X-Powered-By\n");
            spring.append("    // Ensure server banner and wildcard CORS with credentials are disabled\n");
            cloudflare.append("headers.delete('X-Powered-By');\n");
        }

        RemediationBundle bundle = new RemediationBundle();
        bundle.setNginx(nginx.toString().trim());
        bundle.setApache(apache.toString().trim());
        bundle.setSpringBoot(spring.toString().trim() + ";");
        bundle.setCloudflare(cloudflare.toString().trim());
        return bundle;
    }

    private String firstHeader(Map<String, List<String>> headers, String key) {
        List<String> values = headers.get(key.toLowerCase(Locale.ROOT));
        if (values == null || values.isEmpty()) {
            return null;
        }
        return values.get(0);
    }

    private String extractHost(String rawUrl) {
        try {
            URI uri = URI.create(rawUrl);
            return uri.getHost() == null ? null : uri.getHost().toLowerCase(Locale.ROOT);
        } catch (Exception ex) {
            return null;
        }
    }

    private boolean isSameSite(String candidateHost, String baseDomain) {
        if (candidateHost == null || baseDomain == null) {
            return false;
        }
        return candidateHost.equals(baseDomain)
                || candidateHost.endsWith("." + baseDomain)
                || baseDomain.endsWith("." + candidateHost);
    }
}
