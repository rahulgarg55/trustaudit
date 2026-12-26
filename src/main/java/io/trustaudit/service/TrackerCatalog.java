package io.trustaudit.service;

import io.trustaudit.model.AuditResult.TrackerFinding;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Curated catalog of known analytics, advertising, session replay, CRM/chat,
 * and consent-management tracker signatures detected from scripts, iframes, and beacons.
 */
@Component
public class TrackerCatalog {

    public static final class Signature {
        private final String pattern;
        private final String vendor;
        private final String category;
        private final String riskLevel;

        public Signature(String pattern, String vendor, String category, String riskLevel) {
            this.pattern = pattern;
            this.vendor = vendor;
            this.category = category;
            this.riskLevel = riskLevel;
        }

        public String getPattern() {
            return pattern;
        }

        public String getVendor() {
            return vendor;
        }

        public String getCategory() {
            return category;
        }

        public String getRiskLevel() {
            return riskLevel;
        }
    }

    private static final List<Signature> SIGNATURES = Collections.unmodifiableList(Arrays.asList(
            new Signature("googletagmanager.com", "Google Tag Manager", "Tag Manager", "MEDIUM"),
            new Signature("google-analytics.com", "Google Analytics", "Analytics", "MEDIUM"),
            new Signature("analytics.google.com", "Google Analytics 4", "Analytics", "MEDIUM"),
            new Signature("doubleclick.net", "Google DoubleClick", "Advertising", "HIGH"),
            new Signature("googlesyndication.com", "Google AdSense", "Advertising", "HIGH"),
            new Signature("googleadservices.com", "Google Ads Conversion", "Advertising", "HIGH"),
            new Signature("connect.facebook.net", "Meta Pixel", "Advertising", "HIGH"),
            new Signature("facebook.com/tr", "Meta Conversion Beacon", "Advertising", "HIGH"),
            new Signature("analytics.tiktok.com", "TikTok Pixel", "Advertising", "HIGH"),
            new Signature("snap.licdn.com", "LinkedIn Insight Tag", "Advertising", "HIGH"),
            new Signature("static.ads-twitter.com", "X / Twitter Ads Pixel", "Advertising", "HIGH"),
            new Signature("static.hotjar.com", "Hotjar", "Session Replay", "HIGH"),
            new Signature("script.hotjar.com", "Hotjar", "Session Replay", "HIGH"),
            new Signature("clarity.ms", "Microsoft Clarity", "Session Replay", "MEDIUM"),
            new Signature("fullstory.com", "FullStory", "Session Replay", "HIGH"),
            new Signature("cdn.segment.com", "Twilio Segment", "Customer Data Platform", "MEDIUM"),
            new Signature("cdn.mxpnl.com", "Mixpanel", "Product Analytics", "MEDIUM"),
            new Signature("cdn.amplitude.com", "Amplitude", "Product Analytics", "MEDIUM"),
            new Signature("js.hs-scripts.com", "HubSpot Tracking", "Marketing CRM", "MEDIUM"),
            new Signature("js.hsforms.net", "HubSpot Forms", "Marketing CRM", "LOW"),
            new Signature("widget.intercom.io", "Intercom", "Support & Tracking", "LOW"),
            new Signature("js.driftt.com", "Drift", "Marketing Chat", "MEDIUM"),
            new Signature("plausible.io", "Plausible Analytics", "Privacy-First Analytics", "LOW"),
            new Signature("cdn.usefathom.com", "Fathom Analytics", "Privacy-First Analytics", "LOW"),
            new Signature("umami.is", "Umami Analytics", "Privacy-First Analytics", "LOW"),
            new Signature("browser.sentry-cdn.com", "Sentry Telemetry", "Error Monitoring", "LOW"),
            new Signature("cdn.cookielaw.org", "OneTrust CMP", "Consent Manager", "CONSENT_MANAGER"),
            new Signature("consent.cookiebot.com", "Cookiebot CMP", "Consent Manager", "CONSENT_MANAGER"),
            new Signature("cmp.osano.com", "Osano CMP", "Consent Manager", "CONSENT_MANAGER")
    ));

    /**
     * Scans a list of external asset URLs and inline script text snippets for known trackers.
     */
    public List<TrackerFinding> detect(List<String> resourceUrls, String inlineScriptBlob) {
        Map<String, TrackerFinding> uniqueByVendor = new LinkedHashMap<String, TrackerFinding>();

        if (resourceUrls != null) {
            for (String url : resourceUrls) {
                if (url == null) {
                    continue;
                }
                String lower = url.toLowerCase(Locale.ROOT);
                for (Signature sig : SIGNATURES) {
                    if (lower.contains(sig.getPattern()) && !uniqueByVendor.containsKey(sig.getVendor())) {
                        uniqueByVendor.put(sig.getVendor(), new TrackerFinding(
                                sig.getVendor(),
                                sig.getCategory(),
                                sig.getRiskLevel(),
                                sig.getPattern(),
                                url
                        ));
                    }
                }
            }
        }

        if (inlineScriptBlob != null && !inlineScriptBlob.isEmpty()) {
            String lowerBlob = inlineScriptBlob.toLowerCase(Locale.ROOT);
            for (Signature sig : SIGNATURES) {
                if (lowerBlob.contains(sig.getPattern()) && !uniqueByVendor.containsKey(sig.getVendor())) {
                    uniqueByVendor.put(sig.getVendor(), new TrackerFinding(
                            sig.getVendor(),
                            sig.getCategory(),
                            sig.getRiskLevel(),
                            sig.getPattern(),
                            "inline:<script>"
                    ));
                }
            }
        }

        return new ArrayList<TrackerFinding>(uniqueByVendor.values());
    }
}
