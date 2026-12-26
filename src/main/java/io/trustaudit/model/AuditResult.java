package io.trustaudit.model;

import java.util.ArrayList;
import java.util.List;

/**
 * Full compliance, security, TLS, and privacy audit report for a target website.
 */
public class AuditResult {
    private String id;
    private String domain;
    private String targetUrl;
    private String finalUrl;
    private int httpStatus;
    private int redirectCount;
    private List<String> redirectChain = new ArrayList<String>();
    private int score;
    private String grade;
    private ScoreBreakdown breakdown;
    private TlsInfo tls;
    private List<HeaderCheck> headers = new ArrayList<HeaderCheck>();
    private List<TrackerFinding> trackers = new ArrayList<TrackerFinding>();
    private List<CookieFinding> cookies = new ArrayList<CookieFinding>();
    private SupplyChainInfo supplyChain;
    private PrivacySignals privacySignals;
    private RemediationBundle remediations;
    private AuditDiff diffFromPrevious;
    private long durationMs;
    private String createdAt;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getDomain() {
        return domain;
    }

    public void setDomain(String domain) {
        this.domain = domain;
    }

    public String getTargetUrl() {
        return targetUrl;
    }

    public void setTargetUrl(String targetUrl) {
        this.targetUrl = targetUrl;
    }

    public String getFinalUrl() {
        return finalUrl;
    }

    public void setFinalUrl(String finalUrl) {
        this.finalUrl = finalUrl;
    }

    public int getHttpStatus() {
        return httpStatus;
    }

    public void setHttpStatus(int httpStatus) {
        this.httpStatus = httpStatus;
    }

    public int getRedirectCount() {
        return redirectCount;
    }

    public void setRedirectCount(int redirectCount) {
        this.redirectCount = redirectCount;
    }

    public List<String> getRedirectChain() {
        return redirectChain;
    }

    public void setRedirectChain(List<String> redirectChain) {
        this.redirectChain = redirectChain;
    }

    public int getScore() {
        return score;
    }

    public void setScore(int score) {
        this.score = score;
    }

    public String getGrade() {
        return grade;
    }

    public void setGrade(String grade) {
        this.grade = grade;
    }

    public ScoreBreakdown getBreakdown() {
        return breakdown;
    }

    public void setBreakdown(ScoreBreakdown breakdown) {
        this.breakdown = breakdown;
    }

    public TlsInfo getTls() {
        return tls;
    }

    public void setTls(TlsInfo tls) {
        this.tls = tls;
    }

    public List<HeaderCheck> getHeaders() {
        return headers;
    }

    public void setHeaders(List<HeaderCheck> headers) {
        this.headers = headers;
    }

    public List<TrackerFinding> getTrackers() {
        return trackers;
    }

    public void setTrackers(List<TrackerFinding> trackers) {
        this.trackers = trackers;
    }

    public List<CookieFinding> getCookies() {
        return cookies;
    }

    public void setCookies(List<CookieFinding> cookies) {
        this.cookies = cookies;
    }

    public SupplyChainInfo getSupplyChain() {
        return supplyChain;
    }

    public void setSupplyChain(SupplyChainInfo supplyChain) {
        this.supplyChain = supplyChain;
    }

    public PrivacySignals getPrivacySignals() {
        return privacySignals;
    }

    public void setPrivacySignals(PrivacySignals privacySignals) {
        this.privacySignals = privacySignals;
    }

    public RemediationBundle getRemediations() {
        return remediations;
    }

    public void setRemediations(RemediationBundle remediations) {
        this.remediations = remediations;
    }

    public AuditDiff getDiffFromPrevious() {
        return diffFromPrevious;
    }

    public void setDiffFromPrevious(AuditDiff diffFromPrevious) {
        this.diffFromPrevious = diffFromPrevious;
    }

    public long getDurationMs() {
        return durationMs;
    }

    public void setDurationMs(long durationMs) {
        this.durationMs = durationMs;
    }

    public String getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(String createdAt) {
        this.createdAt = createdAt;
    }

    public static class ScoreBreakdown {
        private int tlsScore;
        private int tlsMax = 25;
        private int headersScore;
        private int headersMax = 35;
        private int privacyScore;
        private int privacyMax = 25;
        private int supplyChainScore;
        private int supplyChainMax = 15;

        public int getTlsScore() {
            return tlsScore;
        }

        public void setTlsScore(int tlsScore) {
            this.tlsScore = tlsScore;
        }

        public int getTlsMax() {
            return tlsMax;
        }

        public void setTlsMax(int tlsMax) {
            this.tlsMax = tlsMax;
        }

        public int getHeadersScore() {
            return headersScore;
        }

        public void setHeadersScore(int headersScore) {
            this.headersScore = headersScore;
        }

        public int getHeadersMax() {
            return headersMax;
        }

        public void setHeadersMax(int headersMax) {
            this.headersMax = headersMax;
        }

        public int getPrivacyScore() {
            return privacyScore;
        }

        public void setPrivacyScore(int privacyScore) {
            this.privacyScore = privacyScore;
        }

        public int getPrivacyMax() {
            return privacyMax;
        }

        public void setPrivacyMax(int privacyMax) {
            this.privacyMax = privacyMax;
        }

        public int getSupplyChainScore() {
            return supplyChainScore;
        }

        public void setSupplyChainScore(int supplyChainScore) {
            this.supplyChainScore = supplyChainScore;
        }

        public int getSupplyChainMax() {
            return supplyChainMax;
        }

        public void setSupplyChainMax(int supplyChainMax) {
            this.supplyChainMax = supplyChainMax;
        }
    }

    public static class TlsInfo {
        private boolean httpsActive;
        private String protocol;
        private String cipherSuite;
        private String issuer;
        private String subject;
        private String validFrom;
        private String validTo;
        private Integer daysRemaining;
        private boolean validNow;
        private List<String> subjectAltNames = new ArrayList<String>();

        public boolean isHttpsActive() {
            return httpsActive;
        }

        public void setHttpsActive(boolean httpsActive) {
            this.httpsActive = httpsActive;
        }

        public String getProtocol() {
            return protocol;
        }

        public void setProtocol(String protocol) {
            this.protocol = protocol;
        }

        public String getCipherSuite() {
            return cipherSuite;
        }

        public void setCipherSuite(String cipherSuite) {
            this.cipherSuite = cipherSuite;
        }

        public String getIssuer() {
            return issuer;
        }

        public void setIssuer(String issuer) {
            this.issuer = issuer;
        }

        public String getSubject() {
            return subject;
        }

        public void setSubject(String subject) {
            this.subject = subject;
        }

        public String getValidFrom() {
            return validFrom;
        }

        public void setValidFrom(String validFrom) {
            this.validFrom = validFrom;
        }

        public String getValidTo() {
            return validTo;
        }

        public void setValidTo(String validTo) {
            this.validTo = validTo;
        }

        public Integer getDaysRemaining() {
            return daysRemaining;
        }

        public void setDaysRemaining(Integer daysRemaining) {
            this.daysRemaining = daysRemaining;
        }

        public boolean isValidNow() {
            return validNow;
        }

        public void setValidNow(boolean validNow) {
            this.validNow = validNow;
        }

        public List<String> getSubjectAltNames() {
            return subjectAltNames;
        }

        public void setSubjectAltNames(List<String> subjectAltNames) {
            this.subjectAltNames = subjectAltNames;
        }
    }

    public static class HeaderCheck {
        private String name;
        private String status;
        private String value;
        private int weight;
        private int earned;
        private String recommendation;

        public HeaderCheck() {
        }

        public HeaderCheck(String name, String status, String value, int weight, int earned, String recommendation) {
            this.name = name;
            this.status = status;
            this.value = value;
            this.weight = weight;
            this.earned = earned;
            this.recommendation = recommendation;
        }

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getStatus() {
            return status;
        }

        public void setStatus(String status) {
            this.status = status;
        }

        public String getValue() {
            return value;
        }

        public void setValue(String value) {
            this.value = value;
        }

        public int getWeight() {
            return weight;
        }

        public void setWeight(int weight) {
            this.weight = weight;
        }

        public int getEarned() {
            return earned;
        }

        public void setEarned(int earned) {
            this.earned = earned;
        }

        public String getRecommendation() {
            return recommendation;
        }

        public void setRecommendation(String recommendation) {
            this.recommendation = recommendation;
        }
    }

    public static class TrackerFinding {
        private String vendor;
        private String category;
        private String riskLevel;
        private String matchedPattern;
        private String evidenceUrl;

        public TrackerFinding() {
        }

        public TrackerFinding(String vendor, String category, String riskLevel, String matchedPattern, String evidenceUrl) {
            this.vendor = vendor;
            this.category = category;
            this.riskLevel = riskLevel;
            this.matchedPattern = matchedPattern;
            this.evidenceUrl = evidenceUrl;
        }

        public String getVendor() {
            return vendor;
        }

        public void setVendor(String vendor) {
            this.vendor = vendor;
        }

        public String getCategory() {
            return category;
        }

        public void setCategory(String category) {
            this.category = category;
        }

        public String getRiskLevel() {
            return riskLevel;
        }

        public void setRiskLevel(String riskLevel) {
            this.riskLevel = riskLevel;
        }

        public String getMatchedPattern() {
            return matchedPattern;
        }

        public void setMatchedPattern(String matchedPattern) {
            this.matchedPattern = matchedPattern;
        }

        public String getEvidenceUrl() {
            return evidenceUrl;
        }

        public void setEvidenceUrl(String evidenceUrl) {
            this.evidenceUrl = evidenceUrl;
        }
    }

    public static class CookieFinding {
        private String name;
        private boolean secure;
        private boolean httpOnly;
        private String sameSite;
        private String risk;

        public CookieFinding() {
        }

        public CookieFinding(String name, boolean secure, boolean httpOnly, String sameSite, String risk) {
            this.name = name;
            this.secure = secure;
            this.httpOnly = httpOnly;
            this.sameSite = sameSite;
            this.risk = risk;
        }

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public boolean isSecure() {
            return secure;
        }

        public void setSecure(boolean secure) {
            this.secure = secure;
        }

        public boolean isHttpOnly() {
            return httpOnly;
        }

        public void setHttpOnly(boolean httpOnly) {
            this.httpOnly = httpOnly;
        }

        public String getSameSite() {
            return sameSite;
        }

        public void setSameSite(String sameSite) {
            this.sameSite = sameSite;
        }

        public String getRisk() {
            return risk;
        }

        public void setRisk(String risk) {
            this.risk = risk;
        }
    }

    public static class SupplyChainInfo {
        private int totalScripts;
        private int externalScripts;
        private int externalScriptsWithSri;
        private int mixedContentAssets;
        private List<String> thirdPartyDomains = new ArrayList<String>();
        private List<String> mixedContentSamples = new ArrayList<String>();

        public int getTotalScripts() {
            return totalScripts;
        }

        public void setTotalScripts(int totalScripts) {
            this.totalScripts = totalScripts;
        }

        public int getExternalScripts() {
            return externalScripts;
        }

        public void setExternalScripts(int externalScripts) {
            this.externalScripts = externalScripts;
        }

        public int getExternalScriptsWithSri() {
            return externalScriptsWithSri;
        }

        public void setExternalScriptsWithSri(int externalScriptsWithSri) {
            this.externalScriptsWithSri = externalScriptsWithSri;
        }

        public int getMixedContentAssets() {
            return mixedContentAssets;
        }

        public void setMixedContentAssets(int mixedContentAssets) {
            this.mixedContentAssets = mixedContentAssets;
        }

        public List<String> getThirdPartyDomains() {
            return thirdPartyDomains;
        }

        public void setThirdPartyDomains(List<String> thirdPartyDomains) {
            this.thirdPartyDomains = thirdPartyDomains;
        }

        public List<String> getMixedContentSamples() {
            return mixedContentSamples;
        }

        public void setMixedContentSamples(List<String> mixedContentSamples) {
            this.mixedContentSamples = mixedContentSamples;
        }
    }

    public static class PrivacySignals {
        private boolean privacyPolicyLinkFound;
        private String privacyPolicyUrl;
        private boolean consentBannerDetected;
        private boolean robotsTxtPresent;
        private boolean securityTxtPresent;
        private String pageTitle;

        public boolean isPrivacyPolicyLinkFound() {
            return privacyPolicyLinkFound;
        }

        public void setPrivacyPolicyLinkFound(boolean privacyPolicyLinkFound) {
            this.privacyPolicyLinkFound = privacyPolicyLinkFound;
        }

        public String getPrivacyPolicyUrl() {
            return privacyPolicyUrl;
        }

        public void setPrivacyPolicyUrl(String privacyPolicyUrl) {
            this.privacyPolicyUrl = privacyPolicyUrl;
        }

        public boolean isConsentBannerDetected() {
            return consentBannerDetected;
        }

        public void setConsentBannerDetected(boolean consentBannerDetected) {
            this.consentBannerDetected = consentBannerDetected;
        }

        public boolean isRobotsTxtPresent() {
            return robotsTxtPresent;
        }

        public void setRobotsTxtPresent(boolean robotsTxtPresent) {
            this.robotsTxtPresent = robotsTxtPresent;
        }

        public boolean isSecurityTxtPresent() {
            return securityTxtPresent;
        }

        public void setSecurityTxtPresent(boolean securityTxtPresent) {
            this.securityTxtPresent = securityTxtPresent;
        }

        public String getPageTitle() {
            return pageTitle;
        }

        public void setPageTitle(String pageTitle) {
            this.pageTitle = pageTitle;
        }
    }

    public static class RemediationBundle {
        private String nginx;
        private String apache;
        private String springBoot;
        private String cloudflare;

        public String getNginx() {
            return nginx;
        }

        public void setNginx(String nginx) {
            this.nginx = nginx;
        }

        public String getApache() {
            return apache;
        }

        public void setApache(String apache) {
            this.apache = apache;
        }

        public String getSpringBoot() {
            return springBoot;
        }

        public void setSpringBoot(String springBoot) {
            this.springBoot = springBoot;
        }

        public String getCloudflare() {
            return cloudflare;
        }

        public void setCloudflare(String cloudflare) {
            this.cloudflare = cloudflare;
        }
    }

    public static class AuditDiff {
        private String previousAuditId;
        private String previousCreatedAt;
        private int scoreDelta;
        private int trackerDelta;
        private List<String> addedTrackers = new ArrayList<String>();
        private List<String> removedTrackers = new ArrayList<String>();
        private List<String> newlyMissingHeaders = new ArrayList<String>();
        private List<String> newlyFixedHeaders = new ArrayList<String>();

        public String getPreviousAuditId() {
            return previousAuditId;
        }

        public void setPreviousAuditId(String previousAuditId) {
            this.previousAuditId = previousAuditId;
        }

        public String getPreviousCreatedAt() {
            return previousCreatedAt;
        }

        public void setPreviousCreatedAt(String previousCreatedAt) {
            this.previousCreatedAt = previousCreatedAt;
        }

        public int getScoreDelta() {
            return scoreDelta;
        }

        public void setScoreDelta(int scoreDelta) {
            this.scoreDelta = scoreDelta;
        }

        public int getTrackerDelta() {
            return trackerDelta;
        }

        public void setTrackerDelta(int trackerDelta) {
            this.trackerDelta = trackerDelta;
        }

        public List<String> getAddedTrackers() {
            return addedTrackers;
        }

        public void setAddedTrackers(List<String> addedTrackers) {
            this.addedTrackers = addedTrackers;
        }

        public List<String> getRemovedTrackers() {
            return removedTrackers;
        }

        public void setRemovedTrackers(List<String> removedTrackers) {
            this.removedTrackers = removedTrackers;
        }

        public List<String> getNewlyMissingHeaders() {
            return newlyMissingHeaders;
        }

        public void setNewlyMissingHeaders(List<String> newlyMissingHeaders) {
            this.newlyMissingHeaders = newlyMissingHeaders;
        }

        public List<String> getNewlyFixedHeaders() {
            return newlyFixedHeaders;
        }

        public void setNewlyFixedHeaders(List<String> newlyFixedHeaders) {
            this.newlyFixedHeaders = newlyFixedHeaders;
        }
    }
}
