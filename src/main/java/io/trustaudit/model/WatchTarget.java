package io.trustaudit.model;

/**
 * Represents a monitored domain target registered for continuous drift checks and n8n alerts.
 */
public class WatchTarget {
    private String id;
    private String domain;
    private String targetUrl;
    private int intervalMinutes;
    private int alertThreshold;
    private String webhookUrl;
    private boolean enabled;
    private Integer lastScore;
    private String lastGrade;
    private Integer lastTrackerCount;
    private Integer lastTlsDays;
    private String lastCheckedAt;
    private String nextCheckAt;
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

    public int getIntervalMinutes() {
        return intervalMinutes;
    }

    public void setIntervalMinutes(int intervalMinutes) {
        this.intervalMinutes = intervalMinutes;
    }

    public int getAlertThreshold() {
        return alertThreshold;
    }

    public void setAlertThreshold(int alertThreshold) {
        this.alertThreshold = alertThreshold;
    }

    public String getWebhookUrl() {
        return webhookUrl;
    }

    public void setWebhookUrl(String webhookUrl) {
        this.webhookUrl = webhookUrl;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public Integer getLastScore() {
        return lastScore;
    }

    public void setLastScore(Integer lastScore) {
        this.lastScore = lastScore;
    }

    public String getLastGrade() {
        return lastGrade;
    }

    public void setLastGrade(String lastGrade) {
        this.lastGrade = lastGrade;
    }

    public Integer getLastTrackerCount() {
        return lastTrackerCount;
    }

    public void setLastTrackerCount(Integer lastTrackerCount) {
        this.lastTrackerCount = lastTrackerCount;
    }

    public Integer getLastTlsDays() {
        return lastTlsDays;
    }

    public void setLastTlsDays(Integer lastTlsDays) {
        this.lastTlsDays = lastTlsDays;
    }

    public String getLastCheckedAt() {
        return lastCheckedAt;
    }

    public void setLastCheckedAt(String lastCheckedAt) {
        this.lastCheckedAt = lastCheckedAt;
    }

    public String getNextCheckAt() {
        return nextCheckAt;
    }

    public void setNextCheckAt(String nextCheckAt) {
        this.nextCheckAt = nextCheckAt;
    }

    public String getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(String createdAt) {
        this.createdAt = createdAt;
    }
}
