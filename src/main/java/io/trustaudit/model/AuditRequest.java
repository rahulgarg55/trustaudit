package io.trustaudit.model;

/**
 * Request payload for executing a live website trust and compliance audit.
 */
public class AuditRequest {
    private String url;
    private boolean deepCheck = true;

    public AuditRequest() {
    }

    public AuditRequest(String url, boolean deepCheck) {
        this.url = url;
        this.deepCheck = deepCheck;
    }

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }

    public boolean isDeepCheck() {
        return deepCheck;
    }

    public void setDeepCheck(boolean deepCheck) {
        this.deepCheck = deepCheck;
    }
}
