package io.trustaudit.controller;

import io.trustaudit.model.ApiKeyRecord;
import io.trustaudit.model.AuditRequest;
import io.trustaudit.model.AuditResult;
import io.trustaudit.model.WatchTarget;
import io.trustaudit.model.WebhookEventRecord;
import io.trustaudit.service.AuditService;
import io.trustaudit.service.ReportExportService;
import io.trustaudit.service.SvgBadgeService;
import io.trustaudit.service.WatchAndWebhookService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * REST controller exposing live website audits, SVG badges, HTML compliance exports,
 * domain watchlists, n8n workflow triggers/webhooks, and API key metering.
 */
@RestController
public class AuditController {

    private final AuditService auditService;
    private final SvgBadgeService badgeService;
    private final ReportExportService reportExportService;
    private final WatchAndWebhookService watchService;

    public AuditController(
            AuditService auditService,
            SvgBadgeService badgeService,
            ReportExportService reportExportService,
            WatchAndWebhookService watchService) {
        this.auditService = auditService;
        this.badgeService = badgeService;
        this.reportExportService = reportExportService;
        this.watchService = watchService;
    }

    @GetMapping("/api/v1/health")
    public Map<String, Object> health() {
        Map<String, Object> info = new LinkedHashMap<String, Object>();
        info.put("status", "UP");
        info.put("service", "TrustAudit");
        info.put("javaVersion", System.getProperty("java.version"));
        info.put("auditsStored", auditService.countAudits());
        info.put("activeWatches", watchService.listWatches().size());
        return info;
    }

    @PostMapping("/api/v1/audits")
    public ResponseEntity<AuditResult> runAudit(
            @RequestBody AuditRequest request,
            @RequestHeader(value = "X-API-Key", required = false) String apiKey) throws IOException {
        if (request == null || request.getUrl() == null) {
            throw new IllegalArgumentException("Request body must include a 'url' field.");
        }
        AuditResult result = auditService.runAudit(request.getUrl(), request.isDeepCheck(), apiKey);
        return ResponseEntity.status(HttpStatus.CREATED).body(result);
    }

    @GetMapping("/api/v1/audits")
    public List<AuditResult> listAudits(@RequestParam(value = "limit", defaultValue = "12") int limit) {
        return auditService.getRecentAudits(limit);
    }

    @GetMapping("/api/v1/audits/{id}")
    public ResponseEntity<AuditResult> getAudit(@PathVariable("id") String id) {
        AuditResult result = auditService.getAudit(id);
        return result == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(result);
    }

    @GetMapping(value = "/api/v1/audits/{id}/report", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> exportHtmlReport(@PathVariable("id") String id) {
        AuditResult result = auditService.getAudit(id);
        if (result == null) {
            return ResponseEntity.notFound().build();
        }
        String html = reportExportService.renderHtmlReport(result);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "inline; filename=\"trustaudit-" + result.getDomain() + ".html\"")
                .contentType(MediaType.TEXT_HTML)
                .body(html);
    }

    @GetMapping(value = {"/api/v1/badge", "/badge/{domain}.svg"}, produces = "image/svg+xml")
    public ResponseEntity<String> badge(
            @PathVariable(value = "domain", required = false) String pathDomain,
            @RequestParam(value = "domain", required = false) String queryDomain) {
        String domain = pathDomain != null ? pathDomain : queryDomain;
        if (domain == null || domain.trim().isEmpty()) {
            domain = "trustaudit.io";
        }
        AuditResult latest = auditService.getLatestForDomain(domain);
        String svg = badgeService.renderBadge(domain, latest);
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-cache, max-age=60")
                .contentType(MediaType.valueOf("image/svg+xml"))
                .body(svg);
    }

    @GetMapping("/api/v1/watches")
    public List<WatchTarget> listWatches() {
        return watchService.listWatches();
    }

    @PostMapping("/api/v1/watches")
    public ResponseEntity<WatchTarget> createWatch(@RequestBody Map<String, Object> body) {
        String url = body.get("url") != null ? String.valueOf(body.get("url")) : null;
        Integer interval = body.get("intervalMinutes") instanceof Number
                ? ((Number) body.get("intervalMinutes")).intValue() : 1440;
        Integer threshold = body.get("alertThreshold") instanceof Number
                ? ((Number) body.get("alertThreshold")).intValue() : 75;
        String webhookUrl = body.get("webhookUrl") != null ? String.valueOf(body.get("webhookUrl")) : null;

        WatchTarget created = watchService.createWatch(url, interval, threshold, webhookUrl);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @DeleteMapping("/api/v1/watches/{id}")
    public ResponseEntity<Map<String, Object>> deleteWatch(@PathVariable("id") String id) {
        boolean deleted = watchService.deleteWatch(id);
        if (!deleted) {
            return ResponseEntity.notFound().build();
        }
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("deleted", true);
        body.put("id", id);
        return ResponseEntity.ok(body);
    }

    @PostMapping("/api/v1/watches/run-due")
    public Map<String, Object> runDueWatches(@RequestParam(value = "force", defaultValue = "false") boolean force) {
        return watchService.runDueWatches(force);
    }

    @GetMapping("/api/v1/webhooks/events")
    public List<WebhookEventRecord> listWebhookEvents(@RequestParam(value = "limit", defaultValue = "20") int limit) {
        return watchService.listWebhookEvents(limit);
    }

    @PostMapping("/api/v1/webhooks/test")
    public WebhookEventRecord testWebhook(@RequestBody(required = false) Map<String, String> body) {
        String webhookUrl = body != null ? body.get("webhookUrl") : null;
        String domain = body != null ? body.get("domain") : null;
        return watchService.sendTestWebhook(webhookUrl, domain);
    }

    @GetMapping("/api/v1/keys")
    public List<ApiKeyRecord> listApiKeys() {
        return auditService.listApiKeys();
    }

    @PostMapping("/api/v1/keys")
    public ResponseEntity<ApiKeyRecord> createApiKey(@RequestBody(required = false) Map<String, String> body) {
        String label = body != null ? body.get("label") : "Workspace Key";
        String tier = body != null ? body.get("tier") : "FREE";
        return ResponseEntity.status(HttpStatus.CREATED).body(auditService.issueApiKey(label, tier));
    }

    @GetMapping("/api/v1/n8n/info")
    public Map<String, Object> n8nEndpoints(HttpServletRequest request) {
        String baseUrl = request.getScheme() + "://" + request.getServerName()
                + ((request.getServerPort() == 80 || request.getServerPort() == 443) ? "" : ":" + request.getServerPort());
        Map<String, Object> info = new LinkedHashMap<String, Object>();
        info.put("baseUrl", baseUrl);
        info.put("runDueEndpoint", baseUrl + "/api/v1/watches/run-due?force=true");
        info.put("auditEndpoint", baseUrl + "/api/v1/audits");
        info.put("webhookTestEndpoint", baseUrl + "/api/v1/webhooks/test");
        return info;
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleBadRequest(IllegalArgumentException ex) {
        return errorResponse(HttpStatus.BAD_REQUEST, ex.getMessage());
    }

    @ExceptionHandler(SecurityException.class)
    public ResponseEntity<Map<String, Object>> handleQuota(SecurityException ex) {
        return errorResponse(HttpStatus.TOO_MANY_REQUESTS, ex.getMessage());
    }

    @ExceptionHandler(IOException.class)
    public ResponseEntity<Map<String, Object>> handleFetchError(IOException ex) {
        return errorResponse(HttpStatus.BAD_GATEWAY, "Could not audit target URL: " + ex.getMessage());
    }

    private ResponseEntity<Map<String, Object>> errorResponse(HttpStatus status, String message) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("error", status.getReasonPhrase());
        body.put("status", status.value());
        body.put("message", message);
        return ResponseEntity.status(status).body(body);
    }
}
