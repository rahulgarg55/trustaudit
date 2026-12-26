package io.trustaudit.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.trustaudit.model.AuditResult;
import io.trustaudit.model.WatchTarget;
import io.trustaudit.model.WebhookEventRecord;
import io.trustaudit.repository.TrustAuditRepository;
import io.trustaudit.security.SsrfValidator;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Manages continuous monitoring targets and outbound n8n webhook drift/expiry alerts.
 */
@Service
public class WatchAndWebhookService {

    private final TrustAuditRepository repository;
    private final AuditService auditService;
    private final SsrfValidator ssrfValidator;
    private final ObjectMapper objectMapper;
    private final String defaultWebhookUrl;
    private final boolean allowLocalWebhooks;

    public WatchAndWebhookService(
            TrustAuditRepository repository,
            AuditService auditService,
            SsrfValidator ssrfValidator,
            ObjectMapper objectMapper,
            @Value("${trustaudit.default-n8n-webhook-url:}") String defaultWebhookUrl,
            @Value("${trustaudit.allow-local-webhooks:true}") boolean allowLocalWebhooks) {
        this.repository = repository;
        this.auditService = auditService;
        this.ssrfValidator = ssrfValidator;
        this.objectMapper = objectMapper;
        this.defaultWebhookUrl = defaultWebhookUrl == null ? "" : defaultWebhookUrl.trim();
        this.allowLocalWebhooks = allowLocalWebhooks;
    }

    public WatchTarget createWatch(String url, Integer intervalMinutes, Integer alertThreshold, String webhookUrl) {
        URI targetUri = ssrfValidator.normalizeAndValidate(url);
        String cleanWebhook = normalizeWebhookUrl(webhookUrl);

        int interval = intervalMinutes == null ? 1440 : Math.max(15, Math.min(43200, intervalMinutes));
        int threshold = alertThreshold == null ? 75 : Math.max(10, Math.min(100, alertThreshold));

        Instant now = Instant.now();
        WatchTarget watch = new WatchTarget();
        watch.setId("wat_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12));
        watch.setDomain(targetUri.getHost().toLowerCase(Locale.ROOT));
        watch.setTargetUrl(targetUri.toString());
        watch.setIntervalMinutes(interval);
        watch.setAlertThreshold(threshold);
        watch.setWebhookUrl(cleanWebhook);
        watch.setEnabled(true);
        watch.setNextCheckAt(now.toString());
        watch.setCreatedAt(now.toString());

        AuditResult latest = auditService.getLatestForDomain(watch.getDomain());
        if (latest != null) {
            watch.setLastScore(latest.getScore());
            watch.setLastGrade(latest.getGrade());
            watch.setLastTrackerCount(latest.getTrackers().size());
            watch.setLastTlsDays(latest.getTls() != null ? latest.getTls().getDaysRemaining() : null);
            watch.setLastCheckedAt(latest.getCreatedAt());
            watch.setNextCheckAt(now.plus(interval, ChronoUnit.MINUTES).toString());
        }

        repository.saveWatch(watch);
        return watch;
    }

    public List<WatchTarget> listWatches() {
        return repository.listWatches();
    }

    public boolean deleteWatch(String id) {
        return repository.deleteWatch(id);
    }

    /**
     * Executes due watches (or all enabled watches when {@code forceAll} is true),
     * evaluates score/tracker/TLS regressions, and dispatches alerts to n8n.
     */
    public Map<String, Object> runDueWatches(boolean forceAll) {
        List<WatchTarget> due = repository.findDueWatches(forceAll);
        List<Map<String, Object>> outcomes = new ArrayList<Map<String, Object>>();
        int alertsTriggered = 0;

        for (WatchTarget watch : due) {
            Map<String, Object> entry = new LinkedHashMap<String, Object>();
            entry.put("watchId", watch.getId());
            entry.put("domain", watch.getDomain());

            try {
                AuditResult audit = auditService.runAudit(watch.getTargetUrl(), true, null);
                List<String> reasons = evaluateAlertReasons(watch, audit);
                boolean alertNeeded = !reasons.isEmpty();

                Instant now = Instant.now();
                watch.setLastScore(audit.getScore());
                watch.setLastGrade(audit.getGrade());
                watch.setLastTrackerCount(audit.getTrackers().size());
                watch.setLastTlsDays(audit.getTls() != null ? audit.getTls().getDaysRemaining() : null);
                watch.setLastCheckedAt(now.toString());
                watch.setNextCheckAt(now.plus(watch.getIntervalMinutes(), ChronoUnit.MINUTES).toString());
                repository.updateWatchAfterCheck(watch);

                entry.put("auditId", audit.getId());
                entry.put("score", audit.getScore());
                entry.put("grade", audit.getGrade());
                entry.put("trackerCount", audit.getTrackers().size());
                entry.put("tlsDaysRemaining", watch.getLastTlsDays());
                entry.put("alertTriggered", alertNeeded);
                entry.put("alertReasons", reasons);

                if (alertNeeded) {
                    alertsTriggered++;
                    String summary = String.join("; ", reasons);
                    WebhookEventRecord event = dispatchWebhook(
                            watch.getId(),
                            watch.getDomain(),
                            "COMPLIANCE_DRIFT_ALERT",
                            resolveWebhookTarget(watch.getWebhookUrl()),
                            buildAlertPayload(watch, audit, reasons),
                            summary
                    );
                    entry.put("webhookDelivered", event.isDelivered());
                }
            } catch (Exception ex) {
                entry.put("error", ex.getMessage());
            }
            outcomes.add(entry);
        }

        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("checkedAt", Instant.now().toString());
        response.put("checkedCount", due.size());
        response.put("alertsTriggered", alertsTriggered);
        response.put("results", outcomes);
        return response;
    }

    public WebhookEventRecord sendTestWebhook(String webhookUrl, String domain) {
        String resolvedUrl = resolveWebhookTarget(normalizeWebhookUrl(webhookUrl));
        String targetDomain = (domain == null || domain.trim().isEmpty()) ? "example.com" : domain.trim().toLowerCase(Locale.ROOT);

        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("eventType", "TEST_DRIFT_ALERT");
        payload.put("source", "TrustAudit");
        payload.put("domain", targetDomain);
        payload.put("score", 68);
        payload.put("previousScore", 91);
        payload.put("grade", "C");
        payload.put("tlsDaysRemaining", 11);
        payload.put("addedTrackers", java.util.Arrays.asList("Meta Pixel", "Hotjar"));
        payload.put("reasons", java.util.Arrays.asList(
                "Score dropped below threshold (68 < 75)",
                "TLS certificate expires in 11 days",
                "2 new third-party trackers detected"
        ));
        payload.put("timestamp", Instant.now().toString());

        return dispatchWebhook(
                null,
                targetDomain,
                "TEST_DRIFT_ALERT",
                resolvedUrl,
                payload,
                "Test alert dispatched for " + targetDomain
        );
    }

    public List<WebhookEventRecord> listWebhookEvents(int limit) {
        return repository.listWebhookEvents(Math.max(1, Math.min(50, limit)));
    }

    private List<String> evaluateAlertReasons(WatchTarget watch, AuditResult audit) {
        List<String> reasons = new ArrayList<String>();
        if (audit.getScore() < watch.getAlertThreshold()) {
            reasons.add("Score " + audit.getScore() + " is below alert threshold " + watch.getAlertThreshold());
        }
        if (audit.getTls() != null && audit.getTls().getDaysRemaining() != null && audit.getTls().getDaysRemaining() <= 14) {
            reasons.add("TLS certificate expires in " + audit.getTls().getDaysRemaining() + " days");
        }
        if (audit.getDiffFromPrevious() != null && !audit.getDiffFromPrevious().getAddedTrackers().isEmpty()) {
            reasons.add("New trackers detected: " + String.join(", ", audit.getDiffFromPrevious().getAddedTrackers()));
        }
        if (audit.getDiffFromPrevious() != null && !audit.getDiffFromPrevious().getNewlyMissingHeaders().isEmpty()) {
            reasons.add("Security header regression: " + String.join(", ", audit.getDiffFromPrevious().getNewlyMissingHeaders()));
        }
        return reasons;
    }

    private Map<String, Object> buildAlertPayload(WatchTarget watch, AuditResult audit, List<String> reasons) {
        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("eventType", "COMPLIANCE_DRIFT_ALERT");
        payload.put("source", "TrustAudit");
        payload.put("watchId", watch.getId());
        payload.put("auditId", audit.getId());
        payload.put("domain", audit.getDomain());
        payload.put("url", audit.getFinalUrl());
        payload.put("score", audit.getScore());
        payload.put("grade", audit.getGrade());
        payload.put("alertThreshold", watch.getAlertThreshold());
        payload.put("tlsDaysRemaining", audit.getTls() != null ? audit.getTls().getDaysRemaining() : null);
        payload.put("trackerCount", audit.getTrackers().size());
        payload.put("diff", audit.getDiffFromPrevious());
        payload.put("reasons", reasons);
        payload.put("timestamp", Instant.now().toString());
        return payload;
    }

    private WebhookEventRecord dispatchWebhook(
            String watchId,
            String domain,
            String eventType,
            String targetUrl,
            Map<String, Object> payload,
            String summary) {

        WebhookEventRecord event = new WebhookEventRecord();
        event.setId("whk_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12));
        event.setWatchId(watchId);
        event.setDomain(domain);
        event.setEventType(eventType);
        event.setTargetUrl(targetUrl);
        event.setSummary(summary);
        event.setCreatedAt(Instant.now().toString());

        String json;
        try {
            json = objectMapper.writeValueAsString(payload);
        } catch (Exception ex) {
            json = "{}";
        }
        event.setPayloadJson(json);

        if (targetUrl == null || targetUrl.isEmpty()) {
            event.setDelivered(false);
            event.setSummary(summary + " (No webhook URL configured; logged locally for n8n polling)");
            repository.saveWebhookEvent(event);
            return event;
        }

        HttpURLConnection conn = null;
        try {
            URI uri = URI.create(targetUrl);
            if (!allowLocalWebhooks) {
                ssrfValidator.validateResolvedUri(uri);
            }
            conn = (HttpURLConnection) uri.toURL().openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(4000);
            conn.setReadTimeout(4000);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            conn.setRequestProperty("User-Agent", "TrustAudit-Webhook/1.0");
            byte[] body = json.getBytes(StandardCharsets.UTF_8);
            OutputStream os = conn.getOutputStream();
            try {
                os.write(body);
            } finally {
                os.close();
            }
            int code = conn.getResponseCode();
            event.setHttpStatus(code);
            event.setDelivered(code >= 200 && code < 300);
        } catch (Exception ex) {
            event.setDelivered(false);
            event.setSummary(summary + " (Delivery error: " + ex.getMessage() + ")");
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
        repository.saveWebhookEvent(event);
        return event;
    }

    private String normalizeWebhookUrl(String webhookUrl) {
        if (webhookUrl == null || webhookUrl.trim().isEmpty()) {
            return null;
        }
        String trimmed = webhookUrl.trim();
        URI uri = URI.create(trimmed);
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new IllegalArgumentException("Webhook URL must use http or https.");
        }
        if (!allowLocalWebhooks) {
            ssrfValidator.validateResolvedUri(uri);
        }
        return trimmed;
    }

    private String resolveWebhookTarget(String perWatchUrl) {
        if (perWatchUrl != null && !perWatchUrl.trim().isEmpty()) {
            return perWatchUrl.trim();
        }
        return defaultWebhookUrl;
    }
}
