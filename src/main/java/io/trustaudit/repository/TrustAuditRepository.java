package io.trustaudit.repository;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.trustaudit.model.ApiKeyRecord;
import io.trustaudit.model.AuditResult;
import io.trustaudit.model.WatchTarget;
import io.trustaudit.model.WebhookEventRecord;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;

/**
 * JDBC persistence repository backed by H2 for audit snapshots, watch targets, API keys, and webhook logs.
 */
@Repository
public class TrustAuditRepository {

    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    public TrustAuditRepository(JdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    public void saveAudit(AuditResult result) {
        try {
            String json = objectMapper.writeValueAsString(result);
            int missingHeaders = 0;
            if (result.getHeaders() != null) {
                for (AuditResult.HeaderCheck hc : result.getHeaders()) {
                    if (!"PASS".equals(hc.getStatus())) {
                        missingHeaders++;
                    }
                }
            }
            jdbc.update(
                    "INSERT INTO audits (id, domain, target_url, final_url, http_status, score, grade, "
                            + "tls_score, headers_score, privacy_score, supply_chain_score, tls_days_remaining, "
                            + "tracker_count, missing_headers_count, duration_ms, payload_json, created_at) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    result.getId(),
                    result.getDomain(),
                    result.getTargetUrl(),
                    result.getFinalUrl(),
                    result.getHttpStatus(),
                    result.getScore(),
                    result.getGrade(),
                    result.getBreakdown().getTlsScore(),
                    result.getBreakdown().getHeadersScore(),
                    result.getBreakdown().getPrivacyScore(),
                    result.getBreakdown().getSupplyChainScore(),
                    result.getTls() != null ? result.getTls().getDaysRemaining() : null,
                    result.getTrackers() != null ? result.getTrackers().size() : 0,
                    missingHeaders,
                    result.getDurationMs(),
                    json,
                    Timestamp.from(Instant.parse(result.getCreatedAt()))
            );
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to persist audit result", ex);
        }
    }

    public AuditResult findAuditById(String id) {
        List<AuditResult> results = jdbc.query(
                "SELECT payload_json FROM audits WHERE id = ?",
                new Object[]{id},
                auditPayloadMapper()
        );
        return results.isEmpty() ? null : results.get(0);
    }

    public AuditResult findLatestAuditByDomain(String domain) {
        List<AuditResult> results = jdbc.query(
                "SELECT payload_json FROM audits WHERE domain = ? ORDER BY created_at DESC LIMIT 1",
                new Object[]{domain},
                auditPayloadMapper()
        );
        return results.isEmpty() ? null : results.get(0);
    }

    public AuditResult findPreviousAuditByDomain(String domain, String excludeId) {
        List<AuditResult> results = jdbc.query(
                "SELECT payload_json FROM audits WHERE domain = ? AND id <> ? ORDER BY created_at DESC LIMIT 1",
                new Object[]{domain, excludeId},
                auditPayloadMapper()
        );
        return results.isEmpty() ? null : results.get(0);
    }

    public List<AuditResult> findRecentAudits(int limit) {
        return jdbc.query(
                "SELECT payload_json FROM audits ORDER BY created_at DESC LIMIT ?",
                new Object[]{limit},
                auditPayloadMapper()
        );
    }

    public long countAudits() {
        Long count = jdbc.queryForObject("SELECT COUNT(*) FROM audits", Long.class);
        return count == null ? 0L : count;
    }

    public void saveWatch(WatchTarget watch) {
        jdbc.update(
                "INSERT INTO watch_targets (id, domain, target_url, interval_minutes, alert_threshold, "
                        + "webhook_url, enabled, last_score, last_grade, last_tracker_count, last_tls_days, "
                        + "last_checked_at, next_check_at, created_at) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                watch.getId(),
                watch.getDomain(),
                watch.getTargetUrl(),
                watch.getIntervalMinutes(),
                watch.getAlertThreshold(),
                watch.getWebhookUrl(),
                watch.isEnabled(),
                watch.getLastScore(),
                watch.getLastGrade(),
                watch.getLastTrackerCount(),
                watch.getLastTlsDays(),
                watch.getLastCheckedAt() != null ? Timestamp.from(Instant.parse(watch.getLastCheckedAt())) : null,
                Timestamp.from(Instant.parse(watch.getNextCheckAt())),
                Timestamp.from(Instant.parse(watch.getCreatedAt()))
        );
    }

    public List<WatchTarget> listWatches() {
        return jdbc.query("SELECT * FROM watch_targets ORDER BY created_at DESC", watchMapper());
    }

    public List<WatchTarget> findDueWatches(boolean forceAll) {
        if (forceAll) {
            return jdbc.query("SELECT * FROM watch_targets WHERE enabled = TRUE ORDER BY created_at DESC", watchMapper());
        }
        return jdbc.query(
                "SELECT * FROM watch_targets WHERE enabled = TRUE AND next_check_at <= ? ORDER BY next_check_at ASC",
                new Object[]{Timestamp.from(Instant.now())},
                watchMapper()
        );
    }

    public WatchTarget findWatchById(String id) {
        List<WatchTarget> list = jdbc.query("SELECT * FROM watch_targets WHERE id = ?", new Object[]{id}, watchMapper());
        return list.isEmpty() ? null : list.get(0);
    }

    public void updateWatchAfterCheck(WatchTarget watch) {
        jdbc.update(
                "UPDATE watch_targets SET last_score = ?, last_grade = ?, last_tracker_count = ?, "
                        + "last_tls_days = ?, last_checked_at = ?, next_check_at = ? WHERE id = ?",
                watch.getLastScore(),
                watch.getLastGrade(),
                watch.getLastTrackerCount(),
                watch.getLastTlsDays(),
                Timestamp.from(Instant.parse(watch.getLastCheckedAt())),
                Timestamp.from(Instant.parse(watch.getNextCheckAt())),
                watch.getId()
        );
    }

    public boolean deleteWatch(String id) {
        return jdbc.update("DELETE FROM watch_targets WHERE id = ?", id) > 0;
    }

    public void saveApiKey(ApiKeyRecord record) {
        jdbc.update(
                "INSERT INTO api_keys (api_key, label, tier, daily_limit, requests_today, usage_date, created_at) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?)",
                record.getApiKey(),
                record.getLabel(),
                record.getTier(),
                record.getDailyLimit(),
                record.getRequestsToday(),
                record.getUsageDate(),
                Timestamp.from(Instant.parse(record.getCreatedAt()))
        );
    }

    public ApiKeyRecord findApiKey(String key) {
        List<ApiKeyRecord> list = jdbc.query(
                "SELECT * FROM api_keys WHERE api_key = ?",
                new Object[]{key},
                apiKeyMapper()
        );
        return list.isEmpty() ? null : list.get(0);
    }

    public List<ApiKeyRecord> listApiKeys() {
        return jdbc.query("SELECT * FROM api_keys ORDER BY created_at DESC LIMIT 20", apiKeyMapper());
    }

    public synchronized boolean consumeApiQuota(String apiKey, int defaultFreeLimit) {
        String today = LocalDate.now(ZoneOffset.UTC).toString();
        if (apiKey == null || apiKey.trim().isEmpty()) {
            return true;
        }
        ApiKeyRecord record = findApiKey(apiKey.trim());
        if (record == null) {
            return false;
        }
        int used = today.equals(record.getUsageDate()) ? record.getRequestsToday() : 0;
        int limit = record.getDailyLimit() > 0 ? record.getDailyLimit() : defaultFreeLimit;
        if (used >= limit) {
            return false;
        }
        jdbc.update(
                "UPDATE api_keys SET requests_today = ?, usage_date = ? WHERE api_key = ?",
                used + 1, today, record.getApiKey()
        );
        return true;
    }

    public void saveWebhookEvent(WebhookEventRecord event) {
        jdbc.update(
                "INSERT INTO webhook_events (id, watch_id, domain, event_type, target_url, delivered, "
                        + "http_status, summary, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                event.getId(),
                event.getWatchId(),
                event.getDomain(),
                event.getEventType(),
                event.getTargetUrl(),
                event.isDelivered(),
                event.getHttpStatus(),
                event.getSummary(),
                event.getPayloadJson(),
                Timestamp.from(Instant.parse(event.getCreatedAt()))
        );
    }

    public List<WebhookEventRecord> listWebhookEvents(int limit) {
        return jdbc.query(
                "SELECT * FROM webhook_events ORDER BY created_at DESC LIMIT ?",
                new Object[]{limit},
                new RowMapper<WebhookEventRecord>() {
                    @Override
                    public WebhookEventRecord mapRow(ResultSet rs, int rowNum) throws SQLException {
                        WebhookEventRecord rec = new WebhookEventRecord();
                        rec.setId(rs.getString("id"));
                        rec.setWatchId(rs.getString("watch_id"));
                        rec.setDomain(rs.getString("domain"));
                        rec.setEventType(rs.getString("event_type"));
                        rec.setTargetUrl(rs.getString("target_url"));
                        rec.setDelivered(rs.getBoolean("delivered"));
                        int status = rs.getInt("http_status");
                        rec.setHttpStatus(rs.wasNull() ? null : status);
                        rec.setSummary(rs.getString("summary"));
                        rec.setPayloadJson(rs.getString("payload_json"));
                        rec.setCreatedAt(rs.getTimestamp("created_at").toInstant().toString());
                        return rec;
                    }
                }
        );
    }

    private RowMapper<AuditResult> auditPayloadMapper() {
        return new RowMapper<AuditResult>() {
            @Override
            public AuditResult mapRow(ResultSet rs, int rowNum) throws SQLException {
                try {
                    return objectMapper.readValue(rs.getString("payload_json"), AuditResult.class);
                } catch (Exception ex) {
                    throw new SQLException("Failed to deserialize audit payload", ex);
                }
            }
        };
    }

    private RowMapper<WatchTarget> watchMapper() {
        return new RowMapper<WatchTarget>() {
            @Override
            public WatchTarget mapRow(ResultSet rs, int rowNum) throws SQLException {
                WatchTarget w = new WatchTarget();
                w.setId(rs.getString("id"));
                w.setDomain(rs.getString("domain"));
                w.setTargetUrl(rs.getString("target_url"));
                w.setIntervalMinutes(rs.getInt("interval_minutes"));
                w.setAlertThreshold(rs.getInt("alert_threshold"));
                w.setWebhookUrl(rs.getString("webhook_url"));
                w.setEnabled(rs.getBoolean("enabled"));
                int ls = rs.getInt("last_score");
                w.setLastScore(rs.wasNull() ? null : ls);
                w.setLastGrade(rs.getString("last_grade"));
                int lt = rs.getInt("last_tracker_count");
                w.setLastTrackerCount(rs.wasNull() ? null : lt);
                int ltd = rs.getInt("last_tls_days");
                w.setLastTlsDays(rs.wasNull() ? null : ltd);
                Timestamp lc = rs.getTimestamp("last_checked_at");
                w.setLastCheckedAt(lc != null ? lc.toInstant().toString() : null);
                w.setNextCheckAt(rs.getTimestamp("next_check_at").toInstant().toString());
                w.setCreatedAt(rs.getTimestamp("created_at").toInstant().toString());
                return w;
            }
        };
    }

    private RowMapper<ApiKeyRecord> apiKeyMapper() {
        return new RowMapper<ApiKeyRecord>() {
            @Override
            public ApiKeyRecord mapRow(ResultSet rs, int rowNum) throws SQLException {
                ApiKeyRecord k = new ApiKeyRecord();
                k.setApiKey(rs.getString("api_key"));
                k.setLabel(rs.getString("label"));
                k.setTier(rs.getString("tier"));
                k.setDailyLimit(rs.getInt("daily_limit"));
                k.setRequestsToday(rs.getInt("requests_today"));
                k.setUsageDate(rs.getString("usage_date"));
                k.setCreatedAt(rs.getTimestamp("created_at").toInstant().toString());
                return k;
            }
        };
    }
}
