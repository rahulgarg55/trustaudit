package io.trustaudit.service;

import io.trustaudit.model.ApiKeyRecord;
import io.trustaudit.model.AuditResult;
import io.trustaudit.model.AuditResult.AuditDiff;
import io.trustaudit.model.AuditResult.HeaderCheck;
import io.trustaudit.model.AuditResult.TrackerFinding;
import io.trustaudit.repository.TrustAuditRepository;
import io.trustaudit.service.NetworkAuditFetcher.FetchedSiteData;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/**
 * Coordinates live site audits, baseline diff calculations, persistence, and API key metering.
 */
@Service
public class AuditService {

    private final NetworkAuditFetcher fetcher;
    private final AuditAnalyzer analyzer;
    private final TrustAuditRepository repository;
    private final int freeDailyLimit;
    private final int proDailyLimit;

    public AuditService(
            NetworkAuditFetcher fetcher,
            AuditAnalyzer analyzer,
            TrustAuditRepository repository,
            @Value("${trustaudit.free-daily-limit:25}") int freeDailyLimit,
            @Value("${trustaudit.pro-daily-limit:1000}") int proDailyLimit) {
        this.fetcher = fetcher;
        this.analyzer = analyzer;
        this.repository = repository;
        this.freeDailyLimit = freeDailyLimit;
        this.proDailyLimit = proDailyLimit;
    }

    /**
     * Executes a live audit for the supplied URL, calculates diff vs prior snapshot, and stores it.
     */
    public AuditResult runAudit(String url, boolean deepCheck, String apiKeyHeader) throws IOException {
        if (apiKeyHeader != null && !apiKeyHeader.trim().isEmpty()) {
            boolean allowed = repository.consumeApiQuota(apiKeyHeader.trim(), freeDailyLimit);
            if (!allowed) {
                throw new SecurityException("API key is invalid or exceeded its daily request quota.");
            }
        }

        long startNanos = System.nanoTime();
        FetchedSiteData fetched = fetcher.fetch(url, deepCheck);
        long elapsedMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);

        AuditResult current = analyzer.analyze(fetched, elapsedMs);
        AuditResult previous = repository.findLatestAuditByDomain(current.getDomain());
        if (previous != null) {
            current.setDiffFromPrevious(computeDiff(previous, current));
        }

        repository.saveAudit(current);
        return current;
    }

    public AuditDiff computeDiff(AuditResult previous, AuditResult current) {
        AuditDiff diff = new AuditDiff();
        diff.setPreviousAuditId(previous.getId());
        diff.setPreviousCreatedAt(previous.getCreatedAt());
        diff.setScoreDelta(current.getScore() - previous.getScore());

        Set<String> prevTrackers = trackerNames(previous.getTrackers());
        Set<String> currTrackers = trackerNames(current.getTrackers());
        diff.setTrackerDelta(currTrackers.size() - prevTrackers.size());

        List<String> added = new ArrayList<String>();
        for (String t : currTrackers) {
            if (!prevTrackers.contains(t)) {
                added.add(t);
            }
        }
        List<String> removed = new ArrayList<String>();
        for (String t : prevTrackers) {
            if (!currTrackers.contains(t)) {
                removed.add(t);
            }
        }
        diff.setAddedTrackers(added);
        diff.setRemovedTrackers(removed);

        Set<String> prevPassing = passingHeaderNames(previous.getHeaders());
        Set<String> currPassing = passingHeaderNames(current.getHeaders());

        List<String> newlyMissing = new ArrayList<String>();
        for (String h : prevPassing) {
            if (!currPassing.contains(h)) {
                newlyMissing.add(h);
            }
        }
        List<String> newlyFixed = new ArrayList<String>();
        for (String h : currPassing) {
            if (!prevPassing.contains(h)) {
                newlyFixed.add(h);
            }
        }
        diff.setNewlyMissingHeaders(newlyMissing);
        diff.setNewlyFixedHeaders(newlyFixed);
        return diff;
    }

    public ApiKeyRecord issueApiKey(String label, String requestedTier) {
        String tier = "PRO".equalsIgnoreCase(requestedTier) ? "PRO" : "FREE";
        int limit = "PRO".equals(tier) ? proDailyLimit : freeDailyLimit;
        String prefix = "PRO".equals(tier) ? "ta_pro_" : "ta_free_";

        ApiKeyRecord record = new ApiKeyRecord();
        record.setApiKey(prefix + UUID.randomUUID().toString().replace("-", "").substring(0, 20));
        record.setLabel((label == null || label.trim().isEmpty()) ? "Workspace Key" : label.trim());
        record.setTier(tier);
        record.setDailyLimit(limit);
        record.setRequestsToday(0);
        record.setUsageDate(LocalDate.now(ZoneOffset.UTC).toString());
        record.setCreatedAt(Instant.now().toString());
        repository.saveApiKey(record);
        return record;
    }

    public AuditResult getAudit(String id) {
        return repository.findAuditById(id);
    }

    public AuditResult getLatestForDomain(String domain) {
        if (domain == null) {
            return null;
        }
        return repository.findLatestAuditByDomain(domain.trim().toLowerCase(Locale.ROOT));
    }

    public List<AuditResult> getRecentAudits(int limit) {
        return repository.findRecentAudits(Math.max(1, Math.min(50, limit)));
    }

    public List<ApiKeyRecord> listApiKeys() {
        return repository.listApiKeys();
    }

    public long countAudits() {
        return repository.countAudits();
    }

    private Set<String> trackerNames(List<TrackerFinding> list) {
        Set<String> names = new LinkedHashSet<String>();
        if (list != null) {
            for (TrackerFinding t : list) {
                names.add(t.getVendor());
            }
        }
        return names;
    }

    private Set<String> passingHeaderNames(List<HeaderCheck> list) {
        Set<String> names = new LinkedHashSet<String>();
        if (list != null) {
            for (HeaderCheck h : list) {
                if ("PASS".equals(h.getStatus())) {
                    names.add(h.getName());
                }
            }
        }
        return names;
    }
}
