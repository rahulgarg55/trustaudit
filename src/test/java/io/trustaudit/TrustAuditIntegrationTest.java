package io.trustaudit;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import io.trustaudit.model.ApiKeyRecord;
import io.trustaudit.model.AuditRequest;
import io.trustaudit.model.AuditResult;
import io.trustaudit.model.WatchTarget;
import io.trustaudit.security.SsrfValidator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.TestPropertySource;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:trustaudit_test;DB_CLOSE_DELAY=-1;MODE=PostgreSQL",
        "trustaudit.free-daily-limit=2",
        "trustaudit.allow-local-webhooks=true"
})
class TrustAuditIntegrationTest {

    private static HttpServer mockTargetServer;
    private static int mockPort;
    private static final AtomicBoolean simulateRegression = new AtomicBoolean(false);
    private static final AtomicInteger webhookHits = new AtomicInteger(0);

    @TestConfiguration
    static class LoopbackAllowedConfig {
        @Bean
        @Primary
        public SsrfValidator testSsrfValidator() {
            return new SsrfValidator(true);
        }
    }

    @Autowired
    private TestRestTemplate rest;

    @BeforeAll
    static void startMockServers() throws IOException {
        mockTargetServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockPort = mockTargetServer.getAddress().getPort();

        mockTargetServer.createContext("/", new HttpHandler() {
            @Override
            public void handle(HttpExchange exchange) throws IOException {
                if ("/robots.txt".equals(exchange.getRequestURI().getPath())) {
                    writeText(exchange, 200, "User-agent: *\nAllow: /");
                    return;
                }
                if ("/.well-known/security.txt".equals(exchange.getRequestURI().getPath())) {
                    writeText(exchange, 200, "Contact: mailto:security@example.test");
                    return;
                }
                if (!simulateRegression.get()) {
                    exchange.getResponseHeaders().add("X-Content-Type-Options", "nosniff");
                    exchange.getResponseHeaders().add("X-Frame-Options", "DENY");
                    exchange.getResponseHeaders().add("Referrer-Policy", "strict-origin");
                    writeHtml(exchange, 200, "<html><head><title>Clean</title></head><body><a href='/privacy'>Privacy</a></body></html>");
                } else {
                    writeHtml(exchange, 200, "<html><body><script src='https://connect.facebook.net/en_US/fbevents.js'></script></body></html>");
                }
            }
        });

        mockTargetServer.createContext("/n8n-hook", new HttpHandler() {
            @Override
            public void handle(HttpExchange exchange) throws IOException {
                webhookHits.incrementAndGet();
                writeText(exchange, 200, "{\"ok\":true}");
            }
        });

        mockTargetServer.start();
    }

    @AfterAll
    static void stopMockServers() {
        if (mockTargetServer != null) {
            mockTargetServer.stop(0);
        }
    }

    @Test
    void fullAuditBadgeReportDiffWatchAndQuotaFlow() {
        // 1. Health endpoint
        ResponseEntity<Map> health = rest.getForEntity("/api/v1/health", Map.class);
        assertEquals(HttpStatus.OK, health.getStatusCode());
        assertEquals("UP", health.getBody().get("status"));

        // 2. First clean scan
        simulateRegression.set(false);
        String targetUrl = "http://127.0.0.1:" + mockPort + "/";
        ResponseEntity<AuditResult> firstRes = rest.postForEntity("/api/v1/audits", new AuditRequest(targetUrl, true), AuditResult.class);
        assertEquals(HttpStatus.CREATED, firstRes.getStatusCode());
        AuditResult first = firstRes.getBody();
        assertNotNull(first);
        assertTrue(first.getScore() > 40);

        // 3. SVG badge & HTML report
        ResponseEntity<String> badge = rest.getForEntity("/badge/" + first.getDomain() + ".svg", String.class);
        assertEquals(HttpStatus.OK, badge.getStatusCode());
        assertTrue(badge.getBody().contains("TrustAudit"));
        assertTrue(badge.getBody().contains(first.getGrade()));

        ResponseEntity<String> report = rest.getForEntity("/api/v1/audits/" + first.getId() + "/report", String.class);
        assertEquals(HttpStatus.OK, report.getStatusCode());
        assertTrue(report.getBody().contains("TrustAudit Compliance Report"));

        // 4. Register watch pointing to mock n8n webhook, then simulate regression & sweep
        Map<String, Object> watchReq = new LinkedHashMap<String, Object>();
        watchReq.put("url", targetUrl);
        watchReq.put("intervalMinutes", 60);
        watchReq.put("alertThreshold", 90);
        watchReq.put("webhookUrl", "http://127.0.0.1:" + mockPort + "/n8n-hook");

        ResponseEntity<WatchTarget> watchRes = rest.postForEntity("/api/v1/watches", watchReq, WatchTarget.class);
        assertEquals(HttpStatus.CREATED, watchRes.getStatusCode());

        simulateRegression.set(true);
        ResponseEntity<Map> sweepRes = rest.postForEntity("/api/v1/watches/run-due?force=true", null, Map.class);
        assertEquals(HttpStatus.OK, sweepRes.getStatusCode());
        assertEquals(1, ((Number) sweepRes.getBody().get("alertsTriggered")).intValue());
        assertTrue(webhookHits.get() >= 1);

        // 5. Verify API key quota enforcement (free limit = 2 in test properties)
        Map<String, String> keyReq = new LinkedHashMap<String, String>();
        keyReq.put("label", "CI Test Key");
        keyReq.put("tier", "FREE");
        ApiKeyRecord issued = rest.postForEntity("/api/v1/keys", keyReq, ApiKeyRecord.class).getBody();
        assertNotNull(issued);

        HttpHeaders headers = new HttpHeaders();
        headers.set("X-API-Key", issued.getApiKey());
        HttpEntity<AuditRequest> entity = new HttpEntity<AuditRequest>(new AuditRequest(targetUrl, false), headers);

        assertEquals(HttpStatus.CREATED, rest.exchange("/api/v1/audits", HttpMethod.POST, entity, AuditResult.class).getStatusCode());
        assertEquals(HttpStatus.CREATED, rest.exchange("/api/v1/audits", HttpMethod.POST, entity, AuditResult.class).getStatusCode());
        ResponseEntity<Map> throttled = rest.exchange("/api/v1/audits", HttpMethod.POST, entity, Map.class);
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, throttled.getStatusCode());
    }

    private static void writeHtml(HttpExchange exchange, int code, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "text/html; charset=UTF-8");
        exchange.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void writeText(HttpExchange exchange, int code, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "text/plain; charset=UTF-8");
        exchange.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
