package io.trustaudit.service;

import io.trustaudit.model.AuditResult.TlsInfo;
import io.trustaudit.security.SsrfValidator;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Fetches live target web pages, follows validated redirects, and inspects TLS certificates,
 * cipher suites, HTTP headers, cookies, and auxiliary compliance endpoints.
 */
@Service
public class NetworkAuditFetcher {

    private static final int MAX_REDIRECTS = 5;
    private static final String USER_AGENT = "TrustAuditBot/1.0 (+https://trustaudit.io)";

    private final SsrfValidator ssrfValidator;
    private final int timeoutMs;
    private final int maxBodyBytes;

    @Autowired
    public NetworkAuditFetcher(
            SsrfValidator ssrfValidator,
            @Value("${trustaudit.fetch-timeout-ms:7000}") int timeoutMs,
            @Value("${trustaudit.max-body-bytes:1572864}") int maxBodyBytes) {
        this.ssrfValidator = ssrfValidator;
        this.timeoutMs = timeoutMs;
        this.maxBodyBytes = maxBodyBytes;
    }

    /**
     * Fetches the target URL and optional well-known endpoints while preventing SSRF.
     */
    public FetchedSiteData fetch(String rawUrl, boolean deepCheck) throws IOException {
        URI currentUri = ssrfValidator.normalizeAndValidate(rawUrl);
        String requestedUrl = currentUri.toString();

        List<String> redirectChain = new ArrayList<String>();
        redirectChain.add(requestedUrl);

        HttpURLConnection activeConn = null;
        ProtocolCaptureSocketFactory tlsCapture = new ProtocolCaptureSocketFactory((SSLSocketFactory) SSLSocketFactory.getDefault());
        int statusCode = 0;

        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            ssrfValidator.validateResolvedUri(currentUri);
            HttpURLConnection conn = (HttpURLConnection) currentUri.toURL().openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", USER_AGENT);
            conn.setRequestProperty("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
            conn.setRequestProperty("Accept-Language", "en-US,en;q=0.9");

            if (conn instanceof HttpsURLConnection) {
                ((HttpsURLConnection) conn).setSSLSocketFactory(tlsCapture);
            }

            conn.connect();
            statusCode = conn.getResponseCode();

            if (isRedirect(statusCode)) {
                String location = conn.getHeaderField("Location");
                conn.disconnect();
                if (location == null || location.trim().isEmpty()) {
                    throw new IOException("Redirect response missing Location header.");
                }
                if (hop == MAX_REDIRECTS) {
                    throw new IOException("Exceeded maximum redirect limit (" + MAX_REDIRECTS + ").");
                }
                currentUri = currentUri.resolve(location.trim());
                redirectChain.add(currentUri.toString());
                continue;
            }

            activeConn = conn;
            break;
        }

        if (activeConn == null) {
            throw new IOException("Failed to retrieve response from target URL.");
        }

        try {
            Map<String, List<String>> normalizedHeaders = extractHeaders(activeConn);
            TlsInfo tlsInfo = extractTlsInfo(activeConn, tlsCapture);
            String html = readBodySafely(activeConn, statusCode);

            boolean robotsPresent = false;
            boolean securityTxtPresent = false;
            if (deepCheck) {
                robotsPresent = probeWellKnown(currentUri, "/robots.txt");
                securityTxtPresent = probeWellKnown(currentUri, "/.well-known/security.txt");
            }

            FetchedSiteData data = new FetchedSiteData();
            data.setRequestedUrl(requestedUrl);
            data.setFinalUrl(currentUri.toString());
            data.setDomain(currentUri.getHost().toLowerCase(Locale.ROOT));
            data.setHttpStatus(statusCode);
            data.setRedirectChain(redirectChain);
            data.setHeaders(normalizedHeaders);
            data.setTlsInfo(tlsInfo);
            data.setHtmlBody(html);
            data.setRobotsTxtPresent(robotsPresent);
            data.setSecurityTxtPresent(securityTxtPresent);
            return data;
        } finally {
            activeConn.disconnect();
        }
    }

    private boolean probeWellKnown(URI baseUri, String path) {
        HttpURLConnection conn = null;
        try {
            URI probeUri = new URI(baseUri.getScheme(), null, baseUri.getHost(), baseUri.getPort(), path, null, null);
            ssrfValidator.validateResolvedUri(probeUri);
            conn = (HttpURLConnection) probeUri.toURL().openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(Math.min(timeoutMs, 3500));
            conn.setReadTimeout(Math.min(timeoutMs, 3500));
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", USER_AGENT);
            int code = conn.getResponseCode();
            return code >= 200 && code < 300;
        } catch (Exception ex) {
            return false;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private boolean isRedirect(int status) {
        return status == HttpURLConnection.HTTP_MOVED_PERM
                || status == HttpURLConnection.HTTP_MOVED_TEMP
                || status == HttpURLConnection.HTTP_SEE_OTHER
                || status == 307
                || status == 308;
    }

    private Map<String, List<String>> extractHeaders(HttpURLConnection conn) {
        Map<String, List<String>> result = new LinkedHashMap<String, List<String>>();
        Map<String, List<String>> raw = conn.getHeaderFields();
        if (raw == null) {
            return result;
        }
        for (Map.Entry<String, List<String>> entry : raw.entrySet()) {
            if (entry.getKey() == null) {
                continue;
            }
            String key = entry.getKey().toLowerCase(Locale.ROOT);
            List<String> values = entry.getValue() == null
                    ? Collections.<String>emptyList()
                    : new ArrayList<String>(entry.getValue());
            result.put(key, values);
        }
        return result;
    }

    private TlsInfo extractTlsInfo(HttpURLConnection conn, ProtocolCaptureSocketFactory tlsCapture) {
        TlsInfo info = new TlsInfo();
        if (!(conn instanceof HttpsURLConnection)) {
            info.setHttpsActive(false);
            info.setProtocol("None (Plain HTTP)");
            info.setValidNow(false);
            return info;
        }

        HttpsURLConnection https = (HttpsURLConnection) conn;
        info.setHttpsActive(true);
        info.setCipherSuite(https.getCipherSuite());
        info.setProtocol(tlsCapture.getCapturedProtocol() != null ? tlsCapture.getCapturedProtocol() : "TLSv1.2+");

        try {
            Certificate[] certs = https.getServerCertificates();
            if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                X509Certificate leaf = (X509Certificate) certs[0];
                info.setSubject(leaf.getSubjectX500Principal().getName());
                info.setIssuer(leaf.getIssuerX500Principal().getName());
                Date notBefore = leaf.getNotBefore();
                Date notAfter = leaf.getNotAfter();
                info.setValidFrom(notBefore.toInstant().toString());
                info.setValidTo(notAfter.toInstant().toString());
                long days = ChronoUnit.DAYS.between(Instant.now(), notAfter.toInstant());
                info.setDaysRemaining((int) days);
                Date now = new Date();
                info.setValidNow(!now.before(notBefore) && !now.after(notAfter));

                Collection<List<?>> sans = leaf.getSubjectAlternativeNames();
                if (sans != null) {
                    List<String> sanList = new ArrayList<String>();
                    for (List<?> entry : sans) {
                        if (entry.size() >= 2 && entry.get(1) != null && sanList.size() < 12) {
                            sanList.add(String.valueOf(entry.get(1)));
                        }
                    }
                    info.setSubjectAltNames(sanList);
                }
            }
        } catch (Exception ignored) {
            info.setValidNow(false);
        }
        return info;
    }

    private String readBodySafely(HttpURLConnection conn, int statusCode) throws IOException {
        InputStream stream = statusCode >= 400 ? conn.getErrorStream() : conn.getInputStream();
        if (stream == null) {
            return "";
        }
        try {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int total = 0;
            int read;
            while ((read = stream.read(chunk)) != -1) {
                int toWrite = Math.min(read, maxBodyBytes - total);
                if (toWrite > 0) {
                    buffer.write(chunk, 0, toWrite);
                    total += toWrite;
                }
                if (total >= maxBodyBytes) {
                    break;
                }
            }
            return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
        } finally {
            stream.close();
        }
    }

    /**
     * Captures the exact negotiated TLS protocol version (e.g. TLSv1.3 or TLSv1.2) on Java 8
     * where HttpsURLConnection.getSSLSession() is not yet available.
     */
    private static final class ProtocolCaptureSocketFactory extends SSLSocketFactory {
        private final SSLSocketFactory delegate;
        private volatile String capturedProtocol;

        ProtocolCaptureSocketFactory(SSLSocketFactory delegate) {
            this.delegate = delegate;
        }

        String getCapturedProtocol() {
            return capturedProtocol;
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }

        @Override
        public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
            return wrap(delegate.createSocket(s, host, port, autoClose));
        }

        @Override
        public Socket createSocket(String host, int port) throws IOException {
            return wrap(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
            return wrap(delegate.createSocket(host, port, localHost, localPort));
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws IOException {
            return wrap(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
            return wrap(delegate.createSocket(address, port, localAddress, localPort));
        }

        private Socket wrap(Socket socket) {
            if (socket instanceof SSLSocket) {
                SSLSocket ssl = (SSLSocket) socket;
                ssl.addHandshakeCompletedListener(event -> capturedProtocol = event.getSession().getProtocol());
            }
            return socket;
        }
    }

    /**
     * Intermediate snapshot produced by {@link NetworkAuditFetcher} before analysis.
     */
    public static class FetchedSiteData {
        private String requestedUrl;
        private String finalUrl;
        private String domain;
        private int httpStatus;
        private List<String> redirectChain = new ArrayList<String>();
        private Map<String, List<String>> headers = new LinkedHashMap<String, List<String>>();
        private TlsInfo tlsInfo = new TlsInfo();
        private String htmlBody = "";
        private boolean robotsTxtPresent;
        private boolean securityTxtPresent;

        public String getRequestedUrl() {
            return requestedUrl;
        }

        public void setRequestedUrl(String requestedUrl) {
            this.requestedUrl = requestedUrl;
        }

        public String getFinalUrl() {
            return finalUrl;
        }

        public void setFinalUrl(String finalUrl) {
            this.finalUrl = finalUrl;
        }

        public String getDomain() {
            return domain;
        }

        public void setDomain(String domain) {
            this.domain = domain;
        }

        public int getHttpStatus() {
            return httpStatus;
        }

        public void setHttpStatus(int httpStatus) {
            this.httpStatus = httpStatus;
        }

        public List<String> getRedirectChain() {
            return redirectChain;
        }

        public void setRedirectChain(List<String> redirectChain) {
            this.redirectChain = redirectChain;
        }

        public Map<String, List<String>> getHeaders() {
            return headers;
        }

        public void setHeaders(Map<String, List<String>> headers) {
            this.headers = headers;
        }

        public TlsInfo getTlsInfo() {
            return tlsInfo;
        }

        public void setTlsInfo(TlsInfo tlsInfo) {
            this.tlsInfo = tlsInfo;
        }

        public String getHtmlBody() {
            return htmlBody;
        }

        public void setHtmlBody(String htmlBody) {
            this.htmlBody = htmlBody;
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
    }
}
