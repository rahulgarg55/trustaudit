package io.trustaudit.security;

import org.springframework.stereotype.Component;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Locale;

/**
 * Validates and normalizes target URLs to prevent Server-Side Request Forgery (SSRF)
 * against loopback, private RFC1918, CGNAT, link-local metadata, or multicast hosts.
 */
@Component
public class SsrfValidator {

    private final boolean allowLoopbackForTest;

    public SsrfValidator() {
        this(false);
    }

    public SsrfValidator(boolean allowLoopbackForTest) {
        this.allowLoopbackForTest = allowLoopbackForTest;
    }

    /**
     * Normalizes user-supplied domain or URL input (defaulting to HTTPS) and validates safety.
     */
    public URI normalizeAndValidate(String rawInput) {
        if (rawInput == null || rawInput.trim().isEmpty()) {
            throw new IllegalArgumentException("Please provide a domain or URL to audit.");
        }
        String trimmed = rawInput.trim();
        if (!trimmed.toLowerCase(Locale.ROOT).startsWith("http://")
                && !trimmed.toLowerCase(Locale.ROOT).startsWith("https://")) {
            trimmed = "https://" + trimmed;
        }

        URI uri;
        try {
            uri = new URI(trimmed);
        } catch (URISyntaxException ex) {
            throw new IllegalArgumentException("Malformed URL: " + ex.getMessage());
        }

        validateResolvedUri(uri);
        return uri;
    }

    /**
     * Verifies scheme, host presence, port range, and DNS resolution against private/internal IP ranges.
     */
    public void validateResolvedUri(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new IllegalArgumentException("Only http and https URLs are supported.");
        }
        if (uri.getUserInfo() != null && !uri.getUserInfo().isEmpty()) {
            throw new IllegalArgumentException("Userinfo credentials in URLs are not permitted.");
        }

        String host = uri.getHost();
        if (host == null || host.trim().isEmpty()) {
            throw new IllegalArgumentException("URL must include a valid hostname.");
        }

        String lowerHost = host.toLowerCase(Locale.ROOT);
        if (!allowLoopbackForTest && ("localhost".equals(lowerHost)
                || lowerHost.endsWith(".local")
                || lowerHost.endsWith(".internal"))) {
            throw new IllegalArgumentException("Internal or local hostnames cannot be audited.");
        }

        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new IllegalArgumentException("Invalid TCP port: " + port);
        }

        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException ex) {
            throw new IllegalArgumentException("Could not resolve host: " + host);
        }

        if (addresses.length == 0) {
            throw new IllegalArgumentException("No DNS records found for host: " + host);
        }

        for (InetAddress address : addresses) {
            if (isBlockedAddress(address)) {
                throw new IllegalArgumentException("Target resolves to a restricted network address.");
            }
        }
    }

    boolean isBlockedAddress(InetAddress address) {
        if (allowLoopbackForTest && address.isLoopbackAddress()) {
            return false;
        }
        if (address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }

        byte[] bytes = address.getAddress();
        if (address instanceof Inet4Address && bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            // 0.0.0.0/8 ("This" network) and 100.64.0.0/10 (CGNAT)
            if (b0 == 0) {
                return true;
            }
            if (b0 == 100 && b1 >= 64 && b1 <= 127) {
                return true;
            }
            // Benchmarking 198.18.0.0/15
            if (b0 == 198 && (b1 == 18 || b1 == 19)) {
                return true;
            }
        } else if (address instanceof Inet6Address && bytes.length == 16) {
            int b0 = bytes[0] & 0xFF;
            // Unique local addresses fc00::/7
            if ((b0 & 0xFE) == 0xFC) {
                return true;
            }
        }
        return false;
    }
}
