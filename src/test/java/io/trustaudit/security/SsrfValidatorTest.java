package io.trustaudit.security;

import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SsrfValidatorTest {

    private final SsrfValidator validator = new SsrfValidator(false);

    @Test
    void normalizesDomainWithoutSchemeToHttps() {
        URI uri = validator.normalizeAndValidate("example.com");
        assertEquals("https", uri.getScheme());
        assertEquals("example.com", uri.getHost());
    }

    @Test
    void blocksLoopbackAndPrivateMetadataTargets() {
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("http://127.0.0.1:8080/admin"));
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("http://localhost:5678"));
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("http://169.254.169.254/latest/meta-data"));
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("http://10.0.0.5"));
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("http://192.168.1.1"));
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("http://100.64.1.1"));
    }

    @Test
    void blocksNonHttpSchemesAndUserInfo() {
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("file:///etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("ftp://example.com/resource"));
        assertThrows(IllegalArgumentException.class, () -> validator.normalizeAndValidate("https://user:pass@example.com"));
    }
}
