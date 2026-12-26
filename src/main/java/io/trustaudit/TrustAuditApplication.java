package io.trustaudit;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point for the TrustAudit Java 8 compliance, TLS, security header,
 * and third-party tracker auditing platform.
 */
@SpringBootApplication
public class TrustAuditApplication {

    public static void main(String[] args) {
        SpringApplication.run(TrustAuditApplication.class, args);
    }
}
