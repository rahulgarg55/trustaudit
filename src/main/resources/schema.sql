CREATE TABLE IF NOT EXISTS audits (
    id VARCHAR(64) PRIMARY KEY,
    domain VARCHAR(255) NOT NULL,
    target_url VARCHAR(1024) NOT NULL,
    final_url VARCHAR(1024) NOT NULL,
    http_status INT NOT NULL,
    score INT NOT NULL,
    grade VARCHAR(8) NOT NULL,
    tls_score INT NOT NULL,
    headers_score INT NOT NULL,
    privacy_score INT NOT NULL,
    supply_chain_score INT NOT NULL,
    tls_days_remaining INT,
    tracker_count INT NOT NULL,
    missing_headers_count INT NOT NULL,
    duration_ms BIGINT NOT NULL,
    payload_json CLOB NOT NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audits_domain_created ON audits (domain, created_at DESC);

CREATE TABLE IF NOT EXISTS watch_targets (
    id VARCHAR(64) PRIMARY KEY,
    domain VARCHAR(255) NOT NULL,
    target_url VARCHAR(1024) NOT NULL,
    interval_minutes INT NOT NULL,
    alert_threshold INT NOT NULL,
    webhook_url VARCHAR(1024),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_score INT,
    last_grade VARCHAR(8),
    last_tracker_count INT,
    last_tls_days INT,
    last_checked_at TIMESTAMP,
    next_check_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    api_key VARCHAR(128) PRIMARY KEY,
    label VARCHAR(128) NOT NULL,
    tier VARCHAR(32) NOT NULL,
    daily_limit INT NOT NULL,
    requests_today INT NOT NULL DEFAULT 0,
    usage_date VARCHAR(16) NOT NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_events (
    id VARCHAR(64) PRIMARY KEY,
    watch_id VARCHAR(64),
    domain VARCHAR(255) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    target_url VARCHAR(1024),
    delivered BOOLEAN NOT NULL,
    http_status INT,
    summary VARCHAR(512) NOT NULL,
    payload_json CLOB NOT NULL,
    created_at TIMESTAMP NOT NULL
);
