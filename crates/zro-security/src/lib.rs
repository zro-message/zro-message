//! Security, RBAC, Multi-Tenant Quota Isolation, and native TLS 1.3 (`rustls`) for **zromessage**.

mod config;
mod rbac;
mod tls;

pub use rbac::{
    AuthAction, AuthRateLimiter, AuthRateLimiterConfig, AuthThrottleAction, SecurityConfigError,
    SecurityPolicy, TenantId, TenantPolicy, TenantQuotaTracker, pattern_subsumes, validate_pattern,
    validate_subject,
};
pub use tls::{
    TlsGateway, TlsGatewayConfig, build_client_config_with_ca_pem, build_client_config_with_mtls,
    build_server_config_from_pem, build_server_config_with_mtls,
};
