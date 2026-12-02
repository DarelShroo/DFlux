pub mod dns;
pub mod tcp;
pub mod tls;

use anyhow::Result;
use std::future::Future;

#[derive(Clone, Debug)]
pub struct ProbeReport {
    pub dns_pass: bool,
    pub tcp_pass: bool,
    pub tls_pass: bool,
    pub cert_valid: bool,
    pub error_reason: Option<String>,
    pub failure_kind: Option<ProbeFailureKind>,
    pub certificate_subject: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeFailureKind {
    Dns,
    EmptyDns,
    Tcp,
    Timeout,
    TlsNameMismatch,
    TlsUntrusted,
    TlsExpired,
    TlsChain,
    TlsHandshake,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionReason {
    DirectProbePassed,
    DirectTlsRejectedRemotePassed,
    DirectNetworkFailedRemotePassed,
    BothRoutesFailed,
    RemoteUnavailable,
}

#[derive(Clone, Debug)]
pub struct RouteEvaluation {
    pub decision: Decision,
    pub reason: DecisionReason,
    pub direct: ProbeReport,
    pub remote: Option<ProbeReport>,
    pub failed: bool,
}

const DIRECT_PROBE_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
const REMOTE_PROBE_BUDGET: std::time::Duration = std::time::Duration::from_millis(2500);

use crate::egress::EgressManager;
use std::sync::Arc;

use crate::state::Decision;

pub async fn evaluate_route(
    target_host: &str,
    port: u16,
    egress_mgr: Arc<EgressManager>,
) -> (Decision, bool) {
    let evaluation = evaluate_route_detailed(target_host, port, egress_mgr).await;
    (evaluation.decision, evaluation.failed)
}

pub async fn evaluate_route_detailed(
    target_host: &str,
    port: u16,
    egress_mgr: Arc<EgressManager>,
) -> RouteEvaluation {
    // 1. If remote interface is not configured, direct is the only choice
    if egress_mgr.get_remote_interface().is_none() {
        let report = match tokio::time::timeout(
            DIRECT_PROBE_BUDGET,
            run_probe_silent_port(target_host, port, false, egress_mgr),
        )
        .await
        {
            Ok(Ok(report)) => report,
            Ok(Err(error)) => failed_report(ProbeFailureKind::Tcp, error.to_string()),
            Err(_) => failed_report(ProbeFailureKind::Timeout, "DIRECT probe timed out".into()),
        };
        return RouteEvaluation {
            decision: Decision::Direct,
            reason: DecisionReason::RemoteUnavailable,
            direct: report,
            remote: None,
            failed: false,
        };
    }

    // 2. Optimistic Direct-first probe: test Direct with a 2-second timeout
    let direct_probe = tokio::time::timeout(
        DIRECT_PROBE_BUDGET,
        run_probe_silent_port(target_host, port, false, egress_mgr.clone()),
    )
    .await;

    let direct_report = match &direct_probe {
        Ok(Ok(report)) => report.clone(),
        Ok(Err(error)) => failed_report(ProbeFailureKind::Tcp, error.to_string()),
        Err(_) => failed_report(ProbeFailureKind::Timeout, "DIRECT probe timed out".into()),
    };
    let direct_ok = probe_passed(&direct_report, port);

    // If Direct route works, NEVER waste time/resources probing Remote!
    if direct_ok {
        let evaluation = evaluate_probe_reports(port, direct_report, None);
        tracing::info!(hostname = target_host, selected = "DIRECT", reason = ?evaluation.reason,
            "route probe selected DIRECT");
        return evaluation;
    }

    // 3. Direct route failed or has invalid certificate/poisoning: test Remote
    let remote_probe = tokio::time::timeout(
        REMOTE_PROBE_BUDGET,
        run_probe_silent_port(target_host, port, true, egress_mgr.clone()),
    )
    .await;

    let remote_report = match &remote_probe {
        Ok(Ok(report)) => report.clone(),
        Ok(Err(error)) => failed_report(ProbeFailureKind::Tcp, error.to_string()),
        Err(_) => failed_report(ProbeFailureKind::Timeout, "REMOTE probe timed out".into()),
    };
    let evaluation = evaluate_probe_reports(port, direct_report, Some(remote_report));
    tracing::info!(hostname = target_host, selected = ?evaluation.decision, reason = ?evaluation.reason,
        direct_failure = ?evaluation.direct.failure_kind,
        direct_certificate = ?evaluation.direct.certificate_subject,
        remote_failure = ?evaluation.remote.as_ref().and_then(|r| r.failure_kind),
        remote_certificate = ?evaluation.remote.as_ref().and_then(|r| r.certificate_subject.as_deref()),
        "route probe decision completed");
    evaluation
}

pub fn evaluate_probe_reports(
    port: u16,
    direct: ProbeReport,
    remote: Option<ProbeReport>,
) -> RouteEvaluation {
    if probe_passed(&direct, port) {
        return RouteEvaluation {
            decision: Decision::Direct,
            reason: DecisionReason::DirectProbePassed,
            direct,
            remote,
            failed: false,
        };
    }
    let Some(remote_report) = remote else {
        return RouteEvaluation {
            decision: Decision::Direct,
            reason: DecisionReason::RemoteUnavailable,
            direct,
            remote: None,
            failed: false,
        };
    };
    if probe_passed(&remote_report, port) {
        let tls_rejection = matches!(
            direct.failure_kind,
            Some(
                ProbeFailureKind::TlsNameMismatch
                    | ProbeFailureKind::TlsUntrusted
                    | ProbeFailureKind::TlsExpired
                    | ProbeFailureKind::TlsChain
            )
        );
        RouteEvaluation {
            decision: Decision::Remote,
            reason: if tls_rejection {
                DecisionReason::DirectTlsRejectedRemotePassed
            } else {
                DecisionReason::DirectNetworkFailedRemotePassed
            },
            direct,
            remote: Some(remote_report),
            failed: false,
        }
    } else {
        RouteEvaluation {
            decision: Decision::Direct,
            reason: DecisionReason::BothRoutesFailed,
            direct,
            remote: Some(remote_report),
            failed: true,
        }
    }
}

fn failed_report(kind: ProbeFailureKind, reason: String) -> ProbeReport {
    ProbeReport {
        dns_pass: false,
        tcp_pass: false,
        tls_pass: false,
        cert_valid: false,
        error_reason: Some(reason),
        failure_kind: Some(kind),
        certificate_subject: None,
    }
}

fn probe_passed(report: &ProbeReport, port: u16) -> bool {
    if port == 443 {
        report.cert_valid
    } else {
        report.tcp_pass
    }
}

pub async fn run_probe_silent(
    hostname: &str,
    remote: bool,
    egress_mgr: Arc<EgressManager>,
) -> Result<ProbeReport> {
    run_probe_silent_port(hostname, 443, remote, egress_mgr).await
}

pub async fn run_probe_silent_port(
    hostname: &str,
    port: u16,
    remote: bool,
    egress_mgr: Arc<EgressManager>,
) -> Result<ProbeReport> {
    let mut report = ProbeReport {
        dns_pass: false,
        tcp_pass: false,
        tls_pass: false,
        cert_valid: false,
        error_reason: None,
        failure_kind: None,
        certificate_subject: None,
    };

    let ips = match dns::resolve(hostname, remote, egress_mgr.clone()).await {
        Ok(ips) => ips,
        Err(e) => {
            report.error_reason = Some(format!("DNS_FAIL: {}", e));
            report.failure_kind = Some(ProbeFailureKind::Dns);
            return Ok(report);
        }
    };
    report.dns_pass = true;

    if ips.is_empty() {
        report.error_reason = Some("DNS_FAIL_NO_IPS".to_string());
        report.failure_kind = Some(ProbeFailureKind::EmptyDns);
        return Ok(report);
    }

    Ok(probe_candidates(port, &ips, |ip| {
        let hostname = hostname.to_string();
        let egress_mgr = egress_mgr.clone();
        async move { probe_ip(&hostname, ip, port, remote, egress_mgr).await }
    })
    .await)
}

async fn probe_candidates<F, Fut>(port: u16, ips: &[std::net::IpAddr], mut probe: F) -> ProbeReport
where
    F: FnMut(std::net::IpAddr) -> Fut,
    Fut: Future<Output = ProbeReport>,
{
    let mut last_failure = failed_report(ProbeFailureKind::Tcp, "no probe candidates".into());
    for ip in ips
        .iter()
        .take(crate::outbound::MAX_CONNECT_CANDIDATES)
        .copied()
    {
        let report = probe(ip).await;
        if probe_passed(&report, port) {
            return report;
        }
        last_failure = report;
    }
    last_failure
}

async fn probe_ip(
    hostname: &str,
    ip: std::net::IpAddr,
    port: u16,
    remote: bool,
    egress_mgr: Arc<EgressManager>,
) -> ProbeReport {
    let mut report = ProbeReport {
        dns_pass: true,
        tcp_pass: false,
        tls_pass: false,
        cert_valid: false,
        error_reason: None,
        failure_kind: None,
        certificate_subject: None,
    };

    match tcp::connect(ip, port, remote, egress_mgr.clone()).await {
        Ok(_) => report.tcp_pass = true,
        Err(error) => {
            report.error_reason = Some(format!("TCP_FAIL: {error}"));
            report.failure_kind = Some(ProbeFailureKind::Tcp);
            return report;
        }
    }

    if port != 443 {
        report.cert_valid = true;
        return report;
    }

    match tls::handshake_and_verify(hostname, ip, 443, remote, egress_mgr).await {
        Ok(()) => {
            report.tls_pass = true;
            report.cert_valid = true;
        }
        Err(tls::TlsError::HostnameMismatch { received, .. }) => {
            report.tls_pass = true;
            report.error_reason = Some("CERTIFICATE_HOSTNAME_MISMATCH".to_string());
            report.failure_kind = Some(ProbeFailureKind::TlsNameMismatch);
            report.certificate_subject = Some(received);
        }
        Err(tls::TlsError::UntrustedCertificate { subject }) => {
            report.error_reason = Some("CERTIFICATE_UNTRUSTED".into());
            report.failure_kind = Some(ProbeFailureKind::TlsUntrusted);
            report.certificate_subject = Some(subject);
        }
        Err(tls::TlsError::ExpiredCertificate { subject }) => {
            report.error_reason = Some("CERTIFICATE_EXPIRED".into());
            report.failure_kind = Some(ProbeFailureKind::TlsExpired);
            report.certificate_subject = Some(subject);
        }
        Err(tls::TlsError::IncompleteChain { subject }) => {
            report.error_reason = Some("CERTIFICATE_CHAIN_INCOMPLETE".into());
            report.failure_kind = Some(ProbeFailureKind::TlsChain);
            report.certificate_subject = Some(subject);
        }
        Err(tls::TlsError::TcpConnect(reason)) => {
            report.error_reason = Some(format!("TLS probe TCP connect failed: {reason}"));
            report.failure_kind = Some(ProbeFailureKind::Tcp);
        }
        Err(tls::TlsError::HandshakeTimeout) => {
            report.error_reason = Some("TLS_HANDSHAKE_TIMEOUT".into());
            report.failure_kind = Some(ProbeFailureKind::Timeout);
        }
        Err(tls::TlsError::HandshakeFailure(reason)) => {
            report.error_reason = Some(format!("TLS_HANDSHAKE_FAILED: {reason}"));
            report.failure_kind = Some(ProbeFailureKind::TlsHandshake);
        }
        Err(error) => {
            report.error_reason = Some(format!("TLS_FAIL: {error}"));
            report.failure_kind = Some(ProbeFailureKind::TlsHandshake);
        }
    }
    report
}

pub async fn run_probe(hostname: &str, remote: bool, egress_mgr: Arc<EgressManager>) -> Result<()> {
    println!("DNS:");
    let ips = match dns::resolve(hostname, remote, egress_mgr.clone()).await {
        Ok(ips) => {
            println!("  PASS");
            for ip in &ips {
                println!("  {}", ip);
            }
            ips
        }
        Err(e) => {
            println!("  FAIL: {}", e);
            return Ok(());
        }
    };

    if ips.is_empty() {
        println!("  FAIL: No IPs found");
        return Ok(());
    }

    let ip = ips[0];

    println!("\nTCP:");
    match tcp::connect(ip, 443, remote, egress_mgr.clone()).await {
        Ok(_) => {
            println!("  PASS");
        }
        Err(e) => {
            println!("  FAIL: {}", e);
            return Ok(());
        }
    }

    println!("\nTLS:");
    match tls::handshake_and_verify(hostname, ip, 443, remote, egress_mgr).await {
        Ok(_) => {
            println!("  PASS handshake");
            println!("\nCERTIFICATE:");
            println!("  VALID");
            println!("\nRESULT:\n  HEALTHY");
        }
        Err(tls::TlsError::HostnameMismatch { expected, received }) => {
            println!("  PASS handshake");
            println!("\nCERTIFICATE:");
            println!("  FAIL hostname mismatch");
            println!("\nEXPECTED:\n  {}", expected);
            println!("\nRECEIVED:\n  {}", received);
            println!("\nRESULT:\n  DIRECT_UNHEALTHY");
        }
        Err(e) => {
            println!("  FAIL: {}", e);
            println!("\nRESULT:\n  DIRECT_UNHEALTHY");
        }
    }

    Ok(())
}

pub async fn run_probe_compare(hostname: &str, egress_mgr: Arc<EgressManager>) -> Result<()> {
    let direct = run_probe_silent(hostname, false, egress_mgr.clone()).await?;
    let remote = run_probe_silent(hostname, true, egress_mgr).await?;

    println!("DIRECT");
    println!("  DNS: {}", if direct.dns_pass { "PASS" } else { "FAIL" });
    if direct.dns_pass {
        println!("  TCP: {}", if direct.tcp_pass { "PASS" } else { "FAIL" });
    }
    if direct.tcp_pass {
        println!("  TLS: {}", if direct.cert_valid { "PASS" } else { "FAIL" });
        if !direct.cert_valid {
            println!(
                "  reason: {}",
                direct.error_reason.as_deref().unwrap_or("UNKNOWN")
            );
        }
    }

    println!("\nREMOTE");
    println!("  DNS: {}", if remote.dns_pass { "PASS" } else { "FAIL" });
    if remote.dns_pass {
        println!("  TCP: {}", if remote.tcp_pass { "PASS" } else { "FAIL" });
    }
    if remote.tcp_pass {
        println!("  TLS: {}", if remote.cert_valid { "PASS" } else { "FAIL" });
        if remote.cert_valid {
            println!("  certificate: VALID");
        } else {
            println!(
                "  reason: {}",
                remote.error_reason.as_deref().unwrap_or("UNKNOWN")
            );
        }
    }

    let decision = if direct.cert_valid {
        "DIRECT"
    } else if remote.cert_valid {
        "REMOTE"
    } else {
        "UNKNOWN"
    };

    println!("\nDECISION:");
    println!("  {}", decision);

    Ok(())
}

#[cfg(test)]
mod route_evaluation_tests {
    use super::*;

    fn report(
        valid: bool,
        failure_kind: Option<ProbeFailureKind>,
        subject: Option<&str>,
    ) -> ProbeReport {
        ProbeReport {
            dns_pass: true,
            tcp_pass: true,
            tls_pass: valid,
            cert_valid: valid,
            error_reason: None,
            failure_kind,
            certificate_subject: subject.map(str::to_string),
        }
    }

    #[test]
    fn unexpected_direct_certificate_and_valid_remote_select_remote() {
        let evaluation = evaluate_probe_reports(
            443,
            report(
                false,
                Some(ProbeFailureKind::TlsNameMismatch),
                Some("CN=core1.netops.test"),
            ),
            Some(report(true, None, Some("CN=wolftorrent.com"))),
        );
        assert_eq!(evaluation.decision, Decision::Remote);
        assert_eq!(
            evaluation.reason,
            DecisionReason::DirectTlsRejectedRemotePassed
        );
        assert_eq!(
            evaluation.direct.certificate_subject.as_deref(),
            Some("CN=core1.netops.test")
        );
    }

    #[test]
    fn direct_valid_wins_even_when_dns_answers_may_differ() {
        let evaluation = evaluate_probe_reports(
            443,
            report(true, None, None),
            Some(report(true, None, None)),
        );
        assert_eq!(evaluation.decision, Decision::Direct);
        assert_eq!(evaluation.reason, DecisionReason::DirectProbePassed);
    }

    #[test]
    fn both_failed_is_marked_for_short_reevaluation() {
        let evaluation = evaluate_probe_reports(
            443,
            report(false, Some(ProbeFailureKind::Tcp), None),
            Some(report(false, Some(ProbeFailureKind::Timeout), None)),
        );
        assert_eq!(evaluation.decision, Decision::Direct);
        assert!(evaluation.failed);
    }

    #[tokio::test]
    async fn probe_uses_later_ip_when_the_first_candidate_fails() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let ips = [
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
        ];
        let first = ips[0];
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed_attempts = attempts.clone();
        let result = probe_candidates(80, &ips, move |ip| {
            observed_attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if ip == first {
                    ProbeReport {
                        dns_pass: true,
                        tcp_pass: false,
                        tls_pass: false,
                        cert_valid: false,
                        error_reason: Some("first address unreachable".into()),
                        failure_kind: Some(ProbeFailureKind::Tcp),
                        certificate_subject: None,
                    }
                } else {
                    report(true, None, None)
                }
            }
        })
        .await;

        assert!(result.tcp_pass);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn probe_candidate_count_matches_the_connector_limit() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let ips = (1..=5)
            .map(|last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)))
            .collect::<Vec<_>>();
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed_attempts = attempts.clone();
        let _ = probe_candidates(80, &ips, move |_| {
            observed_attempts.fetch_add(1, Ordering::SeqCst);
            async {
                ProbeReport {
                    dns_pass: true,
                    tcp_pass: false,
                    tls_pass: false,
                    cert_valid: false,
                    error_reason: Some("unreachable".into()),
                    failure_kind: Some(ProbeFailureKind::Tcp),
                    certificate_subject: None,
                }
            }
        })
        .await;

        assert_eq!(
            attempts.load(Ordering::SeqCst),
            crate::outbound::MAX_CONNECT_CANDIDATES
        );
    }
}
