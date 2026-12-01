use std::process::{Command, Output};

fn run_ok(command: &mut Command, description: &str) -> Output {
    let output = command.output().expect(description);
    assert!(
        output.status.success(),
        "{description}\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn list_table(family: &str, table: &str) -> Output {
    run_ok(
        Command::new("nft").args(["list", "table", family, table]),
        "list nftables table",
    )
}

fn host_interface_name() -> String {
    let mut interfaces = std::fs::read_dir("/sys/class/net")
        .expect("read host interface names for namespace test")
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name != "lo"
                && name.len() <= 15
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        })
        .collect::<Vec<_>>();
    interfaces.sort();
    interfaces
        .into_iter()
        .next()
        .expect("namespace test requires a host interface name")
}

#[test]
#[ignore = "requires unshare user/network namespaces, CAP_NET_ADMIN, nftables, and iproute2"]
fn test_fail_open_lifecycle() {
    use std::env;

    if let Some(run_dir) = env::var_os("DFLUX_FAILOPEN_SERVICE_WORKER") {
        use dflux::routing::RoutingEngine;
        use std::path::PathBuf;

        let direct_iface = env::var("DFLUX_FAILOPEN_IFACE").expect("direct interface name");
        let mut engine = RoutingEngine::new_with_run_dir(
            12345,
            direct_iface,
            None,
            "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8".into(),
            PathBuf::from(run_dir),
        );
        engine.start().expect("systemd-managed service starts");
        RoutingEngine::write_sysctl("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward", "0")
            .expect("simulate forwarding being disabled while DFlux runs");
        drop(engine);
        std::process::exit(0);
    }

    if let Some(run_dir) = env::var_os("DFLUX_FAILOPEN_CRASH_WORKER") {
        use dflux::routing::RoutingEngine;
        use std::path::PathBuf;

        let direct_iface = env::var("DFLUX_FAILOPEN_IFACE").expect("direct interface name");
        let mut engine = RoutingEngine::new_with_run_dir(
            12345,
            direct_iface,
            None,
            "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8".into(),
            PathBuf::from(run_dir),
        );
        engine.start().expect("crash worker starts DFlux routing");
        std::process::exit(86);
    }

    if env::var_os("DFLUX_FAILOPEN_NETNS_CHILD").is_none() {
        let binary = env::current_exe().expect("integration test executable path");
        let direct_iface = host_interface_name();
        let output = Command::new("unshare")
            .args(["-U", "-n", "--map-root-user", "--"])
            .arg("env")
            .arg("DFLUX_FAILOPEN_NETNS_CHILD=1")
            .arg(format!("DFLUX_FAILOPEN_IFACE={direct_iface}"))
            .arg(binary)
            .args([
                "--ignored",
                "--exact",
                "test_fail_open_lifecycle",
                "--nocapture",
            ])
            .output()
            .expect("launch isolated fail-open network namespace");
        assert!(
            output.status.success(),
            "isolated lifecycle failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    use dflux::routing::RoutingEngine;
    use std::fs;
    use std::net::UdpSocket;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    let direct_iface = env::var("DFLUX_FAILOPEN_IFACE").expect("direct interface name");
    run_ok(
        Command::new("ip").args(["link", "set", "lo", "up"]),
        "bring loopback up",
    );
    run_ok(
        Command::new("ip").args(["link", "add", direct_iface.as_str(), "type", "dummy"]),
        "create isolated direct interface",
    );
    run_ok(
        Command::new("ip").args(["link", "set", direct_iface.as_str(), "up"]),
        "bring direct interface up",
    );
    run_ok(
        Command::new("ip").args(["addr", "add", "192.0.2.2/24", "dev", direct_iface.as_str()]),
        "assign isolated direct address",
    );
    run_ok(
        Command::new("ip").args(["route", "add", "default", "dev", direct_iface.as_str()]),
        "add isolated direct route",
    );

    let excludes = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8";
    let failed_start_dir =
        env::temp_dir().join(format!("dflux-failopen-start-{}", std::process::id()));
    fs::create_dir_all(&failed_start_dir).unwrap();
    fs::set_permissions(&failed_start_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut failed_start = RoutingEngine::new_with_run_dir(
        12345,
        "missing0".into(),
        None,
        excludes.into(),
        failed_start_dir.clone(),
    );
    assert!(failed_start.start().is_err());
    drop(failed_start);
    let startup_rollback = RoutingEngine::new_with_run_dir(
        12345,
        direct_iface.clone(),
        None,
        excludes.into(),
        failed_start_dir.clone(),
    );
    startup_rollback
        .stop()
        .expect("post-start failure installs direct fail-open NAT");
    startup_rollback
        .stop()
        .expect("repeated startup rollback is idempotent");
    let fallback = list_table("ip", "dflux_failopen");
    assert!(String::from_utf8_lossy(&fallback.stdout).contains("dflux fail-open direct NAT"));
    run_ok(
        Command::new("nft").args(["delete", "table", "ip", "dflux_failopen"]),
        "remove startup-failure test fallback",
    );
    fs::remove_dir_all(&failed_start_dir).unwrap();

    let run_dir = env::temp_dir().join(format!("dflux-failopen-{}", std::process::id()));
    fs::create_dir_all(&run_dir).unwrap();
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let new_engine = || {
        RoutingEngine::new_with_run_dir(
            12345,
            direct_iface.clone(),
            None,
            excludes.into(),
            run_dir.clone(),
        )
    };

    let run_managed_service = || {
        let output = Command::new(env::current_exe().expect("test binary path"))
            .env("DFLUX_FAILOPEN_SERVICE_WORKER", &run_dir)
            .env("DFLUX_FAILOPEN_IFACE", &direct_iface)
            .env("DFLUX_SYSTEMD_ROLLBACK", "1")
            .args([
                "--ignored",
                "--exact",
                "test_fail_open_lifecycle",
                "--nocapture",
            ])
            .output()
            .expect("launch systemd-managed service worker");
        assert!(
            output.status.success(),
            "systemd-managed worker exits cleanly\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };

    run_managed_service();
    list_table("ip", "dflux_failopen");
    list_table("ip", "dflux");
    let rollback = new_engine();
    rollback
        .stop()
        .expect("ExecStopPost rollback after normal stop");
    assert!(
        !Command::new("nft")
            .args(["list", "table", "ip", "dflux"])
            .status()
            .unwrap()
            .success(),
        "normal stop rollback removes DFlux interception"
    );
    assert_eq!(
        fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .unwrap()
            .trim(),
        "1",
        "rollback must preserve forwarding for the LAN"
    );

    run_managed_service();
    list_table("ip", "dflux");
    new_engine()
        .stop()
        .expect("ExecStopPost rollback after restart");

    let socket = UdpSocket::bind("192.0.2.2:0").unwrap();
    socket
        .send_to(b"fail-open", "198.18.1.1:53")
        .expect("direct UDP packet routes through the fail-open interface");
    let fallback = String::from_utf8_lossy(&list_table("ip", "dflux_failopen").stdout).into_owned();
    assert!(
        fallback.contains("counter packets 1"),
        "direct traffic must traverse the persistent fail-open NAT rule: {fallback}"
    );

    let crashed = Command::new(env::current_exe().expect("test binary path"))
        .env("DFLUX_FAILOPEN_CRASH_WORKER", &run_dir)
        .args([
            "--ignored",
            "--exact",
            "test_fail_open_lifecycle",
            "--nocapture",
        ])
        .output()
        .expect("launch crash worker");
    assert_eq!(
        crashed.status.code(),
        Some(86),
        "worker exits abruptly after installing DFlux rules\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&crashed.stdout),
        String::from_utf8_lossy(&crashed.stderr)
    );

    let crash_rollback = new_engine();
    crash_rollback.stop().expect("post-crash rollback");
    crash_rollback
        .stop()
        .expect("repeated post-crash rollback is idempotent");
    assert!(
        !Command::new("nft")
            .args(["list", "table", "ip", "dflux"])
            .status()
            .unwrap()
            .success(),
        "post-crash rollback removes DFlux interception"
    );
    list_table("ip", "dflux_failopen");

    let mut recovered = new_engine();
    recovered
        .start()
        .expect("service recovers after crash rollback");
    recovered.stop().expect("recovered service stops cleanly");
    drop(recovered);
    run_ok(
        Command::new("nft").args(["delete", "table", "ip", "dflux_failopen"]),
        "remove isolated fail-open table",
    );
    fs::remove_dir_all(PathBuf::from(run_dir)).unwrap();
}
