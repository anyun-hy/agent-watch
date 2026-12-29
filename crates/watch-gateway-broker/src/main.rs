mod service;
mod logging;
use agent_watch_system::launchd_gateway::{GatewayInstallConfig, INSTALL_DIR, BROKER_PATH, CONTROL_PATH, SERVICE_LABEL};
use std::{fs, io, path::Path, process::Command};

fn code_hash(path: &Path) -> io::Result<String> {
    let verify = Command::new("/usr/bin/codesign").args(["--verify", "--strict"]).arg(path).output()?;
    if !verify.status.success() { return Err(io::Error::other("component code signature is invalid")); }
    let output = Command::new("/usr/bin/codesign").args(["--display", "--verbose=4"]).arg(path).output()?;
    if !output.status.success() { return Err(io::Error::other("component code signature is unavailable")); }
    let details = String::from_utf8_lossy(&output.stderr);
    if !details.lines().any(|line| line.contains("flags=") && line.contains("runtime") && line.contains("library")) {
        return Err(io::Error::other("sign components with --options runtime,library before preparing"));
    }
    details.lines().find_map(|line| line.strip_prefix("CDHash=")).map(str::to_owned)
        .ok_or_else(|| io::Error::other("component CDHash missing"))
}

fn plist(config: &GatewayInstallConfig) -> String {
    gateway_plist(config, false)
}

fn legacy_plist(config: &GatewayInstallConfig) -> String {
    gateway_plist(config, true)
}

fn gateway_plist(config: &GatewayInstallConfig, legacy_control_activation: bool) -> String {
    let lifecycle = if legacy_control_activation { "" } else {
        "<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>10</integer>\n"
    };
    let control = if legacy_control_activation {
        format!("<key>Control</key><dict><key>SockFamily</key><string>Unix</string><key>SockType</key><string>stream</string><key>SockPathName</key><string>{CONTROL_PATH}</string><key>SockPathMode</key><integer>438</integer></dict>\n")
    } else { String::new() };
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{SERVICE_LABEL}</string>
<key>ProgramArguments</key><array><string>{BROKER_PATH}</string></array>
<key>UserName</key><string>root</string>
{lifecycle}<key>Sockets</key><dict>
<key>GatewayV4</key><dict><key>SockFamily</key><string>IPv4</string><key>SockType</key><string>stream</string><key>SockProtocol</key><string>TCP</string><key>SockNodeName</key><string>0.0.0.0</string><key>SockServiceName</key><integer>{0}</integer></dict>
<key>GatewayV6</key><dict><key>SockFamily</key><string>IPv6</string><key>SockType</key><string>stream</string><key>SockProtocol</key><string>TCP</string><key>SockNodeName</key><string>::</string><key>SockServiceName</key><integer>{0}</integer></dict>
{control}</dict></dict></plist>
"#, config.gateway_port)
}

fn prepare(args: &[String]) -> io::Result<()> {
    if args.len() != 8 || args[0] != "--output" || args[2] != "--engine" || args[4] != "--uid" || args[6] != "--port" {
        return Err(io::Error::other("usage: --prepare --output <new-directory> --engine <final-signed-engine-path> --uid <user-uid> --port <gateway-port>"));
    }
    let engine = fs::canonicalize(&args[3])?;
    let broker = fs::canonicalize(std::env::current_exe()?)?;
    let vpn_core_sha256 = engine
        .parent()
        .map(|dir| dir.join("watch-vpn-core"))
        .and_then(|candidate| {
            let meta = fs::symlink_metadata(&candidate).ok()?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return None;
            }
            agent_watch_system::sha256_file_hex(&candidate)
        });
    let config = GatewayInstallConfig {
        schema_version: 1,
        gateway_port: args[7].parse().map_err(|_| io::Error::other("invalid port"))?,
        engine_uid: args[5].parse().map_err(|_| io::Error::other("invalid UID"))?,
        engine_executable: engine.to_str().ok_or_else(|| io::Error::other("non-UTF8 engine path"))?.into(),
        engine_sha256: agent_watch_system::sha256_file_hex(&engine).ok_or_else(|| io::Error::other("engine hash unavailable"))?,
        engine_cdhash: code_hash(&engine)?,
        broker_sha256: agent_watch_system::sha256_file_hex(&broker).ok_or_else(|| io::Error::other("broker hash unavailable"))?,
        broker_cdhash: code_hash(&broker)?,
        vpn_core_sha256,
    };
    config.validate()?;
    let out = Path::new(&args[1]);
    fs::create_dir(out)?;
    fs::copy(&broker, out.join("watch-gateway-broker"))?;
    fs::write(out.join("config.json"), serde_json::to_vec_pretty(&config)?)?;
    let plist = plist(&config);
    fs::write(out.join(format!("{SERVICE_LABEL}.plist")), plist)?;
    fs::write(out.join("README.txt"), format!("Prepared for review only; not an administrator executable.\nBroker destination: {INSTALL_DIR}\nEngine must remain at: {}\nPort: {}\nUse the native release transaction for any separately approved installation.\nChanging or re-signing the engine requires a new approved configuration.\n", config.engine_executable, config.gateway_port))?;
    println!("prepared {} (no system changes)", out.display());
    Ok(())
}

static BROKER_SIGNAL_STOP: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

extern "C" fn handle_broker_termination_signal(_sig: libc::c_int) {
    BROKER_SIGNAL_STOP.store(true, std::sync::atomic::Ordering::Release);
}

fn install_broker_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_broker_termination_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        // Intentionally omit SA_RESTART so poll() wakes immediately with EINTR.
        sa.sa_flags = 0;
        let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let operation = logging::operation(&args);
    let transaction = logging::transaction_argument(&args);
    if args.is_empty() {
        std::panic::set_hook(Box::new(|_| logging::record("broker_run", "failed", "panic", None, None)));
        logging::record("broker_run", "started", "process_started", None, None);
    }
    let result = if args.first().map(String::as_str) == Some("--prepare") { prepare(&args[1..]) }
        else if args.first().is_some_and(|v| v.starts_with("--service-")) { service::dispatch(&args) }
        else if matches!(args.first().map(String::as_str), Some("--emergency-unlock" | "--emergency-restore")) {
            let pause_guard = args[0] == "--emergency-unlock";
            let explicit_uid = args
                .get(1)
                .filter(|s| !s.trim().is_empty())
                .and_then(|s| s.parse::<u32>().ok());
            match agent_watch_system::pf_broker::emergency_unlock_from_root(explicit_uid, pause_guard) {
                Ok(uid) => {
                    println!("emergency_unlock_ok uid={uid}");
                    Ok(())
                }
                Err(detail) => Err(io::Error::other(detail)),
            }
        }
        else if args.is_empty() {
            install_broker_signal_handlers();
            let configured_uid = agent_watch_system::launchd_gateway::load_gateway_install_config()
                .ok()
                .map(|c| c.engine_uid);
            let vault_custodian = std::sync::Arc::new(
                agent_watch_system::pf_broker::RootVaultCustodian::default(),
            );
            vault_custodian.unfreeze_all_slots_with_fallback_uid(configured_uid);
            let pf_controller = std::sync::Arc::new(
                agent_watch_system::pf_broker::PfBrokerController::default()
                    .with_vault_custodian(std::sync::Arc::clone(&vault_custodian)),
            );
            pf_controller.flush_and_release_persisted_state();
            let tun_controller = std::sync::Arc::new(
                agent_watch_system::pf_broker::ManagedTunBrokerController::default(),
            );
            tun_controller.cleanup_persisted_orphan_tun();
            let pf_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let pf_watchdog = pf_controller.spawn_watchdog(pf_stop.clone());
            let tun_watchdog = tun_controller.spawn_watchdog(pf_stop.clone());
            let shutdown_once = std::sync::Once::new();
            let run_immediate_teardown = || {
                shutdown_once.call_once(|| {
                    pf_stop.store(true, std::sync::atomic::Ordering::Release);
                    tun_controller.stop_all();
                    tun_controller.cleanup_persisted_orphan_tun();
                    pf_controller.release_all_on_shutdown();
                    vault_custodian.unfreeze_all_slots_with_fallback_uid(configured_uid);
                });
            };
            let pf_handler = |peer: &agent_watch_system::ProcessKernelIdentity,
                              req: agent_watch_system::pf_broker::GatewayPfRequest| {
                pf_controller.handle_request(peer, req)
            };
            let vault_handler =
                |uid: u32, req: agent_watch_system::pf_broker::GatewayVaultRequest| {
                    vault_custodian.handle_request(uid, req)
                };
            let tun_handler = |peer: &agent_watch_system::ProcessKernelIdentity,
                               install_cfg: &GatewayInstallConfig,
                               req: agent_watch_system::pf_broker::GatewayTunRequest| {
                tun_controller.handle_request(peer, install_cfg, req)
            };
            let handlers = agent_watch_system::launchd_gateway::GatewayControlHandlers {
                on_commit: Some(&service::commit_live_transaction),
                on_admin: Some(&service::run_pinned_admin_action),
                on_pf: Some(&pf_handler),
                on_vault: Some(&vault_handler),
                on_tun: Some(&tun_handler),
                on_shutdown: Some(&run_immediate_teardown),
            };
            let res = agent_watch_system::launchd_gateway::run_gateway_broker_until_stopped(
                &BROKER_SIGNAL_STOP,
                &|event| logging::record_async(event.operation, event.result, event.reason),
                &handlers,
            );
            run_immediate_teardown();
            let _ = pf_watchdog.join();
            let _ = tun_watchdog.join();
            res
        }
        else { Err(io::Error::other("unsupported broker command")) };
    match result {
        Ok(()) => {
            if let Some(operation) = operation {
                let (result, reason) = if operation == "service_install" { ("prepared", "awaiting_endpoint_verification") } else { ("completed", "operation_completed") };
                logging::record(operation, result, reason, transaction, None);
            }
            std::process::ExitCode::SUCCESS
        },
        Err(error) => {
            if let Some(operation) = operation { logging::record(operation, "failed", logging::error_reason(&error), transaction, agent_watch_system::launchd_gateway::gateway_error_os_code(&error)); }
            eprintln!("gateway_broker_unavailable: {error}"); std::process::ExitCode::from(78) }
    }
}
