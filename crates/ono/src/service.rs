//! Windows service: install/uninstall/start/stop and the SCM entry point.

use crate::ServiceAction;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

const NAME: &str = "ONO";

/// Restrict a state directory to SYSTEM and Administrators (well-known SIDs,
/// so this works on any Windows language). The config holds the API token,
/// SNMP communities and alert secrets; the directory also holds the TLS key.
pub fn harden_dir(dir: &Path) -> Result<(), String> {
    let out = std::process::Command::new("icacls")
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "/T",
            "/Q",
        ])
        .output()
        .map_err(|e| format!("icacls: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "icacls {}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}
const DISPLAY: &str = "Open Network Observatory";

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|e| format!("service manager: {e} (run from an elevated prompt)"))
}

pub fn manage(action: ServiceAction, config_path: &Path) -> Result<(), String> {
    match action {
        ServiceAction::Install => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
            let config_path =
                std::path::absolute(config_path).unwrap_or_else(|_| config_path.to_path_buf());
            if !config_path.exists() {
                crate::config::Config::default().save(&config_path)?;
                println!("wrote default config {}", config_path.display());
            }
            if let Some(dir) = config_path.parent() {
                match harden_dir(dir) {
                    Ok(()) => println!("restricted {} to SYSTEM and Administrators", dir.display()),
                    Err(e) => println!("warning: could not restrict {}: {e}", dir.display()),
                }
            }
            let info = ServiceInfo {
                name: NAME.into(),
                display_name: DISPLAY.into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: exe,
                launch_arguments: vec![
                    OsString::from("--config"),
                    config_path.clone().into_os_string(),
                    OsString::from("service-run"),
                ],
                dependencies: vec![],
                account_name: None, // LocalSystem: needed for ICMP/ARP on all interfaces
                account_password: None,
            };
            let svc = m
                .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
                .map_err(|e| format!("create service: {e}"))?;
            let _ = svc.set_description(
                "Network discovery, topology map and NetFlow traffic monitoring. Dashboard: http://127.0.0.1:8787",
            );
            svc.start::<&str>(&[]).map_err(|e| format!("start: {e}"))?;
            println!(
                "installed and started service {NAME}; config {}",
                config_path.display()
            );
            println!("dashboard: http://127.0.0.1:8787 (or the [server] listen address)");
            println!(
                "allow inbound UDP 2055 in Windows Defender Firewall for remote NetFlow exporters"
            );
            Ok(())
        }
        ServiceAction::Uninstall => {
            let m = manager(ServiceManagerAccess::CONNECT)?;
            let svc = m
                .open_service(
                    NAME,
                    ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
                )
                .map_err(|e| format!("open service: {e}"))?;
            if !svc
                .query_status()
                .is_ok_and(|s| s.current_state == ServiceState::Stopped)
            {
                let _ = svc.stop();
                for _ in 0..40 {
                    if svc
                        .query_status()
                        .is_ok_and(|s| s.current_state == ServiceState::Stopped)
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
            svc.delete().map_err(|e| format!("delete: {e}"))?;
            println!("removed service {NAME} (config and database were kept)");
            Ok(())
        }
        ServiceAction::Start => {
            let m = manager(ServiceManagerAccess::CONNECT)?;
            let svc = m
                .open_service(NAME, ServiceAccess::START)
                .map_err(|e| e.to_string())?;
            svc.start::<&str>(&[]).map_err(|e| e.to_string())?;
            println!("started");
            Ok(())
        }
        ServiceAction::Stop => {
            let m = manager(ServiceManagerAccess::CONNECT)?;
            let svc = m
                .open_service(NAME, ServiceAccess::STOP)
                .map_err(|e| e.to_string())?;
            svc.stop().map_err(|e| e.to_string())?;
            println!("stopping");
            Ok(())
        }
        ServiceAction::Status => {
            let m = manager(ServiceManagerAccess::CONNECT)?;
            match m.open_service(NAME, ServiceAccess::QUERY_STATUS) {
                Ok(svc) => {
                    let s = svc.query_status().map_err(|e| e.to_string())?;
                    println!("{NAME}: {:?}", s.current_state);
                }
                Err(_) => println!("{NAME}: not installed"),
            }
            Ok(())
        }
    }
}

static CONFIG: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub fn run(config_path: PathBuf) -> Result<(), String> {
    let _ = CONFIG.set(config_path);
    service_dispatcher::start(NAME, ffi_service_main).map_err(|e| {
        format!("not started by the service manager: {e}; use `ono serve` to run in a console")
    })
}

fn service_main(_args: Vec<OsString>) {
    let config = CONFIG
        .get()
        .cloned()
        .unwrap_or_else(crate::config::default_path);
    if let Some(dir) = config.parent() {
        if let Err(e) = harden_dir(dir) {
            crate::log::warn(format!("state directory permissions: {e}"));
        }
        crate::log::to_file(dir.join("ono.log"));
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            flag.store(true, Ordering::Relaxed);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(NAME, handler) else {
        return;
    };
    let report = |state, code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };
    report(ServiceState::Running, 0);
    let result = crate::serve(&config, false, shutdown);
    if let Err(e) = &result {
        crate::log::warn(format!("service failed: {e}"));
    }
    report(ServiceState::Stopped, if result.is_ok() { 0 } else { 1 });
}
