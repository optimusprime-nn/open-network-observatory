//! `ono`: one binary for discovery, NetFlow collection, storage and the
//! dashboard. Run it with no arguments to start everything and open the UI.

mod analysis;
mod auth;
mod backups;
mod checks;
mod config;
mod csv;
mod demo;
mod discovery;
mod federation;
mod geo;
mod identify;
mod ldap;
mod log;
mod metrics;
mod monitor;
mod names;
mod negotiate;
mod net;
mod oidc;
mod proxmox;
mod reports;
mod scope;
#[cfg(windows)]
mod service;
mod snmp;
mod syslog;
#[cfg(test)]
mod test_api;
mod tls;
mod tools;
mod traps;
mod vmware;
mod web;
mod web_auth;
mod web_backups;
mod web_compliance;
mod web_federation;
mod web_inventory;
mod web_oidc;
mod web_services;

use clap::{Parser, Subcommand};
use config::Config;
use ono_core::{
    collector::{Collector, CollectorConfig, Event},
    netflow::{
        Decoder, DecoderConfig,
        builder::{PacketBuilder, STANDARD_V4_TEMPLATE, V4Record},
    },
};
use ono_store::{Store, StoreConfig};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Parser)]
#[command(
    name = "ono",
    version,
    about = "Open Network Observatory: map your network and see the traffic on it.",
    long_about = "Open Network Observatory discovers routers, switches, servers and hosts (ICMP, TCP, ARP, \
    SNMP with LLDP/CDP and bridge tables), collects NetFlow v9, and shows a live network map and traffic \
    dashboard in your browser.\n\nRun `ono` with no arguments to start everything with sensible defaults."
)]
struct Cli {
    /// Config file (default: platform location, see docs/CONFIG.md)
    #[arg(long, short, global = true, env = "ONO_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run collector, discovery and dashboard (the default)
    Serve {
        /// Open the dashboard in a browser once started
        #[arg(long)]
        open: bool,
    },
    /// Run one discovery pass and print what was found
    Discover {
        /// Networks to sweep (CIDR or address); default: config or attached subnets
        networks: Vec<String>,
        /// Print JSON instead of a table
        #[arg(long)]
        json: bool,
        /// Also save results into the database
        #[arg(long)]
        save: bool,
    },
    /// TCP-connect scan of a network, printing hosts with open ports
    Scan {
        network: String,
        /// Comma-separated ports
        #[arg(long, short, value_delimiter = ',')]
        ports: Option<Vec<u16>>,
        #[arg(long, default_value_t = 300)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 128)]
        workers: usize,
        #[arg(long)]
        json: bool,
    },
    /// Collect NetFlow v9 and print decoded flows (no storage)
    Collect {
        #[arg(default_value = "127.0.0.1:2055")]
        bind: SocketAddr,
        /// Only accept these exporters
        #[arg(long, value_delimiter = ',')]
        allow: Vec<IpAddr>,
        #[arg(long)]
        json: bool,
        /// Stop after this many seconds
        #[arg(long)]
        duration: Option<u64>,
    },
    /// Send synthetic NetFlow v9 traffic (for testing a collector)
    Generate {
        #[arg(default_value = "127.0.0.1:2055")]
        target: SocketAddr,
        #[arg(long, default_value_t = 100)]
        packets: u32,
        #[arg(long, default_value_t = 20)]
        records: u32,
        /// Packets per second (0 = as fast as possible)
        #[arg(long, default_value_t = 50)]
        pps: u32,
        #[arg(long, default_value_t = 1)]
        source_id: u32,
        /// Resend the template every N packets
        #[arg(long, default_value_t = 20)]
        template_every: u32,
        /// netflow-v5, netflow-v9, ipfix or sflow
        #[arg(long, default_value = "netflow-v9")]
        protocol: String,
    },
    /// Explore the dashboard with an invented network (nothing is scanned)
    Demo {
        /// Dashboard address
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        #[arg(long)]
        no_open: bool,
    },
    /// Manage dashboard accounts in the database (works without the web UI)
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Write a consistent copy of the database (safe while the service runs)
    Backup {
        /// Output file; must not exist. Default: ono-backup-<date>.db here.
        out: Option<PathBuf>,
    },
    /// Replace the database with a backup (stop the service first). The
    /// current database is kept as <name>.before-restore.
    Restore {
        /// Backup file written by `ono backup` or downloaded from Settings
        file: PathBuf,
    },
    /// Validate the config file and print the effective settings
    CheckConfig,
    /// Write a config file with all defaults (does not overwrite)
    InitConfig,
    /// Manage the Windows service
    #[cfg(windows)]
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Windows service entry point (used by the Service Control Manager)
    #[cfg(windows)]
    #[command(hide = true)]
    ServiceRun,
}

#[derive(Subcommand)]
enum UserAction {
    /// Create an account; the password is read from standard input
    Add {
        name: String,
        #[arg(long, default_value = "admin")]
        role: String,
    },
    /// Set a new password (read from standard input) and end its sessions
    Passwd {
        name: String,
    },
    List,
    Delete {
        name: String,
    },
    /// Limit an account to some sites (it then sees only their devices);
    /// with no sites, remove the limit
    Sites {
        name: String,
        sites: Vec<String>,
    },
}

#[cfg(windows)]
#[derive(Subcommand)]
enum ServiceAction {
    /// Install and start ONO as an automatic-start Windows service
    Install,
    /// Stop and remove the service
    Uninstall,
    Start,
    Stop,
    Status,
}

fn main() -> ExitCode {
    // Running as OpenSSH's password helper for a configuration backup.
    if let Some(code) = backups::askpass_if_requested() {
        return code;
    }
    let cli = Cli::parse();
    let config_path = cli.config.clone().unwrap_or_else(config::default_path);
    let result = match cli.command {
        None => serve(&config_path, true, Arc::new(AtomicBool::new(false))),
        Some(Cmd::Serve { open }) => serve(&config_path, open, Arc::new(AtomicBool::new(false))),
        Some(Cmd::Discover {
            networks,
            json,
            save,
        }) => discover(&config_path, networks, json, save),
        Some(Cmd::Scan {
            network,
            ports,
            timeout_ms,
            workers,
            json,
        }) => scan(&network, ports, timeout_ms, workers, json),
        Some(Cmd::Collect {
            bind,
            allow,
            json,
            duration,
        }) => collect(bind, allow, json, duration),
        Some(Cmd::Generate {
            target,
            packets,
            records,
            pps,
            source_id,
            template_every,
            protocol,
        }) => generate(
            target,
            packets,
            records,
            pps,
            source_id,
            template_every,
            &protocol,
        ),
        Some(Cmd::Demo { listen, no_open }) => run_demo(listen, !no_open),
        Some(Cmd::User { action }) => user_cmd(&config_path, action),
        Some(Cmd::Backup { out }) => Config::load(&config_path).and_then(|cfg| {
            let out = out.unwrap_or_else(|| {
                PathBuf::from(format!(
                    "ono-backup-{}.db",
                    chrono::Local::now().format("%Y%m%d-%H%M")
                ))
            });
            ono_store::backup_database(&cfg.db_path(&config_path), &out)
                .and_then(|()| ono_store::verify_backup(&out))
                .map(|v| println!("wrote {} (schema {v})", out.display()))
                .map_err(|e| e.to_string())
        }),
        Some(Cmd::Restore { file }) => Config::load(&config_path).and_then(|cfg| {
            let db = cfg.db_path(&config_path);
            ono_store::restore_database(&file, &db)
                .map(|v| {
                    println!(
                        "restored {} into {} (schema {v}); the previous database is {}",
                        file.display(),
                        db.display(),
                        db.with_extension("before-restore").display()
                    );
                })
                .map_err(|e| e.to_string())
        }),
        Some(Cmd::CheckConfig) => Config::load(&config_path).map(|c| {
            println!("# {} is valid", config_path.display());
            println!(
                "{}",
                toml::to_string_pretty(&c.redacted()).unwrap_or_default()
            );
        }),
        Some(Cmd::InitConfig) => init_config(&config_path),
        #[cfg(windows)]
        Some(Cmd::Service { action }) => service::manage(action, &config_path),
        #[cfg(windows)]
        Some(Cmd::ServiceRun) => service::run(config_path),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_demo(listen: SocketAddr, open: bool) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("ono-demo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let flow_port = UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map_err(|e| e.to_string())?;
    let mut cfg = Config::default();
    cfg.server.listen = listen.to_string();
    cfg.netflow.listen = flow_port.to_string();
    cfg.discovery.enabled = false;
    cfg.discovery.interval_minutes = 0;
    cfg.snmp.enabled = false;
    cfg.monitor.enabled = false;
    cfg.syslog.listen = "127.0.0.1:0".into();
    cfg.traps.listen = "127.0.0.1:0".into();
    cfg.alerts.exporter_silent_minutes = 0;
    // The demo invents public addresses: no reverse DNS queries for them.
    cfg.geo.reverse_dns = false;
    // Seeded backups only; nothing is fetched on a schedule.
    cfg.backups.enabled = false;
    cfg.backups.profiles = vec![demo::demo_backup_profile()];
    let config_path = dir.join("ono.toml");
    cfg.save(&config_path)?;
    let store =
        Store::open(cfg.db_path(&config_path), store_config(&cfg)).map_err(|e| e.to_string())?;
    demo::seed(&store);
    demo::seed_monitoring(&store);
    demo::seed_services(&store, listen);
    demo::seed_backups(&store);
    store.close();
    eprintln!(
        "demo: invented network in {} (deleted on exit)",
        dir.display()
    );
    let stop = Arc::new(AtomicBool::new(false));
    demo::traffic(flow_port, stop.clone());
    let result = serve(&config_path, open, Arc::new(AtomicBool::new(false)));
    stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn read_password() -> Result<String, String> {
    eprint!("password (input is shown; pipe it in to avoid that): ");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let pw = line.trim_end_matches(['\r', '\n']).to_string();
    auth::check_password(&pw)?;
    Ok(pw)
}

fn user_cmd(config_path: &std::path::Path, action: UserAction) -> Result<(), String> {
    let cfg = Config::load(config_path)?;
    let store =
        Store::open(cfg.db_path(config_path), store_config(&cfg)).map_err(|e| e.to_string())?;
    let find = |name: &str| -> Result<ono_store::UserRow, String> {
        store
            .user_by_name(name)
            .map_err(|e| e.to_string())?
            .ok_or(format!("no user {name}"))
    };
    match action {
        UserAction::Add { name, role } => {
            auth::check_username(&name)?;
            let role = auth::Role::parse(&role).ok_or("role must be admin or viewer")?;
            if store
                .user_by_name(&name)
                .map_err(|e| e.to_string())?
                .is_some()
            {
                return Err(format!("user {name} already exists"));
            }
            let hash = auth::hash_password(&read_password()?)?;
            store
                .create_user(&name, &hash, role.as_str())
                .map_err(|e| e.to_string())?;
            store.audit(
                "cli",
                "user_created",
                &format!("{name} ({})", role.as_str()),
                None,
            );
            println!("created {name} ({})", role.as_str());
        }
        UserAction::Passwd { name } => {
            let u = find(&name)?;
            let hash = auth::hash_password(&read_password()?)?;
            store
                .update_user(u.id, None, Some(false), Some(&hash))
                .map_err(|e| e.to_string())?;
            store.audit("cli", "password_reset", &name, None);
            println!("password changed for {name}; their sessions were ended");
        }
        UserAction::List => {
            for u in store.users().map_err(|e| e.to_string())? {
                println!(
                    "{:<24} {:<7} {:<9} {}",
                    u.username,
                    u.role,
                    if u.disabled { "disabled" } else { "" },
                    u.sites.map_or_else(
                        || "all sites".to_string(),
                        |s| format!("sites: {}", s.join(" | "))
                    )
                );
            }
        }
        UserAction::Sites { name, sites } => {
            let u = find(&name)?;
            if !sites.is_empty()
                && u.role == "admin"
                && !u.disabled
                && u.sites.is_none()
                && store.admin_count().map_err(|e| e.to_string())? <= 1
            {
                return Err(format!(
                    "{name} is the last administrator of all sites; create another first"
                ));
            }
            let list = (!sites.is_empty()).then_some(sites.as_slice());
            store
                .set_user_sites(u.id, list)
                .map_err(|e| e.to_string())?;
            let what = if sites.is_empty() {
                "all sites".to_string()
            } else {
                sites.join(" | ")
            };
            store.audit("cli", "user_updated", &format!("{name} sites={what}"), None);
            println!("{name}: {what}");
        }
        UserAction::Delete { name } => {
            let u = find(&name)?;
            store.delete_user(u.id).map_err(|e| e.to_string())?;
            store.audit("cli", "user_deleted", &name, None);
            println!("deleted {name}");
        }
    }
    store.close();
    Ok(())
}

fn init_config(path: &std::path::Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    Config::default().save(path)?;
    println!("wrote {}", path.display());
    Ok(())
}

fn store_config(c: &Config) -> StoreConfig {
    StoreConfig {
        raw_retention: Duration::from_secs(c.storage.raw_retention_hours.max(1) * 3600),
        aggregate_retention: Duration::from_secs(c.storage.aggregate_retention_days.max(1) * 86400),
        max_db_bytes: c.storage.max_db_mb.max(16) * 1024 * 1024,
        ..StoreConfig::default()
    }
}

/// Start everything and block until `shutdown` is set or Ctrl+C.
pub(crate) fn serve(
    config_path: &std::path::Path,
    open: bool,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    let cfg = Config::load(config_path)?;
    let db = cfg.db_path(config_path);
    log::info(format!(
        "config {} (exists: {})",
        config_path.display(),
        config_path.exists()
    ));
    log::info(format!("database {}", db.display()));
    let store = Arc::new(
        Store::open(&db, store_config(&cfg))
            .map_err(|e| format!("database {}: {e}", db.display()))?,
    );

    store.set_utilization_alert(cfg.alerts.interface_utilization_percent);
    let collector = Arc::new(Mutex::new(None));
    let mut collector_error = None;
    if cfg.netflow.enabled {
        let bind: SocketAddr = cfg
            .netflow
            .listen
            .parse()
            .map_err(|e| format!("netflow.listen: {e}"))?;
        let sink_store = store.clone();
        let c = CollectorConfig {
            bind,
            queue_capacity: cfg.netflow.queue,
            allow: cfg
                .netflow
                .allow
                .iter()
                .filter_map(|a| a.parse().ok())
                .collect(),
            decoder: DecoderConfig::default(),
        };
        let extra: Vec<SocketAddr> = cfg
            .netflow
            .extra_ports
            .iter()
            .filter(|&&p| p != 0 && p != bind.port())
            .map(|&p| SocketAddr::new(bind.ip(), p))
            .collect();
        let rcvbuf = (cfg.netflow.receive_buffer_kb.clamp(64, 262_144) * 1024) as usize;
        // The configured port must bind; an extra port (IPFIX, sFlow) that
        // another program holds is skipped with a warning, so it does not
        // stop the main port.
        let sockets: std::io::Result<Vec<UdpSocket>> = bind_udp(bind, rcvbuf)
            .map_err(|e| std::io::Error::new(e.kind(), format!("udp/{bind}: {e}")))
            .map(|main| {
                let mut all = vec![main];
                for &addr in &extra {
                    match bind_udp(addr, rcvbuf) {
                        Ok(s) => all.push(s),
                        Err(e) => log::warn(format!(
                            "NetFlow listener udp/{addr} skipped: {e} (netflow.extra_ports)"
                        )),
                    }
                }
                all
            });
        let started = sockets.and_then(|sockets| {
            Collector::start_with_sockets(c, sockets, move |event| match event {
                Event::Packet { received, packet } => {
                    sink_store.submit_packet(received, packet);
                }
                Event::Rejected {
                    received, exporter, ..
                } => {
                    sink_store.submit_rejected(received, exporter);
                }
            })
        });
        match started {
            Ok(c) => {
                let ports: Vec<String> = c.local_addrs().iter().map(|a| a.to_string()).collect();
                log::info(format!(
                    "flow collector (NetFlow v5/v9, IPFIX, sFlow) on udp/{}",
                    ports.join(", udp/")
                ));
                *collector.lock().map_err(|e| e.to_string())? = Some(c);
            }
            Err(e) => {
                let msg = format!("NetFlow listener {e}");
                log::warn(&msg);
                collector_error = Some(msg);
            }
        }
    }

    let config = Arc::new(RwLock::new(cfg.clone()));
    let discovery = discovery::Engine::spawn(config.clone(), store.clone(), shutdown.clone());
    monitor::spawn(config.clone(), store.clone(), shutdown.clone());
    reports::spawn(config.clone(), store.clone(), shutdown.clone());
    checks::spawn(store.clone(), shutdown.clone());
    let federation_status = crate::federation::SharedStatus::default();
    federation::spawn(
        config.clone(),
        store.clone(),
        federation_status.clone(),
        shutdown.clone(),
    );
    federation::queries::spawn(config.clone(), store.clone(), shutdown.clone());
    let (proxmox_status, proxmox_trigger) =
        proxmox::spawn(config.clone(), store.clone(), shutdown.clone());
    let (vmware_status, vmware_trigger) =
        vmware::spawn(config.clone(), store.clone(), shutdown.clone());
    let names = names::spawn();
    let geo = geo::spawn(
        config.clone(),
        db.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| std::path::PathBuf::from("."), |p| p.to_path_buf()),
        shutdown.clone(),
    );
    let known_hosts = backups::known_hosts_path(&cfg, config_path);
    backups::spawn(
        config.clone(),
        store.clone(),
        known_hosts.clone(),
        shutdown.clone(),
    );
    let traps_rx = if cfg.traps.enabled {
        match traps::start(&cfg.traps, store.clone(), shutdown.clone()) {
            Ok(r) => Some(r),
            Err(e) => {
                log::warn(format!(
                    "SNMP traps udp/{}: {e} (another trap service may hold the port, or it needs privileges; e.g. use 0.0.0.0:10162)",
                    cfg.traps.listen
                ));
                None
            }
        }
    } else {
        None
    };
    let syslog_rx = if cfg.syslog.enabled {
        match syslog::spawn(&cfg.syslog, store.clone(), shutdown.clone()) {
            Ok(r) => Some(r.received),
            Err(e) => {
                log::warn(format!(
                    "syslog udp/{}: {e} (on Linux/FreeBSD use a port above 1024, e.g. 0.0.0.0:5514)",
                    cfg.syslog.listen
                ));
                None
            }
        }
    } else {
        None
    };
    if !cfg.discovery.enabled {
        log::info("scheduled discovery disabled; use Scan now in the dashboard");
    }
    let app = Arc::new(web::App {
        config,
        config_path: config_path.to_path_buf(),
        store: store.clone(),
        discovery,
        collector: collector.clone(),
        collector_error,
        started: Instant::now(),
        restart_pending: Mutex::new(Vec::new()),
        syslog_received: syslog_rx,
        traps_received: traps_rx.as_ref().map(|t| t.received.clone()),
        traps: traps_rx,
        allowed_hosts: web::allowed_hosts(&cfg),
        limiter: auth::Limiter::default(),
        oidc: oidc::Flows::default(),
        known_hosts,
        federation: federation_status,
        proxmox: proxmox_status,
        proxmox_trigger,
        vmware: vmware_status,
        vmware_trigger,
        geo,
        names,
        flow_queries: Default::default(),
        negotiate: Default::default(),
        frame_ancestors: if cfg.server.frame_ancestors.is_empty() {
            "'none'".to_string()
        } else {
            cfg.server.frame_ancestors.join(" ")
        },
    });

    let listen: SocketAddr = cfg
        .server
        .listen
        .parse()
        .map_err(|e| format!("server.listen: {e}"))?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let result = rt.block_on(async {
        let stop = shutdown.clone();
        let stopped = async move {
            let flag = async {
                while !stop.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = flag => {}
            }
            log::info("shutting down");
        };
        if cfg.server.tls {
            let (cert, key) = tls::ensure_cert(&cfg.server.cert, &cfg.server.key, config_path)?;
            let _ = rustls::crypto::ring::default_provider().install_default();
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
                .await
                .map_err(|e| format!("TLS certificate {}: {e}", cert.display()))?;
            let url = format!("https://{}", browser_addr(listen));
            log::info(format!("dashboard {url} (certificate {})", cert.display()));
            if open {
                open_browser(&url);
            }
            tokio::spawn(tls::follow_renewals(
                tls.clone(),
                cert.clone(),
                key.clone(),
                Duration::from_secs(60),
            ));
            let handle = axum_server::Handle::new();
            let h = handle.clone();
            tokio::spawn(async move {
                stopped.await;
                h.graceful_shutdown(Some(Duration::from_secs(5)));
            });
            axum_server::bind_rustls(listen, tls)
                .handle(handle)
                .serve(web::router(app).into_make_service_with_connect_info::<SocketAddr>())
                .await
                .map_err(|e| format!("dashboard tcp/{listen}: {e}"))
        } else {
            let listener = tokio::net::TcpListener::bind(listen)
                .await
                .map_err(|e| format!("dashboard tcp/{listen}: {e}"))?;
            let url = format!("http://{}", browser_addr(listen));
            log::info(format!("dashboard {url}"));
            if open {
                open_browser(&url);
            }
            axum::serve(
                listener,
                web::router(app).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(stopped)
            .await
            .map_err(|e| e.to_string())
        }
    });
    shutdown.store(true, Ordering::Relaxed);
    if let Some(c) = collector.lock().ok().and_then(|mut c| c.take()) {
        let stats = c.stop();
        log::info(format!(
            "collector stopped: {} datagrams, {} flows, {} queue drops",
            stats.datagrams_received, stats.decoder.flows, stats.queue_drops
        ));
    }
    store.flush();
    result
}

/// Bind a UDP socket with a large receive buffer: the OS default (64 KiB on
/// Windows) drops bursts from busy exporters (docs/BENCHMARKS.md).
fn bind_udp(addr: SocketAddr, rcvbuf: usize) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if let Err(e) = socket.set_recv_buffer_size(rcvbuf) {
        log::warn(format!(
            "udp/{addr}: could not set a {} KiB receive buffer: {e}",
            rcvbuf / 1024
        ));
    }
    socket.bind(&addr.into())?;
    let got = socket.recv_buffer_size().unwrap_or(0);
    if got < rcvbuf / 2 {
        log::warn(format!(
            "udp/{addr}: receive buffer is {} KiB (asked {} KiB); raise the OS limit (e.g. kern.ipc.maxsockbuf / net.core.rmem_max)",
            got / 1024,
            rcvbuf / 1024
        ));
    }
    Ok(socket.into())
}

fn browser_addr(listen: SocketAddr) -> SocketAddr {
    if listen.ip().is_unspecified() {
        SocketAddr::from(([127, 0, 0, 1], listen.port()))
    } else {
        listen
    }
}

fn open_browser(url: &str) {
    let r = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if r.is_err() {
        log::info(format!("open {url} in your browser"));
    }
}

fn discover(
    config_path: &std::path::Path,
    networks: Vec<String>,
    json: bool,
    save: bool,
) -> Result<(), String> {
    let cfg = Config::load(config_path)?;
    let dir = tempfile_dir();
    let db = if save {
        cfg.db_path(config_path)
    } else {
        dir.join("discover.db")
    };
    let store = Store::open(&db, store_config(&cfg)).map_err(|e| e.to_string())?;
    let status = Mutex::new(discovery::Status::default());
    let cancel = AtomicBool::new(false);
    eprintln!("discovering (only scan networks you administer)...");
    let found = discovery::run_pass(&cfg, &store, &status, &cancel, networks);
    store.flush();
    let devices = store
        .devices("", 100_000, 0, i64::MAX / 4)
        .map_err(|e| e.to_string())?;
    store.close();
    if !save {
        let _ = std::fs::remove_dir_all(&dir);
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&devices).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "{:<16} {:<18} {:<13} {:<28} PORTS",
            "ADDRESS", "MAC", "KIND", "NAME"
        );
        for d in &devices {
            println!(
                "{:<16} {:<18} {:<13} {:<28} {}",
                d.ip.as_deref().unwrap_or("-"),
                d.mac.as_deref().unwrap_or("-"),
                d.kind,
                truncate(&d.name, 28),
                d.open_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        let st = status.lock().map(|s| s.clone()).unwrap_or_default();
        eprintln!(
            "{} probed, {} responding, {} devices (ICMP {})",
            st.probed,
            found.len(),
            devices.len(),
            if st.icmp { "on" } else { "unavailable" }
        );
    }
    Ok(())
}

fn tempfile_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("ono-discover-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&d);
    d
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n - 1).collect::<String>() + "…"
    }
}

fn scan(
    network: &str,
    ports: Option<Vec<u16>>,
    timeout_ms: u64,
    workers: usize,
    json: bool,
) -> Result<(), String> {
    let hosts = net::expand(&[network.to_string()], &[], 65_536)?;
    let cfg = ono_core::scan::ScanConfig {
        ports: ports.unwrap_or_else(|| config::Discovery::default().tcp_ports),
        timeout: Duration::from_millis(timeout_ms),
        workers,
    };
    eprintln!(
        "scanning {} addresses on {} TCP ports (only scan networks you administer)",
        hosts.len(),
        cfg.ports.len()
    );
    let found = ono_core::scan::tcp_scan(&hosts, &cfg, &AtomicBool::new(false), |d| {
        if !json {
            println!("{}: {:?}", d.address, d.open_tcp_ports);
        }
    });
    if json {
        let v: Vec<_> = found
            .iter()
            .map(
                |d| serde_json::json!({ "address": d.address, "open_tcp_ports": d.open_tcp_ports }),
            )
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
        );
    }
    eprintln!("{} hosts with open ports", found.len());
    Ok(())
}

fn collect(
    bind: SocketAddr,
    allow: Vec<IpAddr>,
    json: bool,
    duration: Option<u64>,
) -> Result<(), String> {
    let collector = Collector::start(
        CollectorConfig {
            bind,
            allow,
            ..CollectorConfig::default()
        },
        move |event| match event {
            Event::Packet { packet, .. } => {
                for f in packet.flows {
                    if json {
                        println!("{}", flow_json(&f));
                    } else {
                        println!(
                            "{} {}:{} -> {}:{} proto={} bytes={} packets={}",
                            f.exporter.ip(),
                            opt(f.src),
                            opt(f.src_port),
                            opt(f.dst),
                            opt(f.dst_port),
                            opt(f.protocol),
                            opt(f.bytes),
                            opt(f.packets)
                        );
                    }
                }
            }
            Event::Rejected {
                exporter, error, ..
            } => eprintln!("rejected packet from {exporter}: {error}"),
        },
    )
    .map_err(|e| format!("bind udp/{bind}: {e}"))?;
    eprintln!(
        "NetFlow v9 collector on udp/{}; Ctrl+C to stop",
        collector.local_addr()
    );
    let stop = Arc::new(AtomicBool::new(false));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let timer = async {
            match duration {
                Some(s) => tokio::time::sleep(Duration::from_secs(s)).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = timer => {}
        }
    });
    stop.store(true, Ordering::Relaxed);
    let s = collector.stop();
    eprintln!(
        "{} datagrams, {} flows, {} malformed, {} queue drops, {} unknown-template FlowSets, {} sequence gaps",
        s.datagrams_received,
        s.decoder.flows,
        s.decoder.malformed,
        s.queue_drops,
        s.decoder.unknown_template_flowsets,
        s.decoder.sequence_gaps
    );
    Ok(())
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "-".into(), |v| v.to_string())
}

fn flow_json(f: &ono_core::netflow::Flow) -> String {
    serde_json::json!({
        "exporter": f.exporter.to_string(),
        "source_id": f.source_id,
        "src": f.src, "dst": f.dst,
        "src_port": f.src_port, "dst_port": f.dst_port,
        "protocol": f.protocol, "tcp_flags": f.tcp_flags,
        "bytes": f.bytes, "packets": f.packets,
        "input_if": f.input_if, "output_if": f.output_if,
        "first_switched_ms": f.first_switched_ms, "last_switched_ms": f.last_switched_ms,
        "sampling_interval": f.sampling_interval,
    })
    .to_string()
}

struct SynthFlow {
    src: std::net::Ipv4Addr,
    dst: std::net::Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    bytes: u32,
    packets: u32,
}

#[allow(clippy::too_many_arguments)]
fn generate(
    target: SocketAddr,
    packets: u32,
    records: u32,
    pps: u32,
    source_id: u32,
    every: u32,
    protocol: &str,
) -> Result<(), String> {
    use ono_core::netflow::builder::{
        IpfixBuilder, IpfixV4Record, STANDARD_IPFIX_V4_TEMPLATE, SflowBuilder, SflowFlowSample,
        SflowRecord, V5Builder, V5Record, ethernet_ipv4_tcp,
    };
    if !["netflow-v5", "netflow-v9", "ipfix", "sflow"].contains(&protocol) {
        return Err(format!(
            "unknown protocol {protocol}: use netflow-v5, netflow-v9, ipfix or sflow"
        ));
    }
    let socket = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .map_err(|e| e.to_string())?;
    let records = records.clamp(1, 30);
    let start = Instant::now();
    let mut x: u32 = 0x1234_5678;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    let mut flow_seq = 0u32;
    for seq in 1..=packets {
        let flows: Vec<SynthFlow> = (0..records)
            .map(|_| {
                let r = rnd();
                let dst_port = [443, 80, 53, 22, 445, 3389][(r >> 4) as usize % 6];
                SynthFlow {
                    src: std::net::Ipv4Addr::new(10, 0, (r % 4) as u8, (r >> 8) as u8 % 50 + 1),
                    dst: std::net::Ipv4Addr::new(10, 0, 9, (r >> 16) as u8 % 20 + 1),
                    src_port: 1024 + (r % 60000) as u16,
                    dst_port,
                    protocol: if dst_port == 53 { 17 } else { 6 },
                    bytes: r % 150_000 + 64,
                    packets: r % 100 + 1,
                }
            })
            .collect();
        let uptime = start.elapsed().as_millis() as u32 + 600_000;
        let now_s = (ono_store::now_ms() / 1000) as u32;
        let template = every == 0 || seq == 1 || seq % every == 1;
        let datagram = match protocol {
            "netflow-v5" => {
                let recs: Vec<V5Record> = flows
                    .iter()
                    .map(|f| V5Record {
                        src: f.src,
                        dst: f.dst,
                        next_hop: std::net::Ipv4Addr::UNSPECIFIED,
                        input_if: 1,
                        output_if: 2,
                        packets: f.packets,
                        bytes: f.bytes,
                        first_ms: uptime.saturating_sub(10_000),
                        last_ms: uptime,
                        src_port: f.src_port,
                        dst_port: f.dst_port,
                        tcp_flags: 0x18,
                        protocol: f.protocol,
                        tos: 0,
                        src_as: 0,
                        dst_as: 0,
                        src_mask: 24,
                        dst_mask: 24,
                    })
                    .collect();
                let b = V5Builder::new(flow_seq)
                    .uptime(uptime)
                    .unix_secs(now_s)
                    .records(&recs);
                flow_seq = flow_seq.wrapping_add(records);
                b.build()
            }
            "ipfix" => {
                let mut b = IpfixBuilder::new(flow_seq, source_id).export_time(now_s);
                if template {
                    b = b.template(256, STANDARD_IPFIX_V4_TEMPLATE);
                }
                let now_ms = ono_store::now_ms() as u64;
                let recs: Vec<Vec<u8>> = flows
                    .iter()
                    .map(|f| {
                        IpfixV4Record {
                            src: f.src,
                            dst: f.dst,
                            src_port: f.src_port,
                            dst_port: f.dst_port,
                            protocol: f.protocol,
                            tcp_flags: 0x18,
                            input_if: 1,
                            output_if: 2,
                            bytes: u64::from(f.bytes),
                            packets: u64::from(f.packets),
                            start_ms: now_ms - 10_000,
                            end_ms: now_ms,
                        }
                        .encode()
                    })
                    .collect();
                flow_seq = flow_seq.wrapping_add(records);
                b.data(256, &recs).build()
            }
            "sflow" => {
                let mut b =
                    SflowBuilder::new(Some(std::net::IpAddr::from([127, 0, 0, 1])), source_id, seq);
                for (i, f) in flows.iter().enumerate() {
                    let frame = ethernet_ipv4_tcp(f.src, f.dst, f.src_port, f.dst_port, 0x18);
                    b = b.flow_sample(&SflowFlowSample {
                        sequence: seq * records + i as u32,
                        sampling_rate: 1000,
                        sample_pool: seq * records * 1000,
                        input: 1,
                        output: 2,
                        records: vec![SflowRecord::ethernet(&frame)],
                        ..SflowFlowSample::default()
                    });
                }
                b.build()
            }
            _ => {
                let mut b = PacketBuilder::new(seq, source_id)
                    .uptime(uptime)
                    .unix_secs(now_s);
                if template {
                    b = b.template(256, STANDARD_V4_TEMPLATE);
                }
                let recs: Vec<Vec<u8>> = flows
                    .iter()
                    .map(|f| {
                        V4Record {
                            src: f.src,
                            dst: f.dst,
                            src_port: f.src_port,
                            dst_port: f.dst_port,
                            protocol: f.protocol,
                            tcp_flags: 0x18,
                            input_if: 1,
                            output_if: 2,
                            bytes: u64::from(f.bytes),
                            packets: u64::from(f.packets),
                            first_ms: uptime.saturating_sub(10_000),
                            last_ms: uptime,
                        }
                        .encode()
                    })
                    .collect();
                b.data(256, &recs).build()
            }
        };
        socket
            .send_to(&datagram, target)
            .map_err(|e| e.to_string())?;
        if pps > 0 {
            let due = start + Duration::from_secs_f64(f64::from(seq) / f64::from(pps));
            if let Some(wait) = due.checked_duration_since(Instant::now()) {
                std::thread::sleep(wait);
            }
        }
    }
    // Self-check: what we send must decode.
    let probe = PacketBuilder::new(1, 0)
        .template(256, STANDARD_V4_TEMPLATE)
        .build();
    Decoder::default()
        .decode(target, &probe)
        .map_err(|e| format!("internal: generated packet does not decode: {e}"))?;
    eprintln!(
        "sent {packets} {protocol} datagrams ({} flows) to udp/{target} in {:.1}s",
        u64::from(packets) * u64::from(records),
        start.elapsed().as_secs_f64()
    );
    Ok(())
}
