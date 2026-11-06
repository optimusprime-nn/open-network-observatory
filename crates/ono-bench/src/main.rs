use clap::{Args, Parser, Subcommand, ValueEnum};
use ono_bench::{
    decode::{self, DecodeOptions},
    inventory::{self, InventoryOptions},
    pipeline::{self, PipelineOptions},
    rcvbuf::{self, RcvbufOptions},
    synth::Proto,
    sys::Environment,
};
use serde::Serialize;
use std::process::ExitCode;

/// Reproducible benchmarks for Open Network Observatory (loopback and
/// synthetic data only).
#[derive(Parser)]
#[command(name = "ono-bench", version)]
struct Cli {
    /// Print one JSON document instead of tables.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProtoArg {
    V5,
    V9,
    Ipfix,
    Sflow,
    /// All four, one per sender in turn.
    All,
}

fn protocols(p: ProtoArg) -> Vec<Proto> {
    match p {
        ProtoArg::V5 => vec![Proto::V5],
        ProtoArg::V9 => vec![Proto::V9],
        ProtoArg::Ipfix => vec![Proto::Ipfix],
        ProtoArg::Sflow => vec![Proto::Sflow],
        ProtoArg::All => Proto::ALL.to_vec(),
    }
}

#[derive(Subcommand)]
enum Command {
    /// Decoder throughput per protocol (single thread, no sockets or storage).
    Decode {
        #[arg(long, value_enum, default_value = "all")]
        protocol: ProtoArg,
        /// Datagrams decoded per protocol.
        #[arg(long, default_value_t = 200_000)]
        iterations: u64,
        /// Re-send v9/IPFIX templates every N datagrams (0: first only).
        #[arg(long, default_value_t = 20)]
        template_every: u64,
        /// Records per datagram (default: per protocol, MTU-sized).
        #[arg(long)]
        flows_per_packet: Option<usize>,
        /// Interleaved exporters (distinct source IDs / domains).
        #[arg(long, default_value_t = 1)]
        exporters: u32,
    },
    /// Loopback end to end: senders -> collector -> store -> SQLite.
    Pipeline(PipelineArgs),
    /// Seed N synthetic devices and time inventory queries.
    Inventory {
        /// Device counts to test, e.g. 1000,5000.
        #[arg(long, value_delimiter = ',', default_value = "1000,5000")]
        devices: Vec<u64>,
        #[arg(long, default_value_t = 5)]
        runs: usize,
    },
    /// Loss versus SO_RCVBUF using the collector's reception model on a
    /// socket2 socket (the collector itself cannot set SO_RCVBUF).
    Rcvbuf {
        /// Requested sizes in KiB; 0 = OS default.
        #[arg(long, value_delimiter = ',', default_value = "0,256,1024,4096,16384")]
        sizes_kib: Vec<usize>,
        #[arg(long, value_enum, default_value = "v9")]
        protocol: ProtoArg,
        #[arg(long, default_value_t = 1)]
        senders: u32,
        /// Total datagrams/s; 0 = flat out.
        #[arg(long, default_value_t = 0)]
        rate: u64,
        #[arg(long, default_value_t = 1)]
        burst: u64,
        #[arg(long, default_value_t = 3.0)]
        duration: f64,
        #[arg(long, default_value_t = 8192)]
        queue: usize,
    },
}

#[derive(Args)]
struct PipelineArgs {
    #[arg(long, value_enum, default_value = "v9")]
    protocol: ProtoArg,
    /// Sender threads (each a distinct exporter).
    #[arg(long, default_value_t = 1)]
    senders: u32,
    /// Total target datagrams/s; 0 = flat out. Default 1000 (100 with --smoke).
    #[arg(long)]
    rate: Option<u64>,
    /// Seconds of sending.
    #[arg(long, default_value_t = 10.0)]
    duration: f64,
    /// Datagrams sent back to back per scheduling slot.
    #[arg(long, default_value_t = 1)]
    burst: u64,
    /// Collector sockets (senders are spread across them).
    #[arg(long, default_value_t = 1)]
    sockets: usize,
    #[arg(long)]
    flows_per_packet: Option<usize>,
    #[arg(long, default_value_t = 20)]
    template_every: u64,
    /// Distinct flow keys cycled through (rollup cardinality).
    #[arg(long, default_value_t = 100_000)]
    active_flows: u64,
    /// Seed this many synthetic inventory devices first.
    #[arg(long, default_value_t = 0)]
    devices: u64,
    #[arg(long)]
    collector_queue: Option<usize>,
    #[arg(long)]
    store_queue: Option<usize>,
    #[arg(long)]
    batch_max: Option<usize>,
    #[arg(long)]
    batch_age_ms: Option<u64>,
    /// Store size budget in MiB (default: the store default, 2048).
    #[arg(long)]
    max_db_mib: Option<u64>,
    /// Repetitions of each read query after ingestion (0: skip).
    #[arg(long, default_value_t = 5)]
    query_runs: usize,
    /// Timeline sampling interval for latency.
    #[arg(long, default_value_t = 10)]
    sample_ms: u64,
    /// Low-rate CI check: every flow sent must be committed; exit 1 if not.
    #[arg(long)]
    smoke: bool,
    /// Raise the rate until loss > 0.1% or backlog, report the best rate.
    #[arg(long)]
    step: bool,
    #[arg(long, default_value_t = 1000)]
    start_pps: u64,
    #[arg(long, default_value_t = 2.0)]
    step_factor: f64,
    #[arg(long, default_value_t = 200_000)]
    max_pps: u64,
    /// Bisection rounds between the last good and first bad step.
    #[arg(long, default_value_t = 2)]
    refine: u32,
}

impl PipelineArgs {
    fn options(&self) -> PipelineOptions {
        let d = PipelineOptions::default();
        let default_rate = if self.smoke { 100 } else { 1000 };
        PipelineOptions {
            protocols: protocols(self.protocol),
            senders: self.senders,
            rate_pps: match self.rate.unwrap_or(default_rate) {
                0 => None,
                r => Some(r),
            },
            duration_s: self.duration,
            burst: self.burst,
            sockets: self.sockets,
            flows_per_packet: self.flows_per_packet,
            template_every: self.template_every,
            active_flows: self.active_flows,
            devices: self.devices,
            collector_queue: self.collector_queue.unwrap_or(d.collector_queue),
            store_queue: self.store_queue.unwrap_or(d.store_queue),
            batch_max: self.batch_max.unwrap_or(d.batch_max),
            batch_age_ms: self.batch_age_ms.unwrap_or(d.batch_age_ms),
            max_db_bytes: self.max_db_mib.map_or(d.max_db_bytes, |m| m * 1024 * 1024),
            query_runs: self.query_runs,
            sample_ms: self.sample_ms,
        }
    }
}

#[derive(Serialize)]
struct JsonOut<T: Serialize> {
    benchmark: &'static str,
    environment: Environment,
    options: serde_json::Value,
    results: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn emit<T: Serialize>(
    json: bool,
    name: &'static str,
    env: &Environment,
    options: serde_json::Value,
    results: T,
    error: Option<String>,
) {
    if json {
        let out = JsonOut {
            benchmark: name,
            environment: env.clone(),
            options,
            results,
            error,
        };
        match serde_json::to_string_pretty(&out) {
            Ok(s) => println!("{s}"),
            Err(e) => eprintln!("json: {e}"),
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let env = Environment::detect();
    if cli.json {
        if env.is_debug() {
            env.warn_debug();
        }
    } else {
        env.print();
    }
    let result = match &cli.command {
        Command::Decode {
            protocol,
            iterations,
            template_every,
            flows_per_packet,
            exporters,
        } => {
            let opts = DecodeOptions {
                protocols: protocols(*protocol),
                datagrams: *iterations,
                template_every: *template_every,
                flows_per_packet: *flows_per_packet,
                exporters: *exporters,
            };
            let r = decode::run(&opts);
            if !cli.json {
                decode::print(&r);
            }
            let o = serde_json::json!({
                "iterations": iterations, "template_every": template_every,
                "flows_per_packet": flows_per_packet, "exporters": exporters,
            });
            emit(cli.json, "decode", &env, o, &r, None);
            Ok(())
        }
        Command::Pipeline(args) => run_pipeline(&cli, &env, args),
        Command::Inventory { devices, runs } => {
            let opts = InventoryOptions {
                devices: devices.clone(),
                runs: *runs,
            };
            let r = inventory::run(&opts);
            let o = serde_json::json!({ "devices": devices, "runs": runs });
            match r {
                Ok(r) => {
                    if !cli.json {
                        inventory::print(&r);
                    }
                    emit(cli.json, "inventory", &env, o, &r, None);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        Command::Rcvbuf {
            sizes_kib,
            protocol,
            senders,
            rate,
            burst,
            duration,
            queue,
        } => {
            let opts = RcvbufOptions {
                sizes: sizes_kib.iter().map(|k| k * 1024).collect(),
                proto: protocols(*protocol)[0],
                senders: *senders,
                rate_pps: Some(*rate).filter(|&r| r > 0),
                burst: *burst,
                duration_s: *duration,
                queue: *queue,
            };
            rcvbuf::run(&opts).map(|r| {
                if !cli.json {
                    rcvbuf::print(&opts, &r);
                }
                let o = serde_json::json!({
                    "sizes_kib": sizes_kib, "protocol": opts.proto, "senders": senders,
                    "rate": rate, "burst": burst, "duration": duration, "queue": queue,
                });
                emit(cli.json, "rcvbuf", &env, o, &r, None);
            })
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ono-bench: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_pipeline(cli: &Cli, env: &Environment, args: &PipelineArgs) -> Result<(), String> {
    let opts = args.options();
    let o = serde_json::to_value(&opts).unwrap_or_default();
    if args.step {
        let report = pipeline::step(
            &opts,
            args.start_pps,
            args.step_factor,
            args.max_pps,
            args.refine,
            |s| {
                if !cli.json {
                    eprintln!(
                        "  step {} pps: loss {:.3}%, drain {:.2} s, sustained {}",
                        s.target_pps.unwrap_or(0),
                        s.loss_pct,
                        s.drain_seconds,
                        s.sustained
                    );
                }
            },
        )?;
        if !cli.json {
            pipeline::print_steps(&report);
        }
        emit(cli.json, "pipeline-step", env, o, &report, None);
        return Ok(());
    }
    let r = pipeline::run(&opts)?;
    if !cli.json {
        pipeline::print(&r);
    }
    let smoke = args.smoke.then(|| pipeline::check_smoke(&r));
    let error = smoke.as_ref().and_then(|s| s.clone().err());
    emit(cli.json, "pipeline", env, o, &r, error.clone());
    match smoke {
        Some(Ok(())) => {
            if !cli.json {
                println!("smoke: OK, {} flows sent and committed", r.flows_committed);
            }
            Ok(())
        }
        Some(Err(e)) => Err(e),
        None => Ok(()),
    }
}
