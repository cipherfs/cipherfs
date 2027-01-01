#![allow(clippy::print_stdout)]
//! The CLI has one process-wide invocation. A worker may report from any thread.
use agent_first_data::{
    Event, OutputFormat,
    cli::{OutputTo, ProcessEmitter},
    json_progress, json_result,
};
use cipherfs::diagnostics;
use serde_json::{Value, json};
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Instant;

struct Report {
    format: OutputFormat,
    destination: OutputTo,
    action: String,
    started: Instant,
    pending: Mutex<Option<Value>>,
    output_failed: AtomicBool,
}

static REPORT: OnceLock<Report> = OnceLock::new();

pub fn start(format: OutputFormat, destination: OutputTo, action: String) {
    let _ = REPORT.set(Report {
        format,
        destination,
        action,
        started: Instant::now(),
        pending: Mutex::new(None),
        output_failed: AtomicBool::new(false),
    });
}

pub fn enabled() -> bool {
    REPORT.get().is_some()
}

fn emitter() -> ProcessEmitter {
    let (dest, format) = REPORT
        .get()
        .map_or((OutputTo::Split, OutputFormat::Json), |r| {
            (r.destination, r.format)
        });
    ProcessEmitter::from_output_to(dest, format).with_redactor(diagnostics::redactor())
}

pub fn failure(code: &str, message: &str, exit: u8) -> u8 {
    emitter().finish(diagnostics::error(code, message, false), exit)
}

pub fn terminal(event: Event) -> u8 {
    emitter().finish(event, 0)
}

pub fn finish() -> u8 {
    let Some(report) = REPORT.get() else { return 0 };
    if report.output_failed.load(Ordering::Relaxed) {
        return failure(
            "output_write_failed",
            "An event could not be written. Check the operation before retrying.",
            1,
        );
    }
    let mut result = json!({"code":"ok", "action":report.action});
    if let Some(value) = report
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        result["data"] = value;
    }
    terminal(
        json_result(result)
            .trace([("duration_ms", json!(report.started.elapsed().as_millis()))])
            .build(),
    )
}

/// Previously enveloped results keep a single protocol boundary.
pub fn result(payload: Value) {
    if enabled() {
        data(payload);
    } else {
        let _ = terminal(json_result(payload).build());
    }
}

// Hold only the last page until the command has also completed its close/flush.
// Earlier pages are observable even when a later operation fails.
pub fn data(value: Value) {
    if let Some(report) = REPORT.get() {
        let mut pending = report.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = pending.replace(value) {
            progress(json!({"message":"page", "data":previous}));
        }
    } else {
        println!("{}", diagnostics::redactor().value(&value));
    }
}

pub fn progress(payload: Value) {
    if let Some(report) = REPORT.get()
        && emitter()
            .emit(json_progress(payload).timestamp_now().build())
            .is_err()
    {
        report.output_failed.store(true, Ordering::Relaxed);
    }
}

pub fn line(args: std::fmt::Arguments<'_>, diagnostic: bool) {
    if !diagnostic && !enabled() {
        println!("{args}");
        return;
    }
    let text = args.to_string();
    if text.trim().is_empty() {
        return;
    }
    let message = agent_first_data::redact_urls_in_text(&text);
    if diagnostic {
        let mut output = if enabled() {
            emitter()
        } else {
            ProcessEmitter::from_output_to(OutputTo::Split, OutputFormat::Plain)
                .with_redactor(diagnostics::redactor())
        };
        if output
            .emit_log(agent_first_data::LogLevel::Warn, &message)
            .is_err()
            && let Some(report) = REPORT.get()
        {
            report.output_failed.store(true, Ordering::Relaxed);
        }
    } else {
        progress(json!({"message":message}));
    }
}

pub fn init_logging() -> Result<(), Box<dyn std::error::Error>> {
    use agent_first_data::tracing::AfdataLayer;
    use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};
    let filter = EnvFilter::builder()
        .with_default_directive(tracing::Level::INFO.into())
        .from_env_lossy();
    let format = REPORT.get().map_or(OutputFormat::Plain, |r| r.format);
    let mut layer = AfdataLayer::new(format, diagnostics::log_redactor());
    if REPORT
        .get()
        .is_some_and(|r| r.destination == OutputTo::Stdout)
    {
        layer = layer.with_writer(std::io::stdout);
    }
    tracing_subscriber::registry()
        .with(filter)
        .with(layer)
        .try_init()?;
    Ok(())
}

pub fn domain_failure(error: &(dyn std::error::Error + 'static)) -> u8 {
    let mut cause = Some(error);
    while let Some(e) = cause {
        if let Some(outcome) = e.downcast_ref::<diagnostics::OutcomeError>() {
            return emitter().finish(outcome.event(), 1);
        }
        if let Some(core) = e.downcast_ref::<cipherfs::core::Error>() {
            return failure(core.diagnostic_code(), &error.to_string(), 1);
        }
        if let Some(owner) = e.downcast_ref::<cipherfs::client::LocalApiError>() {
            return failure(&owner.code, &owner.message, 1);
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            let code = match io.kind() {
                ErrorKind::NotFound => "not_found",
                ErrorKind::PermissionDenied => "permission_denied",
                ErrorKind::AlreadyExists => "already_exists",
                ErrorKind::TimedOut => "timeout",
                _ => "io",
            };
            return failure(code, &error.to_string(), 1);
        }
        cause = e.source();
    }
    failure("command_failed", &error.to_string(), 1)
}
