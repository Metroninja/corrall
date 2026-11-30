//! Corrall: multi-account Claude proxy with quota-based rotation.

use corrall::*;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use parking_lot::RwLock;

use cli::{Cli, Command, ServerArgs};
use config::{Config, State};
use pools::Pools;
use proxy::server::{Ctx, CtxInner, Metrics};

fn init_logging(json: bool, to_stderr_only: bool) {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_env("CORRALL_LOG").unwrap_or_else(|_| EnvFilter::new("info,hyper=warn,rustls=warn,reqwest=warn"));
    let builder = fmt().with_env_filter(filter).with_target(false).with_writer(std::io::stderr);
    let _ = to_stderr_only;
    if json {
        let _ = builder.json().try_init();
    } else {
        let _ = builder.compact().try_init();
    }
}

fn main() {
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
    let result = rt.block_on(dispatch(cli));
    if let Err(e) = result {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn dispatch(cli: Cli) -> Result<()> {
    let json_logs = cli.log_format == "json";
    // Bare `corrall` in a terminal means "show me the dashboard": the one of
    // the server already running when there is one, a new server's otherwise.
    let command = match cli.command {
        Some(c) => c,
        None if std::io::IsTerminal::is_terminal(&std::io::stdout()) && running_server().await => Command::Attach(cli::AttachArgs::default()),
        None => Command::Server(ServerArgs::default()),
    };
    match command {
        Command::Server(args) => {
            let interactive = !args.headless && std::io::IsTerminal::is_terminal(&std::io::stdout());
            if !interactive {
                init_logging(json_logs, true);
            }
            server(args, interactive).await
        }
        Command::Login(a) => {
            init_logging(json_logs, true);
            cli::login(a).await
        }
        Command::Import(a) => {
            init_logging(json_logs, true);
            cli::import(a).await
        }
        Command::ImportClaudeacrobat(a) => {
            init_logging(json_logs, true);
            cli::import_claudeacrobat(a).await
        }
        Command::Accounts { verbose, pool } => cli::accounts(verbose, pool),
        Command::Status { json, color, sessions } => cli::status(json, &color, sessions).await,
        Command::Attach(a) => attach::run(a).await,
        Command::Switch { name, pool } => cli::switch(name, pool).await,
        Command::Remove { name, pool } => cli::remove(name, pool).await,
        Command::Disable { name, pool } => cli::set_disabled(name, true, pool).await,
        Command::Enable { name, pool } => cli::set_disabled(name, false, pool).await,
        Command::Priority { name, value, first, last, pool } => cli::priority(name, value, first, last, pool).await,
        Command::Threshold { value, pool } => cli::threshold(value, pool).await,
        Command::Distribute { value, pool } => cli::distribute(value, pool).await,
        Command::Probe { value, pool } => cli::probe(value, pool).await,
        Command::Warmup { value } => cli::warmup(value).await,
        Command::Expiry { value, tolerance, preempt, pool } => cli::expiry(value, tolerance, preempt, pool).await,
        Command::SoonestReset { value, pool } => cli::soonest_reset(value, pool).await,
        Command::Titles { value } => cli::titles(value).await,
        Command::Identity { value } => cli::identity(value).await,
        Command::Route { cmd, pool } => cli::route(cmd, pool).await,
        Command::Pool { cmd } => cli::pool(cmd).await,
        Command::Env(a) => cli::env(a),
        Command::Run(a) => cli::run(a).await,
        Command::Setup { cmd } => cli::setup(cmd).await,
        Command::CaPath => cli::ca_path(),
        Command::Config { cmd } => cli::config_cmd(cmd),
        Command::Service { cmd } => service::run(cmd),
        Command::Gnome { cmd } => gnome::run(cmd),
        Command::Update(a) => update::run(&a).await,
        Command::Api { path, account, pool } => cli::api(path, account, pool).await,
    }
}

/// Whether the configured address already has a corrall server on it.
async fn running_server() -> bool {
    match Config::load() {
        Ok(Some(cfg)) => attach::server_running(&cfg).await,
        // No config, or one that will not load: `server` says what is wrong.
        _ => false,
    }
}

async fn server(args: ServerArgs, interactive: bool) -> Result<()> {
    // Interactive runs install no stderr subscriber (it would fight the
    // terminal); WARN and above are forwarded into the TUI's activity pane
    // instead, and the channel exists from here so nothing said during
    // start-up is lost.
    let (activity_tx, _) = tokio::sync::broadcast::channel(512);
    if interactive {
        tui::install_tracing(activity_tx.clone());
    }
    let mut cfg = Config::load_or_create()?;
    if let Some(dir) = &args.log_to {
        cfg.log_dir = Some(dir.clone());
    }
    cli::apply_listen_override(&mut cfg, args.listen.as_deref(), args.port)?;
    upstream::init(&cfg)?;
    let bind = proxy::server::parse_bind(&cfg.bind_host(), cfg.proxy.port)?;
    if !security::is_loopback_ip(bind.ip()) {
        tracing::warn!("binding {bind}: remote clients must present proxy.apiKey; put a TLS terminator in front on untrusted networks");
    }
    // Bind first: if the port is taken there is nothing for this process to
    // do, and starting the prober, warmer and state saver anyway would put a
    // second fleet on the same accounts and the same state file.
    let listener = proxy::server::bind(bind).await?;

    let pools = Pools::new(&cfg);
    match State::load() {
        Ok(Some(st)) => pools.restore_state(&st),
        Ok(None) => {}
        Err(e) => tracing::warn!("state file ignored: {e}"),
    }
    if pools.account_count() == 0 {
        tracing::warn!("no usable accounts configured; run `corrall login` (the server will serve them after a reload)");
    } else {
        // Pick each pool's active account at boot, as the original does, so
        // status shows them before the first request arrives.
        for (_, m) in pools.each() {
            let _ = m.select(&manager::SelectRequest { allow_probe: false, ..Default::default() });
        }
    }

    let logger = cfg.log_dir.as_deref().and_then(|d| proxy::log::RequestLogger::new(d, cfg.log_level, cfg.log_max_body_bytes));
    if let Some(l) = &logger {
        l.sweep(cfg.log_retention_hours);
    }
    let prober = prober::Prober::new(pools.clone());
    let warmer = warmer::Warmer::new(pools.clone(), cfg.dial_authority(), &cfg.proxy.api_key, cfg.warmup_seconds);
    let titles = titles::Titles::new(&cfg.session_titles);

    let ctx_cell: Arc<parking_lot::Mutex<Option<Ctx>>> = Arc::new(parking_lot::Mutex::new(None));
    let reload: Box<dyn Fn() -> Result<usize> + Send + Sync> = {
        let pools = pools.clone();
        let prober = prober.clone();
        let warmer = warmer.clone();
        let titles = titles.clone();
        let cell = ctx_cell.clone();
        let (listen, port) = (args.listen.clone(), args.port);
        Box::new(move || {
            let mut cfg = Config::load()?.context("config file disappeared")?;
            // The listener is already bound; re-applying the override keeps the
            // config everything else reads agreeing with the address in use.
            cli::apply_listen_override(&mut cfg, listen.as_deref(), port)?;
            // Per-pool probe intervals ride along on each manager; the kick
            // only cuts the prober's tick short so an account a login just
            // added is probed now rather than a few seconds from now.
            let added = pools.sync_config(&cfg);
            prober.kick();
            warmer.set_interval(cfg.warmup_seconds);
            warmer.set_api_key(&cfg.proxy.api_key);
            titles.configure(&cfg.session_titles);
            if let Some(ctx) = cell.lock().clone() {
                ctx.set_config(cfg);
                *ctx.tls.write() = None;
            }
            Ok(added)
        })
    };
    let ctx = Ctx(Arc::new(CtxInner {
        pools: pools.clone(),
        config: RwLock::new(Arc::new(cfg.clone())),
        logger: logger.clone(),
        activity: activity_tx.clone(),
        reload: Some(reload),
        prober: Some(prober.clone()),
        metrics: Metrics::default(),
        tls: RwLock::new(None),
        titles: titles.clone(),
        oauth_flows: Default::default(),
        history: Default::default(),
    }));
    *ctx_cell.lock() = Some(ctx.clone());

    // Pre-mint the MITM chain so the first CONNECT does not pay for it.
    if let Err(e) = ctx.tls_config() {
        tracing::warn!("MITM disabled until certificates can be written: {e}");
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Listener.
    let srv = tokio::spawn(proxy::server::serve(ctx.clone(), listener, shutdown_rx.clone()));

    // Background: prober, state saver, log sweeper, signals.
    tokio::spawn(prober.clone().run());
    tokio::spawn(warmer.clone().run());
    // Notify-only release check: once shortly after start, then daily. It only
    // records the tag for status/TUI; nothing is ever installed by itself.
    if cfg.update_check && std::env::var_os("CORRALL_DISABLE_UPDATE_CHECK").is_none() {
        // Daemon-wide fact, recorded on the default pool: that is the section
        // the status document flattens onto its top level.
        let manager = pools.default();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(20)).await;
            loop {
                if let Ok(Some(tag)) = tokio::task::spawn_blocking(update::latest_tag_quiet).await {
                    if matches!(update::compare(update::current_version(), &tag), update::Ordering::Upgrade | update::Ordering::Major) {
                        manager.set_update_available(Some(tag));
                    } else {
                        manager.set_update_available(None);
                    }
                }
                tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
            }
        });
    }
    {
        let pools = pools.clone();
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        if let Err(e) = pools.export_state().save() { tracing::warn!("state save failed: {e}"); }
                    }
                    _ = rx.changed() => break,
                }
            }
        });
    }
    if let Some(l) = logger.clone() {
        let hours = cfg.log_retention_hours;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(600));
            loop {
                tick.tick().await;
                l.sweep(hours);
            }
        });
    }
    {
        let tx = shutdown_tx.clone();
        tokio::spawn(async move {
            let ctrl_c = tokio::signal::ctrl_c();
            #[cfg(unix)]
            {
                let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
                tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
            }
            #[cfg(not(unix))]
            {
                let _ = ctrl_c.await;
            }
            let _ = tx.send(true);
        });
    }
    // Forward every pool's log lines into the activity stream.
    {
        let mut ev = pools.events.subscribe();
        let tx = activity_tx.clone();
        tokio::spawn(async move {
            while let Ok(m) = ev.recv().await {
                let _ = tx.send(proxy::server::Activity::Log(m));
            }
        });
    }

    let activity_file = args
        .activity_log
        .as_ref()
        .map(|p| {
            let f = std::fs::OpenOptions::new().create(true).append(true).open(p)?;
            security::set_mode(std::path::Path::new(p), 0o600);
            Ok::<_, std::io::Error>(f)
        })
        .transpose()
        .context("opening --activity-log")?;

    let pool_note = match pools.names().len() {
        0 | 1 => String::new(),
        n => format!(", {n} pools"),
    };
    tracing::info!(
        "Corrall v{} listening on http://{bind} ({} accounts{pool_note}){}",
        env!("CARGO_PKG_VERSION"),
        pools.account_count(),
        if interactive { "" } else { " [headless]" }
    );
    if interactive {
        let t = tui::Tui::new(tui::Backend::Local { ctx: ctx.clone(), prober: prober.clone() }, activity_file);
        let mut tx = shutdown_tx.clone();
        t.run(std::mem::replace(&mut tx, shutdown_tx.clone())).await?;
    } else {
        // Headless: print activity lines to stderr (and the file).
        let mut rx = activity_tx.subscribe();
        let mut file = activity_file;
        let mut sd = shutdown_rx.clone();
        // What each open request is, so the line that ends it says whose it
        // was without a search back through the log for its id.
        let mut open: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        loop {
            tokio::select! {
                Ok(a) = rx.recv() => {
                    let line = match a {
                        proxy::server::Activity::Start { id, method, path, model, session, client, bytes, tools, .. } => {
                            let label = ctx.titles.label(session.as_deref(), quota::now_ms());
                            let who = format!("{}{label}", client.map(|c| format!("[{c}] ")).unwrap_or_default());
                            let model = model.map(|m| format!(" ({m})")).unwrap_or_default();
                            if open.len() >= 4096 {
                                open.clear();
                            }
                            open.insert(id.clone(), format!("{who}{model}").trim().to_string());
                            let tools = tools.map(|n| format!(", {n} tools in full")).unwrap_or_default();
                            format!("→ {id} {who} {method} {path}{model} [{}{tools}]", proxy::server::body_size(bytes))
                        }
                        proxy::server::Activity::Account { .. } | proxy::server::Activity::Past { .. } | proxy::server::Activity::Missed { .. } => continue,
                        proxy::server::Activity::End { id, account, status, elapsed_ms, ok, tokens } => {
                            let what = open.remove(&id).filter(|w| !w.is_empty()).map(|w| format!(" {w}")).unwrap_or_default();
                            let used = tokens.map(|t| format!(" {}", t.note())).unwrap_or_default();
                            format!("{} {id}{what} → {account} {status} ({:.1}s){used}", if ok { "✓" } else { "✗" }, elapsed_ms as f64 / 1000.0)
                        }
                        proxy::server::Activity::Log(s) => s,
                    };
                    let line = security::safe_text(&line, 400);
                    tracing::info!("{line}");
                    if let Some(f) = &mut file { use std::io::Write; let _ = writeln!(f, "{} {line}", chrono::Local::now().format("%Y-%m-%dT%H:%M:%S")); }
                }
                _ = sd.changed() => { if *sd.borrow() { break; } }
            }
        }
    }

    // Shutdown: persist state.
    let _ = shutdown_tx.send(true);
    if let Err(e) = pools.export_state().save() {
        tracing::warn!("final state save failed: {e}");
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    tracing::info!("stopped");
    Ok(())
}
