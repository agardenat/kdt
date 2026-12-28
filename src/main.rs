//! Point d'entrée du TUI : construit le client, installe les journaux, lance l'interface.
//!
//! Tout le métier vit dans la bibliothèque du même crate — voir `lib.rs`. Ce fichier n'a que ce
//! qu'un binaire a de particulier : l'allocateur, les journaux, et l'ordre de démarrage.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use kdt::nsscope::NsScope;
use kdt::{ai, cli, config, events, glyphs, kubeconfig, lang, ui};

// Resolve the log file path: explicit env var, then XDG state dir, HOME, finally /tmp.
fn log_file_path() -> PathBuf {
    if let Ok(p) = std::env::var("KDT_LOG").or_else(|_| std::env::var("KEV_LOG")) {
        return PathBuf::from(p);
    }
    if let Ok(home) = std::env::var("XDG_STATE_HOME") {
        return PathBuf::from(home).join("kdt").join("kdt.log");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local").join("state").join("kdt").join("kdt.log");
    }
    PathBuf::from("/tmp/kdt.log")
}

fn init_logging() {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let path = log_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(file) = std::fs::File::options().create(true).append(true).open(&path) {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::sync::Mutex::new(file))
            .with_ansi(false)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::sink)
            .try_init();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // rustls 0.23 requires a process-wide crypto provider to be installed before any TLS use.
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("failed to install rustls ring CryptoProvider");

    init_logging();

    let args = cli::Args::parse();

    // Resolved here rather than in the TUI: `--probe-glyphs` prints and exits without ever building
    // an App, and it still has to print in the user's language.
    let file_config = config::load();
    lang::set_active(
        config::initial_language(&file_config)
            .or_else(config::system_language)
            .unwrap_or(ai::AiLanguage::Fr),
    );

    // Terminal characterisation: asks no cluster for anything.
    if args.probe_glyphs {
        glyphs::print_report()?;
        return Ok(());
    }
    if let Some(cli::Command::Login) = args.command {
        std::process::exit(i32::from(!kdt::login::run().await));
    }
    if let Some(cli::Command::Init { dry_run }) = args.command {
        std::process::exit(i32::from(!kdt::init::run(dry_run)));
    }
    if args.check_config {
        let (report, bad) = kdt::check::config_report().await;
        print!("{report}");
        std::process::exit(i32::from(bad));
    }
    if let Some(reference) = &args.check_secret {
        let (report, bad) = kdt::check::secret_report(reference).await;
        println!("{report}");
        std::process::exit(i32::from(bad));
    }

    // Resolved once and named everywhere after: the current context moves as kdt instances open and
    // close, and what this session shells out to must keep to its own cluster.
    kubeconfig::sync(&file_config).await;
    let context = kubeconfig::resolve(args.context.as_deref());
    let (client, api_url) = kdt::build_client(context.as_deref()).await?;
    let ns = match &args.namespace {
        Some(n) if !args.all_namespaces => NsScope::parse(n),
        _ => NsScope::All,
    };
    let app = new_app(client, api_url, context, ns, args.buffer_size, file_config);

    // A namespace belongs to the cluster it was typed for: the next context opens on all of them.
    // The config file is read again because `L` writes the language to it during the session.
    let buffer_size = args.buffer_size;
    ui::run(app, move |sw| {
        new_app(sw.client, sw.api_url, Some(sw.context), NsScope::All, buffer_size, config::load())
    })
    .await
}

fn new_app(
    client: kube::Client,
    api_url: String,
    context: Option<String>,
    ns: NsScope,
    buffer_size: usize,
    file_config: config::FileConfig,
) -> ui::App {
    let (ctx_label, cluster_label) = kdt::resolve_context_labels(context.as_deref());
    let buffer = events::new_buffer();
    let log_state = events::new_log_state();
    let status_state = events::new_status_state();
    let watcher = events::spawn_watcher(client.clone(), ns.clone(), buffer.clone(), buffer_size);
    let ai_state = ai::new_ai_state();
    ui::App::new(buffer, ns, ctx_label, cluster_label, api_url, client, log_state, status_state, ai_state, watcher, buffer_size, file_config, context)
}
