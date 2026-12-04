//! Command-line argument parsing (clap).

use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(version, about = "kdt — Kubernetes Diagnostic Tools")]
pub struct Args {
    #[arg(short = 'n', long)]
    pub namespace: Option<String>,

    #[arg(short = 'A', long)]
    pub all_namespaces: bool,

    #[arg(long)]
    pub context: Option<String>,

    #[arg(long, default_value_t = 5000)]
    pub buffer_size: usize,

    /// Measure the real width of the UI glyphs in this terminal, then exit.
    #[arg(long)]
    pub probe_glyphs: bool,

    /// Show the configuration as kdt reads it (layer, variables, templates, secret sources), never
    /// a secret value, then exit; non-zero when something is wrong.
    #[arg(long)]
    pub check_config: bool,

    /// Read one `secret:` reference and print its length, never its value, then exit.
    #[arg(long, value_name = "REFERENCE")]
    pub check_secret: Option<String>,
}