//! Les kubeconfig que kdt lit : le sien, s'il est configuré, puis celui de tout le monde.
//!
//! La clé `kubeconfig` du fichier de configuration donne à kdt un fichier à lui, éventuellement
//! relu à chaque démarrage depuis une référence `secret:`. Le kubeconfig standard (`KUBECONFIG`,
//! sinon `~/.kube/config`) n'est jamais remplacé par cette lecture.
//!
//! # Deux ensembles, jamais fusionnés
//!
//! Un contexte est cherché dans le fichier de kdt, puis dans le kubeconfig standard, et résolu
//! entièrement dans celui des deux qui le déclare. Les fusionner à la manière de `KUBECONFIG`
//! donnerait à un contexte de l'un le user homonyme de l'autre : `admin` existe partout.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, Result};
use base64::Engine as _;
use kube::config::Kubeconfig;
use serde::Deserialize;

use crate::config::FileConfig;
use crate::{ctxalias, lang};

/// The `kubeconfig` key of the config file.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Where kdt keeps its own kubeconfig; `kubeconfig` next to the config file when absent.
    pub path: Option<String>,
    /// Where it is read from at startup: a `secret:` reference, YAML or base64.
    pub source: Option<String>,
}

/// What kdt does with kubectl's kubeconfig while a context is open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KubeContext {
    /// Declare `kdt-<context>` and make it the current context.
    #[default]
    Current,
    /// Declare it, and leave the current context alone.
    Declared,
    /// Write nothing.
    None,
}

// With a copy already there, a source that does not answer must not hold the startup for long.
const REFRESH_TIMEOUT: Duration = Duration::from_secs(5);
// Past this, the person is told what is being waited for.
const SILENT_FOR: Duration = Duration::from_secs(1);

static OWN: Mutex<Option<PathBuf>> = Mutex::new(None);
static NOTICE: Mutex<Option<String>> = Mutex::new(None);

/// What [`sync`] did with kdt's own file.
#[derive(Debug, Clone, PartialEq)]
pub enum Synced {
    /// No `kubeconfig` key: only the standard kubeconfig is read.
    Off,
    /// The file as it is now; `updated` when this run changed it.
    Ready { file: PathBuf, contexts: usize, updated: bool },
    /// The source was not read; `kept` when an earlier copy is still there to use.
    Failed { file: PathBuf, err: String, kept: bool },
}

/// kdt's own kubeconfig, once [`sync`] has run and the file exists.
pub fn own() -> Option<PathBuf> {
    OWN.lock().unwrap_or_else(|e| e.into_inner()).clone().filter(|p| p.is_file())
}

/// What went wrong in the last [`sync`], for the startup screen and the message bar.
pub fn notice() -> Option<String> {
    NOTICE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The standard files, in kubectl's merge order: `KUBECONFIG`, else `~/.kube/config`.
pub fn standard_files() -> Result<Vec<PathBuf>> {
    if let Some(v) = std::env::var_os("KUBECONFIG") {
        let paths: Vec<PathBuf> = std::env::split_paths(&v).filter(|p| !p.as_os_str().is_empty()).collect();
        if !paths.is_empty() {
            return Ok(paths);
        }
    }
    let home = std::env::home_dir().ok_or_else(|| anyhow!("no home directory"))?;
    Ok(vec![home.join(".kube").join("config")])
}

fn standard() -> Option<Kubeconfig> {
    Kubeconfig::read().map_err(|e| tracing::debug!("standard kubeconfig: {e}")).ok()
}

fn own_config() -> Option<Kubeconfig> {
    let file = own()?;
    Kubeconfig::read_from(&file).map_err(|e| tracing::warn!("{}: {e}", file.display())).ok()
}

fn declares(k: &Kubeconfig, context: &str) -> bool {
    k.contexts.iter().any(|c| c.name == context)
}

/// The kubeconfig a context is resolved in, and kdt's own file when that is the one.
pub fn lookup(context: &str) -> Option<(Kubeconfig, Option<PathBuf>)> {
    if let Some(k) = own_config().filter(|k| declares(k, context)) {
        return Some((k, own()));
    }
    standard().filter(|k| declares(k, context)).map(|k| (k, None))
}

/// Every context, kdt's own file first, without the `kdt-…` of running sessions.
pub fn contexts() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for k in [own_config(), standard()].into_iter().flatten() {
        for c in k.contexts.iter().filter(|c| !ctxalias::is_alias(c)) {
            if !out.contains(&c.name) {
                out.push(c.name.clone());
            }
        }
    }
    out
}

/// The context to open: the one asked for, else the current one of the standard kubeconfig, else
/// that of kdt's own file. A `kdt-…` stands for the context it was made from.
pub fn resolve(explicit: Option<&str>) -> Option<String> {
    let docs: Vec<_> = standard_files().unwrap_or_default().iter().filter_map(|f| ctxalias::read(f).ok()).collect();
    match explicit {
        Some(name) => Some(ctxalias::origin(&docs, name).unwrap_or_else(|| name.to_string())),
        None => ctxalias::current(&docs).or_else(|| own_config()?.current_context.filter(|c| !c.is_empty())),
    }
}

/// Read the source again and bring kdt's own file up to date. A source that fails leaves an
/// earlier copy in place.
pub async fn sync(cfg: &FileConfig) -> Synced {
    let synced = sync_to(cfg).await;
    let st = lang::active();
    let (own, notice) = match &synced {
        Synced::Off => (None, None),
        Synced::Ready { file, .. } => (Some(file.clone()), None),
        Synced::Failed { file, err, kept } => {
            let text = if *kept { st.msg_kubeconfig_kept } else { st.msg_kubeconfig_missing };
            let shown = file.display().to_string();
            (kept.then(|| file.clone()), Some(lang::fill(text, &[("file", &shown), ("err", err)])))
        }
    };
    *OWN.lock().unwrap_or_else(|e| e.into_inner()) = own;
    *NOTICE.lock().unwrap_or_else(|e| e.into_inner()) = notice;
    synced
}

async fn sync_to(cfg: &FileConfig) -> Synced {
    let Some(settings) = &cfg.kubeconfig else { return Synced::Off };
    let st = lang::active();
    let file = match &settings.path {
        Some(p) => crate::config::home_relative(p),
        None => crate::config::config_path().with_file_name("kubeconfig"),
    };
    let failed = |err: String, kept: bool| Synced::Failed { file: file.clone(), err, kept };
    // Writing there would replace the person's own kubeconfig.
    if standard_files().unwrap_or_default().iter().any(|f| same_file(f, &file)) {
        return failed(st.msg_kubeconfig_is_standard.to_string(), false);
    }
    let existing = std::fs::read_to_string(&file).ok();
    let kept = existing.as_deref().and_then(|t| count(t).ok());
    let Some(source) = &settings.source else {
        return match kept {
            Some(contexts) => Synced::Ready { file, contexts, updated: false },
            None => failed(st.msg_kubeconfig_unreadable.to_string(), false),
        };
    };
    let text = match fetch(source, kept.is_some()).await.and_then(|raw| decode(&raw)) {
        Ok(t) => t,
        Err(e) => return failed(e, kept.is_some()),
    };
    let contexts = count(&text).unwrap_or(0);
    if existing.as_deref() == Some(text.as_str()) {
        return Synced::Ready { file, contexts, updated: false };
    }
    match write_private(&file, &text) {
        Ok(()) => Synced::Ready { file, contexts, updated: true },
        Err(e) => failed(e.to_string(), kept.is_some()),
    }
}

async fn fetch(source: &str, has_copy: bool) -> Result<String, String> {
    let st = lang::active();
    if !crate::secretref::is_ref(source) {
        return Err(lang::fill(st.sec_bad_ref, &[("reference", source)]));
    }
    let told = async {
        tokio::time::sleep(SILENT_FOR).await;
        eprintln!("{}", lang::fill(st.msg_kubeconfig_reading, &[("source", source)]));
        std::future::pending::<()>().await
    };
    let read = async {
        match has_copy {
            false => crate::secretref::reveal(source).await,
            true => match tokio::time::timeout(REFRESH_TIMEOUT, crate::secretref::reveal(source)).await {
                Ok(r) => r,
                Err(_) => {
                    let secs = REFRESH_TIMEOUT.as_secs().to_string();
                    Err(lang::fill(st.sec_timeout, &[("reference", source), ("secs", &secs)]))
                }
            },
        }
    };
    tokio::select! {
        r = read => r,
        _ = told => unreachable!("never resolves"),
    }
}

// How many contexts a kubeconfig declares; one that declares none is not one.
fn count(text: &str) -> Result<usize, String> {
    match Kubeconfig::from_yaml(text) {
        Ok(k) if !k.contexts.is_empty() => Ok(k.contexts.len()),
        _ => Err(lang::active().msg_kubeconfig_unreadable.to_string()),
    }
}

// YAML as is, or base64 of it: secret stores hold either.
fn decode(raw: &str) -> Result<String, String> {
    let unreadable = match count(raw) {
        Ok(_) => return Ok(one_final_newline(raw)),
        Err(e) => e,
    };
    let compact: String = raw.split_whitespace().collect();
    let text = base64::engine::general_purpose::STANDARD
        .decode(compact)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or(unreadable)?;
    count(&text).map(|_| one_final_newline(&text))
}

// The source's own is lost on the way, and the file is compared with what is read next time.
fn one_final_newline(text: &str) -> String {
    format!("{}\n", text.trim_end())
}

fn same_file(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

// Written aside then renamed: two kdt starting together never read half a file.
fn write_private(file: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&tmp, file));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    const KC: &str = "apiVersion: v1\nkind: Config\nclusters:\n- {name: a, cluster: {server: 'https://a'}}\ncontexts:\n- {name: a, context: {cluster: a, user: a}}\nusers:\n- {name: a, user: {token: t}}\n";

    #[test]
    fn yaml_and_wrapped_base64_are_read_and_anything_else_refused() {
        assert_eq!(decode(KC).unwrap(), KC);
        let b64 = base64::engine::general_purpose::STANDARD.encode(KC);
        let wrapped = b64.as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n");
        assert_eq!(decode(&wrapped).unwrap(), KC);
        assert!(decode("not a kubeconfig").is_err());
        assert!(decode("apiVersion: v1\nkind: Config\ncontexts: []\n").is_err());
    }

    #[tokio::test]
    async fn the_source_fills_the_file_and_its_failure_keeps_the_copy() {
        use crate::templates::tests::{tpl, Fixed};
        use std::os::unix::fs::PermissionsExt;
        let _turn = crate::secretref::test_guard().await;
        let dir = std::env::temp_dir().join(format!("kdt-kubeconfig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("remote"), KC).unwrap();
        let cat = tpl("name: cat\nkind: secrets\nsecrets:\n  command: [cat, '{{ref}}']\n");
        crate::secretref::register(&serde_yaml::from_str::<Vec<_>>("- {name: f, template: cat}").unwrap(), &Fixed(vec![cat]));
        let own = dir.join("own");
        let cfg = |remote: &str| FileConfig {
            kubeconfig: Some(Settings {
                path: Some(own.display().to_string()),
                source: Some(format!("secret:f:{}", dir.join(remote).display())),
            }),
            ..FileConfig::default()
        };
        assert!(matches!(sync_to(&cfg("absent")).await, Synced::Failed { kept: false, .. }));
        assert!(!own.exists());
        assert_eq!(sync_to(&cfg("remote")).await, Synced::Ready { file: own.clone(), contexts: 1, updated: true });
        assert_eq!(std::fs::read_to_string(&own).unwrap(), KC);
        assert_eq!(std::fs::metadata(&own).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(sync_to(&cfg("remote")).await, Synced::Ready { file: own.clone(), contexts: 1, updated: false });
        std::fs::write(dir.join("broken"), "nope").unwrap();
        assert!(matches!(sync_to(&cfg("broken")).await, Synced::Failed { kept: true, .. }));
        assert_eq!(std::fs::read_to_string(&own).unwrap(), KC);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_standard_kubeconfig_is_never_a_target() {
        let standard = standard_files().unwrap().remove(0);
        let cfg = FileConfig {
            kubeconfig: Some(Settings { path: Some(standard.display().to_string()), source: Some("secret:f:x".into()) }),
            ..FileConfig::default()
        };
        assert!(matches!(sync_to(&cfg).await, Synced::Failed { kept: false, .. }));
    }
}
