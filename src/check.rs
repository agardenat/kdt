//! `--check-config` et `--check-secret` : ce que kdt lit de sa configuration, sans cluster ni
//! interface, pour vérifier une installation. Aucune valeur secrète n'est affichée : une clé d'API
//! est dite présente, une référence est montrée telle qu'écrite, un secret lu l'est par sa longueur.

use crate::config::{self, FileConfig};
use crate::kubeconfig::{self, Synced};
use crate::lang;

fn shown(path: &std::path::Path) -> String {
    let p = path.display().to_string();
    match std::env::var("HOME") {
        Ok(h) if !h.is_empty() && p.starts_with(&h) => format!("~{}", &p[h.len()..]),
        _ => p,
    }
}

fn presence(path: &std::path::Path) -> String {
    let st = lang::active();
    match path.exists() {
        true => shown(path),
        false => format!("{} ({})", shown(path), st.chk_absent),
    }
}

fn key_state(v: &Option<String>) -> String {
    let st = lang::active();
    match v.as_deref() {
        None => st.chk_absent.to_string(),
        Some(r) if crate::secretref::is_ref(r) => r.to_string(),
        Some(_) => st.chk_set.to_string(),
    }
}

/// The report, and whether anything is wrong.
pub async fn config_report() -> (String, bool) {
    let st = lang::active();
    let cfg: FileConfig = config::load();
    let mut problems: Vec<String> = config::invalid()
        .map(|(file, err)| lang::fill(st.msg_config_invalid, &[("file", &file.display().to_string()), ("err", &err)]))
        .into_iter()
        .collect();
    problems.extend(config::warnings());
    let synced = kubeconfig::sync(&cfg).await;
    problems.extend(kubeconfig::notice());
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    line(format!("config         {}", presence(&config::config_path())));
    line(format!("local          {}", presence(&config::local_path())));
    line(format!("secrets.env    {}", presence(&config::secrets_path())));
    match &synced {
        Synced::Off => {}
        Synced::Ready { file, contexts, updated } => {
            let mut what = lang::fill(st.chk_contexts, &[("n", &contexts.to_string())]);
            if *updated {
                what = format!("{what}, {}", st.chk_updated);
            }
            line(format!("kubeconfig     {}  {what}", shown(file)));
        }
        Synced::Failed { file, .. } => line(format!("kubeconfig     {}", presence(file))),
    }
    if let Some(s) = cfg.kubeconfig.as_ref().and_then(|k| k.source.as_ref()) {
        line(format!("  source       {s}"));
    }
    if let Some(d) = &cfg.templates_dir {
        line(format!("templates_dir  {d}"));
    }
    for p in &cfg.providers {
        line(format!("provider       {}  api_key: {}", p.name, key_state(&p.api_key)));
    }
    for s in &cfg.secrets {
        line(format!("secrets        {}  template: {}", s.name, s.template));
    }
    for j in &cfg.jumps {
        line(format!("jump           {}  contexts: {}", j.name, j.contexts.join(", ")));
        if let Some(e) = &j.error {
            line(format!("  ! {e}"));
            continue;
        }
        let first = match j.command.is_empty() {
            true => "sh".to_string(),
            false => j.command.join(" "),
        };
        line(format!("  1  {first}"));
        for (i, l) in j.then.iter().filter(|l| !l.trim().is_empty()).enumerate() {
            line(format!("  {}  {l}", i + 2));
        }
        if let Some(u) = &j.user {
            line(format!("  user           {u}"));
        }
        if let Some(r) = &j.remember_user {
            line(format!("  remember_user  {r}"));
        }
        for a in &j.answers {
            let from: Vec<String> = [("secret", &a.secret), ("remember", &a.remember)]
                .iter()
                .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}: {v}")))
                .collect();
            line(format!("  answers        {}  {}", a.pattern, from.join(", ")));
        }
    }
    if problems.is_empty() {
        line(st.chk_clean.to_string());
    }
    for p in &problems {
        line(format!("! {p}"));
    }
    let bad = !problems.is_empty() || cfg.jumps.iter().any(|j| j.error.is_some());
    (out, bad)
}

/// Read one reference and say how long the value is, never what it is.
pub async fn secret_report(reference: &str) -> (String, bool) {
    let st = lang::active();
    let _ = config::load();
    match crate::secretref::reveal(reference).await {
        Ok(v) => (lang::fill(st.chk_secret_ok, &[("reference", reference), ("len", &v.chars().count().to_string())]), false),
        Err(e) => (e, true),
    }
}
