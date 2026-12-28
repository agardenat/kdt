//! Optional YAML config file: AI providers (OpenAI-compatible endpoints), UI language, jump hosts.
//! The file may hold API keys in plaintext, so its filesystem permissions are the user's
//! responsibility.
//!
//! It used to be JSON. A `config.json` found where `config.yaml` is expected is converted once, at
//! the first launch of a version that reads YAML, and kept aside as `config.json.bak`. A path given
//! explicitly with a `.json` extension is still read as JSON.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::ai::AiLanguage;

#[derive(Debug, Clone, Deserialize)]
pub struct AiProvider {
    pub name: String,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub model: Option<String>,
    // Model context window in tokens (prompt + completion). When set, the AI prompt is trimmed to
    // fit so the request does not exceed the model's limit. None disables the global budget.
    pub context_window: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    pub openai_base_url: Option<String>,
    pub openai_api_key: Option<String>,
    pub openai_model: Option<String>,
    pub language: Option<String>,
    pub providers: Vec<AiProvider>,
    pub active_provider: Option<String>,
    // Extra namespaces treated as security-critical in the RBAC view, merged with the built-in list.
    pub critical_namespaces: Vec<String>,
    // Last state of the `²` fold: whether the top panel of a split view starts collapsed.
    pub hide_top_panel: Option<bool>,
    // Contexts reached through a jump host: see `jump.rs`.
    pub jumps: Vec<crate::jump::JumpConfig>,
    // Where the templates named by `jumps` and `secrets` are read: see `templates.rs`.
    pub templates_dir: Option<String>,
    // Sources the `secret:` references resolve against: see `secretref.rs`.
    pub secrets: Vec<crate::secretref::SourceConfig>,
    // A kubeconfig of kdt's own, read before the standard one: see `kubeconfig.rs`.
    pub kubeconfig: Option<crate::kubeconfig::Settings>,
    // What the standard kubeconfig says of the context on screen: see `ctxalias.rs`.
    pub kube_context: crate::kubeconfig::KubeContext,
    // What the `${VAR}` of this file are for, by name: what `kdt init` writes above each one.
    pub variables: std::collections::BTreeMap<String, String>,
}

// Load the config file, falling back to defaults when it is missing or malformed
// (a parse error is logged but never fatal).
pub fn load() -> FileConfig {
    read().0
}

/// The config file that `load` had to set aside, and why: a fallback nobody sees leaves jumps and
/// providers silently missing.
pub fn invalid() -> Option<(PathBuf, String)> {
    read().1
}

/// What the config file asks for and does not get, for the person to see: unset `${VAR}`, a
/// `secrets.env` other accounts can read. Built in the active language.
pub fn warnings() -> Vec<String> {
    let st = crate::lang::active();
    let secrets = secrets_path().display().to_string();
    let mut missing = Vec::new();
    let mut out = Vec::new();
    for w in read().2 {
        match w {
            Warning::MissingVar(v) => missing.push(v),
            Warning::SecretsOpen(p) => {
                let p = p.display().to_string();
                out.push(crate::lang::fill(st.msg_config_secrets_open, &[("file", &p)]));
            }
            Warning::Problem(e) => out.push(crate::lang::fill(st.msg_config_templates, &[("err", &e)])),
        }
    }
    if !missing.is_empty() {
        missing.sort();
        missing.dedup();
        let vars = missing.join(", ");
        out.insert(0, crate::lang::fill(st.msg_config_var_missing, &[("vars", &vars), ("file", &secrets)]));
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
enum Warning {
    MissingVar(String),
    SecretsOpen(PathBuf),
    Problem(String),
}

/// A `${VAR}` of the config file.
#[derive(Debug, Clone, PartialEq)]
pub struct Variable {
    pub name: String,
    pub description: Option<String>,
    // The named entries, or top-level keys, that use it.
    pub used_by: Vec<String>,
    // Only ever written `${VAR:-default}`.
    pub optional: bool,
    pub set: bool,
}

/// The variables the config file and its personal layer use, in the order they appear.
pub fn variables() -> Result<Vec<Variable>, (PathBuf, String)> {
    let Some((path, text, overlay)) = texts() else {
        return Ok(Vec::new());
    };
    let local = local_path();
    let overlay = overlay.as_deref().map(|t| (local.as_path(), t));
    let mut problems = Vec::new();
    let value = merged(&path, &text, overlay, &mut problems).map_err(|e| (path, e))?;
    let vars = secrets_file().0;
    Ok(used_variables(&value, &|n| lookup_in(&vars, n)))
}

fn used_variables(value: &serde_yaml::Value, lookup: &dyn Fn(&str) -> Option<String>) -> Vec<Variable> {
    fn walk(v: &serde_yaml::Value, owner: &str, out: &mut Vec<Variable>) {
        use serde_yaml::Value;
        match v {
            Value::String(s) => {
                let seen = std::cell::RefCell::new(Vec::new());
                let mut required = Vec::new();
                expand(
                    s,
                    &|n| {
                        seen.borrow_mut().push(n.to_string());
                        None
                    },
                    &mut required,
                );
                for name in seen.into_inner() {
                    let at = out.iter().position(|u| u.name == name).unwrap_or_else(|| {
                        out.push(Variable { name: name.clone(), description: None, used_by: Vec::new(), optional: true, set: false });
                        out.len() - 1
                    });
                    out[at].optional &= !required.contains(&name);
                    if !out[at].used_by.iter().any(|o| o == owner) {
                        out[at].used_by.push(owner.to_string());
                    }
                }
            }
            Value::Sequence(items) => items.iter().for_each(|i| walk(i, name_of(i).unwrap_or(owner), out)),
            Value::Mapping(m) => m.values().for_each(|i| walk(i, owner, out)),
            Value::Tagged(t) => walk(&t.value, owner, out),
            _ => {}
        }
    }
    let mut out = Vec::new();
    let Some(root) = value.as_mapping() else {
        return out;
    };
    for (k, v) in root {
        let key = k.as_str().unwrap_or_default();
        if key != "variables" {
            walk(v, key, &mut out);
        }
    }
    for v in &mut out {
        v.description = value.get("variables").and_then(|d| d.get(&v.name)).and_then(serde_yaml::Value::as_str).map(str::to_string);
        v.set = lookup(&v.name).is_some();
    }
    out
}

fn lookup_in(vars: &std::collections::HashMap<String, String>, name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => vars.get(name).filter(|v| !v.is_empty()).cloned(),
    }
}

// The config file that is read, its text and the personal layer's; `None` when there is neither.
fn texts() -> Option<(PathBuf, String, Option<String>)> {
    let path = config_path();
    migrate_json(&path);
    // A conversion that could not write leaves the JSON file in place: it is still read.
    let legacy = path.with_extension("json");
    let overlay = std::fs::read_to_string(local_path()).ok();
    let (path, text) = match std::fs::read_to_string(&path) {
        Ok(s) => (path, s),
        Err(_) => match std::fs::read_to_string(&legacy) {
            Ok(s) if !is_json(&path) => (legacy, s),
            _ if overlay.is_some() => (path, String::new()),
            _ => return None,
        },
    };
    Some((path, text, overlay))
}

fn read() -> (FileConfig, Option<(PathBuf, String)>, Vec<Warning>) {
    let Some((path, text, overlay)) = texts() else {
        return (FileConfig::default(), None, Vec::new());
    };
    let local = local_path();
    let (vars, mut warnings) = secrets_file();
    let lookup = |name: &str| lookup_in(&vars, name);
    let dir = |d: PathBuf| Box::new(crate::templates::Dir::new(d)) as Box<dyn crate::templates::Source>;
    let overlay = overlay.as_deref().map(|t| (local.as_path(), t));
    match parse_with(&path, &text, overlay, &lookup, &dir) {
        Ok(p) => {
            warnings.extend(p.missing.into_iter().map(Warning::MissingVar));
            let mut problems = p.problems;
            problems.extend(crate::secretref::register(&p.cfg.secrets, &*p.templates));
            problems.sort();
            problems.dedup();
            warnings.extend(problems.into_iter().map(Warning::Problem));
            (p.cfg, None, warnings)
        }
        Err(e) => {
            tracing::warn!(file = %path.display(), error = %e, "invalid config, falling back to defaults");
            (FileConfig::default(), Some((path, e)), warnings)
        }
    }
}

/// The personal layer: `local/config.yaml` next to the config file, merged over it. The config
/// file can then be one a team shares and replaces, and this one stays the person's own.
pub fn local_path() -> PathBuf {
    config_path().with_file_name("local").join("config.yaml")
}

const REMOVE_TAG: &str = "!remove";

// The layer over the base: mappings key by key, `~` deletes a key, lists of items carrying a
// `name` merged item by item (`!remove` on an item deletes it), any other list replaced.
fn merge(base: serde_yaml::Value, over: serde_yaml::Value) -> serde_yaml::Value {
    use serde_yaml::Value;
    match (base, over) {
        (Value::Mapping(mut b), Value::Mapping(o)) => {
            for (k, v) in o {
                match v {
                    Value::Null => {
                        b.remove(&k);
                    }
                    v => {
                        let merged = match b.remove(&k) {
                            Some(old) => merge(old, v),
                            None => clean(v),
                        };
                        b.insert(k, merged);
                    }
                }
            }
            Value::Mapping(b)
        }
        (Value::Sequence(mut b), Value::Sequence(o)) if named(&b) && o.iter().all(|i| name_of(i).is_some()) => {
            for item in o {
                let id = name_of(&item).map(str::to_string);
                let at = b.iter().position(|i| name_of(i).map(str::to_string) == id);
                match (item, at) {
                    (Value::Tagged(t), Some(j)) if t.tag == REMOVE_TAG => {
                        b.remove(j);
                    }
                    (Value::Tagged(t), None) if t.tag == REMOVE_TAG => {}
                    (item, Some(j)) => {
                        let old = b.remove(j);
                        b.insert(j, merge(old, item));
                    }
                    (item, None) => b.push(clean(item)),
                }
            }
            Value::Sequence(b)
        }
        (_, over) => clean(over),
    }
}

fn named(items: &[serde_yaml::Value]) -> bool {
    items.iter().all(|i| name_of(i).is_some())
}

fn name_of(item: &serde_yaml::Value) -> Option<&str> {
    let item = match item {
        serde_yaml::Value::Tagged(t) => &t.value,
        other => other,
    };
    item.get("name").and_then(serde_yaml::Value::as_str)
}

fn clean(v: serde_yaml::Value) -> serde_yaml::Value {
    use serde_yaml::Value;
    match v {
        Value::Tagged(t) if t.tag == REMOVE_TAG => clean(t.value),
        Value::Mapping(m) => Value::Mapping(m.into_iter().map(|(k, v)| (k, clean(v))).collect()),
        Value::Sequence(s) => Value::Sequence(s.into_iter().map(clean).collect()),
        other => other,
    }
}

fn is_json(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "json")
}

#[cfg(test)]
fn parse(path: &Path, text: &str) -> Result<FileConfig, String> {
    let none = |_: PathBuf| Box::new(crate::templates::tests::Fixed(Vec::new())) as Box<dyn crate::templates::Source>;
    parse_with(path, text, None, &|_| None, &none).map(|p| p.cfg)
}

struct Parsed {
    cfg: FileConfig,
    // Variables found nowhere.
    missing: Vec<String>,
    // Jumps whose template could not be applied.
    problems: Vec<String>,
    templates: Box<dyn crate::templates::Source>,
}

// The config file with the personal layer over it, its variables still as written.
fn merged(path: &Path, text: &str, overlay: Option<(&Path, &str)>, problems: &mut Vec<String>) -> Result<serde_yaml::Value, String> {
    let value: serde_yaml::Value = if is_json(path) {
        let json: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        serde_yaml::to_value(json).map_err(|e| e.to_string())?
    } else if text.trim().is_empty() {
        // An empty YAML document is not a mapping: it means "nothing configured", not an error.
        serde_yaml::Value::Mapping(Default::default())
    } else {
        serde_yaml::from_str(text).map_err(|e| e.to_string())?
    };
    // An unreadable layer is set aside, said, and the base still read: the reverse would lose the
    // shared settings for a typo in the personal ones.
    Ok(match overlay.filter(|(_, t)| !t.trim().is_empty()) {
        Some((local, t)) => match serde_yaml::from_str::<serde_yaml::Value>(t) {
            Ok(o @ serde_yaml::Value::Mapping(_)) => merge(value, o),
            Ok(_) => {
                problems.push(crate::lang::fill(crate::lang::active().msg_config_local_invalid, &[("file", &local.display().to_string()), ("err", "mapping")]));
                value
            }
            Err(e) => {
                problems.push(crate::lang::fill(crate::lang::active().msg_config_local_invalid, &[("file", &local.display().to_string()), ("err", &e.to_string())]));
                value
            }
        },
        None => value,
    })
}

// Parse, then substitute `${VAR}` in the string values of the tree, never in the raw text: a value
// cannot bring YAML structure of its own. Then the jumps that name a template get its body.
fn parse_with(
    path: &Path,
    text: &str,
    overlay: Option<(&Path, &str)>,
    lookup: &dyn Fn(&str) -> Option<String>,
    templates: &dyn Fn(PathBuf) -> Box<dyn crate::templates::Source>,
) -> Result<Parsed, String> {
    let mut problems = Vec::new();
    let value = merged(path, text, overlay, &mut problems)?;
    let mut missing = Vec::new();
    let mut value = expand_tree(value, lookup, &mut missing);
    let dir = match value.get("templates_dir").and_then(serde_yaml::Value::as_str) {
        Some(d) => home_relative(d),
        None => path.with_file_name("templates"),
    };
    let templates = templates(dir);
    let failed = crate::templates::apply_jumps(&mut value, &*templates);
    let mut cfg: FileConfig = serde_yaml::from_value(value).map_err(|e| e.to_string())?;
    for (i, err) in failed {
        if let Some(j) = cfg.jumps.get_mut(i) {
            problems.push(format!("{}: {err}", j.name));
            j.error = Some(err);
        }
    }
    Ok(Parsed { cfg, missing, problems, templates })
}

pub(crate) fn home_relative(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(p),
    }
}

fn expand_tree(value: serde_yaml::Value, lookup: &dyn Fn(&str) -> Option<String>, missing: &mut Vec<String>) -> serde_yaml::Value {
    use serde_yaml::Value;
    match value {
        Value::String(s) => Value::String(expand(&s, lookup, missing)),
        Value::Sequence(items) => Value::Sequence(items.into_iter().map(|v| expand_tree(v, lookup, missing)).collect()),
        Value::Mapping(map) => Value::Mapping(
            map.into_iter()
                .filter_map(|(k, v)| {
                    // A setting that was only variables, all of them unset, is no setting: absent,
                    // so that what kdt asks for when it is absent is asked, not an empty value used,
                    // and a setting with a default gets its default.
                    let v = match v {
                        Value::String(s) if !s.trim().is_empty() => match expand(&s, lookup, missing) {
                            e if e.trim().is_empty() => return None,
                            e => Value::String(e),
                        },
                        other => expand_tree(other, lookup, missing),
                    };
                    Some((k, v))
                })
                .collect(),
        ),
        other => other,
    }
}

// `${NAME}` takes the variable's value, `${NAME:-default}` the default when it is unset, `$${` stays
// a literal `${`; any other `$` is left alone, so regexes and shell lines keep theirs.
fn expand(s: &str, lookup: &dyn Fn(&str) -> Option<String>, missing: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if let Some(t) = tail.strip_prefix("$${") {
            out.push_str("${");
            rest = t;
            continue;
        }
        let inner = tail.strip_prefix("${").and_then(|t| t.find('}').map(|end| &t[..end]));
        // `${NAME:-default}`: an optional variable, its default taken as is, never reported.
        let split = inner.map(|i| match i.split_once(":-") {
            Some((n, d)) => (n, Some(d)),
            None => (i, None),
        });
        match split.filter(|(n, _)| is_var_name(n)) {
            Some((n, default)) => {
                match (lookup(n), default) {
                    (Some(v), _) => out.push_str(&v),
                    (None, Some(d)) => out.push_str(d),
                    (None, None) => missing.push(n.to_string()),
                }
                rest = &tail[inner.map_or(0, str::len) + 3..];
            }
            None => {
                out.push('$');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn is_var_name(n: &str) -> bool {
    let mut chars = n.chars();
    chars.next().is_some_and(|c| c == '_' || c.is_ascii_alphabetic()) && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// `secrets.env`, next to the config file: the values `${VAR}` falls back on when the environment
/// does not have them, so that the config file itself holds no secret.
pub fn secrets_path() -> PathBuf {
    config_path().with_file_name("secrets.env")
}

fn secrets_file() -> (std::collections::HashMap<String, String>, Vec<Warning>) {
    let path = secrets_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Default::default();
    };
    let mut warnings = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
            warnings.push(Warning::SecretsOpen(path.clone()));
        }
    }
    (parse_env(&text), warnings)
}

// `KEY=value` lines, `export` allowed, values optionally in single or double quotes, `#` lines
// ignored: what a shell would source, without running it.
fn parse_env(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let line = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            if !is_var_name(key) {
                return None;
            }
            let value = value.trim();
            let value = [('"', '"'), ('\'', '\'')]
                .iter()
                .find_map(|(a, b)| value.strip_prefix(*a).and_then(|v| v.strip_suffix(*b)))
                .unwrap_or(value);
            Some((key.to_string(), value.to_string()))
        })
        .collect()
}

// Keys in the order a person reads them, at every level: what to talk to first, how after. Keys
// not listed follow, alphabetically.
const KEY_ORDER: &[&str] = &[
    "language", "active_provider", "providers", "critical_namespaces", "hide_top_panel", "jumps",
    "name", "contexts", "base_url", "api_key", "model", "context_window", "command", "then", "user",
    "encode", "connect", "ready", "prompt", "escape", "open_timeout", "spare", "max_sessions",
    "template", "params", "answers", "match", "secret", "templates_dir", "secrets", "kubeconfig",
    "kube_context", "variables",
];

fn reorder(value: serde_yaml::Value) -> serde_yaml::Value {
    use serde_yaml::Value;
    match value {
        Value::Mapping(map) => {
            let mut entries: Vec<(Value, Value)> = map.into_iter().map(|(k, v)| (k, reorder(v))).collect();
            entries.sort_by_cached_key(|(k, _)| {
                let key = k.as_str().unwrap_or_default().to_string();
                (KEY_ORDER.iter().position(|o| *o == key).unwrap_or(usize::MAX), key)
            });
            Value::Mapping(entries.into_iter().collect())
        }
        Value::Sequence(items) => Value::Sequence(items.into_iter().map(reorder).collect()),
        other => other,
    }
}

// The JSON file next to the expected YAML one, converted once. Best effort: a failure is logged,
// and the JSON file stays where it is, still read by `load`.
fn migrate_json(path: &Path) {
    if is_json(path) || path.exists() {
        return;
    }
    let legacy = path.with_extension("json");
    let Ok(text) = std::fs::read_to_string(&legacy) else { return };
    let yaml = match to_yaml(&text) {
        Ok(y) => y,
        Err(e) => {
            tracing::warn!(file = %legacy.display(), error = %e, "config not converted to YAML");
            return;
        }
    };
    // The new file keeps the old one's permissions: it holds the same API keys.
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&legacy).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600)
    };
    if let Err(e) = std::fs::write(path, yaml) {
        tracing::warn!(file = %path.display(), error = %e, "config not converted to YAML");
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    let backup = legacy.with_extension("json.bak");
    if let Err(e) = std::fs::rename(&legacy, &backup) {
        tracing::warn!(file = %legacy.display(), error = %e, "converted config left in place");
    }
    tracing::info!(from = %legacy.display(), to = %path.display(), "config converted to YAML");
}

fn to_yaml(json: &str) -> Result<String, String> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let yaml = serde_yaml::to_value(&value).map_err(|e| e.to_string())?;
    serde_yaml::to_string(&reorder(yaml)).map_err(|e| e.to_string())
}

// Resolve the config path: explicit env var, then XDG config dir, then HOME, finally relative.
pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("KDT_CONFIG").or_else(|_| std::env::var("KEV_CONFIG")) {
        return PathBuf::from(p);
    }
    if let Ok(home) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(home).join("kdt").join("config.yaml");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config").join("kdt").join("config.yaml");
    }
    PathBuf::from(".config/kdt/config.yaml")
}

pub fn config_path_display() -> String {
    config_path().display().to_string()
}

// These are config values typed by the user, not UI text: they stay untranslated on purpose.
pub fn initial_language(file: &FileConfig) -> Option<AiLanguage> {
    let v = file.language.as_deref()?.to_lowercase();
    match v.as_str() {
        "fr" | "french" | "français" | "francais" => Some(AiLanguage::Fr),
        "en" | "english" | "anglais" => Some(AiLanguage::En),
        _ => None,
    }
}

// Language implied by the POSIX locale, used when the config file says nothing. A locale that is
// neither French nor English resolves to English rather than None: falling through to the French
// default would hand a French UI to someone who asked for neither.
pub fn system_language() -> Option<AiLanguage> {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        let Ok(raw) = std::env::var(var) else { continue };
        // `LANGUAGE` holds a colon-separated preference list; the others hold one locale.
        let first = raw.split(':').next().unwrap_or("");
        let tag = first
            .split(['_', '.', '@'])
            .next()
            .unwrap_or("")
            .to_lowercase();
        match tag.as_str() {
            // Not a language: the C locale means "no localization chosen", so keep looking.
            "" | "c" | "posix" => continue,
            "fr" => return Some(AiLanguage::Fr),
            _ => return Some(AiLanguage::En),
        }
    }
    None
}

// Persist the language picked with the `L` key. Best-effort: a failure is logged, never fatal.
pub fn save_language(lang: AiLanguage) {
    save_key("language", serde_json::Value::String(lang.code().to_string()));
}

// Persist the `²` fold, so a panel folded away stays folded in the next session.
pub fn save_hide_top_panel(hidden: bool) {
    save_key("hide_top_panel", serde_json::Value::Bool(hidden));
}

// Write one key into the config file. Best-effort: a failure is logged, never fatal.
//
// The file is edited in place rather than re-serialized from `FileConfig`, because serializing
// would drop every key this struct does not know about and rewrite the plaintext API keys through
// our own code path. Changing the single key leaves the rest of the file byte-identical — in YAML
// that includes the comments, which is why the edit is made on the line and not on a parsed tree.
fn save_key(key: &str, value: serde_json::Value) {
    // With a personal layer, a setting kdt saves goes there: the base may be a shared file that an
    // update replaces.
    let local = local_path();
    if local.parent().is_some_and(Path::is_dir) {
        let existing = std::fs::read_to_string(&local).unwrap_or_default();
        match set_yaml_key(&existing, key, &value) {
            Some(text) => write_preserving_mode(&local, text),
            None => tracing::warn!(file = %local.display(), key, "config unreadable, setting not saved"),
        }
        return;
    }
    let path = config_path();
    migrate_json(&path);
    let existing = std::fs::read_to_string(&path).ok();
    if !is_json(&path) {
        // Writing a fresh YAML file next to an unconverted JSON one would hide it for good.
        if existing.is_none() && path.with_extension("json").exists() {
            tracing::warn!(file = %path.display(), key, "config not converted yet, setting not saved");
            return;
        }
        let Some(text) = set_yaml_key(existing.as_deref().unwrap_or(""), key, &value) else {
            tracing::warn!(file = %path.display(), key, "config unreadable, setting not saved");
            return;
        };
        write_preserving_mode(&path, text);
        return;
    }
    let mut root = match existing.as_deref() {
        Some(s) => match serde_json::from_str::<serde_json::Value>(s) {
            Ok(v @ serde_json::Value::Object(_)) => v,
            // A malformed file is left alone: overwriting it would lose the user's API keys.
            _ => {
                tracing::warn!(file = %path.display(), key, "config unreadable, setting not saved");
                return;
            }
        },
        None => serde_json::Value::Object(serde_json::Map::new()),
    };
    let Some(obj) = root.as_object_mut() else { return };
    obj.insert(key.to_string(), value);
    let Ok(text) = serde_json::to_string_pretty(&root) else {
        return;
    };
    write_preserving_mode(&path, text);
}

// Replace the top-level `key:` line, or append one. None when the file, before or after, is not a
// YAML mapping: a malformed file is left alone, overwriting it would lose the user's API keys.
fn set_yaml_key(text: &str, key: &str, value: &serde_json::Value) -> Option<String> {
    let parsed = |t: &str| t.trim().is_empty() || matches!(serde_yaml::from_str::<serde_yaml::Value>(t), Ok(serde_yaml::Value::Mapping(_)));
    if !parsed(text) {
        return None;
    }
    let rendered = serde_yaml::to_string(value).ok()?;
    let line = format!("{key}: {}", rendered.trim_end());
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    match lines.iter().position(|l| l.strip_prefix(key).is_some_and(|rest| rest.starts_with(':'))) {
        Some(i) => lines[i] = line,
        None => lines.push(line),
    }
    let out = lines.join("\n") + "\n";
    parsed(&out).then_some(out)
}

fn write_preserving_mode(path: &Path, text: String) {
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            tracing::warn!(dir = %parent.display(), error = %e, "cannot create the config directory");
            return;
        }
    }
    // Capture the current mode before writing so an existing file keeps its permissions, and a new
    // one is created private: this file may hold API keys in plaintext.
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600)
    };
    if let Err(e) = std::fs::write(path, text) {
        tracing::warn!(file = %path.display(), error = %e, "cannot write the config file");
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kdt-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_json_config_is_converted_once_and_kept_aside() {
        let dir = scratch("migrate");
        let json = dir.join("config.json");
        std::fs::write(&json, r#"{"providers":[{"model":"m","name":"p"}],"language":"fr","unknown":1}"#).unwrap();
        let yaml = dir.join("config.yaml");
        migrate_json(&yaml);
        let text = std::fs::read_to_string(&yaml).unwrap();
        assert!(!json.exists());
        assert!(dir.join("config.json.bak").exists());
        assert!(text.starts_with("language: fr\n"), "{text}");
        assert!(text.find("name: p").unwrap() < text.find("model: m").unwrap(), "{text}");
        assert!(text.contains("unknown: 1"), "keys kdt does not know survive: {text}");
        let cfg = parse(&yaml, &text).unwrap();
        assert_eq!(cfg.providers[0].name, "p");
        // Already converted: the backup is not touched again.
        std::fs::write(&json, "{}").unwrap();
        migrate_json(&yaml);
        assert!(json.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_yaml_key_is_set_on_its_line_and_comments_stay() {
        let text = "# mine\nlanguage: fr  # comment lost with the value\nproviders: []\n";
        let out = set_yaml_key(text, "language", &serde_json::json!("en")).unwrap();
        assert_eq!(out, "# mine\nlanguage: en\nproviders: []\n");
        let out = set_yaml_key(&out, "hide_top_panel", &serde_json::json!(true)).unwrap();
        assert!(out.ends_with("hide_top_panel: true\n"));
        assert_eq!(set_yaml_key("", "language", &serde_json::json!("fr")).unwrap(), "language: fr\n");
        assert!(set_yaml_key("- a list\n", "language", &serde_json::json!("fr")).is_none());
    }

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |n: &str| map.get(n).cloned()
    }

    #[test]
    fn variables_are_substituted_in_values_and_bring_no_yaml() {
        let text = "providers:\n- name: p\n  api_key: ${KEY}\n  model: \"m-${KEY}\"\njumps:\n- name: j\n  contexts: [c]\n  then: ['cd $$HOME', 'echo $${X} $1']\n";
        let lookup = vars(&[("KEY", "a: b\nlanguage: en")]);
        let none = |_: PathBuf| Box::new(crate::templates::tests::Fixed(Vec::new())) as Box<dyn crate::templates::Source>;
        let p = parse_with(Path::new("config.yaml"), text, None, &lookup, &none).unwrap();
        let (cfg, missing) = (p.cfg, p.missing);
        assert!(missing.is_empty());
        assert_eq!(cfg.providers[0].api_key.as_deref(), Some("a: b\nlanguage: en"));
        assert_eq!(cfg.providers[0].model.as_deref(), Some("m-a: b\nlanguage: en"));
        assert_eq!(cfg.language, None);
        assert_eq!(cfg.jumps[0].then, ["cd $$HOME", "echo ${X} $1"]);
    }

    #[test]
    fn an_unset_variable_is_reported_and_its_setting_absent() {
        let text = "jumps:\n- name: j\n  contexts: [c]\n  user: ${KDT_USER}\n  then: ['ssh -l %u ${HOST}']\nproviders:\n- name: p\n  api_key: '${A}${B}'\n";
        let none = |_: PathBuf| Box::new(crate::templates::tests::Fixed(Vec::new())) as Box<dyn crate::templates::Source>;
        let p = parse_with(Path::new("config.yaml"), text, None, &vars(&[]), &none).unwrap();
        let (cfg, missing) = (p.cfg, p.missing);
        assert_eq!(cfg.jumps[0].user, None, "asked, not an empty account");
        assert_eq!(cfg.jumps[0].then, ["ssh -l %u "]);
        assert_eq!(cfg.providers[0].api_key, None);
        assert_eq!(missing, ["KDT_USER", "HOST", "A", "B"]);
        let text = "language: '${L:-fr}'\nproviders:\n- name: p\n  api_key: 'x${OPT:-}|${K:-d}'\n";
        let none = |_: PathBuf| Box::new(crate::templates::tests::Fixed(Vec::new())) as Box<dyn crate::templates::Source>;
        let p = parse_with(Path::new("config.yaml"), text, None, &vars(&[("K", "k")]), &none).unwrap();
        assert!(p.missing.is_empty(), "optional variables are never reported");
        assert_eq!(p.cfg.language.as_deref(), Some("fr"));
        assert_eq!(p.cfg.providers[0].api_key.as_deref(), Some("x|k"));
    }

    #[test]
    fn the_variables_in_use_are_listed_with_what_they_are_for() {
        let base = "variables: {KEY: 'the key', OTHER: unused}\nproviders:\n- {name: p, api_key: '${KEY}'}\n- {name: q, api_key: '${KEY}'}\nsecrets:\n- {name: s, params: {user: '${ME:-}'}}\njumps:\n- {name: j, user: '${ME:-}|${ID}', then: ['echo $${NO} $x']}\n- {name: k, user: '${GONE}'}\ntemplates_dir: ${DIR:-x}\n";
        let over = "variables: {ID: mine}\njumps:\n- !remove {name: k}\n- {name: l, user: '${ID:-}'}\n";
        let value = merged(Path::new("config.yaml"), base, Some((Path::new("l"), over)), &mut Vec::new()).unwrap();
        let got = used_variables(&value, &vars(&[("KEY", "v")]));
        let line = |v: &Variable| format!("{} {:?} {} opt={} set={}", v.name, v.description.as_deref(), v.used_by.join("+"), v.optional, v.set);
        let mut got: Vec<String> = got.iter().map(line).collect();
        got.sort();
        assert_eq!(
            got,
            [
                "DIR None templates_dir opt=true set=false",
                "ID Some(\"mine\") j+l opt=false set=false",
                "KEY Some(\"the key\") p+q opt=false set=true",
                "ME None s+j opt=true set=false",
            ]
        );
    }

    #[test]
    fn a_secrets_file_reads_like_a_sourced_one() {
        let env = parse_env("# keys\nexport A=1\nB = \"two words\"\nC='x=y'\n bad line\n1X=no\nD=\n");
        assert_eq!(env.get("A").map(String::as_str), Some("1"));
        assert_eq!(env.get("B").map(String::as_str), Some("two words"));
        assert_eq!(env.get("C").map(String::as_str), Some("x=y"));
        assert_eq!(env.get("D").map(String::as_str), Some(""));
        assert!(!env.contains_key("1X"));
        assert_eq!(env.len(), 4);
    }

    #[test]
    fn the_personal_layer_merges_over_the_base() {
        let base = "language: fr\ncritical_namespaces: [a, b]\nhide_top_panel: true\nproviders:\n- name: p\n  model: m\n  api_key: ${K}\n- name: q\njumps:\n- name: j\n  contexts: [c]\n  then: [x]\n- name: k\n  contexts: [d]\n  then: [y]\n";
        let over = "language: en\ncritical_namespaces: [z]\nhide_top_panel: ~\nproviders:\n- name: p\n  model: n\n- !remove {name: q}\n- name: r\njumps:\n- !remove\n  name: k\n- name: lab\n  contexts: [lab]\n  then: [ssh lab]\n";
        let none = |_: PathBuf| Box::new(crate::templates::tests::Fixed(Vec::new())) as Box<dyn crate::templates::Source>;
        let p = parse_with(Path::new("config.yaml"), base, Some((Path::new("local/config.yaml"), over)), &vars(&[("K", "key")]), &none).unwrap();
        let cfg = p.cfg;
        assert!(p.problems.is_empty(), "{:?}", p.problems);
        assert_eq!(cfg.language.as_deref(), Some("en"));
        assert_eq!(cfg.critical_namespaces, ["z"]);
        assert_eq!(cfg.hide_top_panel, None);
        let names: Vec<&str> = cfg.providers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["p", "r"]);
        assert_eq!(cfg.providers[0].model.as_deref(), Some("n"));
        assert_eq!(cfg.providers[0].api_key.as_deref(), Some("key"), "kept from the base, variables substituted after the merge");
        let jumps: Vec<&str> = cfg.jumps.iter().map(|j| j.name.as_str()).collect();
        assert_eq!(jumps, ["j", "lab"]);
        let bad = parse_with(Path::new("config.yaml"), base, Some((Path::new("local/config.yaml"), "language: [")), &vars(&[]), &none).unwrap();
        assert_eq!(bad.cfg.language.as_deref(), Some("fr"), "a broken layer leaves the base");
        assert_eq!(bad.problems.len(), 1);
    }

    #[test]
    fn an_empty_yaml_file_is_an_empty_config() {
        assert!(parse(Path::new("config.yaml"), "\n").unwrap().jumps.is_empty());
    }

    #[test]
    fn a_jump_without_command_leaves_the_others_usable() {
        let text = "jumps:\n- name: a\n  contexts: [a]\n  command: [bastion, a]\n- name: b\n  contexts: [b]\n  then: [ssh b]\n";
        let cfg = parse(Path::new("config.yaml"), text).unwrap();
        assert_eq!(crate::jump::for_context(&cfg.jumps, "a").unwrap().command, ["bastion", "a"]);
        assert_eq!(crate::jump::for_context(&cfg.jumps, "b").unwrap().first_hop(), ["sh"]);
    }
}
