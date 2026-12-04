//! Références de secrets : `secret:<source>:<référence>[#<champ>]` à la place d'une valeur.
//!
//! Une source est déclarée dans la liste `secrets` du fichier de configuration et décrite par un
//! template `kind: secrets` :
//!
//! ```yaml
//! secrets:                       # template
//!   command: [my-secret-tool, get, "{{ref}}", "--field={{field}}"]
//!   env: {TOOL_ADDR: "{{addr}}"}
//!   timeout: 30
//!   default_field: password
//!   store: [my-secret-tool, put, "{{ref}}", "--field={{field}}"]   # facultatif, valeur sur stdin
//!   drop: [my-secret-tool, delete, "{{ref}}"]                      # facultatif
//! ```
//!
//! `store` et `drop` rendent une source inscriptible : un rebond y garde ce que la personne a
//! saisi (`remember`), et l'efface quand c'est refusé.
//!
//! `{{ref}}` et `{{field}}` sont les deux moitiés de la référence, `{{reference}}` la référence
//! entière, pour une source qui l'interprète elle-même. La commande est lancée sans shell ; sa sortie standard, moins le saut de ligne final, est le
//! secret. Il est lu à sa première utilisation, gardé en mémoire le temps du processus, jamais
//! écrit ni journalisé. Une erreur montre la source, la référence et la fin de la sortie d'erreur,
//! jamais la sortie standard.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::Deserialize;
use serde_yaml::{Mapping, Value};

use crate::lang;
use crate::templates::{self, Kind, Template};

const PREFIX: &str = "secret:";

/// One entry of the config file's `secrets` list.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SourceConfig {
    pub name: String,
    pub template: String,
    #[serde(default)]
    pub params: Mapping,
}

#[derive(Deserialize)]
struct Run {
    command: Vec<String>,
    #[serde(default)]
    store: Vec<String>,
    #[serde(default)]
    drop: Vec<String>,
    // Scalars, not only strings: a value that is only a `{{param}}` keeps the param's type.
    #[serde(default)]
    env: BTreeMap<String, Value>,
    #[serde(default = "default_timeout")]
    timeout: u64,
}

fn default_timeout() -> u64 {
    30
}

#[derive(Default)]
struct State {
    sources: HashMap<String, Result<(Template, Mapping), String>>,
    declared: Vec<SourceConfig>,
    cache: HashMap<String, String>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(Default::default)
}

/// Whether a value is a reference rather than the value itself.
pub fn is_ref(value: &str) -> bool {
    value.starts_with(PREFIX)
}

/// Make the config file's sources the ones references resolve against. Values already read stay
/// in memory unless the sources changed. Returns what could not be prepared, for the person to see.
pub fn register(declared: &[SourceConfig], source: &dyn templates::Source) -> Vec<String> {
    let mut problems = Vec::new();
    let mut sources = HashMap::new();
    for d in declared {
        let prepared = source.get(&d.template, Kind::Secrets).and_then(|t| {
            // The params are checked now, with placeholder values for what only a use brings.
            t.vars(&d.params, &[("ref", String::new()), ("field", String::new()), ("reference", String::new())]).map(|_| (t, d.params.clone()))
        });
        if let Err(e) = &prepared {
            problems.push(e.clone());
        }
        sources.insert(d.name.clone(), prepared);
    }
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    if st.declared != declared {
        st.cache.clear();
        st.declared = declared.to_vec();
    }
    st.sources = sources;
    problems
}

// A reference split and its source's body rendered for it.
fn prepare(value: &str) -> Result<Run, String> {
    let st = lang::active();
    let rest = value.strip_prefix(PREFIX).unwrap_or(value);
    let bad = || lang::fill(st.sec_bad_ref, &[("reference", value)]);
    let (name, whole) = rest.split_once(':').ok_or_else(bad)?;
    let (reference, field) = match whole.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (whole, None),
    };
    if name.is_empty() || reference.trim().is_empty() {
        return Err(bad());
    }
    let (template, params) = match state().lock().unwrap_or_else(|e| e.into_inner()).sources.get(name) {
        Some(Ok(s)) => s.clone(),
        Some(Err(e)) => return Err(e.clone()),
        None => return Err(lang::fill(st.sec_unknown_source, &[("name", name)])),
    };
    let field = field.map(str::to_string).or_else(|| template.raw("default_field").map(str::to_string)).unwrap_or_default();
    let vars = template.vars(&params, &[("ref", reference.to_string()), ("field", field), ("reference", whole.to_string())])?;
    serde_yaml::from_value(Value::Mapping(template.render(&vars)?)).map_err(|e| lang::fill(st.sec_failed, &[("reference", value), ("err", &e.to_string())]))
}

/// The value itself, or what the reference it is points at.
pub async fn reveal(value: &str) -> Result<String, String> {
    if !is_ref(value) {
        return Ok(value.to_string());
    }
    if let Some(v) = state().lock().unwrap_or_else(|e| e.into_inner()).cache.get(value) {
        return Ok(v.clone());
    }
    let run = prepare(value)?;
    let secret = run_command(&run.command, &run, None, value).await?;
    if secret.is_empty() {
        return Err(lang::fill(lang::active().sec_empty, &[("reference", value)]));
    }
    state().lock().unwrap_or_else(|e| e.into_inner()).cache.insert(value.to_string(), secret.clone());
    Ok(secret)
}

/// Write a value where a reference points, through its source's `store` command, the value on its
/// standard input: what a person typed, kept for the next time.
pub async fn store(value: &str, secret: &str) -> Result<(), String> {
    let run = prepare(value)?;
    if run.store.is_empty() {
        return Err(lang::fill(lang::active().sec_read_only, &[("reference", value)]));
    }
    run_command(&run.store, &run, Some(secret), value).await?;
    state().lock().unwrap_or_else(|e| e.into_inner()).cache.insert(value.to_string(), secret.to_string());
    Ok(())
}

/// Delete what a reference points at, through its source's `drop` command: a kept value that
/// proved wrong. The source decides how much goes (a whole entry, usually); every value read from
/// the same entry is forgotten here too.
pub async fn forget(value: &str) -> Result<(), String> {
    let entry = value.split_once('#').map(|(e, _)| e).unwrap_or(value).to_string();
    state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .cache
        .retain(|k, _| k.split_once('#').map(|(e, _)| e).unwrap_or(k) != entry);
    let run = prepare(value)?;
    if run.drop.is_empty() {
        return Ok(());
    }
    run_command(&run.drop, &run, None, value).await.map(|_| ())
}

async fn run_command(argv: &[String], run: &Run, input: Option<&str>, reference: &str) -> Result<String, String> {
    use tokio::io::AsyncWriteExt;
    let st = lang::active();
    let failed = |err: String| lang::fill(st.sec_failed, &[("reference", reference), ("err", &err)]);
    let Some((program, args)) = argv.split_first() else {
        return Err(failed("command: []".into()));
    };
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .envs(run.env.iter().map(|(k, v)| (k, crate::templates::scalar(v))))
        .stdin(match input {
            Some(_) => std::process::Stdio::piped(),
            None => std::process::Stdio::null(),
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| failed(format!("{program}: {e}")))?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(text.as_bytes()).await.map_err(|e| failed(e.to_string()))?;
    }
    let out = match tokio::time::timeout(Duration::from_secs(run.timeout), child.wait_with_output()).await {
        Err(_) => return Err(lang::fill(st.sec_timeout, &[("reference", reference), ("secs", &run.timeout.to_string())])),
        Ok(r) => r.map_err(|e| failed(e.to_string()))?,
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let last = stderr.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("").trim();
        let last: String = last.chars().take(300).collect();
        let what = match last.is_empty() {
            true => out.status.to_string(),
            false => last,
        };
        return Err(failed(what));
    }
    let mut text = String::from_utf8(out.stdout).map_err(|_| failed("UTF-8".into()))?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}

/// The sources are process-wide: tests that register some take turns.
#[cfg(test)]
pub(crate) async fn test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(Default::default).lock().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates::tests::{tpl, Fixed};

    #[tokio::test]
    async fn a_reference_runs_its_source_once() {
        let _turn = test_guard().await;
        let echo = tpl("name: echo\nkind: secrets\nparams:\n  prefix: {type: string, default: p}\n  on: {type: bool, default: true}\nsecrets:\n  command: [sh, -c, 'printf \"%s-%s-%s\\n\" \"$P$B\" \"$1\" \"$2\"; echo noise >&2', x, '{{ref}}', '{{field}}']\n  env: {P: '{{prefix}}', B: '{{on}}'}\n  default_field: password\n");
        let whole = tpl("name: whole\nkind: secrets\nsecrets:\n  command: [printf, '%s', '{{reference}}']\n");
        let fail = tpl("name: fail\nkind: secrets\nsecrets:\n  command: [sh, -c, 'echo secret; echo denied >&2; exit 3']\n");
        let declared: Vec<SourceConfig> = serde_yaml::from_str("- {name: e, template: echo, params: {prefix: q}}\n- {name: f, template: fail}\n- {name: g, template: nope}\n- {name: w, template: whole}\n").unwrap();
        let problems = register(&declared, &Fixed(vec![echo, fail, whole]));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert_eq!(reveal("plain").await.unwrap(), "plain");
        assert_eq!(reveal("secret:e:12#login").await.unwrap(), "qtrue-12-login");
        assert_eq!(reveal("secret:e:12").await.unwrap(), "qtrue-12-password");
        assert_eq!(reveal("secret:w:a#b|c").await.unwrap(), "a#b|c");
        let err = reveal("secret:f:x").await.unwrap_err();
        assert!(err.contains("denied") && !err.contains("secret\n") && !err.ends_with("secret"), "{err}");
        assert!(reveal("secret:e:").await.is_err(), "an unset variable leaves the reference empty");
        assert!(reveal("secret:g:x").await.is_err());
        assert!(reveal("secret:zz:x").await.is_err());
        assert!(store("secret:e:1", "v").await.is_err(), "no store: read-only");
        let dir = std::env::temp_dir().join(format!("kdt-secret-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.display().to_string();
        let kept = tpl(&format!("name: kept\nkind: secrets\nsecrets:\n  command: [cat, '{d}/{{{{ref}}}}.{{{{field}}}}']\n  store: [sh, -c, 'cat > \"$0\"', '{d}/{{{{ref}}}}.{{{{field}}}}']\n  drop: [sh, -c, 'rm -f \"$0\".*', '{d}/{{{{ref}}}}']\n"));
        register(&serde_yaml::from_str::<Vec<SourceConfig>>("- {name: k, template: kept}").unwrap(), &Fixed(vec![kept]));
        assert!(reveal("secret:k:lbl#password").await.is_err(), "nothing kept yet");
        store("secret:k:lbl#password", "typed").await.unwrap();
        store("secret:k:lbl#username", "me").await.unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("lbl.password")).unwrap(), "typed", "the value went through stdin");
        state().lock().unwrap().cache.clear();
        assert_eq!(reveal("secret:k:lbl#username").await.unwrap(), "me");
        forget("secret:k:lbl#password").await.unwrap();
        assert!(reveal("secret:k:lbl#username").await.is_err(), "the entry is gone, cache included");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
