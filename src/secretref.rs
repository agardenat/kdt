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
//! # Ce qu'une source attend de la personne
//!
//! ```yaml
//! secrets:
//!   session:                     # facultatif : la connexion dont la source dépend
//!     check: [my-secret-tool, whoami]
//!     open: [my-secret-tool, login]        # lancé sur le terminal ; ne fait rien si elle est bonne
//!   asks:                        # facultatif : les valeurs sans lesquelles elle ne peut rien lire
//!     - label: my password
//!       read: [my-secret-tool, get, me]
//!       store: [my-secret-tool, put, me]   # valeur sur stdin
//!       drop: [my-secret-tool, delete, me] # facultatif
//!   check: [my-secret-tool, ping]          # facultatif ; code 3 = valeur refusée
//! ```
//!
//! `kdt login` ouvre la session, demande les valeurs absentes et vérifie chaque source. La fenêtre
//! d'un rebond demande aussi les valeurs absentes des sources dont il se sert, mais n'ouvre pas de
//! session : cela peut demander un navigateur ou le terminal.
//!
//! `{{ref}}` et `{{field}}` sont les deux moitiés de la référence, `{{reference}}` la référence
//! entière, pour une source qui l'interprète elle-même. La commande est lancée sans shell ; sa sortie
//! standard, moins le saut de ligne final, est le secret. Il est lu à sa première utilisation, gardé en mémoire le temps du processus, jamais
//! écrit ni journalisé. Une erreur montre la source, la référence et la fin de la sortie d'erreur,
//! jamais la sortie standard.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::Deserialize;
use serde_yaml::{Mapping, Value};

use crate::jump::Asker;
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
    #[serde(default)]
    session: Option<Login>,
    #[serde(default)]
    asks: Vec<Ask>,
    #[serde(default)]
    check: Vec<String>,
}

#[derive(Deserialize)]
struct Login {
    check: Vec<String>,
    open: Vec<String>,
}

#[derive(Deserialize)]
struct Ask {
    label: String,
    read: Vec<String>,
    store: Vec<String>,
    #[serde(default)]
    drop: Vec<String>,
}

// The exit code by which `check` says that a value was refused, rather than that it could not tell.
const REFUSED: i32 = 3;
const ATTEMPTS: usize = 3;

struct Failure {
    err: String,
    code: Option<i32>,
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
    // Punctuation alone is what is left of a reference whose variables are all unset.
    if name.is_empty() || !reference.chars().any(char::is_alphanumeric) {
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

// The body of a source for what does not depend on a reference: `session`, `asks`, `check`.
fn source(name: &str) -> Result<Run, String> {
    let (template, params) = match state().lock().unwrap_or_else(|e| e.into_inner()).sources.get(name) {
        Some(Ok(s)) => s.clone(),
        Some(Err(e)) => return Err(e.clone()),
        None => return Err(lang::fill(lang::active().sec_unknown_source, &[("name", name)])),
    };
    let vars = template.vars(&params, &[("ref", String::new()), ("field", String::new()), ("reference", String::new())])?;
    serde_yaml::from_value(Value::Mapping(template.render(&vars)?)).map_err(|e| format!("{name}: {e}"))
}

// The same command of two sources is one command.
fn same(argv: &[String], run: &Run) -> String {
    format!("{argv:?} {:?}", run.env)
}

// Ask for the values a source misses, keep them where it reads them, and check them. `verify`
// checks those already there too, and asks again for refused ones. `Ok(false)`: the person skipped.
async fn fill_in(name: &str, run: &Run, asker: &Asker, verify: bool) -> Result<bool, String> {
    let st = lang::active();
    let mut refused: Option<String> = None;
    for _ in 0..ATTEMPTS {
        let mut typed: Vec<&Ask> = Vec::new();
        for a in &run.asks {
            let there = refused.is_none() && run_command(&a.read, run, None, name).await.is_ok_and(|v| !v.is_empty());
            if there {
                continue;
            }
            let mut prompt = lang::fill(st.sec_ask, &[("label", &a.label)]);
            if let Some(e) = &refused {
                prompt = format!("{e} — {prompt}");
            }
            let Some(v) = crate::jump::ask(asker, &prompt, true).await else {
                return Err(st.sec_ask_cancelled.to_string());
            };
            if v.is_empty() {
                return refused.map_or(Ok(false), Err);
            }
            run_command(&a.store, run, Some(&v), name).await?;
            typed.push(a);
        }
        if run.check.is_empty() || (typed.is_empty() && !verify) {
            return Ok(true);
        }
        match run_coded(&run.check, run, None, name).await {
            Ok(_) => return Ok(true),
            Err(f) if f.code == Some(REFUSED) && !run.asks.is_empty() => {
                // Left there, a wrong password would be sent again by every read.
                for a in typed.iter().filter(|a| !a.drop.is_empty()) {
                    if let Err(e) = run_command(&a.drop, run, None, name).await {
                        tracing::warn!(source = %name, error = %e, "refused value not deleted");
                    }
                }
                refused = Some(f.err);
            }
            Err(f) => return Err(f.err),
        }
    }
    Err(refused.unwrap_or_default())
}

/// Ask for what the sources of these references miss, before they are read. Best effort: whatever
/// goes wrong is said by the reference itself once it is read.
pub async fn complete<'a>(references: impl Iterator<Item = &'a str>, asker: &Asker) {
    let mut seen: Vec<String> = Vec::new();
    for r in references.filter(|r| is_ref(r) && prepare(r).is_ok()) {
        let name = r[PREFIX.len()..].split(':').next().unwrap_or_default();
        let Ok(run) = source(name) else { continue };
        let key = run.asks.iter().map(|a| same(&a.read, &run)).collect::<String>();
        if run.asks.is_empty() || seen.contains(&key) {
            continue;
        }
        seen.push(key);
        // Without its session, a value would be asked for and could not be kept.
        if let Some(s) = &run.session {
            if run_command(&s.check, &run, None, name).await.is_err() {
                continue;
            }
        }
        if let Err(e) = fill_in(name, &run, asker, false).await {
            tracing::warn!(source = %name, error = %e, "source not completed");
        }
    }
}

/// What `kdt login` did with one source.
pub struct LoggedIn {
    pub name: String,
    pub outcome: Result<(), String>,
}

/// Open the session of every source, ask for what they miss, check them; sources that declare none
/// of it are not mentioned. `opening` is told a session's name before its command takes the terminal.
pub async fn login(asker: &Asker, opening: impl Fn(&str)) -> Vec<LoggedIn> {
    let names: Vec<String> = state().lock().unwrap_or_else(|e| e.into_inner()).declared.iter().map(|d| d.name.clone()).collect();
    let mut sessions: HashMap<String, Result<(), String>> = HashMap::new();
    let mut checked: HashMap<String, Result<(), String>> = HashMap::new();
    let mut out = Vec::new();
    for name in names {
        let run = match source(&name) {
            Ok(r) => r,
            Err(e) => {
                out.push(LoggedIn { name, outcome: Err(e) });
                continue;
            }
        };
        if run.session.is_none() && run.asks.is_empty() && run.check.is_empty() {
            continue;
        }
        if let Some(s) = &run.session {
            let key = same(&s.open, &run);
            if !sessions.contains_key(&key) {
                if run_command(&s.check, &run, None, &name).await.is_err() {
                    opening(&name);
                }
                let opened = open_session(&name, s, &run).await;
                sessions.insert(key.clone(), opened);
            }
            if let Err(e) = &sessions[&key] {
                out.push(LoggedIn { name, outcome: Err(e.clone()) });
                continue;
            }
        }
        let key = run.asks.iter().map(|a| same(&a.read, &run)).chain([same(&run.check, &run)]).collect::<String>();
        if !checked.contains_key(&key) {
            let done = match fill_in(&name, &run, asker, true).await {
                Ok(true) => Ok(()),
                Ok(false) => Err(lang::active().sec_ask_skipped.to_string()),
                Err(e) => Err(e),
            };
            checked.insert(key.clone(), done);
        }
        out.push(LoggedIn { name, outcome: checked[&key].clone() });
    }
    out
}

// On the terminal, for as long as the person needs: `open` may ask questions or wait on a browser.
async fn open_session(name: &str, s: &Login, run: &Run) -> Result<(), String> {
    let failed = |err: String| lang::fill(lang::active().sec_failed, &[("reference", name), ("err", &err)]);
    let Some((program, args)) = s.open.split_first() else {
        return Err(failed("open: []".into()));
    };
    let status = tokio::process::Command::new(program)
        .args(args)
        .envs(run.env.iter().map(|(k, v)| (k, crate::templates::scalar(v))))
        .status()
        .await
        .map_err(|e| failed(format!("{program}: {e}")))?;
    if !status.success() {
        return Err(failed(status.to_string()));
    }
    run_command(&s.check, run, None, name).await.map(|_| ())
}

async fn run_command(argv: &[String], run: &Run, input: Option<&str>, reference: &str) -> Result<String, String> {
    run_coded(argv, run, input, reference).await.map_err(|f| f.err)
}

async fn run_coded(argv: &[String], run: &Run, input: Option<&str>, reference: &str) -> Result<String, Failure> {
    use tokio::io::AsyncWriteExt;
    let st = lang::active();
    let failed = |err: String| Failure { err: lang::fill(st.sec_failed, &[("reference", reference), ("err", &err)]), code: None };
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
        Err(_) => {
            let err = lang::fill(st.sec_timeout, &[("reference", reference), ("secs", &run.timeout.to_string())]);
            return Err(Failure { err, code: None });
        }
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
        return Err(Failure { code: out.status.code(), ..failed(what) });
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

    // A source that reads `need` in a directory, and refuses any value but `good` with code 3.
    fn needy(dir: &std::path::Path, session: &str) -> Vec<String> {
        let d = dir.display();
        let t = tpl(&format!("name: needy\nkind: secrets\nsecrets:\n  command: [cat, '{d}/need']\n  session: {{check: [test, -e, '{d}/session'], open: {session}}}\n  asks:\n    - {{label: my password, read: [cat, '{d}/need'], store: [tee, '{d}/need'], drop: [truncate, -s, '0', '{d}/need']}}\n  check: [sh, -c, 'echo x >> \"$0/checks\"; grep -qx good \"$0/need\" || {{ echo refused >&2; exit 3; }}', '{d}']\n"));
        let declared: Vec<SourceConfig> = serde_yaml::from_str("- {name: a, template: needy}\n- {name: b, template: needy}\n").unwrap();
        register(&declared, &Fixed(vec![t]))
    }

    fn person(says: &[&str]) -> (Asker, tokio::task::JoinHandle<Vec<String>>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut says = says.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter();
        let heard = tokio::spawn(async move {
            let mut heard = Vec::new();
            while let Some(e) = rx.recv().await {
                if let crate::jump::JumpEvent::Ask { prompt, hidden, reply } = e {
                    assert!(hidden);
                    heard.push(prompt);
                    let _ = reply.send(says.next());
                }
            }
            heard
        });
        (tx, heard)
    }

    #[tokio::test]
    async fn what_a_source_misses_is_asked_once_kept_and_checked() {
        let _turn = test_guard().await;
        let dir = std::env::temp_dir().join(format!("kdt-secret-needy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let need = dir.join("need");
        assert!(needy(&dir, "['true']").is_empty());
        let refs = ["secret:a:1", "secret:b:|", "secret:b:2", "plain"];

        // No session: nothing could be kept, so nothing is asked.
        let (asker, heard) = person(&["good"]);
        complete(refs.into_iter(), &asker).await;
        drop(asker);
        assert!(heard.await.unwrap().is_empty());

        // A refused value is dropped and asked again; two sources with the same need ask once.
        std::fs::write(dir.join("session"), "").unwrap();
        let (asker, heard) = person(&["bad", "good"]);
        complete(refs.into_iter(), &asker).await;
        drop(asker);
        let heard = heard.await.unwrap();
        assert_eq!(heard.len(), 2, "{heard:?}");
        assert!(heard[1].contains("refused"), "{heard:?}");
        assert_eq!(std::fs::read_to_string(&need).unwrap(), "good");
        assert_eq!(reveal("secret:a:1").await.unwrap(), "good");

        // There already: neither asked nor checked.
        let checks = std::fs::read_to_string(dir.join("checks")).unwrap();
        let (asker, heard) = person(&[]);
        complete(refs.into_iter(), &asker).await;
        drop(asker);
        assert!(heard.await.unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(dir.join("checks")).unwrap(), checks);

        // Skipped: asked once, not once per source, and nothing is kept.
        std::fs::write(&need, "").unwrap();
        let (asker, heard) = person(&["", ""]);
        complete(refs.into_iter(), &asker).await;
        drop(asker);
        assert_eq!(heard.await.unwrap().len(), 1);
        assert_eq!(std::fs::read_to_string(&need).unwrap(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn login_opens_the_session_checks_what_is_there_and_replaces_what_is_refused() {
        let _turn = test_guard().await;
        let dir = std::env::temp_dir().join(format!("kdt-secret-login-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("need"), "yesterday").unwrap();

        needy(&dir, "['false']");
        let (asker, heard) = person(&[]);
        let done = login(&asker, |_| {}).await;
        drop(asker);
        assert!(done.len() == 2 && done.iter().all(|s| s.outcome.is_err()));
        assert!(heard.await.unwrap().is_empty(), "no session, no question");

        needy(&dir, &format!("[touch, '{}/session']", dir.display()));
        let (asker, heard) = person(&["good"]);
        let opened = std::cell::Cell::new(0);
        let done = login(&asker, |_| opened.set(opened.get() + 1)).await;
        drop(asker);
        assert!(done.iter().all(|s| s.outcome.is_ok()));
        assert_eq!((opened.get(), heard.await.unwrap().len()), (1, 1), "two sources, one session, one question");

        std::fs::write(dir.join("need"), "").unwrap();
        let (asker, _) = person(&["bad", "bad", "bad", "good"]);
        let done = login(&asker, |_| {}).await;
        assert!(done.iter().all(|s| s.outcome.is_err()), "given up after three");
        assert_eq!(std::fs::read_to_string(dir.join("need")).unwrap(), "", "a refused value is not left there");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
