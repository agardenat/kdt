//! Le contexte `kdt-<contexte>` : le cluster ouvert dans kdt, ouvert aux autres outils.
//!
//! Le temps de la session, kdt déclare dans le kubeconfig standard un contexte `kdt-<contexte>`
//! et en fait le contexte courant : `kubectl get pods`, `helm`, `flux`… visent alors le cluster
//! affiché. Derrière un rebond, le cluster y est recopié avec un `proxy-url` vers le proxy SOCKS5
//! de kdt, jeton compris.
//!
//! Le user est référencé quand le contexte d'origine vient du kubeconfig standard. Quand il vient
//! du fichier propre à kdt (`kubeconfig.rs`), que `kubectl` ne lit pas, il est recopié, et le
//! fichier refermé aux autres comptes.
//!
//! # Ce qui appartient à kdt
//!
//! Chaque entrée écrite porte une extension `kdt` : pid et date de démarrage du processus, contexte
//! d'origine, contexte courant remplacé. kdt ne touche à rien d'autre : un nom déjà pris par une
//! entrée sans cette marque est laissé tel quel et le suivant est essayé (`kdt-prod-2`…), comme
//! pour une autre instance encore vivante. Une entrée dont le processus a disparu (`kill -9`,
//! coupure) est purgée par la prochaine écriture.
//!
//! # Le contexte courant
//!
//! Il est rendu au retrait de l'entrée, sauf si la personne en a choisi un autre entre-temps.
//! Plusieurs instances s'empilent : retirer une entrée raccorde celle qui l'avait remplacée au
//! contexte d'avant, dans n'importe quel ordre de sortie.
//!
//! # Le fichier
//!
//! Le premier de `KUBECONFIG` qui existe, sinon `~/.kube/config`, créé s'il manque. Il est
//! verrouillé comme le fait client-go (`<fichier>.lock`), et réécrit en place pour garder son mode
//! et un éventuel lien symbolique.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, Context as _, Result};
use serde_yaml::{Mapping, Value};

use crate::kubeconfig;

/// Le nom de l'extension qui marque une entrée écrite par kdt.
pub const MARK: &str = "kdt";
const PREFIX: &str = "kdt-";
const MAX_SUFFIX: u32 = 99;

/// Le processus propriétaire d'une entrée : le pid seul pourrait avoir été réattribué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owner {
    pid: u32,
    start: u64,
}

impl Owner {
    fn me() -> Owner {
        static ME: OnceLock<Owner> = OnceLock::new();
        *ME.get_or_init(|| {
            let pid = std::process::id();
            Owner { pid, start: start_time(pid).unwrap_or(0) }
        })
    }

    fn to_value(self) -> Value {
        let mut m = Mapping::new();
        m.insert("pid".into(), Value::Number(self.pid.into()));
        m.insert("start".into(), Value::Number(self.start.into()));
        Value::Mapping(m)
    }

    fn from_value(v: &Value) -> Option<Owner> {
        Some(Owner {
            pid: u32::try_from(v.get("pid")?.as_u64()?).ok()?,
            start: v.get("start")?.as_u64()?,
        })
    }
}

// Champ 22 de `/proc/<pid>/stat`, compté après la parenthèse fermante : le nom du programme peut
// contenir des espaces.
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

// Sans `/proc`, impossible de dire qu'un processus est mort : il est réputé vivant, et rien n'est
// repris.
fn alive(o: &Owner) -> bool {
    if !Path::new("/proc/self/stat").exists() {
        return true;
    }
    start_time(o.pid) == Some(o.start)
}

/// Un contexte `kdt-…` déclaré par cette session ; retiré du kubeconfig quand il est lâché.
#[derive(Debug)]
pub struct Alias {
    pub name: String,
    file: PathBuf,
}

impl Drop for Alias {
    fn drop(&mut self) {
        if let Err(e) = remove(&self.file, &self.name) {
            tracing::warn!("kubeconfig alias {} not removed from {}: {e:#}", self.name, self.file.display());
        }
        forget(&self.file, &self.name);
    }
}

// Ce que l'entrée `kdt-…` reprend du contexte d'origine.
struct Origin {
    context: Value,
    cluster: Value,
    // Présent quand le kubeconfig standard ne déclare pas ce user.
    user: Option<Value>,
}

/// Déclare `kdt-<context>` (ou le premier suffixe libre) dans le kubeconfig standard, à travers
/// `proxy_url` s'il y en a un, et en fait le contexte courant si `current`.
pub fn create(context: &str, proxy_url: Option<&str>, current: bool) -> Result<Alias> {
    let files = kubeconfig::standard_files()?;
    let own = kubeconfig::lookup(context).and_then(|(_, own)| own);
    let sources = match &own {
        Some(f) => std::slice::from_ref(f),
        None => &files[..],
    };
    let origin = origin_of(sources, context, own.is_some())?;
    let file = files
        .iter()
        .find(|f| f.exists())
        .or(files.last())
        .cloned()
        .ok_or_else(|| anyhow!("no kubeconfig"))?;
    let name = with_lock(&file, origin.user.is_some(), |doc| {
        add(doc, context, &origin, proxy_url, current, Owner::me(), alive)
    })?;
    remember(&file, &name);
    install_panic_hook();
    Ok(Alias { name, file })
}

fn origin_of(files: &[PathBuf], context: &str, copy_user: bool) -> Result<Origin> {
    let docs: Vec<(&Path, Value)> = files
        .iter()
        .filter_map(|f| read(f).ok().map(|d| (f.parent().unwrap_or(Path::new("")), d)))
        .collect();
    let find = |key: &str, inner: &str, name: &str| {
        docs.iter().find_map(|(dir, d)| {
            let mut v = named(d, key, name)?.get(inner)?.clone();
            absolutize(dir, &mut v);
            Some(v)
        })
    };
    let ctx = find("contexts", "context", context).ok_or_else(|| anyhow!("context {context}: not found in the kubeconfig"))?;
    let name_of = |key: &str| ctx.get(key).and_then(Value::as_str).map(String::from);
    let cluster_name = name_of("cluster").ok_or_else(|| anyhow!("context {context}: no cluster"))?;
    let cluster = find("clusters", "cluster", &cluster_name)
        .ok_or_else(|| anyhow!("cluster {cluster_name}: not found in the kubeconfig"))?;
    let user = match name_of("user").filter(|_| copy_user) {
        Some(u) => Some(find("users", "user", &u).ok_or_else(|| anyhow!("user {u}: not found in the kubeconfig"))?),
        None => None,
    };
    Ok(Origin { context: ctx, cluster, user })
}

// Un chemin relatif l'est au fichier qui le porte : recopié ailleurs, il doit être absolu. Le
// programme d'un `exec` n'est un chemin que s'il contient un `/`.
fn absolutize(dir: &Path, v: &mut Value) {
    let absolute = |v: &mut Value, bare: bool| {
        let Some(p) = v.as_str().filter(|p| !p.is_empty() && (bare || p.contains('/'))) else { return };
        if Path::new(p).is_relative() {
            *v = dir.join(p).display().to_string().into();
        }
    };
    for key in ["certificate-authority", "client-certificate", "client-key", "tokenFile"] {
        if let Some(p) = v.get_mut(key) {
            absolute(p, true);
        }
    }
    if let Some(p) = v.get_mut("exec").and_then(|e| e.get_mut("command")) {
        absolute(p, false);
    }
}

/// Le contexte dont `name` est l'alias ; `None` si ce n'en est pas un.
pub fn origin(docs: &[Value], name: &str) -> Option<String> {
    let entry = docs.iter().find_map(|d| named(d, "contexts", name))?;
    let mark = mark_of(entry, "context")?;
    match mark.get("context").and_then(Value::as_str) {
        Some(c) => Some(c.to_string()),
        // Écrit par un kdt qui ne notait pas encore l'origine.
        None => name
            .strip_prefix(PREFIX)
            .filter(|n| docs.iter().any(|d| named(d, "contexts", n).is_some()))
            .map(String::from),
    }
}

/// Le contexte courant, une fois les alias résolus : l'origine de celui d'une session en cours, et
/// pour celui d'un kdt disparu, le contexte qu'il avait remplacé.
pub fn current(docs: &[Value]) -> Option<String> {
    current_with(docs, alive)
}

fn current_with(docs: &[Value], alive: impl Fn(&Owner) -> bool) -> Option<String> {
    let set = |v: &Value| v.as_str().filter(|c| !c.is_empty()).map(String::from);
    let mut name = docs.iter().find_map(|d| d.get("current-context").and_then(set))?;
    for _ in 0..MAX_SUFFIX {
        let Some(mark) = docs.iter().find_map(|d| named(d, "contexts", &name)).and_then(|e| mark_of(e, "context")) else {
            return Some(name);
        };
        if Owner::from_value(mark).is_some_and(|o| alive(&o)) {
            return origin(docs, &name);
        }
        name = mark.get("previous").and_then(set)?;
    }
    None
}

/// Si ce contexte a été écrit par kdt — un `kdt-…` d'une session, pas un contexte à proposer.
pub fn is_alias(c: &kube::config::NamedContext) -> bool {
    c.context
        .as_ref()
        .and_then(|c| c.extensions.as_ref())
        .is_some_and(|e| e.iter().any(|x| x.name == MARK))
}

fn remove(file: &Path, name: &str) -> Result<()> {
    with_lock(file, false, |doc| {
        drop_alias(doc, name, Owner::me());
        Ok(())
    })
}

pub(crate) fn read(file: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(file).with_context(|| file.display().to_string())?;
    serde_yaml::from_str(&text).with_context(|| file.display().to_string())
}

// Le verrou de client-go : un `<fichier>.lock` créé en exclusif, retiré après l'écriture.
// `private` : ce qui va être écrit contient des identifiants recopiés.
fn with_lock<T>(file: &Path, private: bool, f: impl FnOnce(&mut Value) -> Result<T>) -> Result<T> {
    if !file.exists() {
        create_empty(file)?;
    }
    let mut lock_name = file.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock = PathBuf::from(lock_name);
    let mut tries = 0;
    loop {
        match OpenOptions::new().write(true).create_new(true).open(&lock) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(anyhow!("{}: {e}", lock.display())),
        }
    }
    let result = (|| {
        let mut doc = read(file)?;
        let before = doc.clone();
        let out = f(&mut doc)?;
        if doc != before {
            if private {
                close_to_others(file)?;
            }
            let text = serde_yaml::to_string(&doc)?;
            let mut w = OpenOptions::new().write(true).truncate(true).open(file)?;
            w.write_all(text.as_bytes())?;
        }
        Ok(out)
    })();
    let _ = std::fs::remove_file(&lock);
    result
}

// Le kubeconfig de quelqu'un qui n'en avait pas, avec les droits que lui donnerait kubectl.
fn create_empty(file: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| dir.display().to_string())?;
    }
    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(file) {
        Ok(mut f) => Ok(f.write_all(b"apiVersion: v1\nkind: Config\n")?),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(anyhow!("{}: {e}", file.display())),
    }
}

fn close_to_others(file: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(file)?.permissions().mode();
    if mode & 0o077 != 0 {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode & 0o700))?;
    }
    Ok(())
}

fn list<'a>(doc: &'a Value, key: &str) -> &'a [Value] {
    doc.get(key).and_then(Value::as_sequence).map(Vec::as_slice).unwrap_or(&[])
}

fn named<'a>(doc: &'a Value, key: &str, name: &str) -> Option<&'a Value> {
    list(doc, key).iter().find(|e| e.get("name").and_then(Value::as_str) == Some(name))
}

fn mark_of<'a>(entry: &'a Value, inner: &str) -> Option<&'a Value> {
    entry
        .get(inner)?
        .get("extensions")?
        .as_sequence()?
        .iter()
        .find(|x| x.get("name").and_then(Value::as_str) == Some(MARK))?
        .get("extension")
}

fn owner_of(entry: &Value, inner: &str) -> Option<Owner> {
    mark_of(entry, inner).and_then(Owner::from_value)
}

fn seq_mut<'a>(doc: &'a mut Value, key: &str) -> &'a mut Vec<Value> {
    if !doc.is_mapping() {
        *doc = Value::Mapping(Mapping::new());
    }
    let map = doc.as_mapping_mut().expect("mapping");
    let slot = map.entry(key.into()).or_insert(Value::Sequence(Vec::new()));
    if !slot.is_sequence() {
        *slot = Value::Sequence(Vec::new());
    }
    slot.as_sequence_mut().expect("sequence")
}

// Retire les entrées marquées kdt que `keep` refuse ; les autres ne sont jamais regardées. Ce qui
// pointait sur un contexte retiré est raccordé à celui qu'il avait remplacé.
fn retain_owned(doc: &mut Value, keep: impl Fn(&str, Owner) -> bool) {
    let mut gone: Vec<(String, Option<Value>)> = Vec::new();
    for (key, inner) in [("contexts", "context"), ("clusters", "cluster"), ("users", "user")] {
        if list(doc, key).is_empty() {
            continue;
        }
        seq_mut(doc, key).retain(|e| match (owner_of(e, inner), e.get("name").and_then(Value::as_str)) {
            (Some(o), Some(n)) if !keep(n, o) => {
                if key == "contexts" {
                    gone.push((n.to_string(), mark_of(e, inner).and_then(|m| m.get("previous")).cloned()));
                }
                false
            }
            _ => true,
        });
    }
    for (name, previous) in gone {
        if let Some(root) = doc.as_mapping_mut() {
            repoint(root, "current-context", &name, previous.as_ref());
        }
        for e in seq_mut(doc, "contexts") {
            let mark = e
                .get_mut("context")
                .and_then(|c| c.get_mut("extensions"))
                .and_then(Value::as_sequence_mut)
                .and_then(|x| x.iter_mut().find(|x| x.get("name").and_then(Value::as_str) == Some(MARK)))
                .and_then(|x| x.get_mut("extension"))
                .and_then(Value::as_mapping_mut);
            if let Some(m) = mark {
                repoint(m, "previous", &name, previous.as_ref());
            }
        }
    }
}

fn repoint(map: &mut Mapping, key: &str, from: &str, to: Option<&Value>) {
    if map.get(key).and_then(Value::as_str) != Some(from) {
        return;
    }
    match to {
        Some(v) => map.insert(key.into(), v.clone()),
        None => map.remove(key),
    };
}

fn add(
    doc: &mut Value,
    context: &str,
    origin: &Origin,
    proxy_url: Option<&str>,
    current: bool,
    me: Owner,
    alive: impl Fn(&Owner) -> bool,
) -> Result<String> {
    retain_owned(doc, |_, o| o == me || alive(&o));
    let base = format!("{PREFIX}{context}");
    let taken = |n: &str| ["contexts", "clusters", "users"].iter().any(|k| named(doc, k, n).is_some());
    let name = std::iter::once(base.clone())
        .chain((2..=MAX_SUFFIX).map(|i| format!("{base}-{i}")))
        .find(|n| !taken(n))
        .ok_or_else(|| anyhow!("{base}: no free name up to -{MAX_SUFFIX}"))?;

    let marked = |extension: Value| {
        let mut m = Mapping::new();
        m.insert("name".into(), MARK.into());
        m.insert("extension".into(), extension);
        Value::Sequence(vec![Value::Mapping(m)])
    };
    let entry = |inner: &str, body: Mapping| {
        let mut m = Mapping::new();
        m.insert("name".into(), name.clone().into());
        m.insert(inner.into(), Value::Mapping(body));
        Value::Mapping(m)
    };

    let mut cl = origin.cluster.as_mapping().cloned().unwrap_or_default();
    if let Some(url) = proxy_url {
        cl.insert("proxy-url".into(), url.into());
    }
    // Les extensions d'origine restent : un plugin `exec` peut y lire sa configuration.
    let mut extensions = cl.get("extensions").and_then(Value::as_sequence).cloned().unwrap_or_default();
    extensions.extend(marked(me.to_value()).as_sequence().cloned().unwrap_or_default());
    cl.insert("extensions".into(), Value::Sequence(extensions));

    let mut cx = Mapping::new();
    cx.insert("cluster".into(), name.clone().into());
    match &origin.user {
        Some(_) => {
            cx.insert("user".into(), name.clone().into());
        }
        None => {
            if let Some(u) = origin.context.get("user") {
                cx.insert("user".into(), u.clone());
            }
        }
    }
    if let Some(ns) = origin.context.get("namespace") {
        cx.insert("namespace".into(), ns.clone());
    }
    let mut mark = me.to_value();
    if let Some(m) = mark.as_mapping_mut() {
        m.insert("context".into(), context.into());
        if let Some(previous) = doc.get("current-context").filter(|_| current) {
            m.insert("previous".into(), previous.clone());
        }
    }
    cx.insert("extensions".into(), marked(mark));

    let user = origin.user.as_ref().map(|u| {
        let mut body = u.as_mapping().cloned().unwrap_or_default();
        body.insert("extensions".into(), marked(me.to_value()));
        entry("user", body)
    });
    let (cluster, ctx) = (entry("cluster", cl), entry("context", cx));
    seq_mut(doc, "clusters").push(cluster);
    seq_mut(doc, "contexts").push(ctx);
    if let Some(u) = user {
        seq_mut(doc, "users").push(u);
    }
    if let Some(root) = doc.as_mapping_mut().filter(|_| current) {
        root.insert("current-context".into(), name.clone().into());
    }
    Ok(name)
}

fn drop_alias(doc: &mut Value, name: &str, me: Owner) {
    retain_owned(doc, |n, o| !(n == name && o == me));
}

// Ce que le crochet de panique retire : `panic = "abort"` ne déroule rien, aucun `Drop` ne passe.
fn registry() -> &'static Mutex<Vec<(PathBuf, String)>> {
    static LIVE: OnceLock<Mutex<Vec<(PathBuf, String)>>> = OnceLock::new();
    LIVE.get_or_init(|| Mutex::new(Vec::new()))
}

fn remember(file: &Path, name: &str) {
    if let Ok(mut v) = registry().lock() {
        v.push((file.to_path_buf(), name.to_string()));
    }
}

fn forget(file: &Path, name: &str) {
    if let Ok(mut v) = registry().lock() {
        v.retain(|(f, n)| !(f == file && n == name));
    }
}

/// Chaîne un crochet de panique qui retire les alias encore déclarés, avant celui déjà en place
/// (celui de ratatui, qui rend le terminal).
pub fn install_panic_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Ok(v) = registry().try_lock() {
                for (file, name) in v.iter() {
                    let _ = remove(file, name);
                }
            }
            previous(info);
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Owner = Owner { pid: 10, start: 100 };
    const OTHER: Owner = Owner { pid: 20, start: 200 };

    fn doc() -> Value {
        serde_yaml::from_str(
            r#"
apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod
  cluster:
    server: https://127.0.0.1:6443
    certificate-authority-data: Q0E=
contexts:
- name: prod
  context:
    cluster: prod
    user: admin
    namespace: apps
users:
- name: admin
  user:
    token: secret
"#,
        )
        .unwrap()
    }

    fn origin_in(d: &Value) -> Origin {
        let get = |key: &str, inner: &str, n: &str| named(d, key, n).unwrap().get(inner).unwrap().clone();
        Origin { context: get("contexts", "context", "prod"), cluster: get("clusters", "cluster", "prod"), user: None }
    }

    fn declare(d: &mut Value, proxy: Option<&str>, me: Owner, alive: impl Fn(&Owner) -> bool) -> String {
        let o = origin_in(d);
        add(d, "prod", &o, proxy, true, me, alive).unwrap()
    }

    fn current_of(d: &Value) -> Option<&str> {
        d.get("current-context").and_then(Value::as_str)
    }

    #[test]
    fn writes_cluster_copy_and_context_referencing_user() {
        let mut d = doc();
        let name = declare(&mut d, Some("socks5://kdt:t@127.0.0.1:1"), ME, |_| true);
        assert_eq!(name, "kdt-prod");
        let cl = named(&d, "clusters", "kdt-prod").unwrap().get("cluster").unwrap();
        assert_eq!(cl.get("server").unwrap().as_str(), Some("https://127.0.0.1:6443"));
        assert_eq!(cl.get("proxy-url").unwrap().as_str(), Some("socks5://kdt:t@127.0.0.1:1"));
        assert_eq!(owner_of(named(&d, "clusters", "kdt-prod").unwrap(), "cluster"), Some(ME));
        let cx = named(&d, "contexts", "kdt-prod").unwrap().get("context").unwrap();
        assert_eq!(cx.get("cluster").unwrap().as_str(), Some("kdt-prod"));
        assert_eq!(cx.get("user").unwrap().as_str(), Some("admin"));
        assert_eq!(cx.get("namespace").unwrap().as_str(), Some("apps"));
        assert_eq!(list(&d, "users").len(), 1);
        assert_eq!(current_of(&d), Some("kdt-prod"));
    }

    #[test]
    fn a_direct_context_has_no_proxy_and_can_leave_the_current_one_alone() {
        let mut d = doc();
        let o = origin_in(&d);
        add(&mut d, "prod", &o, None, false, ME, |_| true).unwrap();
        assert!(named(&d, "clusters", "kdt-prod").unwrap().get("cluster").unwrap().get("proxy-url").is_none());
        assert_eq!(current_of(&d), Some("prod"));
        drop_alias(&mut d, "kdt-prod", ME);
        assert_eq!(d, doc());
    }

    #[test]
    fn a_copied_user_goes_away_with_its_context() {
        let mut d: Value = serde_yaml::from_str("apiVersion: v1\nkind: Config\n").unwrap();
        let o = Origin { user: Some(serde_yaml::from_str("{token: secret}").unwrap()), ..origin_in(&doc()) };
        add(&mut d, "prod", &o, None, true, ME, |_| true).unwrap();
        let cx = named(&d, "contexts", "kdt-prod").unwrap().get("context").unwrap();
        assert_eq!(cx.get("user").unwrap().as_str(), Some("kdt-prod"));
        assert_eq!(named(&d, "users", "kdt-prod").unwrap().get("user").unwrap().get("token").unwrap().as_str(), Some("secret"));
        drop_alias(&mut d, "kdt-prod", ME);
        assert!(!serde_yaml::to_string(&d).unwrap().contains("secret"));
        assert_eq!(d.get("current-context"), None, "there was none before");
    }

    #[test]
    fn live_instance_gets_next_suffix() {
        let mut d = doc();
        declare(&mut d, Some("u1"), OTHER, |_| true);
        assert_eq!(declare(&mut d, Some("u2"), ME, |_| true), "kdt-prod-2");
    }

    #[test]
    fn dead_instance_is_purged_and_name_reclaimed() {
        let mut d = doc();
        declare(&mut d, Some("u1"), OTHER, |_| true);
        assert_eq!(declare(&mut d, Some("u2"), ME, |o| *o != OTHER), "kdt-prod");
        assert_eq!(list(&d, "contexts").len(), 2);
        assert_eq!(list(&d, "clusters").len(), 2);
        drop_alias(&mut d, "kdt-prod", ME);
        assert_eq!(d, doc(), "the dead one's previous context is what comes back");
    }

    #[test]
    fn unmarked_entry_is_never_overwritten() {
        let mut d = doc();
        let mut foreign = Mapping::new();
        foreign.insert("name".into(), "kdt-prod".into());
        foreign.insert("context".into(), serde_yaml::from_str("{cluster: elsewhere, user: x}").unwrap());
        seq_mut(&mut d, "contexts").push(Value::Mapping(foreign));
        assert_eq!(declare(&mut d, Some("u"), ME, |_| false), "kdt-prod-2");
        let kept = named(&d, "contexts", "kdt-prod").unwrap().get("context").unwrap();
        assert_eq!(kept.get("cluster").unwrap().as_str(), Some("elsewhere"));
    }

    #[test]
    fn the_current_context_comes_back_whatever_the_order_of_exit() {
        for first_out in [OTHER, ME] {
            let mut d = doc();
            let a = declare(&mut d, None, OTHER, |_| true);
            let b = declare(&mut d, None, ME, |_| true);
            assert_eq!(current_of(&d), Some(b.as_str()));
            if first_out == OTHER {
                drop_alias(&mut d, &a, OTHER);
                assert_eq!(current_of(&d), Some(b.as_str()));
                drop_alias(&mut d, &b, ME);
            } else {
                drop_alias(&mut d, &b, ME);
                assert_eq!(current_of(&d), Some(a.as_str()));
                drop_alias(&mut d, &a, OTHER);
            }
            assert_eq!(d, doc());
        }
    }

    #[test]
    fn a_context_chosen_meanwhile_is_left_alone() {
        let mut d = doc();
        let name = declare(&mut d, None, ME, |_| true);
        d.as_mapping_mut().unwrap().insert("current-context".into(), "chosen".into());
        drop_alias(&mut d, &name, ME);
        assert_eq!(current_of(&d), Some("chosen"));
    }

    #[test]
    fn removal_touches_only_own_entries() {
        let mut d = doc();
        declare(&mut d, None, OTHER, |_| true);
        let before = d.clone();
        drop_alias(&mut d, "kdt-prod", ME);
        assert_eq!(d, before);
    }

    #[test]
    fn an_alias_resolves_to_its_origin_or_to_what_it_replaced() {
        let mut d = doc();
        let mut o = origin_in(&d);
        o.context = serde_yaml::from_str("{cluster: prod, user: admin}").unwrap();
        add(&mut d, "other", &o, None, true, OTHER, |_| true).unwrap();
        let docs = [d];
        assert_eq!(origin(&docs, "kdt-other").as_deref(), Some("other"));
        assert_eq!(origin(&docs, "prod"), None);
        assert_eq!(current_with(&docs, |_| true).as_deref(), Some("other"));
        assert_eq!(current_with(&docs, |_| false).as_deref(), Some("prod"));
    }

    #[test]
    fn relative_paths_follow_the_file_they_were_written_in() {
        let mut v: Value =
            serde_yaml::from_str("{client-key: k.pem, client-certificate: /abs/c.pem, exec: {command: ./bin/login}}").unwrap();
        absolutize(Path::new("/conf"), &mut v);
        assert_eq!(v.get("client-key").unwrap().as_str(), Some("/conf/k.pem"));
        assert_eq!(v.get("client-certificate").unwrap().as_str(), Some("/abs/c.pem"));
        assert_eq!(v.get("exec").unwrap().get("command").unwrap().as_str(), Some("/conf/./bin/login"));
        let mut v: Value = serde_yaml::from_str("{exec: {command: aws}}").unwrap();
        absolutize(Path::new("/conf"), &mut v);
        assert_eq!(v.get("exec").unwrap().get("command").unwrap().as_str(), Some("aws"));
    }

    #[test]
    fn a_missing_kubeconfig_is_created_private_and_an_open_one_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kdt-alias-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("kube").join("config");
        let mode = |f: &Path| std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
        let o = origin_in(&doc());
        with_lock(&file, false, |d| add(d, "prod", &o, None, true, ME, |_| true)).unwrap();
        assert_eq!(mode(&file), 0o600);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        with_lock(&file, true, |d| add(d, "prod", &o, None, true, ME, |_| true)).unwrap();
        assert_eq!(mode(&file), 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn own_start_time_is_read() {
        let me = Owner::me();
        assert!(alive(&me));
        assert!(!alive(&Owner { pid: me.pid, start: me.start + 1 }) || me.start == 0);
    }
}
