//! Templates : des fragments de configuration nommés, paramétrés, distribués à part du fichier de
//! configuration, pour que celui-ci ne porte ni commande ni secret.
//!
//! Un template est un fichier `*.yaml` du répertoire `templates_dir` (par défaut `templates/` à
//! côté de `config.yaml`) :
//!
//! ```yaml
//! name: my-jump
//! kind: jump            # ou secrets
//! description: …
//! params:
//!   host: {type: string, required: true}
//!   hops: {type: list, default: []}
//! jump:                 # le corps, sous la clé de son kind
//!   command: [my-bastion, connect, "{{host}}"]
//!   then: ["exec ssh -e none -l %u {{hops}}"]
//! ```
//!
//! `{{param}}` prend la valeur du paramètre ; une chaîne d'une liste qui cite un paramètre `list`
//! donne une chaîne par élément ; une chaîne qui n'est qu'un `{{param}}` entier ou booléen prend
//! son type. `{{template_dir}}` est le répertoire du template, en absolu.
//!
//! # Ce qui est vérifié avant de lire
//!
//! Un template fait lancer des commandes à kdt. Le répertoire et chaque fichier doivent appartenir
//! à la personne et n'être inscriptibles par personne d'autre. Si `/etc/kdt/allowed_signers`
//! existe (et appartient à root), le répertoire doit en plus être dans un clone git dont le HEAD
//! est signé (SSH) par une de ses clés, sans rien de modifié ni d'ajouté : la signature n'atteste
//! que ce qui est commité.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_yaml::{Mapping, Value};

use crate::lang;

/// Where an installation declares the keys whose signature the templates must carry.
pub const ALLOWED_SIGNERS: &str = "/etc/kdt/allowed_signers";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Jump,
    Secrets,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::Jump => "jump",
            Kind::Secrets => "secrets",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ParamType {
    #[default]
    String,
    List,
    Int,
    Bool,
}

#[derive(Debug, Clone, Deserialize)]
struct Param {
    #[serde(rename = "type", default)]
    ty: ParamType,
    #[serde(default)]
    default: Option<Value>,
    #[serde(default)]
    required: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct File {
    name: String,
    kind: Kind,
    #[serde(default)]
    params: BTreeMap<String, Param>,
}

#[derive(Debug, Clone)]
pub struct Template {
    pub name: String,
    pub kind: Kind,
    params: BTreeMap<String, Param>,
    body: Value,
    dir: PathBuf,
}

impl Template {
    pub fn parse(text: &str, dir: &Path) -> Result<Self, String> {
        let file: File = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
        let all: Mapping = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
        let body = all.get(file.kind.key()).cloned().unwrap_or(Value::Mapping(Mapping::new()));
        if !body.is_mapping() {
            return Err(lang::fill(lang::active().tpl_body_not_mapping, &[("name", &file.name), ("key", file.kind.key())]));
        }
        Ok(Self { name: file.name, kind: file.kind, params: file.params, body, dir: dir.to_path_buf() })
    }

    /// The variables of one use: the given params checked against the declared ones, defaults
    /// filled in, `template_dir` added, plus `extra` (a secret's `ref` and `field`).
    pub fn vars(&self, given: &Mapping, extra: &[(&str, String)]) -> Result<HashMap<String, Value>, String> {
        let st = lang::active();
        let name = self.name.as_str();
        let mut vars = HashMap::new();
        for (k, v) in given {
            let key = k.as_str().unwrap_or_default();
            let Some(p) = self.params.get(key) else {
                return Err(lang::fill(st.tpl_param_unknown, &[("name", name), ("param", key)]));
            };
            if !fits(p.ty, v) {
                return Err(lang::fill(st.tpl_param_type, &[("name", name), ("param", key)]));
            }
            vars.insert(key.to_string(), v.clone());
        }
        for (key, p) in &self.params {
            if vars.contains_key(key) {
                continue;
            }
            match &p.default {
                Some(d) => {
                    vars.insert(key.clone(), d.clone());
                }
                None if p.required => return Err(lang::fill(st.tpl_param_missing, &[("name", name), ("param", key)])),
                None => {
                    let empty = match p.ty {
                        ParamType::List => Value::Sequence(Vec::new()),
                        _ => Value::String(String::new()),
                    };
                    vars.insert(key.clone(), empty);
                }
            }
        }
        vars.insert("template_dir".into(), Value::String(self.dir.display().to_string()));
        for (k, v) in extra {
            vars.insert(k.to_string(), Value::String(v.clone()));
        }
        Ok(vars)
    }

    /// A string of the body as written, before any `{{…}}` is replaced.
    pub fn raw(&self, key: &str) -> Option<&str> {
        self.body.get(key).and_then(Value::as_str)
    }

    /// The body with every `{{…}}` replaced.
    pub fn render(&self, vars: &HashMap<String, Value>) -> Result<Mapping, String> {
        match render(&self.body, vars, &self.name)? {
            Value::Mapping(m) => Ok(m),
            _ => unreachable!("checked at parse"),
        }
    }
}

fn fits(ty: ParamType, v: &Value) -> bool {
    match ty {
        ParamType::String => matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_)),
        ParamType::Int => v.as_u64().is_some() || v.as_str().is_some_and(|s| s.parse::<u64>().is_ok()),
        ParamType::Bool => v.is_bool() || matches!(v.as_str(), Some("true" | "false")),
        ParamType::List => v.as_sequence().is_some_and(|s| s.iter().all(|i| fits(ParamType::String, i))),
    }
}

pub(crate) fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

// The `{{name}}` of a string, in order, with their byte ranges.
fn placeholders(s: &str) -> Vec<(usize, usize, &str)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = s[from..].find("{{") {
        let start = from + i;
        let Some(j) = s[start + 2..].find("}}") else { break };
        let end = start + 2 + j + 2;
        out.push((start, end, s[start + 2..end - 2].trim()));
        from = end;
    }
    out
}

fn render(v: &Value, vars: &HashMap<String, Value>, name: &str) -> Result<Value, String> {
    match v {
        Value::String(s) => {
            let mut lines = render_str(s, vars, name)?;
            match lines.len() {
                1 => Ok(lines.pop().expect("one")),
                _ => Err(lang::fill(lang::active().tpl_list_outside_list, &[("name", name), ("value", s)])),
            }
        }
        Value::Sequence(items) => {
            let mut out = Vec::new();
            for i in items {
                match i {
                    Value::String(s) => out.extend(render_str(s, vars, name)?),
                    other => out.push(render(other, vars, name)?),
                }
            }
            Ok(Value::Sequence(out))
        }
        Value::Mapping(m) => {
            let mut out = Mapping::new();
            for (k, v) in m {
                out.insert(k.clone(), render(v, vars, name)?);
            }
            Ok(Value::Mapping(out))
        }
        other => Ok(other.clone()),
    }
}

// A string gives one value, or one per element of the list it cites.
fn render_str(s: &str, vars: &HashMap<String, Value>, name: &str) -> Result<Vec<Value>, String> {
    let st = lang::active();
    let marks = placeholders(s);
    for (_, _, p) in &marks {
        if !vars.contains_key(*p) {
            return Err(lang::fill(st.tpl_placeholder_unknown, &[("name", name), ("param", p)]));
        }
    }
    // A string that is only one placeholder keeps the type of a number or a boolean.
    if let [(0, end, p)] = marks.as_slice() {
        if *end == s.len() {
            if let v @ (Value::Number(_) | Value::Bool(_)) = &vars[*p] {
                return Ok(vec![v.clone()]);
            }
        }
    }
    let mut distinct: Vec<&str> = marks.iter().filter(|(_, _, p)| vars[*p].is_sequence()).map(|(_, _, p)| *p).collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() > 1 {
        return Err(lang::fill(st.tpl_two_lists, &[("name", name), ("value", s)]));
    }
    let fill = |item: Option<&Value>| {
        let mut out = String::new();
        let mut at = 0;
        for (start, end, p) in &marks {
            out.push_str(&s[at..*start]);
            match (&vars[*p], item) {
                (Value::Sequence(_), Some(i)) => out.push_str(&scalar(i)),
                (v, _) => out.push_str(&scalar(v)),
            }
            at = *end;
        }
        out.push_str(&s[at..]);
        Value::String(out)
    };
    match distinct.first() {
        Some(list) => Ok(vars[*list].as_sequence().expect("list").iter().map(|i| fill(Some(i))).collect()),
        None => Ok(vec![fill(None)]),
    }
}

/// Where templates come from: the directory on disk, or a fixed set in tests.
pub trait Source {
    fn get(&self, name: &str, kind: Kind) -> Result<Template, String>;
}

/// The templates of a directory, read and checked the first time one is asked for: a config that
/// names none never runs git.
pub struct Dir {
    dir: PathBuf,
    signers: PathBuf,
    // The trust file must belong to root: only tests, which cannot create one, waive it.
    root_signers: bool,
    loaded: std::sync::OnceLock<Result<HashMap<String, Template>, String>>,
}

impl Dir {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, signers: PathBuf::from(ALLOWED_SIGNERS), root_signers: true, loaded: std::sync::OnceLock::new() }
    }

    #[cfg(test)]
    fn with_signers(dir: PathBuf, signers: PathBuf) -> Self {
        Self { dir, signers, root_signers: false, loaded: std::sync::OnceLock::new() }
    }

    /// Why the directory as a whole was refused, once something asked for it.
    pub fn refused(&self) -> Option<String> {
        self.loaded.get().and_then(|r| r.as_ref().err().cloned())
    }

    fn all(&self) -> &Result<HashMap<String, Template>, String> {
        self.loaded.get_or_init(|| load_dir(&self.dir, &self.signers, self.root_signers))
    }
}

impl Source for Dir {
    fn get(&self, name: &str, kind: Kind) -> Result<Template, String> {
        let st = lang::active();
        let all = self.all().as_ref().map_err(Clone::clone)?;
        match all.get(name) {
            Some(t) if t.kind == kind => Ok(t.clone()),
            Some(_) => Err(lang::fill(st.tpl_wrong_kind, &[("name", name), ("kind", kind.key())])),
            None => Err(lang::fill(st.tpl_unknown, &[("name", name), ("dir", &self.dir.display().to_string())])),
        }
    }
}

fn load_dir(dir: &Path, signers: &Path, root_signers: bool) -> Result<HashMap<String, Template>, String> {
    let st = lang::active();
    let shown = dir.display().to_string();
    let dir = dir.canonicalize().map_err(|e| lang::fill(st.tpl_dir_unreadable, &[("dir", &shown), ("err", &e.to_string())]))?;
    private(&dir)?;
    if signers.exists() {
        signed(&dir, signers, root_signers)?;
    }
    let entries = std::fs::read_dir(&dir).map_err(|e| lang::fill(st.tpl_dir_unreadable, &[("dir", &shown), ("err", &e.to_string())]))?;
    let mut out = HashMap::new();
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|e| e == "yaml")).collect();
    paths.sort();
    for path in paths {
        private(&path)?;
        let file = path.display().to_string();
        let text = std::fs::read_to_string(&path).map_err(|e| lang::fill(st.tpl_file_invalid, &[("file", &file), ("err", &e.to_string())]))?;
        let t = Template::parse(&text, &dir).map_err(|e| lang::fill(st.tpl_file_invalid, &[("file", &file), ("err", &e)]))?;
        out.insert(t.name.clone(), t);
    }
    Ok(out)
}

// Owned by the person running kdt, writable by nobody else.
fn private(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let st = lang::active();
        let p = path.display().to_string();
        let meta = std::fs::symlink_metadata(path).map_err(|e| lang::fill(st.tpl_dir_unreadable, &[("dir", &p), ("err", &e.to_string())]))?;
        if meta.file_type().is_symlink() {
            return Err(lang::fill(st.tpl_symlink, &[("path", &p)]));
        }
        let me = unsafe { libc::geteuid() };
        if meta.uid() != me {
            return Err(lang::fill(st.tpl_not_owned, &[("path", &p)]));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(lang::fill(st.tpl_writable, &[("path", &p)]));
        }
    }
    Ok(())
}

// The clone holding `dir`: HEAD signed by a key of `signers`, nothing changed, added or ignored.
fn signed(dir: &Path, signers: &Path, root_signers: bool) -> Result<(), String> {
    let st = lang::active();
    let s = signers.display().to_string();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(signers).map_err(|e| lang::fill(st.tpl_dir_unreadable, &[("dir", &s), ("err", &e.to_string())]))?;
        // A trust file the person could edit would trust anything.
        if (root_signers && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
            return Err(lang::fill(st.tpl_signers_open, &[("file", &s)]));
        }
    }
    let d = dir.display().to_string();
    let top = git(dir, &["rev-parse", "--show-toplevel"]).map_err(|_| lang::fill(st.tpl_not_a_clone, &[("dir", &d)]))?;
    let top = PathBuf::from(top.trim());
    let status = git(&top, &["status", "--porcelain", "--untracked-files=all", "--ignored"])
        .map_err(|e| lang::fill(st.tpl_unsigned, &[("dir", &d), ("file", &s), ("err", &e)]))?;
    if let Some(first) = status.lines().next() {
        return Err(lang::fill(st.tpl_dirty, &[("dir", &top.display().to_string()), ("path", first.get(3..).unwrap_or(first))]));
    }
    let allowed = format!("gpg.ssh.allowedSignersFile={s}");
    git(
        &top,
        &[
            "-c", &allowed,
            "-c", "gpg.ssh.program=ssh-keygen",
            "-c", "gpg.ssh.revocationFile=",
            "-c", "gpg.openpgp.program=false",
            "-c", "gpg.x509.program=false",
            "verify-commit", "HEAD",
        ],
    )
    .map_err(|e| lang::fill(st.tpl_unsigned, &[("dir", &top.display().to_string()), ("file", &s), ("err", &e)]))?;
    Ok(())
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("-C").arg(dir).args(args);
    // The repository is the one asked about, whatever the environment points at.
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    let out = cmd.stdin(std::process::Stdio::null()).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(err.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Replace each `jumps` entry that names a `template` by the template's body under the entry's own
/// keys: what the entry writes wins. Returns the entries that could not be built, by index.
pub fn apply_jumps(root: &mut Value, source: &dyn Source) -> Vec<(usize, String)> {
    let mut failed = Vec::new();
    let Some(jumps) = root.get_mut("jumps").and_then(Value::as_sequence_mut) else {
        return failed;
    };
    for (i, entry) in jumps.iter_mut().enumerate() {
        let Some(map) = entry.as_mapping_mut() else { continue };
        let Some(name) = map.get("template").and_then(Value::as_str).map(str::to_string) else { continue };
        let params = map.get("params").and_then(Value::as_mapping).cloned().unwrap_or_default();
        let body = source.get(&name, Kind::Jump).and_then(|t| t.vars(&params, &[]).and_then(|v| t.render(&v)));
        match body {
            Ok(body) => {
                for (k, v) in body {
                    if !map.contains_key(&k) {
                        map.insert(k, v);
                    }
                }
            }
            Err(e) => failed.push((i, e)),
        }
    }
    failed
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub struct Fixed(pub Vec<Template>);

    impl Source for Fixed {
        fn get(&self, name: &str, kind: Kind) -> Result<Template, String> {
            self.0.iter().find(|t| t.name == name && t.kind == kind).cloned().ok_or_else(|| format!("unknown {name}"))
        }
    }

    pub fn tpl(text: &str) -> Template {
        Template::parse(text, Path::new("/tpl")).unwrap()
    }

    const HOPS: &str = "name: hops\nkind: jump\nparams:\n  host: {type: string, required: true}\n  via: {type: list}\n  sessions: {type: int, default: 4}\n  encode: {type: bool, default: true}\njump:\n  command: [bastion, connect, '{{host}}']\n  then: ['exec ssh -l %u {{ via }}', 'echo {{template_dir}}']\n  max_sessions: '{{sessions}}'\n  encode: '{{encode}}'\n";

    #[test]
    fn a_list_param_gives_one_line_per_element_and_typed_values_keep_their_type() {
        let t = tpl(HOPS);
        let given: Mapping = serde_yaml::from_str("host: h\nvia: [a, b]").unwrap();
        let body = t.render(&t.vars(&given, &[]).unwrap()).unwrap();
        let body: Value = Value::Mapping(body);
        assert_eq!(body["command"], serde_yaml::from_str::<Value>("[bastion, connect, h]").unwrap());
        assert_eq!(body["then"], serde_yaml::from_str::<Value>("['exec ssh -l %u a', 'exec ssh -l %u b', 'echo /tpl']").unwrap());
        assert_eq!(body["max_sessions"], Value::from(4));
        assert_eq!(body["encode"], Value::Bool(true));
    }

    #[test]
    fn an_empty_list_drops_its_lines() {
        let t = tpl(HOPS);
        let given: Mapping = serde_yaml::from_str("host: h").unwrap();
        let body = Value::Mapping(t.render(&t.vars(&given, &[]).unwrap()).unwrap());
        assert_eq!(body["then"], serde_yaml::from_str::<Value>("['echo /tpl']").unwrap());
    }

    #[test]
    fn params_are_checked() {
        let t = tpl(HOPS);
        assert!(t.vars(&Mapping::new(), &[]).is_err(), "host is required");
        assert!(t.vars(&serde_yaml::from_str("host: h\nother: x").unwrap(), &[]).is_err(), "unknown param");
        assert!(t.vars(&serde_yaml::from_str("host: [a]").unwrap(), &[]).is_err(), "a list for a string");
        let bad = tpl("name: b\nkind: jump\njump:\n  command: ['{{nope}}']\n");
        assert!(bad.render(&bad.vars(&Mapping::new(), &[]).unwrap()).is_err());
    }

    #[test]
    fn the_entry_wins_over_its_template() {
        let mut root: Value = serde_yaml::from_str("jumps:\n- name: j\n  contexts: [c]\n  template: hops\n  params: {host: h}\n  max_sessions: 24\n- name: k\n  template: missing\n").unwrap();
        let failed = apply_jumps(&mut root, &Fixed(vec![tpl(HOPS)]));
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].0, 1);
        assert_eq!(root["jumps"][0]["max_sessions"], Value::from(24));
        assert_eq!(root["jumps"][0]["command"][2], Value::from("h"));
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kdt-tpl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("perm");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(dir.join("hops.yaml"), HOPS).unwrap();
        std::fs::set_permissions(dir.join("hops.yaml"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let none = dir.join("no-signers");
        assert!(Dir::with_signers(dir.clone(), none.clone()).get("hops", Kind::Jump).is_ok());
        std::fs::set_permissions(dir.join("hops.yaml"), std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(Dir::with_signers(dir.clone(), none.clone()).get("hops", Kind::Jump).is_err());
        std::fs::set_permissions(dir.join("hops.yaml"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let d = Dir::with_signers(dir.clone(), none);
        assert!(d.get("hops", Kind::Jump).is_err());
        assert!(d.refused().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn templates_load_only_from_a_signed_and_clean_clone() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        let run = |dir: &Path, args: &[&str]| {
            let out = Command::new(args[0]).args(&args[1..]).current_dir(dir).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        let root = scratch("sign");
        let repo = root.join("repo");
        let tpl = repo.join("templates");
        std::fs::create_dir_all(&tpl).unwrap();
        for d in [&root, &repo, &tpl] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let key = root.join("key");
        run(&root, &["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "t", "-f", key.to_str().unwrap()]);
        let public = std::fs::read_to_string(root.join("key.pub")).unwrap();
        let signers = root.join("allowed_signers");
        std::fs::write(&signers, format!("t namespaces=\"git\" {public}")).unwrap();
        std::fs::set_permissions(&signers, std::fs::Permissions::from_mode(0o644)).unwrap();
        let file = tpl.join("hops.yaml");
        std::fs::write(&file, HOPS).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let k = key.to_str().unwrap();
        run(&repo, &["git", "init", "-q"]);
        run(&repo, &["git", "add", "."]);
        let commit = |signed: bool| {
            let mut args = vec!["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "gpg.format=ssh"];
            let sk = format!("user.signingkey={k}");
            args.extend(["-c", &sk, "commit", "-q", "--allow-empty", "-m", "c"]);
            if signed {
                args.push("-S");
            }
            run(&repo, &args);
        };
        commit(true);
        let load = || Dir::with_signers(tpl.clone(), signers.clone()).get("hops", Kind::Jump);
        assert!(load().is_ok(), "{:?}", load().err());
        std::fs::write(repo.join("extra"), "x").unwrap();
        assert!(load().unwrap_err().contains("extra"), "an untracked file is not attested");
        std::fs::remove_file(repo.join("extra")).unwrap();
        commit(false);
        assert!(load().is_err(), "unsigned HEAD");
        let _ = std::fs::remove_dir_all(&root);
    }
}
