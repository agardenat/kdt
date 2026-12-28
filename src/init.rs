//! `kdt init` : prépare `secrets.env` depuis ce que la configuration cite. Chaque `${VAR}` y est
//! ajoutée en commentaire, avec ce à quoi elle sert, pour être renseignée d'avance plutôt que
//! demandée au fil des ouvertures. Ce qui est déjà dans le fichier, commenté ou non, n'est jamais
//! modifié : relancer la commande n'ajoute que les variables nouvelles.

use std::io::Write;
use std::path::Path;

use crate::config::{self, Variable};
use crate::lang::{self, fill};

/// Run it; `false` when the config or the file could not be read or written.
pub fn run(dry: bool) -> bool {
    let st = lang::active();
    let vars = match config::variables() {
        Ok(v) => v,
        Err((file, err)) => {
            println!("✗ {}", fill(st.msg_config_invalid, &[("file", &file.display().to_string()), ("err", &err)]));
            return false;
        }
    };
    if vars.is_empty() {
        println!("{}", fill(st.init_none, &[("file", &config::config_path().display().to_string())]));
        return true;
    }
    let path = config::secrets_path();
    let shown = path.display().to_string();
    let failed = |err: String| {
        println!("✗ {shown} : {err}");
        false
    };
    let before = match std::fs::read_to_string(&path) {
        Ok(t) => Some(t),
        // A link whose target is gone reads as absent too, and must not be written through.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && path.symlink_metadata().is_err() => None,
        Err(e) => return failed(e.to_string()),
    };
    let new: Vec<&Variable> = vars.iter().filter(|v| !before.as_deref().is_some_and(|t| mentions(t, &v.name))).collect();
    let names = |v: &[&Variable]| v.iter().map(|v| v.name.as_str()).collect::<Vec<_>>().join(", ");
    if new.is_empty() {
        println!("{}", fill(st.init_current, &[("file", &shown)]));
    } else {
        if !dry {
            if let Err(e) = append(&path, before.as_deref(), &new) {
                return failed(e.to_string());
            }
        }
        let text = if before.is_some() { st.init_added } else { st.init_created };
        let dry = if dry { st.init_dry } else { "" };
        println!("{dry}{}", fill(text, &[("file", &shown), ("vars", &names(&new))]));
    }
    let unset: Vec<&Variable> = vars.iter().filter(|v| !v.optional && !v.set).collect();
    if !unset.is_empty() {
        println!("{}", fill(st.init_unset, &[("vars", &names(&unset))]));
    }
    true
}

// Whether the file has a line for this variable, commented out or not.
fn mentions(text: &str, name: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start_matches(|c: char| c == '#' || c.is_whitespace());
        let l = l.strip_prefix("export ").map(str::trim_start).unwrap_or(l);
        l.split_once('=').is_some_and(|(k, _)| k.trim_end() == name)
    })
}

fn block(before: Option<&str>, vars: &[&Variable]) -> String {
    let st = lang::active();
    let mut out = match before {
        None => format!("# {}\n", st.init_header),
        Some(t) if t.is_empty() || t.ends_with('\n') => String::new(),
        Some(_) => "\n".to_string(),
    };
    for v in vars {
        out.push('\n');
        let used_by = fill(st.init_used_by, &[("names", &v.used_by.join(", "))]);
        for l in v.description.as_deref().unwrap_or(&used_by).lines().map(str::trim).filter(|l| !l.is_empty()) {
            out.push_str(&format!("# {l}\n"));
        }
        if v.optional {
            out.push_str(&format!("# {}\n", st.init_optional));
        }
        out.push_str(&format!("# export {}=\n", v.name));
    }
    out
}

// Added at the end, in place: a file that is a link stays one, and keeps its permissions.
fn append(path: &Path, before: Option<&str>, vars: &[&Variable]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut open = std::fs::OpenOptions::new();
    match before {
        Some(_) => open.append(true),
        None => open.write(true).create_new(true),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    open.open(path)?.write_all(block(before, vars).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(name: &str, description: Option<&str>, optional: bool) -> Variable {
        Variable { name: name.into(), description: description.map(Into::into), used_by: vec!["p".into(), "q".into()], optional, set: false }
    }

    #[test]
    fn a_variable_already_in_the_file_is_found_commented_or_not() {
        let text = "export A=1\n# export B=\n#C=2\n  D = 'x'\n# about E and F\n# FOO_G=1\n";
        for n in ["A", "B", "C", "D", "FOO_G"] {
            assert!(mentions(text, n), "{n}");
        }
        for n in ["E", "F", "G", "FOO"] {
            assert!(!mentions(text, n), "{n}");
        }
    }

    #[test]
    fn what_is_written_is_only_comments_and_keeps_what_was_there() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kdt-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("sub/secrets.env");
        let (a, b) = (var("A", Some("the key\nfrom the portal"), false), var("B", None, true));
        append(&file, None, &[&a]).unwrap();
        let first = std::fs::read_to_string(&file).unwrap();
        assert!(first.ends_with("\n\n# the key\n# from the portal\n# export A=\n"), "{first}");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);

        let mine = "export A='mine'";
        std::fs::write(&file, mine).unwrap();
        append(&file, Some(mine), &[&b]).unwrap();
        let second = std::fs::read_to_string(&file).unwrap();
        assert!(second.starts_with("export A='mine'\n\n# "), "{second}");
        assert!(second.ends_with("# export B=\n") && second.contains("p, q"), "{second}");
        assert!(second.lines().skip(1).all(|l| l.is_empty() || l.starts_with('#')));
        assert!(append(&file, None, &[&b]).is_err(), "a file that appeared meanwhile is not replaced");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
