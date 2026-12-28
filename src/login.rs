//! `kdt login` : prépare les sources de secrets avant de s'en servir — session ouverte, valeurs
//! manquantes demandées et gardées, chaque source vérifiée — puis relit le kubeconfig de kdt.
//!
//! Ce qu'une source attend est déclaré par son template (voir `secretref.rs`). Tout se passe dans le
//! terminal, sans interface : la commande qui ouvre une session peut poser ses propres questions.

use std::io::{IsTerminal, Write};

use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};

use crate::jump::{Asker, JumpEvent};
use crate::kubeconfig::{self, Synced};
use crate::{config, lang, secretref};

/// Run it; whether everything is ready.
pub async fn run() -> bool {
    let st = lang::active();
    let cfg = config::load();
    let mut problems: Vec<String> = config::invalid()
        .map(|(file, err)| lang::fill(st.msg_config_invalid, &[("file", &file.display().to_string()), ("err", &err)]))
        .into_iter()
        .collect();
    problems.extend(config::warnings());
    for p in &problems {
        println!("! {p}");
    }
    let done = secretref::login(&terminal(), |name| println!("{}", lang::fill(st.login_opening, &[("name", name)]))).await;
    let mut ok = config::invalid().is_none();
    for s in &done {
        match &s.outcome {
            Ok(()) => println!("✓ {}", s.name),
            Err(e) => {
                ok = false;
                println!("✗ {} : {e}", s.name);
            }
        }
    }
    if done.is_empty() {
        println!("{}", st.login_none);
    }
    if let Synced::Ready { contexts, .. } = kubeconfig::sync(&cfg).await {
        println!("✓ kubeconfig : {}", lang::fill(st.chk_contexts, &[("n", &contexts.to_string())]));
    }
    if let Some(e) = kubeconfig::notice() {
        ok = false;
        println!("✗ kubeconfig : {e}");
    }
    ok
}

// The questions, answered on the terminal instead of in a window.
fn terminal() -> Asker {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            if let JumpEvent::Ask { prompt, hidden, reply } = event {
                let typed = tokio::task::spawn_blocking(move || read_answer(&prompt, hidden)).await;
                let _ = reply.send(typed.ok().flatten());
            }
        }
    });
    tx
}

// Raw mode rather than echo switched off: `Ctrl-C` comes back as a key, and the terminal is always
// given back as it was.
fn read_answer(prompt: &str, hidden: bool) -> Option<String> {
    if !std::io::stdin().is_terminal() {
        return None;
    }
    print!("{prompt} : ");
    std::io::stdout().flush().ok()?;
    crossterm::terminal::enable_raw_mode().ok()?;
    let typed = read_keys(hidden);
    let _ = crossterm::terminal::disable_raw_mode();
    println!();
    typed
}

fn read_keys(hidden: bool) -> Option<String> {
    let mut typed = String::new();
    loop {
        let Event::Key(k) = crossterm::event::read().ok()? else { continue };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        match k.code {
            KeyCode::Enter => return Some(typed),
            KeyCode::Esc => return None,
            KeyCode::Char('c' | 'd') if k.modifiers.contains(KeyModifiers::CONTROL) => return None,
            KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => typed.clear(),
            KeyCode::Backspace => {
                typed.pop();
            }
            KeyCode::Char(c) => {
                typed.push(c);
                if !hidden {
                    print!("{c}");
                    let _ = std::io::stdout().flush();
                }
            }
            _ => {}
        }
    }
}
