//! Penguin — окно, терминал и служба в одном приложении.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![allow(unreachable_pub)]

mod args;
mod console;
mod help;
mod logging;
mod service;
mod single;
mod startup;

use std::io::Write;

use anyhow::Result;
use penguin_cli::args::Parsed;

fn main() -> Result<()> {
    // SSH_ASKPASS не должен запускать клиент или оставлять след в журналах.
    if let Some(password) = penguin_cli::askpass::reply() {
        std::io::stdout().write_all(password.as_bytes())?;
        return Ok(());
    }
    match args::from_env() {
        Ok(Parsed::Run(cli)) => {
            if cli.writes_to_console() {
                console::attach_to_parent();
            }
            startup::run(cli)
        }
        Ok(Parsed::Print(text)) => {
            console::attach_to_parent();
            std::io::stdout().write_all(text.as_bytes())?;
            Ok(())
        }
        Err(err) => {
            console::attach_to_parent();
            eprintln!("ошибка: {err}\n\nПодробнее: penguin --help");
            std::process::exit(2);
        }
    }
}
