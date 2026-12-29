mod cli;
mod clipboard;
mod config;
mod ocr;
mod redactor;
mod storage;
mod tray;
mod ui;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Command};
use config::{AppPaths, Config};

fn main() -> Result<()> {
    let args = Cli::parse();

    match args.command {
        Some(Command::Redact { json }) => cli::run_redact(json),
        Some(Command::Doctor) => cli::run_doctor(),
        None => {
            let paths = AppPaths::resolve()?;
            let config = Config::load_or_create(&paths)?;
            ui::run_app(config, paths, args.open)
        }
    }
}
