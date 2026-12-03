//! Бинарь `firewall-cli`.

use clap::Parser as _;
use firewall_cli::{Cli, execute_cli};

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Ошибка инициализации runtime: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    match rt.block_on(execute_cli(cli)) {
        Ok(out) => {
            println!("{out}");
            std::process::ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Ошибка: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
