//! Точка входа демона `firewall-l7-guard` (`0` caps, получение сокетов `NFQUEUE` по `SCM_RIGHTS`).

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::SUCCESS
}
