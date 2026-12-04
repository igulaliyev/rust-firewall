//! Безопасный диспетчер `SSH_ORIGINAL_COMMAND` для `_fwcli` без вызова `/bin/sh`.
//! Блокирует любые shell-метасимволы, переопределение сокетов (`--broker-sock`/`--agent-sock`),
//! обход каталогов (`..`) и неподдерживаемые подкоманды.

use std::fmt;

/// Запрещённые shell-метасимволы (инъекции команд, перенаправления, подстановки).
const FORBIDDEN_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '>', '<', '(', ')', '{', '}', '\n', '\r', '\0', '*', '?', '~', '\\',
];

const ALLOWED_SUBCOMMANDS: &[&str] = &[
    "status",
    "validate",
    "diff",
    "simulate",
    "confirm",
    "rollback",
    "revoke",
    "draft",
    "ha",
    "diag",
    "ti",
    "telemetry",
];

/// Флаги, переопределение которых строго запрещено через SSH ForceCommand.
const FORBIDDEN_SSH_FLAGS: &[&str] = &[
    "--ssh-dispatch",
    "--admin-id",
    "--direct-broker",
    "--broker-sock",
    "--agent-sock",
    "--state-dir",
    "--esp-loader-dir",
    "--luks2-header",
    "-c",
    "-f",
];

#[derive(Debug, PartialEq, Eq)]
pub enum SshDispatchError {
    EmptyCommand,
    ForbiddenMetacharacter(char),
    UnmatchedQuote,
    SubcommandNotAllowed(String),
    ForbiddenArgument(String),
    TooManyArguments,
}

impl fmt::Display for SshDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCommand => write!(f, "пустая команда SSH_ORIGINAL_COMMAND"),
            Self::ForbiddenMetacharacter(ch) => {
                write!(f, "запрещённый символ командной оболочки: {ch:?}")
            }
            Self::UnmatchedQuote => write!(f, "незакрытая кавычка в SSH_ORIGINAL_COMMAND"),
            Self::SubcommandNotAllowed(cmd) => {
                write!(
                    f,
                    "подкоманда '{cmd}' не входит в белый список SSH ForceCommand"
                )
            }
            Self::ForbiddenArgument(arg) => {
                write!(f, "запрещённый аргумент SSH ForceCommand: '{arg}'")
            }
            Self::TooManyArguments => write!(f, "превышен лимит аргументов (32)"),
        }
    }
}

impl std::error::Error for SshDispatchError {}

/// Разбирает строку командной оболочки в массив токенов без `/bin/sh` (используется и для `-c` обёртки OpenSSH).
pub fn tokenize_no_shell(raw: &str) -> Result<Vec<String>, SshDispatchError> {
    if let Some(bad) = raw
        .chars()
        .find(|c| FORBIDDEN_METACHARS.contains(c) || c.is_control())
    {
        return Err(SshDispatchError::ForbiddenMetacharacter(bad));
    }

    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    for ch in raw.chars() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '\'' => {
                    in_single = true;
                    has_token = true;
                }
                '"' => {
                    in_double = true;
                    has_token = true;
                }
                c if c.is_whitespace() => {
                    if has_token {
                        args.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                }
                c => {
                    current.push(c);
                    has_token = true;
                }
            }
        }
    }

    if in_single || in_double {
        return Err(SshDispatchError::UnmatchedQuote);
    }
    if has_token {
        args.push(current);
    }
    if args.is_empty() {
        return Err(SshDispatchError::EmptyCommand);
    }
    if args.len() > 32 {
        return Err(SshDispatchError::TooManyArguments);
    }
    Ok(args)
}

/// Разбирает `SSH_ORIGINAL_COMMAND` в массив `argv` без участия `/bin/sh`.
pub fn parse_ssh_dispatch_args(raw: &str) -> Result<Vec<String>, SshDispatchError> {
    let mut args = tokenize_no_shell(raw)?;
    // Если клиент/обёртка передал ведущий `-c`, снимаем его безопасно (без интерпретации shell)
    if args.len() >= 2 && args[0] == "-c" {
        if args.len() == 2 {
            args = tokenize_no_shell(&args[1])?;
        } else {
            args.remove(0);
        }
    }

    let subcmd = &args[0];
    if !ALLOWED_SUBCOMMANDS.contains(&subcmd.as_str()) {
        return Err(SshDispatchError::SubcommandNotAllowed(subcmd.clone()));
    }

    for arg in &args[1..] {
        if arg.contains("..") {
            return Err(SshDispatchError::ForbiddenArgument(arg.clone()));
        }
        let flag_name = arg.split('=').next().unwrap_or(arg.as_str());
        if FORBIDDEN_SSH_FLAGS.contains(&flag_name) {
            return Err(SshDispatchError::ForbiddenArgument(arg.clone()));
        }
    }

    Ok(args)
}
