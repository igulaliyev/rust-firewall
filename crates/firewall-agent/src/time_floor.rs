//! Монотонный минимальный порог времени (`Secure Time Floor`): защита расписаний `schedule_ref`
//! при отказе NTP или откате системных часов после холодной загрузки без батарейки RTC,
//! с атомарным персистентным сохранением `last_verified_utc_sec` (`0o600`, без симлинков).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::AgentError;

/// Эпоха сборки образа (`2026-12-01T00:00:00Z`).
pub const BUILD_EPOCH_UNIX: u64 = 1_796_083_200;

/// Имя персистентного файла порога времени в каталоге состояния.
pub const TIME_FLOOR_FILENAME: &str = "time_floor.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimeSyncState {
    Trusted,
    UnsyncedFloorViolation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeFloorEvaluation {
    pub state: TimeSyncState,
    pub observed_unix_sec: u64,
    pub effective_floor_unix_sec: u64,
    /// `false`, если часы отстали от порога (fail-closed для открывающих `schedule_ref` окон).
    pub allow_scheduled_windows: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedTimeFloor {
    last_verified_utc_sec: u64,
}

/// Проверяет текущее время ОС по `max(BUILD_EPOCH_UNIX, last_verified_unix)`.
#[must_use]
pub fn evaluate_time_floor(observed_unix_sec: u64, last_verified_unix: u64) -> TimeFloorEvaluation {
    let floor = BUILD_EPOCH_UNIX.max(last_verified_unix);
    if observed_unix_sec < floor {
        TimeFloorEvaluation {
            state: TimeSyncState::UnsyncedFloorViolation,
            observed_unix_sec,
            effective_floor_unix_sec: floor,
            allow_scheduled_windows: false,
        }
    } else {
        TimeFloorEvaluation {
            state: TimeSyncState::Trusted,
            observed_unix_sec,
            effective_floor_unix_sec: floor,
            allow_scheduled_windows: true,
        }
    }
}

/// Загружает сохранённый `last_verified_utc_sec` из `path` (если файла нет — возвращает `BUILD_EPOCH_UNIX`).
pub fn load_persisted_time_floor(path: &Path) -> Result<u64, AgentError> {
    if !path.exists() {
        return Ok(BUILD_EPOCH_UNIX);
    }
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(AgentError::SagaState(format!(
            "запрещено чтение time_floor через симлинк {}",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path)?;
    let parsed: PersistedTimeFloor = serde_json::from_str(&raw)
        .map_err(|e| AgentError::SagaState(format!("повреждён time_floor.json: {e}")))?;
    Ok(parsed.last_verified_utc_sec.max(BUILD_EPOCH_UNIX))
}

/// Атомарно и монотонно сохраняет `last_verified_utc_sec` (`0o600`, fsync файла + директории, без симлинков).
pub fn save_persisted_time_floor(path: &Path, candidate_utc_sec: u64) -> Result<u64, AgentError> {
    let prev = load_persisted_time_floor(path).unwrap_or(BUILD_EPOCH_UNIX);
    let monotonic = prev.max(candidate_utc_sec).max(BUILD_EPOCH_UNIX);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(AgentError::SagaState(format!(
            "запрещена запись time_floor через симлинк {}",
            path.display()
        )));
    }
    let tmp = path.with_extension("json.tmp");
    if let Ok(meta) = fs::symlink_metadata(&tmp)
        && meta.file_type().is_symlink()
    {
        return Err(AgentError::SagaState(format!(
            "временный файл time_floor является симлинком {}",
            tmp.display()
        )));
    }
    let bytes = serde_json::to_vec(&PersistedTimeFloor {
        last_verified_utc_sec: monotonic,
    })
    .map_err(|e| AgentError::SagaState(format!("encode time_floor: {e}")))?;

    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(monotonic)
}

/// Возвращает текущее время Unix epoch (секунды), безопасно при любых сбоях системных часов.
#[must_use]
pub fn current_unix_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
