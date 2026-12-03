//! Монотонный минимальный порог времени (`Secure Time Floor`): защита расписаний `schedule_ref`
//! при отказе NTP или откате системных часов после холодной загрузки без батарейки RTC.

use serde::{Deserialize, Serialize};

/// Эпоха сборки образа (`2026-12-01T00:00:00Z`).
pub const BUILD_EPOCH_UNIX: u64 = 1_796_083_200;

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

/// Возвращает текущее время Unix epoch (секунды), безопасно при любых сбоях системных часов.
#[must_use]
pub fn current_unix_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
