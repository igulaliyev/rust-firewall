//! Независимый сторожевой таймер `nftrace` (`DIAG-02`) в процессе `firewall-privileged`:
//! гарантирует автоотключение отладочного `meta nftrace set 1` не позднее 60 с.

use std::sync::Arc;
use std::time::Duration;

use firewall_netlink::{CompiledNftTable, NftCompileEnv, NftNetlinkClient, compile_policy_to_nft};
use policy_ir::PolicyIr;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::error::PrivilegedError;

/// Жёсткий потолок времени жизни `nftrace` в секундах (`DIAG-02`).
pub const MAX_TRACE_TTL_SECS: u64 = 60;

#[derive(Clone)]
pub struct SharedDataplaneState {
    pub last_ir: Option<PolicyIr>,
    pub last_env: Option<NftCompileEnv>,
    pub nftrace_active: bool,
    pub table_name: String,
}

impl Default for SharedDataplaneState {
    fn default() -> Self {
        Self {
            last_ir: None,
            last_env: None,
            nftrace_active: false,
            table_name: "firewall".to_owned(),
        }
    }
}

/// Управляет жизненным циклом `nftrace` с принудительным автосбросом в ядре.
pub struct TraceWatchdog {
    state: Arc<Mutex<SharedDataplaneState>>,
    timer_handle: Option<JoinHandle<()>>,
}

impl TraceWatchdog {
    #[must_use]
    pub fn new(state: Arc<Mutex<SharedDataplaneState>>) -> Self {
        Self {
            state,
            timer_handle: None,
        }
    }

    /// Активирует `nftrace` и заводит таймер автосброса (`clamped_ttl <= 60s`).
    pub async fn enable(&mut self, requested_ttl_secs: u64) -> Result<u64, PrivilegedError> {
        let clamped_ttl = requested_ttl_secs.clamp(1, MAX_TRACE_TTL_SECS);
        if let Some(prev) = self.timer_handle.take() {
            prev.abort();
        }

        let plan_opt = {
            let mut st = self.state.lock().await;
            st.nftrace_active = true;
            build_recompiled_plan(&st, true)?
        };
        if let Some(plan) = plan_opt {
            apply_plan_blocking(plan).await?;
        }

        let state_clone = Arc::clone(&self.state);
        self.timer_handle = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(clamped_ttl)).await;
            let plan_off = {
                let mut st = state_clone.lock().await;
                if !st.nftrace_active {
                    return;
                }
                st.nftrace_active = false;
                build_recompiled_plan(&st, false).ok().flatten()
            };
            if let Some(plan) = plan_off {
                let _ = apply_plan_blocking(plan).await;
            }
        }));

        Ok(clamped_ttl)
    }

    /// Немедленно отключает `nftrace` и снимает таймер.
    pub async fn disable(&mut self) -> Result<(), PrivilegedError> {
        if let Some(prev) = self.timer_handle.take() {
            prev.abort();
        }
        let plan_opt = {
            let mut st = self.state.lock().await;
            if !st.nftrace_active {
                return Ok(());
            }
            st.nftrace_active = false;
            build_recompiled_plan(&st, false)?
        };
        if let Some(plan) = plan_opt {
            apply_plan_blocking(plan).await?;
        }
        Ok(())
    }
}

fn build_recompiled_plan(
    st: &SharedDataplaneState,
    enable_trace: bool,
) -> Result<Option<CompiledNftTable>, PrivilegedError> {
    let (Some(ir), Some(env)) = (&st.last_ir, &st.last_env) else {
        return Ok(None);
    };
    let mut env_mod = env.clone();
    env_mod.enable_nftrace = enable_trace;
    let plan = compile_policy_to_nft(ir, &env_mod, &st.table_name)?;
    Ok(Some(plan))
}

async fn apply_plan_blocking(plan: CompiledNftTable) -> Result<(), PrivilegedError> {
    tokio::task::spawn_blocking(move || {
        let mut client = NftNetlinkClient::open()?;
        client.apply_atomic(&plan)?;
        Ok::<(), PrivilegedError>(())
    })
    .await
    .map_err(|e| PrivilegedError::Io(std::io::Error::other(e.to_string())))?
}
