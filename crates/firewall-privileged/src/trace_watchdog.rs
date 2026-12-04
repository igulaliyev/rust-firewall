//! Независимый сторожевой таймер `nftrace` (`DIAG-02`) в процессе `firewall-privileged`:
//! гарантирует автоотключение отладочного `meta nftrace set 1` не позднее 30 с
//! и запрещает глобальный trace без узкого `NftraceFilter`.

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use firewall_netlink::{
    CompiledNftTable, NftCompileEnv, NftNetlinkClient, NftraceFilter, compile_policy_to_nft,
};
use policy_ir::PolicyIr;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::error::PrivilegedError;
use crate::p2_ops::{XdpLoadedState, load_and_attach_pwru_kfree_skb};

/// Жёсткий потолок времени жизни `nftrace` и `pwru` в секундах (`DIAG-02`, `DIAG-05`).
pub const MAX_TRACE_TTL_SECS: u64 = 30;

/// Хендлы активного eBPF-трассировщика `pwru` (`raw_tracepoint kfree_skb`).
pub type PwruHandles = (OwnedFd, OwnedFd, OwnedFd, OwnedFd);

#[derive(Clone)]
pub struct SharedDataplaneState {
    pub last_ir: Option<PolicyIr>,
    pub last_env: Option<NftCompileEnv>,
    pub nftrace_active: bool,
    pub nftrace_filter: Option<NftraceFilter>,
    pub pwru_active: bool,
    pub pwru_handles: Arc<std::sync::Mutex<Option<PwruHandles>>>,
    pub xdp_state: Arc<std::sync::Mutex<Option<XdpLoadedState>>>,
    pub boot_lockdown_active: bool,
    pub table_name: String,
    pub last_flush_at: Option<Instant>,
    /// Единый мьютекс сериализации всех блокирующих Netlink / sysctl транзакций.
    pub netlink_lock: Arc<std::sync::Mutex<()>>,
}

impl Default for SharedDataplaneState {
    fn default() -> Self {
        Self {
            last_ir: None,
            last_env: None,
            nftrace_active: false,
            nftrace_filter: None,
            pwru_active: false,
            pwru_handles: Arc::new(std::sync::Mutex::new(None)),
            xdp_state: Arc::new(std::sync::Mutex::new(None)),
            boot_lockdown_active: true,
            table_name: "firewall".to_owned(),
            last_flush_at: None,
            netlink_lock: Arc::new(std::sync::Mutex::new(())),
        }
    }
}

/// Управляет жизненным циклом `nftrace` и P2 `pwru` с жёстким автосбросом в ядре (`<= 30с`).
pub struct TraceWatchdog {
    state: Arc<Mutex<SharedDataplaneState>>,
    timer_handle: Option<JoinHandle<()>>,
    pwru_timer_handle: Option<JoinHandle<()>>,
}

impl TraceWatchdog {
    #[must_use]
    pub fn new(state: Arc<Mutex<SharedDataplaneState>>) -> Self {
        Self {
            state,
            timer_handle: None,
            pwru_timer_handle: None,
        }
    }

    /// Активирует `nftrace` с обязательным непустым `NftraceFilter` и таймером автосброса (`<= 30s`).
    pub async fn enable(
        &mut self,
        requested_ttl_secs: u64,
        filter: NftraceFilter,
    ) -> Result<u64, PrivilegedError> {
        if !filter.has_any_selector() {
            return Err(PrivilegedError::InvalidRequest(
                "nftrace требует минимум один сужающий предикат (iif/src_ip/dst_ip/l4_proto/dst_port)"
                    .to_owned(),
            ));
        }
        let clamped_ttl = requested_ttl_secs.clamp(1, MAX_TRACE_TTL_SECS);
        if let Some(prev) = self.timer_handle.take() {
            prev.abort();
        }

        // Удерживаем lock состояния на всё время перекомпиляции и apply_atomic (без TOCTOU-гонок).
        {
            let mut st = self.state.lock().await;
            let prev_active = st.nftrace_active;
            let prev_filter = st.nftrace_filter.clone();
            st.nftrace_active = true;
            st.nftrace_filter = Some(filter);
            let plan_opt = match build_recompiled_plan(&st, true) {
                Ok(p) => p,
                Err(e) => {
                    st.nftrace_active = prev_active;
                    st.nftrace_filter = prev_filter;
                    return Err(e);
                }
            };
            if let Some(plan) = plan_opt {
                let nl_lock = Arc::clone(&st.netlink_lock);
                if let Err(e) = apply_plan_blocking(plan, nl_lock).await {
                    st.nftrace_active = prev_active;
                    st.nftrace_filter = prev_filter;
                    return Err(e);
                }
            }
        }

        let state_clone = Arc::clone(&self.state);
        self.timer_handle = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(clamped_ttl)).await;
            let mut st = state_clone.lock().await;
            if !st.nftrace_active {
                return;
            }
            st.nftrace_active = false;
            st.nftrace_filter = None;
            if let Ok(Some(plan)) = build_recompiled_plan(&st, false) {
                let nl_lock = Arc::clone(&st.netlink_lock);
                let _ = apply_plan_blocking(plan, nl_lock).await;
            }
        }));

        Ok(clamped_ttl)
    }

    /// Немедленно отключает `nftrace` и снимает таймер.
    pub async fn disable(&mut self) -> Result<(), PrivilegedError> {
        if let Some(prev) = self.timer_handle.take() {
            prev.abort();
        }
        let mut st = self.state.lock().await;
        if !st.nftrace_active {
            return Ok(());
        }
        st.nftrace_active = false;
        st.nftrace_filter = None;
        if let Some(plan) = build_recompiled_plan(&st, false)? {
            let nl_lock = Arc::clone(&st.netlink_lock);
            apply_plan_blocking(plan, nl_lock).await?;
        }
        Ok(())
    }

    /// P2 `DIAG-05`: активирует eBPF-трассировщик `raw_tracepoint "kfree_skb"` (pwru)
    /// строго на `<= 30` секунд с автоматическим закрытием `OwnedFd` и откреплением в ядре.
    pub async fn enable_pwru(
        &mut self,
        requested_ttl_secs: u64,
        reason_filter: u32,
    ) -> Result<u64, PrivilegedError> {
        let clamped_ttl = requested_ttl_secs.clamp(1, MAX_TRACE_TTL_SECS);
        if let Some(prev) = self.pwru_timer_handle.take() {
            prev.abort();
        }
        let handles = tokio::task::spawn_blocking(move || {
            load_and_attach_pwru_kfree_skb(reason_filter, 64 * 1024)
        })
        .await
        .map_err(|e| PrivilegedError::Io(std::io::Error::other(e.to_string())))??;

        {
            let mut st = self.state.lock().await;
            {
                let mut guard = st
                    .pwru_handles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(handles);
            }
            st.pwru_active = true;
        }

        let state_clone = Arc::clone(&self.state);
        self.pwru_timer_handle = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(clamped_ttl)).await;
            let mut st = state_clone.lock().await;
            {
                let mut guard = st
                    .pwru_handles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = None;
            }
            st.pwru_active = false;
        }));
        Ok(clamped_ttl)
    }

    /// Немедленно отключает `pwru` и освобождает `OwnedFd` tracepoint-ссылки.
    pub async fn disable_pwru(&mut self) {
        if let Some(prev) = self.pwru_timer_handle.take() {
            prev.abort();
        }
        let mut st = self.state.lock().await;
        {
            let mut guard = st
                .pwru_handles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = None;
        }
        st.pwru_active = false;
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
    env_mod.nftrace_filter = if enable_trace {
        st.nftrace_filter.clone()
    } else {
        None
    };
    env_mod.now_unix = Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    let plan = compile_policy_to_nft(ir, &env_mod, &st.table_name)?;
    Ok(Some(plan))
}

async fn apply_plan_blocking(
    plan: CompiledNftTable,
    nl_lock: Arc<std::sync::Mutex<()>>,
) -> Result<(), PrivilegedError> {
    tokio::task::spawn_blocking(move || {
        let _guard = nl_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut client = NftNetlinkClient::open()?;
        client.apply_atomic(&plan)?;
        Ok::<(), PrivilegedError>(())
    })
    .await
    .map_err(|e| PrivilegedError::Io(std::io::Error::other(e.to_string())))?
}
