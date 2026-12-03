//! Верификация OTA-обновлений (`Ed25519 + ML-DSA-65`) и управление A/B слотами (`systemd-sysupdate`).

pub mod manifest;
pub mod slot_manager;

pub use manifest::{
    UpdateManifestHeader, UpdateManifestPayload, VerifiedUpdateManifest, sign_update_manifest,
    verify_update_manifest,
};
pub use slot_manager::{BootHealthAction, BootSlotState, MAX_PENDING_BOOT_ATTEMPTS, SlotManager};

#[cfg(test)]
mod tests {
    use firewall_config::SystemSlot;
    use firewall_crypto::{CryptoError, HybridKeyPair};

    use super::*;

    #[test]
    fn signed_manifest_blocks_tampering_and_epoch_rollback() -> Result<(), CryptoError> {
        let kp = HybridKeyPair::generate()?;
        let hdr = UpdateManifestHeader {
            version: "0.2.0-p0".to_owned(),
            security_epoch: 5,
            target_slot: SystemSlot::SlotB,
            created_at_utc: "2026-12-04T00:00:00Z".to_owned(),
        };
        let payload = UpdateManifestPayload {
            image_size_bytes: 256_000_000,
            rootfs_sha256: "abc123".to_owned(),
            verity_root_hash: "def456".to_owned(),
            uki_sha256: "789012".to_owned(),
            notes: "security patch".to_owned(),
        };
        let mut bytes = sign_update_manifest(&kp, &hdr, &payload)?;
        let ok = verify_update_manifest(&bytes, &kp.public_key(), 5)?;
        assert_eq!(ok.header.version, "0.2.0-p0");

        // Защита от отката ниже TPM security_epoch
        let rollback = verify_update_manifest(&bytes, &kp.public_key(), 6);
        assert!(matches!(
            rollback,
            Err(CryptoError::RollbackEpochDetected { .. })
        ));

        // Защита от подделки
        if let Some(last) = bytes.get_mut(10) {
            *last ^= 0x01;
        }
        assert!(verify_update_manifest(&bytes, &kp.public_key(), 0).is_err());
        Ok(())
    }

    #[test]
    fn ab_slot_manager_auto_rolls_back_after_failed_boots() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mgr = SlotManager::new(dir.path());
        let st = mgr.stage_next_slot("0.2.0")?;
        assert_eq!(st.active_slot, SystemSlot::SlotB);
        assert!(st.pending_upgrade);

        assert_eq!(
            mgr.evaluate_boot_attempt(false)?,
            BootHealthAction::WaitForHealthCheck
        );
        assert_eq!(
            mgr.evaluate_boot_attempt(false)?,
            BootHealthAction::WaitForHealthCheck
        );
        assert_eq!(
            mgr.evaluate_boot_attempt(false)?,
            BootHealthAction::RollbackToFallback(SystemSlot::SlotA)
        );
        let final_st = mgr.load()?;
        assert_eq!(final_st.active_slot, SystemSlot::SlotA);
        assert!(!final_st.pending_upgrade);
        Ok(())
    }
}
