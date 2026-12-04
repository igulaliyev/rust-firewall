//! Верификация OTA-обновлений (`Ed25519 + ML-DSA-65`) и управление A/B слотами (`systemd-sysupdate`).

pub mod manifest;
pub mod slot_manager;

pub use manifest::{
    UpdateManifestHeader, UpdateManifestPayload, VerifiedUpdateManifest, sign_update_manifest,
    verify_stream_sha256, verify_update_manifest, verify_update_manifest_for_upgrade,
};
pub use slot_manager::{BootHealthAction, BootSlotState, MAX_PENDING_BOOT_ATTEMPTS, SlotManager};

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use aws_lc_rs::digest;
    use firewall_config::SystemSlot;
    use firewall_crypto::{CryptoError, HybridKeyPair};

    use super::*;

    #[test]
    fn signed_manifest_blocks_tampering_epoch_and_semver_downgrade() -> Result<(), CryptoError> {
        let kp = HybridKeyPair::generate()?;
        let image_data = b"fake-squashfs-rootfs-image-bytes";
        let digest_hex = hex::encode(digest::digest(&digest::SHA256, image_data).as_ref());

        let hdr = UpdateManifestHeader {
            version: "0.2.0-p0".to_owned(),
            security_epoch: 5,
            target_slot: SystemSlot::SlotB,
            created_at_utc: "2026-12-04T00:00:00Z".to_owned(),
        };
        let payload = UpdateManifestPayload {
            image_size_bytes: image_data.len() as u64,
            rootfs_sha256: digest_hex.clone(),
            verity_root_hash: "a".repeat(64),
            uki_sha256: "b".repeat(64),
            notes: "security patch".to_owned(),
        };
        let mut bytes = sign_update_manifest(&kp, &hdr, &payload)?;
        let ok = verify_update_manifest_for_upgrade(&bytes, &kp.public_key(), 5, Some("0.1.0-p0"))?;
        assert_eq!(ok.header.version, "0.2.0-p0");

        // Потоковая проверка SHA-256
        verify_stream_sha256(
            &mut Cursor::new(image_data),
            &digest_hex,
            image_data.len() as u64,
        )?;
        assert!(
            verify_stream_sha256(
                &mut Cursor::new(b"tampered-image-bytes-of-same-len"),
                &digest_hex,
                image_data.len() as u64
            )
            .is_err()
        );

        // Защита от даунгрейда версии SemVer (0.2.0-p0 < 0.3.0)
        assert!(
            verify_update_manifest_for_upgrade(&bytes, &kp.public_key(), 5, Some("0.3.0")).is_err()
        );

        // Запрет SemVer +build метаданных
        let mut build_hdr = hdr.clone();
        build_hdr.version = "0.2.0+build123".to_owned();
        assert!(sign_update_manifest(&kp, &build_hdr, &payload).is_err());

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
    fn ab_slot_manager_blocks_double_stage_and_manages_boot_counting() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let esp = dir.path().join("esp-loader");
        let mgr = SlotManager::with_esp_loader_dir(dir.path(), &esp);
        let st = mgr.stage_next_slot("0.2.0")?;
        assert_eq!(st.active_slot, SystemSlot::SlotB);
        assert!(st.pending_upgrade);
        assert!(esp.join("firewall-slot-b-0.2.0+3.conf").exists());
        let entry_txt = std::fs::read_to_string(esp.join("firewall-slot-b-0.2.0+3.conf"))?;
        assert!(entry_txt.contains("options fw.slot=b"));

        // Повторный stage до подтверждения здоровья запрещён!
        assert!(mgr.stage_next_slot("0.3.0").is_err());

        assert_eq!(
            mgr.evaluate_boot_attempt(false)?,
            BootHealthAction::WaitForHealthCheck
        );
        assert!(esp.join("firewall-slot-b-0.2.0+2.conf").exists());
        assert_eq!(
            mgr.evaluate_boot_attempt(false)?,
            BootHealthAction::WaitForHealthCheck
        );
        assert!(esp.join("firewall-slot-b-0.2.0+1.conf").exists());
        assert_eq!(
            mgr.evaluate_boot_attempt(false)?,
            BootHealthAction::RollbackToFallback(SystemSlot::SlotA)
        );
        assert!(!esp.join("firewall-slot-b-0.2.0+1.conf").exists());
        let final_st = mgr.load()?;
        assert_eq!(final_st.active_slot, SystemSlot::SlotA);
        assert!(!final_st.pending_upgrade);

        // Следующее обновление и подтверждение здоровья снимает +3 суффикс
        let _ = mgr.stage_next_slot("0.2.1")?;
        assert_eq!(
            mgr.evaluate_boot_attempt(true)?,
            BootHealthAction::HealthyConfirmed
        );
        assert!(esp.join("firewall-slot-b-0.2.1.conf").exists());

        // Защита от даунгрейда версии и +build в SlotManager::stage_next_slot
        assert!(mgr.stage_next_slot("0.2.0").is_err());
        assert!(mgr.stage_next_slot("0.3.0+meta").is_err());
        Ok(())
    }
}
