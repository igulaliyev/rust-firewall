#![no_main]
use firewall_ha::decode_ha_sync_frame;
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    let psk = Zeroizing::new([0x5Au8; 32]);
    let _ = decode_ha_sync_frame(&psk, data, Some(0));
});
