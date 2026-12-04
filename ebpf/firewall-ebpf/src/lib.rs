//! Заглушка для будущего профиля ускорения P2 (XDP / TC eBPF на Rust Aya).
//!
//! Этот изолированный ядерный крейт распространяется под двойной лицензией
//! `MIT OR GPL-2.0-only` (см. `LICENSE-MIT` и `LICENSE-GPL-2.0` в этой директории)
//! для совместимости с верификатором eBPF ядра Linux при использовании GPL-only
//! хелперов (`BPF_MAP_TYPE_RINGBUF`, `kfree_skb_reason` и др.).
//!
//! При реализации боевых точек входа XDP/TC в профиле P2 необходимо экспортировать
//! строку лицензии `"Dual MIT/GPL\0"` в ELF-секции `license` (например, через
//! `#[unsafe(link_section = "license")] pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";`
//! или макрос `aya-ebpf`).
#![no_std]
