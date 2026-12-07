# Commercial Licensing for `rust-firewall` (Dual Licensing)

Copyright (C) 2026 Gulaliyev Ilkin Ilyar oglu (https://github.com/igulaliyev)

**`rust-firewall`** is distributed under a **Dual Licensing** model:

1. **Open-Source License — `AGPL-3.0-only`** (see [LICENSE](LICENSE) for the full text).
2. **Commercial / OEM License** — granted under an individual agreement with the copyright holder.

---

## 1. Free Open-Source Use Under `AGPL-3.0-only`

You may download, build, deploy, and operate `rust-firewall` **free of charge** in personal or enterprise network infrastructure under the terms of [LICENSE](LICENSE):

- **Running unmodified `rust-firewall` inside your network** (including commercial organizations and data centers) **does not require** releasing the source code of your internal systems or applications.
- **Modification and redistribution** are permitted provided that:
  - When distributing modified builds or appliance images, you provide the complete **Corresponding Source** under `AGPL-3.0-only`;
  - If you modify `rust-firewall` and provide users with remote network interaction with its interfaces (`firewall-api`, `gateway-ui`, or any derivative service — including MSSP, SaaS, or Cloud NGFW offerings), you must make the complete Corresponding Source of your modified version available under `AGPL-3.0-only` (AGPL-3.0 Section 13).

---

## 2. When a Commercial / OEM License Is Required

A Commercial / OEM License is required if you wish to use `rust-firewall` code **without the copyleft disclosure obligations of `AGPL-3.0-only`**, including:

- **Proprietary and Closed-Source Forks:** Modifying `rust-firewall` or embedding any of its userspace crates into a closed-source commercial product without publishing the source code of your modifications and linked modules.
- **OEM / White-Label Hardware & Virtual Appliances:** Shipping branded hardware or virtual firewall appliances based on `rust-firewall` with proprietary extensions, custom closed-source UIs, centralized management planes, or integrations.
- **Managed Security Services (MSSP / Cloud NGFW / SaaS):** Operating a modified `rust-firewall` as a hosted or managed service for customers without disclosing the source code of the management platform and custom changes.
- **Enterprise Support & Signed Releases:** Official signed LTS builds, guaranteed security update channels (A/B UKI / `dm-verity`), configuration audits, deployment engineering, SLA support, and contractual warranties.

---

## 3. Scope and Third-Party Components

- **First-Party `rust-firewall` Code:** All workspace userspace crates (`crates/*`), the Web UI (`ui/gateway-ui`), fuzz targets (`fuzz/`), and OS image build configurations are dual-licensed (`AGPL-3.0-only` / Commercial License). All third-party Rust dependencies are strictly permissive (`MIT`, `Apache-2.0`, `BSD`, `ISC`, etc., enforced via [deny.toml](deny.toml)).
- **Isolated Kernel eBPF Crate (`ebpf/firewall-ebpf`):** Dual-licensed under `MIT OR GPL-2.0-only` (`"Dual MIT/GPL"`) for compatibility with the Linux kernel eBPF verifier (see `ebpf/firewall-ebpf/LICENSE-MIT` and `ebpf/firewall-ebpf/LICENSE-GPL-2.0`).
- **Upstream OS Packages in Appliance Images (`image/`):** Disk images built on Debian (`Linux` kernel, `nftables`, `systemd`, `openssh-server`, `cryptsetup`, `apparmor`, `bird2`, `unbound`, `suricata`, `strongswan`, `kea`, etc.) remain governed by their respective upstream open-source licenses (GPL/LGPL/BSD/MIT/Apache). A Commercial License does not make upstream Debian software proprietary; it covers first-party `rust-firewall` code, commercial integration rights, signed update channels, and support.

---

## 4. Obtaining a Commercial License

To discuss Commercial / OEM licensing, custom engineering, or enterprise deployment support, contact the copyright holder:

- **Copyright Holder:** Gulaliyev Ilkin Ilyar oglu
- **Email:** [igulaliyev@outlook.com](mailto:igulaliyev@outlook.com)
- **GitHub:** [@igulaliyev](https://github.com/igulaliyev)
