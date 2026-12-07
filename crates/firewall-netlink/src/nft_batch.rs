//! Транзакционный клиент `NFNL_SUBSYS_NFTABLES`: Shadow Dry-Run и Atomic Replace таблиц `inet`/`arp`.

use std::collections::BTreeMap;

use policy_ir::CtRuleLabel;
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nft_compiler::CompiledNftTable;
use crate::nft_expr::serialize_expressions;
use crate::nl_wire::{
    NetlinkProto, NetlinkSocket, NlBuf, ack_flags, batch_req_flags, iter_nlas, push_batch_begin,
    push_batch_end, push_batch_end_ack,
};
use crate::uapi::{
    NFNETLINK_V0, NFNL_SUBSYS_NFTABLES, NFPROTO_BRIDGE, NFPROTO_INET, NFT_FLOWTABLE_HW_OFFLOAD,
    NFT_MSG_DELTABLE, NFT_MSG_DESTROYTABLE, NFT_MSG_GETRULE, NFT_MSG_NEWCHAIN,
    NFT_MSG_NEWFLOWTABLE, NFT_MSG_NEWRULE, NFT_MSG_NEWSET, NFT_MSG_NEWSETELEM, NFT_MSG_NEWTABLE,
    NFT_TABLE_F_DORMANT, NFTA_CHAIN_HOOK, NFTA_CHAIN_NAME, NFTA_CHAIN_POLICY, NFTA_CHAIN_TABLE,
    NFTA_CHAIN_TYPE, NFTA_COUNTER_BYTES, NFTA_COUNTER_PACKETS, NFTA_DATA_VALUE, NFTA_DEVICE_NAME,
    NFTA_EXPR_DATA, NFTA_EXPR_NAME, NFTA_FLOWTABLE_FLAGS, NFTA_FLOWTABLE_HOOK,
    NFTA_FLOWTABLE_HOOK_DEVS, NFTA_FLOWTABLE_HOOK_NUM, NFTA_FLOWTABLE_HOOK_PRIORITY,
    NFTA_FLOWTABLE_NAME, NFTA_FLOWTABLE_TABLE, NFTA_HOOK_HOOKNUM, NFTA_HOOK_PRIORITY,
    NFTA_LIST_ELEM, NFTA_RULE_CHAIN, NFTA_RULE_EXPRESSIONS, NFTA_RULE_TABLE, NFTA_RULE_USERDATA,
    NFTA_SET_DATA_LEN, NFTA_SET_DATA_TYPE, NFTA_SET_ELEM_DATA, NFTA_SET_ELEM_FLAGS,
    NFTA_SET_ELEM_KEY, NFTA_SET_ELEM_LIST_ELEMENTS, NFTA_SET_ELEM_LIST_SET,
    NFTA_SET_ELEM_LIST_TABLE, NFTA_SET_FLAGS, NFTA_SET_ID, NFTA_SET_KEY_LEN, NFTA_SET_KEY_TYPE,
    NFTA_SET_NAME, NFTA_SET_TABLE, NFTA_TABLE_FLAGS, NFTA_TABLE_NAME, NLM_F_APPEND, NLM_F_CREATE,
    NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST, nfnl_msg_type,
};

/// Счётчик срабатываний правила из `NFT_MSG_GETRULE` (`NFTA_RULE_USERDATA` + `counter`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHitCounterDto {
    pub rule_id: String,
    pub kind: String,
    pub packets: u64,
    pub bytes: u64,
}

/// Чисто Rust клиент управления `nf_tables` напрямую через `AF_NETLINK` (`NETLINK_NETFILTER`).
pub struct NftNetlinkClient {
    sock: NetlinkSocket,
}

impl NftNetlinkClient {
    pub fn open() -> Result<Self, NetlinkError> {
        Ok(Self {
            sock: NetlinkSocket::open(NetlinkProto::Netfilter, 0)?,
        })
    }

    /// Проверяет скомпилированную политику в ядре во временной неактивной (`NFT_TABLE_F_DORMANT`)
    /// таблице `fw_dryrun_<seq>` и немедленно удаляет её, не затрагивая боевой трафик.
    pub fn shadow_dry_run(&mut self, plan: &CompiledNftTable) -> Result<(), NetlinkError> {
        let mut dry = plan.clone();
        dry.table_name = format!("fw_dryrun_{}", self.sock.next_seq());
        let (create_bytes, ack_seqs, labels) = self.build_apply_batch_labeled(&dry, true, false);
        if let Err(NetlinkError::KernelAck {
            code,
            extack_msg,
            seq,
        }) = self.sock.transact_ack(&create_bytes, &ack_seqs)
        {
            let ctx = labels
                .iter()
                .find(|(s, _)| *s == seq)
                .map(|(_, l)| l.as_str())
                .unwrap_or("unknown");
            return Err(NetlinkError::KernelAck {
                code,
                extack_msg: Some(format!(
                    "{ctx}{}",
                    extack_msg.map_or_else(String::new, |m| format!(": {m}"))
                )),
                seq,
            });
        }

        let (del_bytes, del_seqs) =
            self.build_delete_table_batch_with_family(&dry.table_name, dry.table_family);
        self.sock.transact_ack(&del_bytes, &del_seqs)
    }

    /// Атомарно заменяет таблицу `plan.table_name` (`DESTROYTABLE` + `NEWTABLE` + sets + chains + rules).
    pub fn apply_atomic(&mut self, plan: &CompiledNftTable) -> Result<(), NetlinkError> {
        let (bytes, ack_seqs, labels) = self.build_apply_batch_labeled(plan, false, true);
        if let Err(NetlinkError::KernelAck {
            code,
            extack_msg,
            seq,
        }) = self.sock.transact_ack(&bytes, &ack_seqs)
        {
            let ctx = labels
                .iter()
                .find(|(s, _)| *s == seq)
                .map(|(_, l)| l.as_str())
                .unwrap_or("unknown");
            return Err(NetlinkError::KernelAck {
                code,
                extack_msg: Some(format!(
                    "{ctx}{}",
                    extack_msg.map_or_else(String::new, |m| format!(": {m}"))
                )),
                seq,
            });
        }
        Ok(())
    }

    /// Удаляет таблицу `inet` по имени.
    pub fn destroy_table(&mut self, table_name: &str) -> Result<(), NetlinkError> {
        self.destroy_table_with_family(table_name, NFPROTO_INET)
    }

    /// Удаляет таблицу заданного семейства (`NFPROTO_INET` / `NFPROTO_ARP`) по имени.
    pub fn destroy_table_with_family(
        &mut self,
        table_name: &str,
        family: u8,
    ) -> Result<(), NetlinkError> {
        let (bytes, ack_seqs) = self.build_delete_table_batch_with_family(table_name, family);
        self.sock.transact_ack(&bytes, &ack_seqs)
    }

    /// Мгновенно добавляет 128-битную метку `CtRuleLabel` в активный набор `@revoked_rule_gens`.
    pub fn add_revoked_ct_label(
        &mut self,
        table_name: &str,
        label: CtRuleLabel,
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let mut seqs = Vec::new();

        let s_begin = self.sock.next_seq();
        push_batch_begin(&mut buf, s_begin);

        let s_elem = self.sock.next_seq();
        seqs.push(s_elem);
        let msg_start = buf.begin_nlmsg(
            nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWSETELEM),
            ack_flags(NLM_F_CREATE),
            s_elem,
        );
        buf.push_nfgenmsg(NFPROTO_INET, NFNETLINK_V0, 0);
        buf.attr_str(NFTA_SET_ELEM_LIST_TABLE, table_name);
        buf.attr_str(NFTA_SET_ELEM_LIST_SET, "revoked_rule_gens");
        buf.nested(NFTA_SET_ELEM_LIST_ELEMENTS, |el| {
            el.nested(NFTA_LIST_ELEM, |item| {
                item.nested(NFTA_SET_ELEM_KEY, |k| {
                    k.attr(NFTA_DATA_VALUE, &label.to_be_bytes());
                });
            });
        });
        buf.end_nlmsg(msg_start);

        let s_end = self.sock.next_seq();
        push_batch_end(&mut buf, s_end);

        self.sock.transact_ack(buf.as_slice(), &seqs)
    }

    /// Инкрементально обновляет элементы в наборе таблицы `bridge` (`@dai_bindings_v4` / `@ndp_bindings_v6`).
    pub fn update_bridge_set_elements(
        &mut self,
        table_name: &str,
        set_name: &str,
        keys: &[Vec<u8>],
        delete: bool,
    ) -> Result<(), NetlinkError> {
        if keys.is_empty() {
            return Ok(());
        }
        let msg_type = if delete {
            crate::uapi::NFT_MSG_DELSETELEM
        } else {
            NFT_MSG_NEWSETELEM
        };
        let extra_flags = if delete { 0 } else { NLM_F_CREATE };
        // Разбиваем крупные обновления на внешние транзакции <= 4096 ключей (исключает EMSGSIZE > 16 МиБ).
        for outer_chunk in keys.chunks(4096) {
            let mut buf = NlBuf::new();
            let s_begin = self.sock.next_seq();
            push_batch_begin(&mut buf, s_begin);

            for chunk in outer_chunk.chunks(128) {
                let se = self.sock.next_seq();
                let me = buf.begin_nlmsg(
                    nfnl_msg_type(NFNL_SUBSYS_NFTABLES, msg_type),
                    batch_req_flags(extra_flags),
                    se,
                );
                buf.push_nfgenmsg(NFPROTO_BRIDGE, NFNETLINK_V0, 0);
                buf.attr_str(NFTA_SET_ELEM_LIST_TABLE, table_name);
                buf.attr_str(NFTA_SET_ELEM_LIST_SET, set_name);
                buf.nested(NFTA_SET_ELEM_LIST_ELEMENTS, |el| {
                    for key in chunk {
                        el.nested(NFTA_LIST_ELEM, |e| {
                            e.nested(NFTA_SET_ELEM_KEY, |k| {
                                k.attr(NFTA_DATA_VALUE, key);
                            });
                        });
                    }
                });
                buf.end_nlmsg(me);
            }

            let s_end = self.sock.next_seq();
            push_batch_end_ack(&mut buf, s_end);
            self.sock.transact_ack(buf.as_slice(), &[s_end])?;
        }
        Ok(())
    }

    /// Инкрементально добавляет (`delete = false`) или удаляет (`delete = true`) интервальные элементы
    /// в существующем наборе `set_name` без полного пересоздания таблицы (`DESTROYTABLE` + `NEWTABLE`).
    pub fn update_set_interval_elements(
        &mut self,
        table_name: &str,
        set_name: &str,
        elems: &[crate::nft_compiler::SetElemSpec],
        delete: bool,
    ) -> Result<(), NetlinkError> {
        if elems.is_empty() {
            return Ok(());
        }
        let msg_type = if delete {
            crate::uapi::NFT_MSG_DELSETELEM
        } else {
            NFT_MSG_NEWSETELEM
        };
        let extra_flags = if delete { 0 } else { NLM_F_CREATE };
        // Разбиваем крупные интервальные обновления (до 500 000 элементов IPv6 TI) на транзакции <= 4096 элементов
        // с сохранением границ интервальных пар [start, end), чтобы один send() никогда не превышал 16 МиБ (EMSGSIZE).
        for outer_chunk in split_set_elem_chunks(elems, 4096) {
            let mut buf = NlBuf::new();
            let s_begin = self.sock.next_seq();
            push_batch_begin(&mut buf, s_begin);

            for chunk in split_set_elem_chunks(outer_chunk, 128) {
                let se = self.sock.next_seq();
                let me = buf.begin_nlmsg(
                    nfnl_msg_type(NFNL_SUBSYS_NFTABLES, msg_type),
                    batch_req_flags(extra_flags),
                    se,
                );
                buf.push_nfgenmsg(NFPROTO_INET, NFNETLINK_V0, 0);
                buf.attr_str(NFTA_SET_ELEM_LIST_TABLE, table_name);
                buf.attr_str(NFTA_SET_ELEM_LIST_SET, set_name);
                buf.nested(NFTA_SET_ELEM_LIST_ELEMENTS, |el| {
                    for elem in chunk {
                        el.nested(NFTA_LIST_ELEM, |e| {
                            e.nested(NFTA_SET_ELEM_KEY, |k| {
                                k.attr(NFTA_DATA_VALUE, &elem.key);
                            });
                            if elem.is_interval_end {
                                e.attr_be32(
                                    NFTA_SET_ELEM_FLAGS,
                                    crate::uapi::NFTA_SET_ELEM_F_INTERVAL_END,
                                );
                            }
                        });
                    }
                });
                buf.end_nlmsg(me);
            }

            let s_end = self.sock.next_seq();
            push_batch_end_ack(&mut buf, s_end);
            self.sock.transact_ack(buf.as_slice(), &[s_end])?;
        }
        Ok(())
    }

    /// Собирает транзакционный батч без отправки (удобно для детерминированных unit-тестов и отладки).
    #[must_use]
    pub fn build_apply_batch(
        &mut self,
        plan: &CompiledNftTable,
        dormant: bool,
        destroy_existing: bool,
    ) -> (Vec<u8>, Vec<u32>) {
        let (bytes, ack_seqs, _) = self.build_apply_batch_labeled(plan, dormant, destroy_existing);
        (bytes, ack_seqs)
    }

    #[must_use]
    pub fn build_apply_batch_labeled(
        &mut self,
        plan: &CompiledNftTable,
        dormant: bool,
        destroy_existing: bool,
    ) -> (Vec<u8>, Vec<u32>, Vec<(u32, String)>) {
        let mut buf = NlBuf::new();
        let mut ack_seqs = Vec::new();
        let mut labels = Vec::new();
        let family = plan.table_family;

        let seq_begin = self.sock.next_seq();
        push_batch_begin(&mut buf, seq_begin);

        if destroy_existing {
            let s = self.sock.next_seq();
            labels.push((s, format!("DESTROYTABLE {}", plan.table_name)));
            let m = buf.begin_nlmsg(
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_DESTROYTABLE),
                batch_req_flags(0),
                s,
            );
            buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
            buf.attr_str(NFTA_TABLE_NAME, &plan.table_name);
            buf.end_nlmsg(m);
        }

        // 1. NEWTABLE
        {
            let s = self.sock.next_seq();
            labels.push((s, format!("NEWTABLE {}", plan.table_name)));
            let m = buf.begin_nlmsg(
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWTABLE),
                batch_req_flags(NLM_F_CREATE | NLM_F_EXCL),
                s,
            );
            buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
            buf.attr_str(NFTA_TABLE_NAME, &plan.table_name);
            if dormant {
                buf.attr_be32(NFTA_TABLE_FLAGS, NFT_TABLE_F_DORMANT);
            }
            buf.end_nlmsg(m);
        }

        // 2. NEWSET + NEWSETELEM
        for (idx, set) in plan.sets.iter().enumerate() {
            let set_id = u32::try_from(idx + 1).unwrap_or(1);
            let s = self.sock.next_seq();
            labels.push((s, format!("NEWSET {}", set.name)));
            let m = buf.begin_nlmsg(
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWSET),
                batch_req_flags(NLM_F_CREATE | NLM_F_EXCL),
                s,
            );
            buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
            buf.attr_str(NFTA_SET_TABLE, &plan.table_name);
            buf.attr_str(NFTA_SET_NAME, &set.name);
            buf.attr_be32(NFTA_SET_FLAGS, set.flags);
            buf.attr_be32(NFTA_SET_KEY_TYPE, set.key_type);
            buf.attr_be32(NFTA_SET_KEY_LEN, set.key_len);
            buf.attr_be32(NFTA_SET_ID, set_id);
            buf.end_nlmsg(m);

            if !set.elements.is_empty() {
                for chunk in split_set_elem_chunks(&set.elements, 128) {
                    let se = self.sock.next_seq();
                    labels.push((se, format!("NEWSETELEM {}", set.name)));
                    let me = buf.begin_nlmsg(
                        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWSETELEM),
                        batch_req_flags(NLM_F_CREATE),
                        se,
                    );
                    buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
                    buf.attr_str(NFTA_SET_ELEM_LIST_TABLE, &plan.table_name);
                    buf.attr_str(NFTA_SET_ELEM_LIST_SET, &set.name);
                    buf.nested(NFTA_SET_ELEM_LIST_ELEMENTS, |elems| {
                        for elem in chunk {
                            elems.nested(NFTA_LIST_ELEM, |e| {
                                e.nested(NFTA_SET_ELEM_KEY, |k| {
                                    k.attr(NFTA_DATA_VALUE, &elem.key);
                                });
                                if elem.is_interval_end {
                                    e.attr_be32(
                                        NFTA_SET_ELEM_FLAGS,
                                        crate::uapi::NFTA_SET_ELEM_F_INTERVAL_END,
                                    );
                                }
                            });
                        }
                    });
                    buf.end_nlmsg(me);
                }
            }
        }

        // 2а. NEWSET + NEWSETELEM для словарей (`NFT_SET_MAP`, например `@vrf_iface_to_zone`)
        for (midx, map) in plan.maps.iter().enumerate() {
            let set_id = u32::try_from(plan.sets.len() + midx + 1).unwrap_or(1);
            let s = self.sock.next_seq();
            labels.push((s, format!("NEWMAP {}", map.name)));
            let m = buf.begin_nlmsg(
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWSET),
                batch_req_flags(NLM_F_CREATE | NLM_F_EXCL),
                s,
            );
            buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
            buf.attr_str(NFTA_SET_TABLE, &plan.table_name);
            buf.attr_str(NFTA_SET_NAME, &map.name);
            buf.attr_be32(NFTA_SET_FLAGS, map.flags);
            buf.attr_be32(NFTA_SET_KEY_TYPE, map.key_type);
            buf.attr_be32(NFTA_SET_KEY_LEN, map.key_len);
            buf.attr_be32(NFTA_SET_DATA_TYPE, map.data_type);
            buf.attr_be32(NFTA_SET_DATA_LEN, map.data_len);
            buf.attr_be32(NFTA_SET_ID, set_id);
            buf.end_nlmsg(m);

            if !map.elements.is_empty() {
                for chunk in map.elements.chunks(128) {
                    let se = self.sock.next_seq();
                    labels.push((se, format!("NEWMAPELEM {}", map.name)));
                    let me = buf.begin_nlmsg(
                        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWSETELEM),
                        batch_req_flags(NLM_F_CREATE),
                        se,
                    );
                    buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
                    buf.attr_str(NFTA_SET_ELEM_LIST_TABLE, &plan.table_name);
                    buf.attr_str(NFTA_SET_ELEM_LIST_SET, &map.name);
                    buf.nested(NFTA_SET_ELEM_LIST_ELEMENTS, |elems| {
                        for elem in chunk {
                            elems.nested(NFTA_LIST_ELEM, |e| {
                                e.nested(NFTA_SET_ELEM_KEY, |k| {
                                    k.attr(NFTA_DATA_VALUE, &elem.key);
                                });
                                e.nested(NFTA_SET_ELEM_DATA, |d| {
                                    d.attr(NFTA_DATA_VALUE, &elem.value);
                                });
                            });
                        }
                    });
                    buf.end_nlmsg(me);
                }
            }
        }

        // 2б. NEWFLOWTABLE (`nf_flowtable @fastpath` для P1)
        for ft in &plan.flowtables {
            let s = self.sock.next_seq();
            labels.push((s, format!("NEWFLOWTABLE {}", ft.name)));
            let m = buf.begin_nlmsg(
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWFLOWTABLE),
                batch_req_flags(NLM_F_CREATE | NLM_F_EXCL),
                s,
            );
            buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
            buf.attr_str(NFTA_FLOWTABLE_TABLE, &plan.table_name);
            buf.attr_str(NFTA_FLOWTABLE_NAME, &ft.name);
            buf.nested(NFTA_FLOWTABLE_HOOK, |h| {
                h.attr_be32(NFTA_FLOWTABLE_HOOK_NUM, ft.hooknum);
                h.attr_be32_signed(NFTA_FLOWTABLE_HOOK_PRIORITY, ft.priority);
                h.nested(NFTA_FLOWTABLE_HOOK_DEVS, |devs| {
                    for dev in &ft.devices {
                        devs.attr_str(NFTA_DEVICE_NAME, dev);
                    }
                });
            });
            if ft.hw_offload {
                buf.attr_be32(NFTA_FLOWTABLE_FLAGS, NFT_FLOWTABLE_HW_OFFLOAD);
            }
            buf.end_nlmsg(m);
        }

        // 3. NEWCHAIN (поддерживает базовые hook-цепочки и обычные подцепочки, например `check_wan_bogons`)
        for ch in &plan.chains {
            let s = self.sock.next_seq();
            labels.push((s, format!("NEWCHAIN {}", ch.name)));
            let m = buf.begin_nlmsg(
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWCHAIN),
                batch_req_flags(NLM_F_CREATE | NLM_F_EXCL),
                s,
            );
            buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
            buf.attr_str(NFTA_CHAIN_TABLE, &plan.table_name);
            buf.attr_str(NFTA_CHAIN_NAME, &ch.name);
            if let Some(hook) = &ch.hook {
                buf.nested(NFTA_CHAIN_HOOK, |h| {
                    h.attr_be32(NFTA_HOOK_HOOKNUM, hook.hooknum);
                    h.attr_be32_signed(NFTA_HOOK_PRIORITY, hook.priority);
                });
                buf.attr_be32(NFTA_CHAIN_POLICY, hook.policy);
                buf.attr_str(NFTA_CHAIN_TYPE, &hook.chain_type);
            }
            buf.end_nlmsg(m);
        }

        // 4. NEWRULE
        for rule in &plan.rules {
            let s = self.sock.next_seq();
            labels.push((s, format!("NEWRULE {}::{}", rule.chain, rule.comment)));
            let m = buf.begin_nlmsg(
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE),
                batch_req_flags(NLM_F_CREATE | NLM_F_APPEND),
                s,
            );
            buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
            buf.attr_str(NFTA_RULE_TABLE, &plan.table_name);
            buf.attr_str(NFTA_RULE_CHAIN, &rule.chain);
            buf.nested(NFTA_RULE_EXPRESSIONS, |ex| {
                serialize_expressions(ex, &rule.exprs);
            });
            if !rule.comment.is_empty() {
                let bytes = rule.comment.as_bytes();
                let udata_len = bytes.len().min(120);
                let mut udata = Vec::with_capacity(2 + udata_len + 1);
                udata.push(0u8); // NFTNL_UDATA_RULE_COMMENT = 0
                udata.push(u8::try_from(udata_len + 1).unwrap_or(1));
                udata.extend_from_slice(&bytes[..udata_len]);
                udata.push(0u8);
                buf.attr(NFTA_RULE_USERDATA, &udata);
            }
            buf.end_nlmsg(m);
        }

        // Ставим единственный `NLM_F_ACK` на `NFNL_MSG_BATCH_END` (после фазы `nf_tables_commit`):
        // - ошибки фазы 1 возвращаются как `NLMSG_ERROR(errno < 0, seq=k)`;
        // - ошибки коммита (`ss->commit()`: перекрытие интервалов, `-ELOOP`, `-ENOMEM`) возвращаются как `NLMSG_ERROR(errno < 0, seq=seq_end)`;
        // - успешный коммит подтверждается ровно одним `NLMSG_ERROR(0, seq=seq_end)` вместо тысяч ACK (`ENOBUFS`).
        let seq_end = self.sock.next_seq();
        labels.push((seq_end, format!("COMMIT {}", plan.table_name)));
        ack_seqs.push(seq_end);
        push_batch_end_ack(&mut buf, seq_end);

        (buf.into_vec(), ack_seqs, labels)
    }

    #[must_use]
    pub fn build_delete_table_batch(&mut self, table_name: &str) -> (Vec<u8>, Vec<u32>) {
        self.build_delete_table_batch_with_family(table_name, NFPROTO_INET)
    }

    #[must_use]
    pub fn build_delete_table_batch_with_family(
        &mut self,
        table_name: &str,
        family: u8,
    ) -> (Vec<u8>, Vec<u32>) {
        let mut buf = NlBuf::new();
        let mut seqs = Vec::new();
        let s_begin = self.sock.next_seq();
        push_batch_begin(&mut buf, s_begin);

        let s_del = self.sock.next_seq();
        seqs.push(s_del);
        let m = buf.begin_nlmsg(
            nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_DELTABLE),
            ack_flags(0),
            s_del,
        );
        buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
        buf.attr_str(NFTA_TABLE_NAME, table_name);
        buf.end_nlmsg(m);

        let s_end = self.sock.next_seq();
        push_batch_end(&mut buf, s_end);
        (buf.into_vec(), seqs)
    }

    /// Читает счётчики срабатываний правил из ядра Linux (`NFT_MSG_GETRULE` dump)
    /// и агрегирует их по `(kind, rule_id)` на основе `NFTA_RULE_USERDATA`.
    pub fn dump_rule_counters(
        &mut self,
        table_name: &str,
        family: u8,
    ) -> Result<Vec<RuleHitCounterDto>, NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETRULE),
            NLM_F_REQUEST | NLM_F_DUMP,
            seq,
        );
        buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
        buf.attr_str(NFTA_RULE_TABLE, table_name);
        buf.end_nlmsg(m);

        let replies = self.sock.dump(buf.as_slice(), seq)?;
        let mut aggregated: BTreeMap<(String, String), (u64, u64)> = BTreeMap::new();
        for (_nlmsg_type, payload) in replies {
            if let Some(hit) = parse_nft_rule_counter_msg(&payload, table_name) {
                let entry = aggregated
                    .entry((hit.kind, hit.rule_id))
                    .or_insert((0u64, 0u64));
                entry.0 = entry.0.saturating_add(hit.packets);
                entry.1 = entry.1.saturating_add(hit.bytes);
            }
        }
        Ok(aggregated
            .into_iter()
            .map(|((kind, rule_id), (packets, bytes))| RuleHitCounterDto {
                rule_id,
                kind,
                packets,
                bytes,
            })
            .collect())
    }
}

/// Извлекает комментарий правила из TLV `NFTA_RULE_USERDATA` (`NFTNL_UDATA_RULE_COMMENT = 0`).
fn extract_rule_comment_userdata(udata: &[u8]) -> Option<String> {
    let mut off = 0usize;
    while off + 2 <= udata.len() {
        let tlv_type = udata[off];
        let tlv_len = usize::from(udata[off + 1]);
        off += 2;
        if off + tlv_len > udata.len() {
            break;
        }
        if tlv_type == 0 {
            let raw = &udata[off..off + tlv_len];
            let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
            if let Ok(s) = std::str::from_utf8(trimmed)
                && !s.is_empty()
            {
                return Some(s.to_owned());
            }
        }
        off += tlv_len;
    }
    None
}

/// Классифицирует комментарий скомпилированного правила `nft_compiler` в `(kind, rule_id)`.
fn classify_rule_comment(comment: &str) -> Option<(String, String)> {
    if let Some(rest) = comment.strip_prefix("rule:") {
        if let Some(id) = rest.strip_suffix(":ratelimit-drop") {
            return (!id.is_empty()).then(|| ("acl_ratelimit_drop".to_owned(), id.to_owned()));
        }
        return (!rest.is_empty()).then(|| ("acl".to_owned(), rest.to_owned()));
    }
    if let Some(id) = comment
        .strip_prefix("1to1-dnat-")
        .or_else(|| comment.strip_prefix("1to1-snat-"))
    {
        return (!id.is_empty()).then(|| ("one_to_one_nat".to_owned(), id.to_owned()));
    }
    if let Some(rest) = comment.strip_prefix("dnat-")
        && let Some((id, _)) = rest.rsplit_once('-')
    {
        return (!id.is_empty()).then(|| ("dnat".to_owned(), id.to_owned()));
    }
    if let Some(rest) = comment.strip_prefix("snat-")
        && let Some((id, _)) = rest.rsplit_once('-')
    {
        return (!id.is_empty()).then(|| ("snat".to_owned(), id.to_owned()));
    }
    if let Some(rest) = comment.strip_prefix("p1-pbr-")
        && !rest.starts_with("skip-")
        && let Some((id, _)) = rest.rsplit_once('-')
    {
        return (!id.is_empty()).then(|| ("pbr".to_owned(), id.to_owned()));
    }
    None
}

/// Разбирает ответное сообщение `NFT_MSG_NEWRULE` от `NFT_MSG_GETRULE` dump и извлекает
/// идентификатор правила из `NFTA_RULE_USERDATA` вместе со счётчиком `counter` (`packets`, `bytes`).
#[must_use]
pub fn parse_nft_rule_counter_msg(
    payload: &[u8],
    expected_table: &str,
) -> Option<RuleHitCounterDto> {
    if payload.len() < 4 {
        return None;
    }
    let nlas = iter_nlas(&payload[4..]).ok()?;
    let mut table_matches = expected_table.is_empty();
    let mut comment: Option<String> = None;
    let mut packets: Option<u64> = None;
    let mut bytes: Option<u64> = None;

    for attr in nlas {
        match attr.attr_type {
            NFTA_RULE_TABLE => {
                let raw = attr.payload.split(|&b| b == 0).next().unwrap_or(&[]);
                if let Ok(tbl) = std::str::from_utf8(raw) {
                    table_matches = tbl == expected_table;
                }
            }
            NFTA_RULE_USERDATA => {
                comment = extract_rule_comment_userdata(attr.payload);
            }
            NFTA_RULE_EXPRESSIONS => {
                if let Ok(expr_list) = iter_nlas(attr.payload) {
                    for elem in expr_list {
                        if elem.attr_type != NFTA_LIST_ELEM {
                            continue;
                        }
                        let Ok(expr_nlas) = iter_nlas(elem.payload) else {
                            continue;
                        };
                        let mut is_counter = false;
                        let mut expr_data: Option<&[u8]> = None;
                        for ea in expr_nlas {
                            match ea.attr_type {
                                NFTA_EXPR_NAME => {
                                    let name_bytes =
                                        ea.payload.split(|&b| b == 0).next().unwrap_or(&[]);
                                    if name_bytes == b"counter" {
                                        is_counter = true;
                                    }
                                }
                                NFTA_EXPR_DATA => {
                                    expr_data = Some(ea.payload);
                                }
                                _ => {}
                            }
                        }
                        if is_counter
                            && let Some(data) = expr_data
                            && let Ok(c_nlas) = iter_nlas(data)
                        {
                            let mut pkts = 0u64;
                            let mut bts = 0u64;
                            for ca in c_nlas {
                                if ca.attr_type == NFTA_COUNTER_PACKETS && ca.payload.len() == 8 {
                                    pkts = u64::from_be_bytes([
                                        ca.payload[0],
                                        ca.payload[1],
                                        ca.payload[2],
                                        ca.payload[3],
                                        ca.payload[4],
                                        ca.payload[5],
                                        ca.payload[6],
                                        ca.payload[7],
                                    ]);
                                } else if ca.attr_type == NFTA_COUNTER_BYTES
                                    && ca.payload.len() == 8
                                {
                                    bts = u64::from_be_bytes([
                                        ca.payload[0],
                                        ca.payload[1],
                                        ca.payload[2],
                                        ca.payload[3],
                                        ca.payload[4],
                                        ca.payload[5],
                                        ca.payload[6],
                                        ca.payload[7],
                                    ]);
                                }
                            }
                            packets = Some(packets.unwrap_or(0).saturating_add(pkts));
                            bytes = Some(bytes.unwrap_or(0).saturating_add(bts));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !table_matches {
        return None;
    }
    let (kind, rule_id) = classify_rule_comment(comment.as_deref()?)?;
    Some(RuleHitCounterDto {
        rule_id,
        kind,
        packets: packets?,
        bytes: bytes?,
    })
}

/// Разбивает элементы набора на чанки `NEWSETELEM` так, чтобы никогда не разрезать
/// интервальную пару `[start, end+1)` между двумя Netlink-сообщениями (защита от `EINVAL` при >= 64 элементах).
pub(crate) fn split_set_elem_chunks(
    elems: &[crate::nft_compiler::SetElemSpec],
    max_chunk: usize,
) -> Vec<&[crate::nft_compiler::SetElemSpec]> {
    let step = max_chunk.max(2);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let len = elems.len();
    while start < len {
        let mut end = (start + step).min(len);
        if end < len && elems[end].is_interval_end {
            end += 1;
        }
        chunks.push(&elems[start..end]);
        start = end;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nft_compiler::SetElemSpec;

    #[test]
    fn interval_set_chunking_never_splits_interval_pair_across_messages() {
        // 70 непересекающихся IPv4 /24 начинающихся с > 0 (вкл. начальный замыкающий 0.0.0.0 END = 141 элемент)
        let mut elems = Vec::with_capacity(141);
        elems.push(SetElemSpec {
            key: vec![0, 0, 0, 0],
            is_interval_end: true,
        });
        for i in 1..=70u8 {
            elems.push(SetElemSpec {
                key: vec![10, 0, i, 0],
                is_interval_end: false,
            });
            elems.push(SetElemSpec {
                key: vec![10, 0, i + 1, 0],
                is_interval_end: true,
            });
        }
        let chunks = split_set_elem_chunks(&elems, 128);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 129);
        assert!(chunks[0].last().is_some_and(|e| e.is_interval_end));
        assert!(chunks[1].first().is_some_and(|e| !e.is_interval_end));
        assert_eq!(chunks[0].len() + chunks[1].len(), elems.len());
    }

    #[test]
    fn parses_nft_getrule_counter_and_userdata_comment() {
        let mut buf = NlBuf::new();
        buf.push_nfgenmsg(NFPROTO_INET, NFNETLINK_V0, 0);
        buf.attr_str(NFTA_RULE_TABLE, "firewall");
        buf.attr_str(NFTA_RULE_CHAIN, "filter_forward");
        buf.nested(NFTA_RULE_EXPRESSIONS, |ex| {
            ex.nested(NFTA_LIST_ELEM, |elem| {
                elem.attr_str(NFTA_EXPR_NAME, "counter");
                elem.nested(NFTA_EXPR_DATA, |d| {
                    d.attr_be64(NFTA_COUNTER_PACKETS, 42);
                    d.attr_be64(NFTA_COUNTER_BYTES, 8192);
                });
            });
        });
        let comment = b"rule:allow-lan-https";
        let mut udata = Vec::new();
        udata.push(0u8);
        udata.push(u8::try_from(comment.len() + 1).unwrap_or(1));
        udata.extend_from_slice(comment);
        udata.push(0u8);
        buf.attr(NFTA_RULE_USERDATA, &udata);

        let parsed = parse_nft_rule_counter_msg(buf.as_slice(), "firewall")
            .unwrap_or_else(|| panic!("expected parsed counter"));
        assert_eq!(parsed.kind, "acl");
        assert_eq!(parsed.rule_id, "allow-lan-https");
        assert_eq!(parsed.packets, 42);
        assert_eq!(parsed.bytes, 8192);
        assert!(parse_nft_rule_counter_msg(buf.as_slice(), "other_table").is_none());

        assert_eq!(
            classify_rule_comment("rule:r1:ratelimit-drop"),
            Some(("acl_ratelimit_drop".to_owned(), "r1".to_owned()))
        );
        assert_eq!(
            classify_rule_comment("dnat-web-pub-wan0"),
            Some(("dnat".to_owned(), "web-pub".to_owned()))
        );
        assert_eq!(
            classify_rule_comment("snat-lan-masq-wan0"),
            Some(("snat".to_owned(), "lan-masq".to_owned()))
        );
        assert_eq!(
            classify_rule_comment("p1-pbr-isp2-lan0"),
            Some(("pbr".to_owned(), "isp2".to_owned()))
        );
        assert_eq!(
            classify_rule_comment("1to1-dnat-dmz1"),
            Some(("one_to_one_nat".to_owned(), "dmz1".to_owned()))
        );
    }
}
