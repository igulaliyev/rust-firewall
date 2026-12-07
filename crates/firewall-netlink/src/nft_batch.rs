//! Транзакционный клиент `NFNL_SUBSYS_NFTABLES`: Shadow Dry-Run и Atomic Replace таблиц `inet`/`arp`.

use policy_ir::CtRuleLabel;

use crate::error::NetlinkError;
use crate::nft_compiler::CompiledNftTable;
use crate::nft_expr::serialize_expressions;
use crate::nl_wire::{
    NetlinkProto, NetlinkSocket, NlBuf, ack_flags, batch_req_flags, push_batch_begin,
    push_batch_end, push_batch_end_ack,
};
use crate::uapi::{
    NFNETLINK_V0, NFNL_SUBSYS_NFTABLES, NFPROTO_BRIDGE, NFPROTO_INET, NFT_FLOWTABLE_HW_OFFLOAD,
    NFT_MSG_DELTABLE, NFT_MSG_DESTROYTABLE, NFT_MSG_NEWCHAIN, NFT_MSG_NEWFLOWTABLE,
    NFT_MSG_NEWRULE, NFT_MSG_NEWSET, NFT_MSG_NEWSETELEM, NFT_MSG_NEWTABLE, NFT_TABLE_F_DORMANT,
    NFTA_CHAIN_HOOK, NFTA_CHAIN_NAME, NFTA_CHAIN_POLICY, NFTA_CHAIN_TABLE, NFTA_CHAIN_TYPE,
    NFTA_DATA_VALUE, NFTA_DEVICE_NAME, NFTA_FLOWTABLE_FLAGS, NFTA_FLOWTABLE_HOOK,
    NFTA_FLOWTABLE_HOOK_DEVS, NFTA_FLOWTABLE_HOOK_NUM, NFTA_FLOWTABLE_HOOK_PRIORITY,
    NFTA_FLOWTABLE_NAME, NFTA_FLOWTABLE_TABLE, NFTA_HOOK_HOOKNUM, NFTA_HOOK_PRIORITY,
    NFTA_LIST_ELEM, NFTA_RULE_CHAIN, NFTA_RULE_EXPRESSIONS, NFTA_RULE_TABLE, NFTA_RULE_USERDATA,
    NFTA_SET_DATA_LEN, NFTA_SET_DATA_TYPE, NFTA_SET_ELEM_DATA, NFTA_SET_ELEM_FLAGS,
    NFTA_SET_ELEM_KEY, NFTA_SET_ELEM_LIST_ELEMENTS, NFTA_SET_ELEM_LIST_SET,
    NFTA_SET_ELEM_LIST_TABLE, NFTA_SET_FLAGS, NFTA_SET_ID, NFTA_SET_KEY_LEN, NFTA_SET_KEY_TYPE,
    NFTA_SET_NAME, NFTA_SET_TABLE, NFTA_TABLE_FLAGS, NFTA_TABLE_NAME, NLM_F_APPEND, NLM_F_CREATE,
    NLM_F_EXCL, nfnl_msg_type,
};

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
}
