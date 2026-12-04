//! Pure-Rust бинарный клиент протокола `strongSwan VICI` (`/run/charon.vici`, `Zero-Shell`)
//! для управления IPsec соединениями поверх `XFRM interfaces` (`if_id`, без `updown`-скриптов).

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::ServiceError;

pub const VICI_PKT_CMD_REQUEST: u8 = 0;
pub const VICI_PKT_CMD_RESPONSE: u8 = 1;
pub const VICI_PKT_CMD_UNKNOWN: u8 = 2;

pub const VICI_ELEM_SECTION_START: u8 = 1;
pub const VICI_ELEM_SECTION_END: u8 = 2;
pub const VICI_ELEM_KEY_VALUE: u8 = 3;
pub const VICI_ELEM_LIST_START: u8 = 4;
pub const VICI_ELEM_LIST_ITEM: u8 = 5;
pub const VICI_ELEM_LIST_END: u8 = 6;

const MAX_VICI_FRAME_BYTES: usize = 1024 * 1024;

/// Элемент бинарного сообщения VICI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViciSectionItem {
    KeyValue(String, Vec<u8>),
    List(String, Vec<Vec<u8>>),
    Section(String, Vec<ViciSectionItem>),
}

/// Конфигурация IPsec IKEv2 соединения с привязкой к `XFRM interface` (`if_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecXfrmConnSpec {
    pub name: String,
    pub if_id: u32,
    pub local_addrs: Vec<String>,
    pub remote_addrs: Vec<String>,
    pub local_ts: Vec<String>,
    pub remote_ts: Vec<String>,
    pub esp_proposals: String,
    pub ike_proposals: String,
}

/// Кодирует сообщение секции VICI в бинарный буфер.
pub fn encode_vici_items(items: &[ViciSectionItem], out: &mut Vec<u8>) -> Result<(), ServiceError> {
    for item in items {
        match item {
            ViciSectionItem::KeyValue(k, v) => {
                let klen = u8::try_from(k.len())
                    .map_err(|_| ServiceError::Protocol("ключ VICI длиннее 255 байт".to_owned()))?;
                let vlen = u16::try_from(v.len()).map_err(|_| {
                    ServiceError::Protocol("значение VICI длиннее 65535 байт".to_owned())
                })?;
                out.push(VICI_ELEM_KEY_VALUE);
                out.push(klen);
                out.extend_from_slice(k.as_bytes());
                out.extend_from_slice(&vlen.to_be_bytes());
                out.extend_from_slice(v);
            }
            ViciSectionItem::List(k, vals) => {
                let klen = u8::try_from(k.len()).map_err(|_| {
                    ServiceError::Protocol("имя списка VICI длиннее 255 байт".to_owned())
                })?;
                out.push(VICI_ELEM_LIST_START);
                out.push(klen);
                out.extend_from_slice(k.as_bytes());
                for v in vals {
                    let vlen = u16::try_from(v.len()).map_err(|_| {
                        ServiceError::Protocol("элемент списка VICI длиннее 65535 байт".to_owned())
                    })?;
                    out.push(VICI_ELEM_LIST_ITEM);
                    out.extend_from_slice(&vlen.to_be_bytes());
                    out.extend_from_slice(v);
                }
                out.push(VICI_ELEM_LIST_END);
            }
            ViciSectionItem::Section(name, children) => {
                let nlen = u8::try_from(name.len()).map_err(|_| {
                    ServiceError::Protocol("имя секции VICI длиннее 255 байт".to_owned())
                })?;
                out.push(VICI_ELEM_SECTION_START);
                out.push(nlen);
                out.extend_from_slice(name.as_bytes());
                encode_vici_items(children, out)?;
                out.push(VICI_ELEM_SECTION_END);
            }
        }
    }
    Ok(())
}

/// Декодирует плоские `KEY_VALUE` пары ответа VICI.
pub fn decode_vici_flat_kv(mut data: &[u8]) -> Result<BTreeMap<String, String>, ServiceError> {
    let mut map = BTreeMap::new();
    while !data.is_empty() {
        let elem = data[0];
        data = &data[1..];
        match elem {
            VICI_ELEM_KEY_VALUE => {
                if data.is_empty() {
                    return Err(ServiceError::Protocol(
                        "усечённый VICI KEY_VALUE".to_owned(),
                    ));
                }
                let klen = usize::from(data[0]);
                data = &data[1..];
                if data.len() < klen + 2 {
                    return Err(ServiceError::Protocol(
                        "усечённый ключ/длина VICI".to_owned(),
                    ));
                }
                let key = String::from_utf8_lossy(&data[..klen]).into_owned();
                data = &data[klen..];
                let vlen = usize::from(u16::from_be_bytes([data[0], data[1]]));
                data = &data[2..];
                if data.len() < vlen {
                    return Err(ServiceError::Protocol("усечённое значение VICI".to_owned()));
                }
                let val = String::from_utf8_lossy(&data[..vlen]).into_owned();
                data = &data[vlen..];
                map.insert(key, val);
            }
            VICI_ELEM_SECTION_START | VICI_ELEM_LIST_START => {
                if data.is_empty() {
                    return Err(ServiceError::Protocol(
                        "усечённое имя секции VICI".to_owned(),
                    ));
                }
                let nlen = usize::from(data[0]);
                if data.len() < 1 + nlen {
                    return Err(ServiceError::Protocol("усечённая секция VICI".to_owned()));
                }
                data = &data[1 + nlen..];
            }
            VICI_ELEM_LIST_ITEM => {
                if data.len() < 2 {
                    return Err(ServiceError::Protocol(
                        "усечённый VICI LIST_ITEM".to_owned(),
                    ));
                }
                let vlen = usize::from(u16::from_be_bytes([data[0], data[1]]));
                if data.len() < 2 + vlen {
                    return Err(ServiceError::Protocol(
                        "усечённый VICI LIST_ITEM payload".to_owned(),
                    ));
                }
                data = &data[2 + vlen..];
            }
            VICI_ELEM_SECTION_END | VICI_ELEM_LIST_END => {}
            other => {
                return Err(ServiceError::Protocol(format!(
                    "неизвестный тип элемента VICI: {other}"
                )));
            }
        }
    }
    Ok(map)
}

/// Строит полезную нагрузку команды `load-conn` с привязкой к `XFRM if_id` (без `updown`).
#[must_use]
pub fn build_xfrm_load_conn_items(spec: &IpsecXfrmConnSpec) -> Vec<ViciSectionItem> {
    let if_id_str = spec.if_id.to_string().into_bytes();
    vec![ViciSectionItem::Section(
        spec.name.clone(),
        vec![
            ViciSectionItem::KeyValue("version".to_owned(), b"2".to_vec()),
            ViciSectionItem::List(
                "local_addrs".to_owned(),
                spec.local_addrs
                    .iter()
                    .map(|s| s.as_bytes().to_vec())
                    .collect(),
            ),
            ViciSectionItem::List(
                "remote_addrs".to_owned(),
                spec.remote_addrs
                    .iter()
                    .map(|s| s.as_bytes().to_vec())
                    .collect(),
            ),
            ViciSectionItem::List(
                "proposals".to_owned(),
                vec![spec.ike_proposals.as_bytes().to_vec()],
            ),
            ViciSectionItem::KeyValue("if_id_in".to_owned(), if_id_str.clone()),
            ViciSectionItem::KeyValue("if_id_out".to_owned(), if_id_str),
            ViciSectionItem::Section(
                "children".to_owned(),
                vec![ViciSectionItem::Section(
                    format!("{}-child", spec.name),
                    vec![
                        ViciSectionItem::List(
                            "local_ts".to_owned(),
                            spec.local_ts
                                .iter()
                                .map(|s| s.as_bytes().to_vec())
                                .collect(),
                        ),
                        ViciSectionItem::List(
                            "remote_ts".to_owned(),
                            spec.remote_ts
                                .iter()
                                .map(|s| s.as_bytes().to_vec())
                                .collect(),
                        ),
                        ViciSectionItem::List(
                            "esp_proposals".to_owned(),
                            vec![spec.esp_proposals.as_bytes().to_vec()],
                        ),
                    ],
                )],
            ),
        ],
    )]
}

/// Типизированный UDS-клиент `/run/charon.vici`.
pub struct StrongSwanViciClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl StrongSwanViciClient {
    #[must_use]
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            timeout: Duration::from_secs(5),
        }
    }

    pub fn command(
        &self,
        cmd_name: &str,
        items: &[ViciSectionItem],
    ) -> Result<BTreeMap<String, String>, ServiceError> {
        let name_len = u8::try_from(cmd_name.len())
            .map_err(|_| ServiceError::Protocol("имя команды VICI длиннее 255 байт".to_owned()))?;
        let mut payload = Vec::new();
        payload.push(VICI_PKT_CMD_REQUEST);
        payload.push(name_len);
        payload.extend_from_slice(cmd_name.as_bytes());
        encode_vici_items(items, &mut payload)?;

        let frame_len = u32::try_from(payload.len())
            .map_err(|_| ServiceError::Protocol("переполнение кадра VICI".to_owned()))?;

        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        stream.write_all(&frame_len.to_be_bytes())?;
        stream.write_all(&payload)?;
        stream.flush()?;

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf)?;
        let resp_len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
        if resp_len == 0 || resp_len > MAX_VICI_FRAME_BYTES {
            return Err(ServiceError::Protocol(format!(
                "недопустимая длина ответа VICI: {resp_len}"
            )));
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp)?;
        if resp[0] == VICI_PKT_CMD_UNKNOWN {
            return Err(ServiceError::Protocol(format!(
                "неизвестная команда VICI '{cmd_name}'"
            )));
        }
        if resp[0] != VICI_PKT_CMD_RESPONSE {
            return Err(ServiceError::Protocol(format!(
                "неожиданный тип ответа VICI: {}",
                resp[0]
            )));
        }
        decode_vici_flat_kv(&resp[1..])
    }

    pub fn load_xfrm_conn(&self, spec: &IpsecXfrmConnSpec) -> Result<(), ServiceError> {
        let items = build_xfrm_load_conn_items(spec);
        let resp = self.command("load-conn", &items)?;
        if resp.get("success").map(String::as_str) != Some("yes") {
            let err = resp
                .get("errmsg")
                .cloned()
                .unwrap_or_else(|| "unknown VICI error".to_owned());
            return Err(ServiceError::Protocol(format!("VICI load-conn: {err}")));
        }
        Ok(())
    }
}
