//! 100% Pure-Rust, fuzz-безопасный кодек DNS (RFC 1035), EDNS0 (RFC 6891),
//! Extended DNS Errors (RFC 8914: `EDE 15 Blocked`, `EDE 17 Filtered`) и
//! удаление параметра `ech` (`SvcParamKey = 5`) из записей `SVCB` (64) / `HTTPS` (65)
//! с обязательным сбросом флага `AD = 0` и удалением `RRSIG` (46).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_NS: u16 = 2;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_SOA: u16 = 6;
pub const DNS_TYPE_PTR: u16 = 12;
pub const DNS_TYPE_MX: u16 = 15;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_SRV: u16 = 33;
pub const DNS_TYPE_OPT: u16 = 41;
pub const DNS_TYPE_DS: u16 = 43;
pub const DNS_TYPE_RRSIG: u16 = 46;
pub const DNS_TYPE_NSEC: u16 = 47;
pub const DNS_TYPE_DNSKEY: u16 = 48;
pub const DNS_TYPE_NSEC3: u16 = 50;
pub const DNS_TYPE_SVCB: u16 = 64;
pub const DNS_TYPE_HTTPS: u16 = 65;

pub const DNS_CLASS_IN: u16 = 1;
pub const DNS_RCODE_NOERROR: u16 = 0;
pub const DNS_RCODE_SERVFAIL: u16 = 2;
pub const DNS_RCODE_NXDOMAIN: u16 = 3;

/// RFC 8914 EDNS0 Option-Code для Extended DNS Error.
pub const EDNS_OPT_EXTENDED_DNS_ERROR: u16 = 15;
/// RFC 8914 INFO-CODE 6: DNSSEC Bogus.
pub const EDE_DNSSEC_BOGUS: u16 = 6;
/// RFC 8914 INFO-CODE 15: Blocked (политика безопасности / TI).
pub const EDE_BLOCKED: u16 = 15;
/// RFC 8914 INFO-CODE 17: Filtered (контент/категорийный фильтр).
pub const EDE_FILTERED: u16 = 17;

/// RFC 9460 SvcParamKey для Encrypted Client Hello (`ech`).
pub const SVCB_PARAM_ECH: u16 = 5;

pub const DNS_FLAG_QR: u16 = 0x8000;
pub const DNS_FLAG_AA: u16 = 0x0400;
pub const DNS_FLAG_TC: u16 = 0x0200;
pub const DNS_FLAG_RD: u16 = 0x0100;
pub const DNS_FLAG_RA: u16 = 0x0080;
pub const DNS_FLAG_AD: u16 = 0x0020;
pub const DNS_FLAG_CD: u16 = 0x0010;
pub const EDNS_DO_BIT: u32 = 0x0000_8000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end_offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsAnswerData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Other(u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnswerRecord {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: DnsAnswerData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEdeOption {
    pub info_code: u16,
    pub extra_text: String,
}

/// Разбирает 12-байтный заголовок DNS.
#[must_use]
pub fn parse_dns_header(pkt: &[u8]) -> Option<DnsHeader> {
    if pkt.len() < 12 {
        return None;
    }
    Some(DnsHeader {
        id: u16::from_be_bytes([pkt[0], pkt[1]]),
        flags: u16::from_be_bytes([pkt[2], pkt[3]]),
        qdcount: u16::from_be_bytes([pkt[4], pkt[5]]),
        ancount: u16::from_be_bytes([pkt[6], pkt[7]]),
        nscount: u16::from_be_bytes([pkt[8], pkt[9]]),
        arcount: u16::from_be_bytes([pkt[10], pkt[11]]),
    })
}

/// Разбирает первый вопрос DNS-запроса (с защитой от зацикленных указателей сжатия).
#[must_use]
pub fn parse_dns_query(pkt: &[u8]) -> Option<(DnsHeader, DnsQuestion)> {
    let hdr = parse_dns_header(pkt)?;
    if hdr.qdcount == 0 {
        return None;
    }
    let (qname, next) = decode_dns_name(pkt, 12)?;
    if next + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
    let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
    Some((
        hdr,
        DnsQuestion {
            qname,
            qtype,
            qclass,
            question_end_offset: next + 4,
        },
    ))
}

/// Извлекает записи из секции Answer (A, AAAA, CNAME) для анти-клоакинга (`rpz-ip`) и `dns_snoop_ip`.
#[must_use]
pub fn extract_response_answers(pkt: &[u8]) -> Vec<DnsAnswerRecord> {
    let mut out = Vec::new();
    let Some(hdr) = parse_dns_header(pkt) else {
        return out;
    };
    let mut pos = 12usize;
    for _ in 0..hdr.qdcount {
        let Some((_, next)) = decode_dns_name(pkt, pos) else {
            return out;
        };
        if next + 4 > pkt.len() {
            return out;
        }
        pos = next + 4;
    }

    for _ in 0..hdr.ancount {
        let Some((name, next)) = decode_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
        let rdata_start = next + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        let rdata = &pkt[rdata_start..rdata_start + rdlen];
        let data = match rtype {
            DNS_TYPE_A if rdlen == 4 => {
                DnsAnswerData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))
            }
            DNS_TYPE_AAAA if rdlen == 16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(rdata);
                DnsAnswerData::Aaaa(Ipv6Addr::from(arr))
            }
            DNS_TYPE_CNAME => decode_dns_name(pkt, rdata_start)
                .map_or(DnsAnswerData::Other(rtype), |(cname, _)| {
                    DnsAnswerData::Cname(cname)
                }),
            _ => DnsAnswerData::Other(rtype),
        };
        out.push(DnsAnswerRecord {
            name,
            rtype,
            ttl,
            data,
        });
        pos = rdata_start + rdlen;
    }
    out
}

/// Строит чистый ответ `NXDOMAIN` (`RCODE=3`, `ancount=0`, БЕЗ ложного `EDE 15: Blocked`)
/// для попаданий в негативный кэш `harden-below-nxdomain` (RFC 8020 / RFC 2308).
#[must_use]
pub fn build_plain_nxdomain_response(query_pkt: &[u8]) -> Option<Vec<u8>> {
    let (hdr, q) = parse_dns_query(query_pkt)?;
    let mut out = Vec::with_capacity(q.question_end_offset + 16);
    let resp_flags = DNS_FLAG_QR
        | (hdr.flags & (0x7800 | DNS_FLAG_RD | DNS_FLAG_CD))
        | DNS_FLAG_RA
        | DNS_RCODE_NXDOMAIN;
    out.extend_from_slice(&hdr.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(&query_pkt[12..q.question_end_offset]);
    Some(out)
}

/// Строит чистый ответ `NXDOMAIN` (`RCODE=3`, `ancount=0`, БЕЗ Sinkhole IP!) с EDNS0 `RFC 8914 EDE`
/// (`EDE 15: Blocked` или `EDE 17: Filtered` + текст причины `feed_id/rule_id`).
#[must_use]
pub fn build_nxdomain_with_ede(
    query_pkt: &[u8],
    ede_code: u16,
    extra_text: &str,
) -> Option<Vec<u8>> {
    build_error_response_with_ede(query_pkt, DNS_RCODE_NXDOMAIN, ede_code, extra_text)
}

/// Строит ответ `SERVFAIL` (`RCODE=2`, `ancount=0`, `AD=0`) с EDNS0 `RFC 8914 EDE`
/// (например, `EDE 6: DNSSEC Bogus`).
#[must_use]
pub fn build_servfail_with_ede(
    query_pkt: &[u8],
    ede_code: u16,
    extra_text: &str,
) -> Option<Vec<u8>> {
    build_error_response_with_ede(query_pkt, DNS_RCODE_SERVFAIL, ede_code, extra_text)
}

fn build_error_response_with_ede(
    query_pkt: &[u8],
    rcode: u16,
    ede_code: u16,
    extra_text: &str,
) -> Option<Vec<u8>> {
    let (hdr, q) = parse_dns_query(query_pkt)?;
    let mut out = Vec::with_capacity(q.question_end_offset + 64);

    // Header: QR=1, opcode сохраняем, RD сохраняем, RA=1, AD=0, RCODE=rcode
    let resp_flags =
        DNS_FLAG_QR | (hdr.flags & (0x7800 | DNS_FLAG_RD)) | DNS_FLAG_RA | (rcode & 0x000F);
    out.extend_from_slice(&hdr.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0 (НИКОГДА Sinkhole IP!)
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1 (EDNS0 OPT + EDE)

    // Question (копируем исходный вопрос)
    out.extend_from_slice(&query_pkt[12..q.question_end_offset]);

    // Additional: EDNS0 OPT RR с опцией RFC 8914 EDE (code 15)
    let text_bytes = extra_text.as_bytes();
    let clamped_text = &text_bytes[..text_bytes.len().min(128)];
    let ede_opt_len = (2 + clamped_text.len()) as u16;
    let opt_rdlen = 4 + ede_opt_len;

    out.push(0x00); // root name
    out.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&1232u16.to_be_bytes()); // requestor UDP payload size
    out.extend_from_slice(&0u32.to_be_bytes()); // extended RCODE=0, version=0, flags=0
    out.extend_from_slice(&opt_rdlen.to_be_bytes());
    out.extend_from_slice(&EDNS_OPT_EXTENDED_DNS_ERROR.to_be_bytes());
    out.extend_from_slice(&ede_opt_len.to_be_bytes());
    out.extend_from_slice(&ede_code.to_be_bytes());
    out.extend_from_slice(clamped_text);

    Some(out)
}

/// Извлекает опцию `RFC 8914 EDE` из секции Additional DNS-пакета (для проверки клиентами и тестами).
#[must_use]
pub fn extract_ede_option(pkt: &[u8]) -> Option<ParsedEdeOption> {
    let hdr = parse_dns_header(pkt)?;
    let mut pos = 12usize;
    for _ in 0..hdr.qdcount {
        let (_, next) = decode_dns_name(pkt, pos)?;
        pos = next.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }
    let skip_rrs = usize::from(hdr.ancount) + usize::from(hdr.nscount);
    for _ in 0..skip_rrs {
        let (_, next) = decode_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return None;
        }
        let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
        pos = next + 10 + rdlen;
        if pos > pkt.len() {
            return None;
        }
    }
    for _ in 0..hdr.arcount {
        let (_, next) = decode_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
        let rdata_start = next + 10;
        if rdata_start + rdlen > pkt.len() {
            return None;
        }
        if rtype == DNS_TYPE_OPT {
            let mut opos = rdata_start;
            let oend = rdata_start + rdlen;
            while opos + 4 <= oend {
                let code = u16::from_be_bytes([pkt[opos], pkt[opos + 1]]);
                let olen = usize::from(u16::from_be_bytes([pkt[opos + 2], pkt[opos + 3]]));
                opos += 4;
                if opos + olen > oend {
                    break;
                }
                if code == EDNS_OPT_EXTENDED_DNS_ERROR && olen >= 2 {
                    let info_code = u16::from_be_bytes([pkt[opos], pkt[opos + 1]]);
                    let extra_text =
                        String::from_utf8_lossy(&pkt[opos + 2..opos + olen]).into_owned();
                    return Some(ParsedEdeOption {
                        info_code,
                        extra_text,
                    });
                }
                opos += olen;
            }
        }
        pos = rdata_start + rdlen;
    }
    None
}

/// Удаляет `SvcParamKey = 5` (`ech`) из всех записей `SVCB` (64) / `HTTPS` (65).
/// При любой мутации ОБЯЗАТЕЛЬНО:
/// 1. Декомпрессирует имена пересобранного ответа (чтобы не сломать указатели сжатия);
/// 2. Сбрасывает бит `AD = 0` (`DNS_FLAG_AD`);
/// 3. Удаляет все `RRSIG` (type 46), ставшие криптографически невалидными!
#[must_use]
pub fn strip_svcb_https_ech_params(raw_resp: &[u8]) -> (Vec<u8>, bool) {
    let Some(hdr) = parse_dns_header(raw_resp) else {
        return (raw_resp.to_vec(), false);
    };

    let mut pos = 12usize;
    let mut questions = Vec::new();
    for _ in 0..hdr.qdcount {
        let Some((name, next)) = decode_dns_name(raw_resp, pos) else {
            return (raw_resp.to_vec(), false);
        };
        if next + 4 > raw_resp.len() {
            return (raw_resp.to_vec(), false);
        }
        let qtype = u16::from_be_bytes([raw_resp[next], raw_resp[next + 1]]);
        let qclass = u16::from_be_bytes([raw_resp[next + 2], raw_resp[next + 3]]);
        questions.push((name, qtype, qclass));
        pos = next + 4;
    }

    #[derive(Clone)]
    struct RawRr {
        name: String,
        rtype: u16,
        rclass: u16,
        ttl: u32,
        rdata: Vec<u8>,
    }

    let parse_section = |count: u16, p: &mut usize, mutated: &mut bool| -> Option<Vec<RawRr>> {
        let mut rrs = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (name, next) = decode_dns_name(raw_resp, *p)?;
            if next + 10 > raw_resp.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([raw_resp[next], raw_resp[next + 1]]);
            let rclass = u16::from_be_bytes([raw_resp[next + 2], raw_resp[next + 3]]);
            let ttl = u32::from_be_bytes([
                raw_resp[next + 4],
                raw_resp[next + 5],
                raw_resp[next + 6],
                raw_resp[next + 7],
            ]);
            let rdlen = usize::from(u16::from_be_bytes([raw_resp[next + 8], raw_resp[next + 9]]));
            let rstart = next + 10;
            if rstart + rdlen > raw_resp.len() {
                return None;
            }
            let rdata = if rtype == DNS_TYPE_SVCB || rtype == DNS_TYPE_HTTPS {
                let (stripped, changed) =
                    strip_ech_from_svcb_rdata(&raw_resp[rstart..rstart + rdlen]);
                if changed {
                    *mutated = true;
                }
                stripped
            } else {
                decompress_rr_rdata_for_rebuild(raw_resp, rtype, rstart, rdlen)
            };
            rrs.push(RawRr {
                name,
                rtype,
                rclass,
                ttl,
                rdata,
            });
            *p = rstart + rdlen;
        }
        Some(rrs)
    };

    let mut mutated = false;
    let Some(mut answers) = parse_section(hdr.ancount, &mut pos, &mut mutated) else {
        return (raw_resp.to_vec(), false);
    };
    let Some(mut authorities) = parse_section(hdr.nscount, &mut pos, &mut mutated) else {
        return (raw_resp.to_vec(), false);
    };
    let Some(mut additionals) = parse_section(hdr.arcount, &mut pos, &mut mutated) else {
        return (raw_resp.to_vec(), false);
    };

    if !mutated {
        return (raw_resp.to_vec(), false);
    }

    // При мутации ECH ОБЯЗАТЕЛЬНО удаляем RRSIG и сбрасываем флаг AD=0!
    answers.retain(|rr| rr.rtype != DNS_TYPE_RRSIG);
    authorities.retain(|rr| rr.rtype != DNS_TYPE_RRSIG);
    additionals.retain(|rr| rr.rtype != DNS_TYPE_RRSIG);

    let mut out = Vec::with_capacity(raw_resp.len());
    out.extend_from_slice(&hdr.id.to_be_bytes());
    out.extend_from_slice(&(hdr.flags & !DNS_FLAG_AD).to_be_bytes());
    out.extend_from_slice(&(u16::try_from(questions.len()).unwrap_or(0)).to_be_bytes());
    out.extend_from_slice(&(u16::try_from(answers.len()).unwrap_or(0)).to_be_bytes());
    out.extend_from_slice(&(u16::try_from(authorities.len()).unwrap_or(0)).to_be_bytes());
    out.extend_from_slice(&(u16::try_from(additionals.len()).unwrap_or(0)).to_be_bytes());

    for (qname, qtype, qclass) in questions {
        out.extend_from_slice(&encode_dns_name(&qname));
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&qclass.to_be_bytes());
    }
    for sec in [&answers, &authorities, &additionals] {
        for rr in sec {
            if rr.rtype == DNS_TYPE_OPT {
                out.push(0);
            } else {
                out.extend_from_slice(&encode_dns_name(&rr.name));
            }
            out.extend_from_slice(&rr.rtype.to_be_bytes());
            out.extend_from_slice(&rr.rclass.to_be_bytes());
            out.extend_from_slice(&rr.ttl.to_be_bytes());
            out.extend_from_slice(&(u16::try_from(rr.rdata.len()).unwrap_or(0)).to_be_bytes());
            out.extend_from_slice(&rr.rdata);
        }
    }

    (out, true)
}

/// Декомпрессирует доменные имена внутри RDATA (`NS`, `CNAME`, `PTR`, `MX`, `SOA`, `SRV`),
/// чтобы пересборка пакета после удаления `ech`/`RRSIG` никогда не ломала указатели сжатия `0xC0xx`.
/// При чтении имя строго ограничено срезом `&raw_resp[..rstart + rdlen]`, чтобы несжатое имя
/// не могло вычитать байты следующей записи, а обратные указатели сжатия (`< rstart`) продолжали работать.
fn decompress_rr_rdata_for_rebuild(
    raw_resp: &[u8],
    rtype: u16,
    rstart: usize,
    rdlen: usize,
) -> Vec<u8> {
    let rend = rstart.saturating_add(rdlen);
    if rend > raw_resp.len() {
        return Vec::new();
    }
    let bounded_pkt = &raw_resp[..rend];
    let slice = &raw_resp[rstart..rend];
    match rtype {
        DNS_TYPE_NS | DNS_TYPE_CNAME | DNS_TYPE_PTR => {
            if let Some((name, after)) = decode_dns_name(bounded_pkt, rstart)
                && after == rend
            {
                return encode_dns_name(&name);
            }
        }
        DNS_TYPE_MX if rdlen >= 3 => {
            if let Some((exch, after)) = decode_dns_name(bounded_pkt, rstart + 2)
                && after == rend
            {
                let mut out = Vec::with_capacity(2 + exch.len() + 2);
                out.extend_from_slice(&slice[..2]);
                out.extend_from_slice(&encode_dns_name(&exch));
                return out;
            }
        }
        DNS_TYPE_SRV if rdlen >= 7 => {
            if let Some((target, after)) = decode_dns_name(bounded_pkt, rstart + 6)
                && after == rend
            {
                let mut out = Vec::with_capacity(6 + target.len() + 2);
                out.extend_from_slice(&slice[..6]);
                out.extend_from_slice(&encode_dns_name(&target));
                return out;
            }
        }
        DNS_TYPE_SOA => {
            if let Some((mname, after_mname)) = decode_dns_name(bounded_pkt, rstart)
                && let Some((rname, after_rname)) = decode_dns_name(bounded_pkt, after_mname)
                && after_rname + 20 == rend
            {
                let mut out = Vec::with_capacity(mname.len() + rname.len() + 24);
                out.extend_from_slice(&encode_dns_name(&mname));
                out.extend_from_slice(&encode_dns_name(&rname));
                out.extend_from_slice(&bounded_pkt[after_rname..after_rname + 20]);
                return out;
            }
        }
        _ => {}
    }
    slice.to_vec()
}

/// Подменяет TXID и восстанавливает оригинальный `0x20`-регистр QNAME клиента в ответе из Raw L1 кэша.
#[must_use]
pub fn rewrite_dns_txid_and_qname_case(
    raw_resp: &[u8],
    client_query: &[u8],
    new_txid: u16,
) -> Vec<u8> {
    let mut out = rewrite_dns_txid(raw_resp, new_txid);
    if client_query.len() > 12 && out.len() > 12 {
        // Копируем байты QNAME в секции Question (offset 12..zero), если длины и регистронезависимые символы совпадают
        let mut pos = 12usize;
        while pos < client_query.len() && pos < out.len() {
            let len = usize::from(client_query[pos]);
            if len == 0 {
                break;
            }
            if (len & 0xC0) != 0 || pos + 1 + len > client_query.len() || pos + 1 + len > out.len()
            {
                break;
            }
            if out[pos] != client_query[pos] {
                break;
            }
            let q_lbl = &client_query[pos + 1..pos + 1 + len];
            let r_lbl = &mut out[pos + 1..pos + 1 + len];
            if q_lbl.eq_ignore_ascii_case(r_lbl) {
                r_lbl.copy_from_slice(q_lbl);
            } else {
                break;
            }
            pos += 1 + len;
        }
    }
    out
}

fn strip_ech_from_svcb_rdata(rdata: &[u8]) -> (Vec<u8>, bool) {
    if rdata.len() < 3 {
        return (rdata.to_vec(), false);
    }
    // 2 bytes SvcPriority + uncompressed TargetName wire labels
    let mut pos = 2usize;
    while pos < rdata.len() {
        let label_len = usize::from(rdata[pos]);
        pos += 1;
        if label_len == 0 {
            break;
        }
        if label_len >= 64 || pos + label_len > rdata.len() {
            return (rdata.to_vec(), false);
        }
        pos += label_len;
    }
    let header_end = pos;
    let mut out = rdata[..header_end].to_vec();
    let mut changed = false;

    while pos + 4 <= rdata.len() {
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let vlen = usize::from(u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]));
        if pos + 4 + vlen > rdata.len() {
            return (rdata.to_vec(), false);
        }
        if key == SVCB_PARAM_ECH {
            changed = true;
        } else {
            out.extend_from_slice(&rdata[pos..pos + 4 + vlen]);
        }
        pos += 4 + vlen;
    }
    (out, changed)
}

/// Декодирует DNS-имя с защитой от петель сжатия (`<= 32` переходов) и лимитом длины (`<= 255`).
#[must_use]
pub fn decode_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_after_first_ptr = None;
    let mut jumps = 0u8;
    let mut total_len = 0usize;

    loop {
        let &len = pkt.get(pos)?;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            let &lo = pkt.get(pos + 1)?;
            if end_after_first_ptr.is_none() {
                end_after_first_ptr = Some(pos + 2);
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3F, lo]));
            if ptr >= pkt.len() || jumps >= 32 {
                return None;
            }
            jumps += 1;
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let llen = usize::from(len);
        pos += 1;
        if pos + llen > pkt.len() {
            return None;
        }
        total_len = total_len.saturating_add(llen + 1);
        if total_len > 255 {
            return None;
        }
        let lbl = std::str::from_utf8(&pkt[pos..pos + llen])
            .ok()?
            .to_ascii_lowercase();
        labels.push(lbl);
        pos += llen;
    }

    let next_pos = end_after_first_ptr.unwrap_or(pos);
    Some((labels.join("."), next_pos))
}

#[must_use]
pub fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let trimmed = name.trim_matches('.');
    if !trimmed.is_empty() {
        for lbl in trimmed.split('.') {
            let b = lbl.as_bytes();
            if b.is_empty() || b.len() > 63 {
                continue;
            }
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    out.push(0);
    out
}

/// Подменяет 2-байтный Transaction ID в DNS-ответе (для возврата из общего Raw L1 кэша).
#[must_use]
pub fn rewrite_dns_txid(raw_resp: &[u8], new_id: u16) -> Vec<u8> {
    let mut out = raw_resp.to_vec();
    if out.len() >= 2 {
        out[0..2].copy_from_slice(&new_id.to_be_bytes());
    }
    out
}

/// Помощник для тестов: строит DNS-запрос для `qname` и `qtype`.
#[must_use]
pub fn build_test_dns_query(txid: u16, qname: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&DNS_FLAG_RD.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_dns_name(qname));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out
}

/// Помощник для тестов: строит DNS-ответ с A/AAAA/CNAME или HTTPS(ECH) + RRSIG + `AD=1`.
#[must_use]
pub fn build_test_https_ech_response(txid: u16, qname: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let flags = DNS_FLAG_QR | DNS_FLAG_RD | DNS_FLAG_RA | DNS_FLAG_AD;
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QD=1
    out.extend_from_slice(&2u16.to_be_bytes()); // AN=2 (HTTPS + RRSIG)
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    let qwire = encode_dns_name(qname);
    out.extend_from_slice(&qwire);
    out.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    // RR 1: HTTPS (65) с alpn="h2" (key=1) + ech=[0xde,0xad,0xbe,0xef] (key=5)
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&1u16.to_be_bytes()); // SvcPriority=1
    rdata.push(0); // TargetName = "."
    // param 1: alpn
    rdata.extend_from_slice(&1u16.to_be_bytes());
    rdata.extend_from_slice(&3u16.to_be_bytes());
    rdata.extend_from_slice(&[2, b'h', b'2']);
    // param 5: ech
    rdata.extend_from_slice(&SVCB_PARAM_ECH.to_be_bytes());
    rdata.extend_from_slice(&4u16.to_be_bytes());
    rdata.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    out.extend_from_slice(&qwire);
    out.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);

    // RR 2: RRSIG (46)
    let fake_sig = [0xAAu8; 24];
    out.extend_from_slice(&qwire);
    out.extend_from_slice(&DNS_TYPE_RRSIG.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&(fake_sig.len() as u16).to_be_bytes());
    out.extend_from_slice(&fake_sig);

    out
}

/// Извлекает IP-адреса и TTL из A/AAAA записей ответа (без фильтрации по имени).
#[must_use]
pub fn extract_ips_with_ttl(answers: &[DnsAnswerRecord]) -> Vec<(IpAddr, u32)> {
    let mut ips = Vec::new();
    for rr in answers {
        match rr.data {
            DnsAnswerData::A(v4) => ips.push((IpAddr::V4(v4), rr.ttl)),
            DnsAnswerData::Aaaa(v6) => ips.push((IpAddr::V6(v6), rr.ttl)),
            _ => {}
        }
    }
    ips
}

/// Извлекает IP-адреса и TTL строго из A/AAAA записей, принадлежащих `qname` либо валидной цепочке
/// `qname -> CNAME* -> final_name` (макс. 8 переходов, защита от циклов и отравления `@dns_snoop_ip`).
#[must_use]
pub fn extract_ips_with_ttl_for_qname(
    qname: &str,
    answers: &[DnsAnswerRecord],
) -> Vec<(IpAddr, u32)> {
    let norm = |s: &str| s.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut cur = norm(qname);
    if cur.is_empty() {
        return Vec::new();
    }
    let mut visited = std::collections::BTreeSet::new();
    visited.insert(cur.clone());

    for _ in 0..8 {
        let mut matched = Vec::new();
        for rr in answers {
            if norm(&rr.name) == cur {
                match rr.data {
                    DnsAnswerData::A(v4) => matched.push((IpAddr::V4(v4), rr.ttl)),
                    DnsAnswerData::Aaaa(v6) => matched.push((IpAddr::V6(v6), rr.ttl)),
                    _ => {}
                }
            }
        }
        if !matched.is_empty() {
            return matched;
        }
        let next_cname = answers.iter().find_map(|rr| {
            if norm(&rr.name) == cur
                && let DnsAnswerData::Cname(target) = &rr.data
            {
                let t = norm(target);
                (!t.is_empty()).then_some(t)
            } else {
                None
            }
        });
        let Some(next) = next_cname else {
            break;
        };
        if !visited.insert(next.clone()) {
            break;
        }
        cur = next;
    }
    Vec::new()
}

/// Полная разобранная ресурсная запись DNS (с декомпрессированным RDATA для итеративного рекурсора и DNSSEC).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDnsRr {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// Полный разобранный DNS-пакет (Header + Question + Answer + Authority + Additional).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDnsPacket {
    pub header: DnsHeader,
    pub question_raw_name: Option<String>,
    pub question: Option<DnsQuestion>,
    pub answers: Vec<ParsedDnsRr>,
    pub authorities: Vec<ParsedDnsRr>,
    pub additionals: Vec<ParsedDnsRr>,
}

/// Разобранная запись `DNSKEY` (RFC 4034 Section 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnskeyRecord {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

/// Разобранная запись `DS` (RFC 4034 Section 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsRecord {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

/// Разобранная запись `RRSIG` (RFC 4034 Section 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrsigRecord {
    pub type_covered: u16,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub sig_expiration: u32,
    pub sig_inception: u32,
    pub key_tag: u16,
    pub signer_name: String,
    pub signature: Vec<u8>,
    /// Каноническая шапка RRSIG без подписи (для подписи/верификации RFC 4034 Section 6.2).
    pub rrsig_rdata_no_sig: Vec<u8>,
}

/// Разобранная запись `SOA` (RFC 1035 Section 3.3.13 / RFC 2308).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoaRecord {
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

/// Разобранная запись `NSEC` (RFC 4034 Section 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NsecRecord {
    pub next_domain_name: String,
    pub type_bit_maps: Vec<u8>,
}

/// Разобранная запись `NSEC3` (RFC 5155 Section 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3Record {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub next_hashed_owner: Vec<u8>,
    pub type_bit_maps: Vec<u8>,
}

/// Декодирует несжатое доменное имя (`RRSIG`, `NSEC`, декомпрессированный `SOA`) —
/// строго запрещает любые указатели сжатия `0xC0` (RFC 4034 §3.1.7 / §4.1.1).
#[must_use]
pub fn decode_uncompressed_dns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut total_len = 0usize;

    loop {
        let &len = buf.get(pos)?;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let llen = usize::from(len);
        pos += 1;
        if pos + llen > buf.len() {
            return None;
        }
        total_len = total_len.saturating_add(llen + 1);
        if total_len > 255 {
            return None;
        }
        let lbl = std::str::from_utf8(&buf[pos..pos + llen])
            .ok()?
            .to_ascii_lowercase();
        labels.push(lbl);
        pos += llen;
    }

    Some((labels.join("."), pos))
}

/// Декодирует DNS-имя с сохранением точного ASCII-регистра (для проверки `0x20`-эхо).
#[must_use]
pub fn decode_dns_name_preserving_case(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_after_first_ptr = None;
    let mut jumps = 0u8;
    let mut total_len = 0usize;

    loop {
        let &len = pkt.get(pos)?;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            let &lo = pkt.get(pos + 1)?;
            if end_after_first_ptr.is_none() {
                end_after_first_ptr = Some(pos + 2);
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3F, lo]));
            if ptr >= pkt.len() || jumps >= 32 {
                return None;
            }
            jumps += 1;
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let llen = usize::from(len);
        pos += 1;
        if pos + llen > pkt.len() {
            return None;
        }
        total_len = total_len.saturating_add(llen + 1);
        if total_len > 255 {
            return None;
        }
        let lbl = std::str::from_utf8(&pkt[pos..pos + llen]).ok()?.to_owned();
        labels.push(lbl);
        pos += llen;
    }

    let next_pos = end_after_first_ptr.unwrap_or(pos);
    Some((labels.join("."), next_pos))
}

/// Разбирает все секции DNS-пакета (Answer/Authority/Additional) с декомпрессией доменных имён в RDATA.
#[must_use]
pub fn parse_full_dns_packet(pkt: &[u8]) -> Option<ParsedDnsPacket> {
    let header = parse_dns_header(pkt)?;
    let mut pos = 12usize;
    let mut question_raw_name = None;
    let mut question = None;

    for idx in 0..header.qdcount {
        let (raw_name, _) = decode_dns_name_preserving_case(pkt, pos)?;
        let (qname, next) = decode_dns_name(pkt, pos)?;
        if next + 4 > pkt.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        if idx == 0 {
            question_raw_name = Some(raw_name);
            question = Some(DnsQuestion {
                qname,
                qtype,
                qclass,
                question_end_offset: next + 4,
            });
        }
        pos = next + 4;
    }

    let parse_sec = |count: u16, p: &mut usize| -> Option<Vec<ParsedDnsRr>> {
        let mut out = Vec::with_capacity(usize::from(count).min(256));
        for _ in 0..count {
            let (name, next) = decode_dns_name(pkt, *p)?;
            if next + 10 > pkt.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
            let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
            let ttl =
                u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
            let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
            let rstart = next + 10;
            if rstart + rdlen > pkt.len() {
                return None;
            }
            let rdata = decompress_rr_rdata_for_rebuild(pkt, rtype, rstart, rdlen);
            out.push(ParsedDnsRr {
                name,
                rtype,
                rclass,
                ttl,
                rdata,
            });
            *p = rstart + rdlen;
        }
        Some(out)
    };

    let answers = parse_sec(header.ancount, &mut pos)?;
    let authorities = parse_sec(header.nscount, &mut pos)?;
    let additionals = parse_sec(header.arcount, &mut pos)?;

    Some(ParsedDnsPacket {
        header,
        question_raw_name,
        question,
        answers,
        authorities,
        additionals,
    })
}

/// Разбирает RDATA записи `DNSKEY` (type 48).
#[must_use]
pub fn parse_dnskey_rdata(rdata: &[u8]) -> Option<DnskeyRecord> {
    if rdata.len() < 5 {
        return None;
    }
    Some(DnskeyRecord {
        flags: u16::from_be_bytes([rdata[0], rdata[1]]),
        protocol: rdata[2],
        algorithm: rdata[3],
        public_key: rdata[4..].to_vec(),
    })
}

/// Вычисляет 16-битный `Key Tag` записи `DNSKEY` строго по RFC 4034 Appendix B.
#[must_use]
pub fn compute_dnskey_key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (idx, &b) in rdata.iter().enumerate() {
        if (idx & 1) == 0 {
            ac = ac.wrapping_add(u32::from(b) << 8);
        } else {
            ac = ac.wrapping_add(u32::from(b));
        }
    }
    ac = ac.wrapping_add((ac >> 16) & 0xFFFF);
    (ac & 0xFFFF) as u16
}

/// Разбирает RDATA записи `DS` (type 43).
#[must_use]
pub fn parse_ds_rdata(rdata: &[u8]) -> Option<DsRecord> {
    if rdata.len() < 5 {
        return None;
    }
    Some(DsRecord {
        key_tag: u16::from_be_bytes([rdata[0], rdata[1]]),
        algorithm: rdata[2],
        digest_type: rdata[3],
        digest: rdata[4..].to_vec(),
    })
}

/// Разбирает RDATA записи `RRSIG` (type 46, RFC 4034 Section 3.1).
/// `Signer's Name` строго обязан быть несжатым (RFC 4034 §3.1.7).
#[must_use]
pub fn parse_rrsig_rdata(rdata: &[u8]) -> Option<RrsigRecord> {
    if rdata.len() < 19 {
        return None;
    }
    let type_covered = u16::from_be_bytes([rdata[0], rdata[1]]);
    let algorithm = rdata[2];
    let labels = rdata[3];
    let original_ttl = u32::from_be_bytes([rdata[4], rdata[5], rdata[6], rdata[7]]);
    let sig_expiration = u32::from_be_bytes([rdata[8], rdata[9], rdata[10], rdata[11]]);
    let sig_inception = u32::from_be_bytes([rdata[12], rdata[13], rdata[14], rdata[15]]);
    let key_tag = u16::from_be_bytes([rdata[16], rdata[17]]);
    let (signer_name, sig_offset) = decode_uncompressed_dns_name(rdata, 18)?;
    if sig_offset >= rdata.len() {
        return None;
    }
    let mut rrsig_rdata_no_sig = Vec::with_capacity(18 + signer_name.len() + 2);
    rrsig_rdata_no_sig.extend_from_slice(&rdata[..18]);
    rrsig_rdata_no_sig.extend_from_slice(&encode_dns_name(&signer_name.to_ascii_lowercase()));

    Some(RrsigRecord {
        type_covered,
        algorithm,
        labels,
        original_ttl,
        sig_expiration,
        sig_inception,
        key_tag,
        signer_name,
        signature: rdata[sig_offset..].to_vec(),
        rrsig_rdata_no_sig,
    })
}

/// Разбирает декомпрессированную RDATA записи `SOA` (type 6).
#[must_use]
pub fn parse_soa_rdata(rdata: &[u8]) -> Option<SoaRecord> {
    let (mname, after_m) = decode_uncompressed_dns_name(rdata, 0)?;
    let (rname, after_r) = decode_uncompressed_dns_name(rdata, after_m)?;
    if after_r + 20 != rdata.len() {
        return None;
    }
    Some(SoaRecord {
        mname,
        rname,
        serial: u32::from_be_bytes([
            rdata[after_r],
            rdata[after_r + 1],
            rdata[after_r + 2],
            rdata[after_r + 3],
        ]),
        refresh: u32::from_be_bytes([
            rdata[after_r + 4],
            rdata[after_r + 5],
            rdata[after_r + 6],
            rdata[after_r + 7],
        ]),
        retry: u32::from_be_bytes([
            rdata[after_r + 8],
            rdata[after_r + 9],
            rdata[after_r + 10],
            rdata[after_r + 11],
        ]),
        expire: u32::from_be_bytes([
            rdata[after_r + 12],
            rdata[after_r + 13],
            rdata[after_r + 14],
            rdata[after_r + 15],
        ]),
        minimum: u32::from_be_bytes([
            rdata[after_r + 16],
            rdata[after_r + 17],
            rdata[after_r + 18],
            rdata[after_r + 19],
        ]),
    })
}

/// Валидирует структуру `Type Bit Maps` записей `NSEC`/`NSEC3` по RFC 4034 §4.1.2 / RFC 5155 §3.2.1.
#[must_use]
pub fn validate_nsec_type_bitmaps(bitmaps: &[u8], allow_empty: bool) -> bool {
    if bitmaps.is_empty() {
        return allow_empty;
    }
    let mut pos = 0usize;
    let mut prev_window: Option<u8> = None;
    while pos < bitmaps.len() {
        if pos + 2 > bitmaps.len() {
            return false;
        }
        let window = bitmaps[pos];
        let len = usize::from(bitmaps[pos + 1]);
        if len == 0 || len > 32 || pos + 2 + len > bitmaps.len() {
            return false;
        }
        if let Some(prev) = prev_window
            && window <= prev
        {
            return false;
        }
        // RFC 4034 §4.1.2: хвостовой нулевой байт в блоке запрещён
        if bitmaps[pos + 2 + len - 1] == 0 {
            return false;
        }
        prev_window = Some(window);
        pos += 2 + len;
    }
    true
}

/// Проверяет, установлен ли тип записи `rtype` в валидной битовой карте `NSEC`/`NSEC3`.
#[must_use]
pub fn nsec_bitmap_has_type(bitmaps: &[u8], rtype: u16) -> bool {
    let target_window = (rtype >> 8) as u8;
    let low = usize::from(rtype & 0x00FF);
    let byte_idx = low / 8;
    let bit_mask = 0x80u8 >> (low % 8);

    let mut pos = 0usize;
    while pos + 2 <= bitmaps.len() {
        let window = bitmaps[pos];
        let len = usize::from(bitmaps[pos + 1]);
        if len == 0 || len > 32 || pos + 2 + len > bitmaps.len() {
            return false;
        }
        if window == target_window {
            if byte_idx < len {
                return (bitmaps[pos + 2 + byte_idx] & bit_mask) != 0;
            }
            return false;
        }
        if window > target_window {
            return false;
        }
        pos += 2 + len;
    }
    false
}

/// Кодирует отсортированный список RR-типов в RFC 4034/5155 `Type Bit Maps` (для сборки тестов и верификации).
#[must_use]
pub fn encode_nsec_type_bitmaps(types: &[u16]) -> Vec<u8> {
    let mut by_window: std::collections::BTreeMap<u8, [u8; 32]> = std::collections::BTreeMap::new();
    for &rtype in types {
        let win = (rtype >> 8) as u8;
        let low = usize::from(rtype & 0x00FF);
        let entry = by_window.entry(win).or_insert([0u8; 32]);
        entry[low / 8] |= 0x80u8 >> (low % 8);
    }
    let mut out = Vec::new();
    for (win, block) in by_window {
        let Some(last_nz) = block.iter().rposition(|&b| b != 0) else {
            continue;
        };
        let len = last_nz + 1;
        out.push(win);
        out.push(len as u8);
        out.extend_from_slice(&block[..len]);
    }
    out
}

/// Разбирает RDATA записи `NSEC` (type 47, RFC 4034 Section 4.1).
/// `Next Domain Name` строго несжатый; битовая карта обязана быть непустой и валидной.
#[must_use]
pub fn parse_nsec_rdata(rdata: &[u8]) -> Option<NsecRecord> {
    let (next_domain_name, bm_start) = decode_uncompressed_dns_name(rdata, 0)?;
    let bitmaps = &rdata[bm_start..];
    if !validate_nsec_type_bitmaps(bitmaps, false) {
        return None;
    }
    Some(NsecRecord {
        next_domain_name,
        type_bit_maps: bitmaps.to_vec(),
    })
}

/// Разбирает RDATA записи `NSEC3` (type 50, RFC 5155 Section 3.2).
/// Отклоняет неизвестные флаги (`(flags & !0x01) != 0`), но допускает пустую `type_bit_maps` для ENT.
#[must_use]
pub fn parse_nsec3_rdata(rdata: &[u8]) -> Option<Nsec3Record> {
    if rdata.len() < 6 {
        return None;
    }
    let hash_algorithm = rdata[0];
    let flags = rdata[1];
    if (flags & !0x01) != 0 {
        return None;
    }
    let iterations = u16::from_be_bytes([rdata[2], rdata[3]]);
    let salt_len = usize::from(rdata[4]);
    let hash_len_pos = 5usize.checked_add(salt_len)?;
    if hash_len_pos >= rdata.len() {
        return None;
    }
    let salt = rdata[5..hash_len_pos].to_vec();
    let hash_len = usize::from(rdata[hash_len_pos]);
    if hash_len == 0 {
        return None;
    }
    let hash_start = hash_len_pos + 1;
    let bm_start = hash_start.checked_add(hash_len)?;
    if bm_start > rdata.len() {
        return None;
    }
    let next_hashed_owner = rdata[hash_start..bm_start].to_vec();
    let bitmaps = &rdata[bm_start..];
    if !validate_nsec_type_bitmaps(bitmaps, true) {
        return None;
    }
    Some(Nsec3Record {
        hash_algorithm,
        flags,
        iterations,
        salt,
        next_hashed_owner,
        type_bit_maps: bitmaps.to_vec(),
    })
}

/// Извлекает EDNS0 флаг `DO` (DNSSEC OK, bit 15) из секции Additional клиентского DNS-запроса.
#[must_use]
pub fn extract_edns_do_bit(pkt: &[u8]) -> bool {
    let Some(hdr) = parse_dns_header(pkt) else {
        return false;
    };
    let mut pos = 12usize;
    for _ in 0..hdr.qdcount {
        let Some((_, next)) = decode_dns_name(pkt, pos) else {
            return false;
        };
        pos = match next.checked_add(4) {
            Some(p) if p <= pkt.len() => p,
            _ => return false,
        };
    }
    let skip_rrs = usize::from(hdr.ancount) + usize::from(hdr.nscount);
    for _ in 0..skip_rrs {
        let Some((_, next)) = decode_dns_name(pkt, pos) else {
            return false;
        };
        if next + 10 > pkt.len() {
            return false;
        }
        let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
        pos = next + 10 + rdlen;
        if pos > pkt.len() {
            return false;
        }
    }
    for _ in 0..hdr.arcount {
        let Some((_, next)) = decode_dns_name(pkt, pos) else {
            return false;
        };
        if next + 10 > pkt.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let edns_flags =
            u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
        let rdata_end = next + 10 + rdlen;
        if rdata_end > pkt.len() {
            return false;
        }
        if rtype == DNS_TYPE_OPT {
            return (edns_flags & EDNS_DO_BIT) != 0;
        }
        pos = rdata_end;
    }
    false
}

/// Извлекает минимальный негативный TTL (RFC 2308 §5: `min(SOA.ttl, SOA.minimum)`) из секции Authority.
#[must_use]
pub fn extract_negative_soa_ttl(pkt: &[u8]) -> Option<u32> {
    let parsed = parse_full_dns_packet(pkt)?;
    for rr in &parsed.authorities {
        if rr.rtype == DNS_TYPE_SOA
            && let Some(soa) = parse_soa_rdata(&rr.rdata)
        {
            return Some(rr.ttl.min(soa.minimum));
        }
    }
    None
}

/// Пересобирает очищенный от out-of-bailiwick записей DNS-ответ, сохраняя клиентский TXID,
/// `0x20`-регистр вопроса, `RA=1`, `AA` и флаг `AD`.
#[must_use]
pub fn rebuild_dns_response(
    client_query: &[u8],
    source_flags: u16,
    rcode: u16,
    ad_verified: bool,
    answers: &[ParsedDnsRr],
    authorities: &[ParsedDnsRr],
    additionals: &[ParsedDnsRr],
) -> Option<Vec<u8>> {
    let (client_hdr, client_q) = parse_dns_query(client_query)?;
    let resp_flags = DNS_FLAG_QR
        | (client_hdr.flags & (0x7800 | DNS_FLAG_RD))
        | (source_flags & DNS_FLAG_AA)
        | DNS_FLAG_RA
        | if ad_verified { DNS_FLAG_AD } else { 0 }
        | (rcode & 0x000F);

    let mut out = Vec::with_capacity(client_q.question_end_offset + 256);
    out.extend_from_slice(&client_hdr.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(answers.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&u16::try_from(authorities.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&u16::try_from(additionals.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&client_query[12..client_q.question_end_offset]);

    for sec in [answers, authorities, additionals] {
        for rr in sec {
            if rr.rtype == DNS_TYPE_OPT {
                out.push(0x00);
            } else {
                out.extend_from_slice(&encode_dns_name(&rr.name));
            }
            out.extend_from_slice(&rr.rtype.to_be_bytes());
            out.extend_from_slice(&rr.rclass.to_be_bytes());
            out.extend_from_slice(&rr.ttl.to_be_bytes());
            out.extend_from_slice(&u16::try_from(rr.rdata.len()).ok()?.to_be_bytes());
            out.extend_from_slice(&rr.rdata);
        }
    }
    Some(out)
}

/// Строит итеративный EDNS0 DNS-запрос (`RD=0`, `UDP payload=1232`, опционально `DO=1`)
/// с точным сохранением `0x20`-регистра имени `qname_cased`.
#[must_use]
pub fn build_iterative_edns0_query(
    txid: u16,
    qname_cased: &str,
    qtype: u16,
    want_dnssec_do: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // RD=0 для итеративного опроса
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 (EDNS0 OPT)

    out.extend_from_slice(&encode_dns_name(qname_cased));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    out.push(0x00);
    out.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&1232u16.to_be_bytes());
    let edns_flags = if want_dnssec_do { EDNS_DO_BIT } else { 0 };
    out.extend_from_slice(&edns_flags.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLEN=0
    out
}

/// Выставляет или сбрасывает бит `AD` (Authentic Data) и `RA=1` в DNS-ответе.
#[must_use]
pub fn set_dns_ad_flag(raw_resp: &[u8], ad_verified: bool) -> Vec<u8> {
    let mut out = raw_resp.to_vec();
    if out.len() >= 4 {
        let mut flags = u16::from_be_bytes([out[2], out[3]]);
        flags |= DNS_FLAG_RA;
        if ad_verified {
            flags |= DNS_FLAG_AD;
        } else {
            flags &= !DNS_FLAG_AD;
        }
        out[2..4].copy_from_slice(&flags.to_be_bytes());
    }
    out
}
