//! RFC 1035 Binary DNS TXT Wire-Format Framing & Orphan Git Loose-Blob Packaging
//.
//! Encodes `ErasureShard` packets into genuine RFC 1035 DNS Response frames carrying `TXT`
//! Resource Records (TYPE=16, CLASS=IN) or Git loose blob objects (`blob <len>\0...`).

use crate::crypto::sha256;
use crate::erasure::ErasureShard;

const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX_LUT[(b >> 4) as usize] as char);
        s.push(HEX_LUT[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    if s.len() % 2 != 0 {
        return Err("odd hex string length");
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(c: u8) -> Result<u8, &'static str> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("invalid hex digit"),
    }
}

/// Serializes an `ErasureShard` into a compact compact ASCII TXT payload (`v1:<id>:<k>:<len>:<members>:<hex>`).
pub fn serialize_shard_txt(shard: &ErasureShard) -> String {
    let members_csv = shard
        .equation_members
        .iter()
        .map(|m| m.to_string())
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "v1:{}:{}:{}:{}:{}",
        shard.shard_id,
        shard.total_data_shards,
        shard.original_len,
        members_csv,
        hex_encode(&shard.payload)
    )
}

pub fn deserialize_shard_txt(txt: &str) -> Result<ErasureShard, &'static str> {
    let parts: Vec<&str> = txt.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "v1" {
        return Err("invalid shard TXT prefix");
    }
    let shard_id: u16 = parts[1].parse().map_err(|_| "bad shard_id")?;
    let total_data_shards: u16 = parts[2].parse().map_err(|_| "bad k")?;
    let original_len: u32 = parts[3].parse().map_err(|_| "bad len")?;
    let mut equation_members = Vec::new();
    for tok in parts[4].split(',') {
        if !tok.is_empty() {
            equation_members.push(tok.parse().map_err(|_| "bad member index")?);
        }
    }
    let payload = hex_decode(parts[5])?;
    Ok(ErasureShard {
        shard_id,
        total_data_shards,
        original_len,
        equation_members,
        payload,
    })
}

/// Encodes an RFC 1035 binary DNS response packet containing a single `TXT` Resource Record
/// for `_s<id>.<zone>` (`TYPE = 16`, `CLASS = 1`, `TTL = 60`).
pub fn encode_rfc1035_dns_txt_packet(tx_id: u16, qname: &str, shard: &ErasureShard) -> Vec<u8> {
    let txt_str = serialize_shard_txt(shard);
    let txt_bytes = txt_str.as_bytes();
    assert!(txt_bytes.len() <= 255, "single TXT character-string fits in 255B");

    let mut pkt = Vec::with_capacity(64 + txt_bytes.len());
    // 12-byte RFC 1035 DNS Header: ID, Flags=0x8400 (QR=1, AA=1), QDCOUNT=0, ANCOUNT=1, NS=0, AR=0
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x8400u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    // Encode domain name labels (`s0.ab12cd.drop.mesh` -> `[2]'s0'[6]'ab12cd'...[0]`)
    for label in qname.split('.').filter(|l| !l.is_empty()) {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);

    // TYPE = 16 (TXT), CLASS = 1 (IN), TTL = 60s, RDLENGTH = 1 + len, RDATA = [len | bytes]
    pkt.extend_from_slice(&16u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&60u32.to_be_bytes());
    pkt.extend_from_slice(&((txt_bytes.len() + 1) as u16).to_be_bytes());
    pkt.push(txt_bytes.len() as u8);
    pkt.extend_from_slice(txt_bytes);
    pkt
}

/// Parses an RFC 1035 DNS TXT response packet back into `(qname, ErasureShard)`.
pub fn decode_rfc1035_dns_txt_packet(pkt: &[u8]) -> Result<(String, ErasureShard), &'static str> {
    if pkt.len() < 18 {
        return Err("DNS packet truncated");
    }
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount < 1 {
        return Err("DNS packet contains zero answer RRs");
    }

    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let l = pkt[pos] as usize;
        pos += 1;
        if l == 0 {
            break;
        }
        if pos + l > pkt.len() {
            return Err("malformed QNAME label");
        }
        labels.push(std::str::from_utf8(&pkt[pos..pos + l]).map_err(|_| "non-UTF8 label")?);
        pos += l;
    }

    if pos + 11 > pkt.len() {
        return Err("truncated RR header");
    }
    let rr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    if rr_type != 16 {
        return Err("expected DNS TXT record (TYPE=16)");
    }
    let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
    pos += 10;
    if pos + rdlen > pkt.len() || rdlen < 1 {
        return Err("truncated TXT RDATA");
    }
    let char_len = pkt[pos] as usize;
    if 1 + char_len > rdlen {
        return Err("invalid TXT character-string length");
    }
    let txt_str = std::str::from_utf8(&pkt[pos + 1..pos + 1 + char_len]).map_err(|_| "bad UTF8")?;
    let shard = deserialize_shard_txt(txt_str)?;
    Ok((labels.join("."), shard))
}

/// Formats a Git SHA-256 loose blob frame (`blob <len>\0<content>`) and returns `(oid_hex, raw_object)`.
pub fn encode_git_orphan_blob(payload: &[u8]) -> (String, Vec<u8>) {
    let header = format!("blob {}\0", payload.len());
    let mut obj = Vec::with_capacity(header.len() + payload.len());
    obj.extend_from_slice(header.as_bytes());
    obj.extend_from_slice(payload);
    let oid = hex_encode(&sha256(&obj));
    (oid, obj)
}
