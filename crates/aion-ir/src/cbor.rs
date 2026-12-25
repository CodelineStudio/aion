// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Exact RFC 8949 §4.2 deterministic CBOR encoder (length-first map key ordering).

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    UInt(u64),
    NegInt(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
}

impl CborValue {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            CborValue::UInt(v) => write_head(out, 0, *v),
            CborValue::NegInt(v) => {
                debug_assert!(*v < 0);
                // Two's complement: !v == -1 - v, exact even for i64::MIN.
                let arg = if *v < 0 { (!*v) as u64 } else { 0 };
                if *v >= 0 {
                    write_head(out, 0, *v as u64);
                } else {
                    write_head(out, 1, arg);
                }
            }
            CborValue::Bytes(bytes) => {
                write_head(out, 2, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            CborValue::Text(s) => {
                let bytes = s.as_bytes();
                write_head(out, 3, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            CborValue::Array(items) => {
                write_head(out, 4, items.len() as u64);
                for item in items {
                    item.encode_into(out);
                }
            }
            CborValue::Map(entries) => {
                let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    encoded.push((k.encode(), v.encode()));
                }
                // RFC 8949 §4.2.3 length-first deterministic key ordering:
                // compare encoded key byte length first, then lexicographical bytes.
                encoded.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
                // Deduplicate identical encoded keys deterministically (last writer wins).
                let mut deduped: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(encoded.len());
                for (k, v) in encoded {
                    let is_dup = match deduped.last() {
                        Some(last) => last.0 == k,
                        None => false,
                    };
                    if is_dup {
                        if let Some(last) = deduped.last_mut() {
                            last.1 = v;
                        }
                    } else {
                        deduped.push((k, v));
                    }
                }
                write_head(out, 5, deduped.len() as u64);
                for (k, v) in deduped {
                    out.extend_from_slice(&k);
                    out.extend_from_slice(&v);
                }
            }
            CborValue::Bool(false) => out.push(0xf4),
            CborValue::Bool(true) => out.push(0xf5),
            CborValue::Null => out.push(0xf6),
        }
    }
}

/// Write a definite-length CBOR head using the shortest possible integer encoding.
fn write_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let prefix = major << 5;
    if val <= 23 {
        out.push(prefix | (val as u8));
    } else if val <= 0xff {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= 0xffff {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= 0xffff_ffff {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}
