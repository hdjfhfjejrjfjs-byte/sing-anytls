use std::collections::{BTreeMap, HashMap};
use std::io;

use md5::{Digest as Md5Digest, Md5};
use rand::Rng;

pub const PADDING_CHECK_MARK: i32 = -1;
pub const MAX_PADDING_SIZE: usize = 1 << 20;

pub const DEFAULT_PADDING_SCHEME: &[u8] = b"stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

pub fn encode_settings(map: &BTreeMap<String, String>) -> Vec<u8> {
    let mut out = String::new();
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out.into_bytes()
}

pub fn parse_settings(data: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let text = String::from_utf8_lossy(data);
    for line in text.split('\n') {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

#[derive(Clone, Copy, Debug)]
enum PaddingItem {
    CheckMark,
    Range { min_size: usize, max_size: usize },
}

#[derive(Clone, Debug)]
pub struct PaddingFactory {
    pub raw_scheme: Vec<u8>,
    pub md5_sum: String,
    pub stop: u32,
    records: HashMap<u32, Vec<PaddingItem>>,
}

impl PaddingFactory {
    pub fn new(raw_scheme: &[u8]) -> io::Result<Self> {
        let scheme = parse_settings(raw_scheme);
        if scheme.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "anytls: invalid empty padding scheme",
            ));
        }
        let stop_str = scheme.get("stop").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "anytls: missing stop in padding scheme")
        })?;
        // Preserve Go's `uint32(stop)` behavior so negative `stop` means "never stop padding".
        let stop_i64: i64 = stop_str.trim().parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("anytls: invalid stop value: {e}"),
            )
        })?;
        let stop = stop_i64 as u32;

        let digest = Md5::digest(raw_scheme);
        let md5_sum = hex::encode(digest);
        let mut records = HashMap::new();

        for (key, value) in &scheme {
            let Ok(pkt) = key.parse::<u32>() else {
                continue;
            };
            if &pkt.to_string() != key {
                continue;
            }
            let mut items = Vec::new();
            for part in value.split(',') {
                if part == "c" {
                    items.push(PaddingItem::CheckMark);
                    continue;
                }
                let Some((min_s, max_s)) = part.split_once('-') else {
                    continue;
                };
                let (Ok(mut lo), Ok(mut hi)) = (min_s.parse::<isize>(), max_s.parse::<isize>())
                else {
                    continue;
                };
                if lo > hi {
                    std::mem::swap(&mut lo, &mut hi);
                }
                if lo <= 0 || (hi as usize) > MAX_PADDING_SIZE {
                    continue;
                }
                items.push(PaddingItem::Range {
                    min_size: lo as usize,
                    max_size: hi as usize,
                });
            }
            if !items.is_empty() {
                records.insert(pkt, items);
            }
        }

        Ok(Self {
            raw_scheme: raw_scheme.to_vec(),
            md5_sum,
            stop,
            records,
        })
    }

    pub fn generate_record_payload_sizes(&self, packet: u32) -> Vec<i32> {
        let Some(items) = self.records.get(&packet) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(items.len());
        let mut rng = rand::thread_rng();
        for item in items {
            match *item {
                PaddingItem::CheckMark => out.push(PADDING_CHECK_MARK),
                PaddingItem::Range { min_size, max_size } => {
                    if max_size > min_size {
                        out.push(rng.gen_range(min_size..max_size) as i32);
                    } else {
                        out.push(min_size as i32);
                    }
                }
            }
        }
        out
    }

    pub fn generate_handshake_padding_size(&self) -> usize {
        let sizes = self.generate_record_payload_sizes(0);
        match sizes.first().copied() {
            Some(sz) if sz > 0 => sz as usize,
            _ => 0,
        }
    }
}
