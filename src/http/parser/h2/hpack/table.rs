//! HPACK static table (RFC 7541 Appendix A) and dynamic FIFO table (RFC 7541 §4).

use std::collections::VecDeque;

use super::super::error::ErrorCode;

/// RFC 7541 §4.1 fixed per-entry overhead in octets.
pub const ENTRY_OVERHEAD: usize = 32;

/// Complete 61-entry HPACK static table (1-indexed: entry `i` is `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

const _: () = {
    assert!(STATIC_TABLE.len() == 61);
};

/// HPACK dynamic table maintaining RFC 7541 §4 size accounting and FIFO eviction.
#[derive(Debug, Clone)]
pub struct DynamicTable {
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max_size: usize,
    protocol_max_size: usize,
}

impl Default for DynamicTable {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl DynamicTable {
    pub fn new(initial_max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size: initial_max_size,
            protocol_max_size: initial_max_size,
        }
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    #[inline]
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Update the upper bound advertised via `SETTINGS_HEADER_TABLE_SIZE`.
    pub fn set_protocol_max_size(&mut self, limit: usize) {
        self.protocol_max_size = limit;
        if self.max_size > limit {
            self.max_size = limit;
            self.evict_to(limit);
        }
    }

    /// Apply an in-band HPACK dynamic table size update (RFC 7541 §6.3).
    pub fn update_max_size(&mut self, new_max: usize) -> Result<(), ErrorCode> {
        if new_max > self.protocol_max_size {
            return Err(ErrorCode::CompressionError);
        }
        self.max_size = new_max;
        self.evict_to(new_max);
        Ok(())
    }

    /// Insert a new `(name, value)` entry at the front of the dynamic table (RFC 7541 §4.4).
    ///
    /// Evicts oldest entries first; an entry larger than `max_size` empties the table and is not
    /// inserted.
    pub fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry_size = name
            .len()
            .saturating_add(value.len())
            .saturating_add(ENTRY_OVERHEAD);
        if entry_size > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        while self.size + entry_size > self.max_size {
            if let Some((old_k, old_v)) = self.entries.pop_back() {
                self.size -= old_k.len() + old_v.len() + ENTRY_OVERHEAD;
            } else {
                break;
            }
        }
        self.size += entry_size;
        self.entries.push_front((name, value));
    }

    /// Lookup a 1-based HPACK index across the static table (`1..=61`) and dynamic table (`62..`).
    #[inline]
    pub fn get(&self, index: usize) -> Result<(&[u8], &[u8]), ErrorCode> {
        if index == 0 {
            return Err(ErrorCode::CompressionError);
        }
        if index <= STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[index - 1];
            return Ok((k.as_bytes(), v.as_bytes()));
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.entries
            .get(dyn_idx)
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .ok_or(ErrorCode::CompressionError)
    }

    fn evict_to(&mut self, target: usize) {
        while self.size > target {
            if let Some((old_k, old_v)) = self.entries.pop_back() {
                self.size -= old_k.len() + old_v.len() + ENTRY_OVERHEAD;
            } else {
                self.size = 0;
                break;
            }
        }
    }
}
