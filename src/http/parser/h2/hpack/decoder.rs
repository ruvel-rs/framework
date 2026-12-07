//! RFC 7541 HPACK header block decoder.

use super::super::error::ErrorCode;
use super::huffman::decode_huffman;
use super::integer::decode_int;
use super::table::DynamicTable;

/// Upper safety cap on a single HPACK string literal to guard against unbounded allocation.
const MAX_SINGLE_STRING_LEN: usize = 256 * 1024;

/// Stateful HPACK header block decoder maintaining the peer's dynamic table.
#[derive(Debug, Clone)]
pub struct Decoder {
    table: DynamicTable,
    name_scratch: Vec<u8>,
    value_scratch: Vec<u8>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl Decoder {
    pub fn new(max_table_size: usize) -> Self {
        Self {
            table: DynamicTable::new(max_table_size),
            name_scratch: Vec::new(),
            value_scratch: Vec::new(),
        }
    }

    #[inline]
    pub fn table(&self) -> &DynamicTable {
        &self.table
    }

    #[inline]
    pub fn set_protocol_max_table_size(&mut self, limit: usize) {
        self.table.set_protocol_max_size(limit);
    }

    /// Decode a complete HPACK header block, invoking `on_header(name, value)` for each field.
    ///
    /// Returns `ErrorCode::CompressionError` on any malformed representation, out-of-range index,
    /// misplaced table size update, or invalid Huffman string.
    pub fn decode<F>(&mut self, block: &[u8], mut on_header: F) -> Result<(), ErrorCode>
    where
        F: FnMut(&[u8], &[u8]),
    {
        let mut pos = 0usize;
        let mut allow_size_update = true;

        while pos < block.len() {
            let b = block[pos];

            if (b & 0x80) != 0 {
                // §6.1 Indexed Header Field Representation: 1xxxxxxx (7-bit prefix)
                allow_size_update = false;
                let (index, used) = decode_int(&block[pos..], 7)?;
                pos += used;
                let (name, value) = self.table.get(index)?;
                on_header(name, value);
            } else if (b & 0x40) != 0 {
                // §6.2.1 Literal Header Field with Incremental Indexing: 01xxxxxx (6-bit prefix)
                allow_size_update = false;
                let (name_index, used) = decode_int(&block[pos..], 6)?;
                pos += used;

                let name_vec = if name_index > 0 {
                    let (n, _) = self.table.get(name_index)?;
                    n.to_vec()
                } else {
                    self.name_scratch.clear();
                    let consumed = decode_string(&block[pos..], &mut self.name_scratch)?;
                    pos += consumed;
                    self.name_scratch.clone()
                };

                self.value_scratch.clear();
                let consumed = decode_string(&block[pos..], &mut self.value_scratch)?;
                pos += consumed;
                let value_vec = self.value_scratch.clone();

                on_header(&name_vec, &value_vec);
                self.table.insert(name_vec, value_vec);
            } else if (b & 0x20) != 0 {
                // §6.3 Dynamic Table Size Update: 001xxxxx (5-bit prefix)
                if !allow_size_update {
                    return Err(ErrorCode::CompressionError);
                }
                let (new_max, used) = decode_int(&block[pos..], 5)?;
                pos += used;
                self.table.update_max_size(new_max)?;
            } else {
                // §6.2.2 Literal without Indexing (0000xxxx) & §6.2.3 Never Indexed (0001xxxx)
                allow_size_update = false;
                let (name_index, used) = decode_int(&block[pos..], 4)?;
                pos += used;

                let mut borrowed_name = false;
                if name_index == 0 {
                    self.name_scratch.clear();
                    let consumed = decode_string(&block[pos..], &mut self.name_scratch)?;
                    pos += consumed;
                } else {
                    borrowed_name = true;
                }

                self.value_scratch.clear();
                let consumed = decode_string(&block[pos..], &mut self.value_scratch)?;
                pos += consumed;

                if borrowed_name {
                    let (name, _) = self.table.get(name_index)?;
                    on_header(name, &self.value_scratch);
                } else {
                    on_header(&self.name_scratch, &self.value_scratch);
                }
            }
        }

        Ok(())
    }
}

fn decode_string(buf: &[u8], out: &mut Vec<u8>) -> Result<usize, ErrorCode> {
    let Some(&first) = buf.first() else {
        return Err(ErrorCode::CompressionError);
    };
    let huffman = (first & 0x80) != 0;
    let (str_len, prefix_used) = decode_int(buf, 7)?;
    let total = prefix_used
        .checked_add(str_len)
        .ok_or(ErrorCode::CompressionError)?;
    if total > buf.len() || str_len > MAX_SINGLE_STRING_LEN {
        return Err(ErrorCode::CompressionError);
    }

    let raw = &buf[prefix_used..total];
    if huffman {
        decode_huffman(raw, out)?;
    } else {
        out.extend_from_slice(raw);
    }

    Ok(total)
}
