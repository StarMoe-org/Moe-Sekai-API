use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes128;
use indexmap::IndexMap;
use rmp_serde as rmps;
use serde::{Deserialize, Serialize};

use crate::error::AppError;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

#[derive(Clone)]
pub struct SekaiCryptor {
    key: [u8; 16],
    iv: [u8; 16],
}

impl SekaiCryptor {
    pub fn from_hex(key_hex: &str, iv_hex: &str) -> Result<Self, AppError> {
        let key = hex::decode(key_hex)
            .map_err(|e| AppError::CryptoError(format!("Invalid AES key hex: {}", e)))?;
        let iv = hex::decode(iv_hex)
            .map_err(|e| AppError::CryptoError(format!("Invalid AES IV hex: {}", e)))?;
        if key.len() != 16 {
            return Err(AppError::CryptoError(format!(
                "Invalid key length: got {}, want 16",
                key.len()
            )));
        }
        if iv.len() != 16 {
            return Err(AppError::CryptoError(format!(
                "Invalid IV length: got {}, want 16",
                iv.len()
            )));
        }
        let mut key_arr = [0u8; 16];
        let mut iv_arr = [0u8; 16];
        key_arr.copy_from_slice(&key);
        iv_arr.copy_from_slice(&iv);

        Ok(Self {
            key: key_arr,
            iv: iv_arr,
        })
    }

    pub fn pack<T: Serialize>(&self, data: &T) -> Result<Vec<u8>, AppError> {
        let msgpack_data = rmps::to_vec(data)?;
        let padded = pkcs7_pad(&msgpack_data, 16);
        let encryptor = Aes128CbcEnc::new(&self.key.into(), &self.iv.into());
        let encrypted =
            encryptor.encrypt_padded_vec_mut::<aes::cipher::block_padding::NoPadding>(&padded);
        Ok(encrypted)
    }

    pub fn pack_bytes(&self, data: &[u8]) -> Result<Vec<u8>, AppError> {
        if data.is_empty() {
            return Err(AppError::CryptoError("Content cannot be empty".to_string()));
        }
        self.pack_bytes_allow_empty(data)
    }

    pub fn pack_bytes_allow_empty(&self, data: &[u8]) -> Result<Vec<u8>, AppError> {
        let padded = pkcs7_pad(data, 16);
        let encryptor = Aes128CbcEnc::new(&self.key.into(), &self.iv.into());
        let encrypted =
            encryptor.encrypt_padded_vec_mut::<aes::cipher::block_padding::NoPadding>(&padded);
        Ok(encrypted)
    }

    pub fn unpack<T: for<'de> Deserialize<'de>>(&self, data: &[u8]) -> Result<T, AppError> {
        if data.is_empty() {
            return Err(AppError::CryptoError("Content cannot be empty".to_string()));
        }
        if data.len() % 16 != 0 {
            return Err(AppError::CryptoError(
                "Content length is not a multiple of AES block size".to_string(),
            ));
        }
        let decryptor = Aes128CbcDec::new(&self.key.into(), &self.iv.into());
        let mut buf = data.to_vec();
        let decrypted = decryptor
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf)
            .map_err(|e| AppError::CryptoError(format!("Decryption failed: {}", e)))?;
        let unpadded = pkcs7_unpad(decrypted)?;
        let result: T = rmps::from_slice(unpadded)?;
        Ok(result)
    }

    pub fn unpack_ordered(
        &self,
        data: &[u8],
    ) -> Result<IndexMap<String, serde_json::Value>, AppError> {
        if data.is_empty() {
            return Err(AppError::CryptoError("Content cannot be empty".to_string()));
        }
        if data.len() % 16 != 0 {
            return Err(AppError::CryptoError(
                "Content length is not a multiple of AES block size".to_string(),
            ));
        }
        let decryptor = Aes128CbcDec::new(&self.key.into(), &self.iv.into());
        let mut buf = data.to_vec();
        let decrypted = decryptor
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf)
            .map_err(|e| AppError::CryptoError(format!("Decryption failed: {}", e)))?;
        let unpadded = pkcs7_unpad(decrypted)?;
        let result = msgpack_to_ordered_value(unpadded)?;
        match result {
            serde_json::Value::Object(map) => {
                let ordered: IndexMap<String, serde_json::Value> = map.into_iter().collect();
                Ok(ordered)
            }
            _ => Err(AppError::CryptoError(
                "Expected object at top level".to_string(),
            )),
        }
    }

    pub fn unpack_value(&self, data: &[u8]) -> Result<serde_json::Value, AppError> {
        if data.is_empty() {
            return Err(AppError::CryptoError("Content cannot be empty".to_string()));
        }
        if data.len() % 16 != 0 {
            return Err(AppError::CryptoError(
                "Content length is not a multiple of AES block size".to_string(),
            ));
        }
        let decryptor = Aes128CbcDec::new(&self.key.into(), &self.iv.into());
        let mut buf = data.to_vec();
        let decrypted = decryptor
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf)
            .map_err(|e| AppError::CryptoError(format!("Decryption failed: {}", e)))?;

        let unpadded = pkcs7_unpad(decrypted)?;
        msgpack_to_ordered_value(unpadded)
    }
}

fn pkcs7_pad(data: &[u8], block_size: usize) -> Vec<u8> {
    let padding_len = block_size - (data.len() % block_size);
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat(padding_len as u8).take(padding_len));
    padded
}

fn pkcs7_unpad(data: &[u8]) -> Result<&[u8], AppError> {
    if data.is_empty() {
        return Err(AppError::CryptoError(
            "Empty data for unpadding".to_string(),
        ));
    }
    let padding_len = data[data.len() - 1] as usize;
    if padding_len == 0 || padding_len > 16 || padding_len > data.len() {
        return Err(AppError::CryptoError("Invalid PKCS7 padding".to_string()));
    }
    for &byte in &data[data.len() - padding_len..] {
        if byte != padding_len as u8 {
            return Err(AppError::CryptoError(
                "Invalid PKCS7 padding bytes".to_string(),
            ));
        }
    }
    Ok(&data[..data.len() - padding_len])
}

fn msgpack_to_ordered_value(data: &[u8]) -> Result<serde_json::Value, AppError> {
    decode_msgpack_value(data)
}

/// Nesting limit of the decoder (rmpv uses the same bound).
const MAX_DEPTH: usize = 1024;

/// Decode one MessagePack value straight into a `serde_json::Value`.
///
/// This is the hot path of every proxied response. Building an intermediate
/// `rmpv::Value` tree first (one allocation per string, array and map) and
/// converting it afterwards roughly doubled the cost; this walks the bytes once.
/// The conversion rules are the ones the rmpv path had:
/// - integer map keys are stringified; entries with any other non-string key
///   are dropped (their value is skipped, not converted);
/// - binary and ext payloads become base64 strings (the ext type is dropped);
/// - a string that is not valid UTF-8 becomes `""`;
/// - NaN / infinite floats are an error;
/// - bytes after the first value are ignored.
pub fn decode_msgpack_value(data: &[u8]) -> Result<serde_json::Value, AppError> {
    MsgpackDecoder { buf: data, pos: 0 }.value(0)
}

struct MsgpackDecoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

fn msgpack_error(message: &str) -> AppError {
    AppError::CryptoError(format!("MsgPack decode error: {}", message))
}

impl<'a> MsgpackDecoder<'a> {
    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8], AppError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.buf.len())
            .ok_or_else(|| msgpack_error("unexpected end of input"))?;
        let bytes = &self.buf[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    #[inline]
    fn byte(&mut self) -> Result<u8, AppError> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| msgpack_error("unexpected end of input"))?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn be<const N: usize>(&mut self) -> Result<[u8; N], AppError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    #[inline]
    fn len_u8(&mut self) -> Result<usize, AppError> {
        Ok(self.byte()? as usize)
    }

    #[inline]
    fn len_u16(&mut self) -> Result<usize, AppError> {
        Ok(u16::from_be_bytes(self.be()?) as usize)
    }

    #[inline]
    fn len_u32(&mut self) -> Result<usize, AppError> {
        Ok(u32::from_be_bytes(self.be()?) as usize)
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn string(&mut self, len: usize) -> Result<serde_json::Value, AppError> {
        let bytes = self.take(len)?;
        Ok(serde_json::Value::String(
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .unwrap_or_default(),
        ))
    }

    fn binary(&mut self, len: usize) -> Result<serde_json::Value, AppError> {
        let bytes = self.take(len)?;
        Ok(serde_json::Value::String(base64_encode(bytes)))
    }

    fn ext(&mut self, len: usize) -> Result<serde_json::Value, AppError> {
        self.take(1)?; // ext type
        self.binary(len)
    }

    fn float(value: f64) -> Result<serde_json::Value, AppError> {
        serde_json::Number::from_f64(value)
            .map(serde_json::Value::Number)
            .ok_or_else(|| AppError::CryptoError("Invalid float".to_string()))
    }

    fn array(&mut self, len: usize, depth: usize) -> Result<serde_json::Value, AppError> {
        // Every element takes at least one byte, so a corrupt length cannot
        // make us reserve more than the input could hold.
        let mut items = Vec::with_capacity(len.min(self.remaining()));
        for _ in 0..len {
            items.push(self.value(depth + 1)?);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn map(&mut self, len: usize, depth: usize) -> Result<serde_json::Value, AppError> {
        let mut map = serde_json::Map::with_capacity(len.min(self.remaining() / 2));
        for _ in 0..len {
            match self.map_key(depth + 1)? {
                Some(key) => {
                    let value = self.value(depth + 1)?;
                    map.insert(key, value);
                }
                None => self.skip(depth + 1)?,
            }
        }
        Ok(serde_json::Value::Object(map))
    }

    /// A map key as the JSON key it becomes, or `None` for a key type that
    /// drops the entry (the key has been consumed either way).
    fn map_key(&mut self, depth: usize) -> Result<Option<String>, AppError> {
        let marker = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| msgpack_error("unexpected end of input"))?;
        let len = match marker {
            0xa0..=0xbf => {
                self.pos += 1;
                (marker & 0x1f) as usize
            }
            0xd9 => {
                self.pos += 1;
                self.len_u8()?
            }
            0xda => {
                self.pos += 1;
                self.len_u16()?
            }
            0xdb => {
                self.pos += 1;
                self.len_u32()?
            }
            0x00..=0x7f | 0xcc..=0xcf | 0xd0..=0xd3 | 0xe0..=0xff => {
                return match self.value(depth)? {
                    serde_json::Value::Number(n) => Ok(Some(n.to_string())),
                    _ => unreachable!("integer markers decode to numbers"),
                };
            }
            _ => {
                self.skip(depth)?;
                return Ok(None);
            }
        };
        let bytes = self.take(len)?;
        Ok(Some(
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .unwrap_or_default(),
        ))
    }

    fn value(&mut self, depth: usize) -> Result<serde_json::Value, AppError> {
        use serde_json::Value as J;
        if depth > MAX_DEPTH {
            return Err(msgpack_error("nesting too deep"));
        }
        let marker = self.byte()?;
        Ok(match marker {
            0x00..=0x7f => J::Number((marker as u64).into()),
            0x80..=0x8f => return self.map((marker & 0x0f) as usize, depth),
            0x90..=0x9f => return self.array((marker & 0x0f) as usize, depth),
            0xa0..=0xbf => return self.string((marker & 0x1f) as usize),
            0xc0 => J::Null,
            0xc1 => return Err(msgpack_error("reserved marker 0xc1")),
            0xc2 => J::Bool(false),
            0xc3 => J::Bool(true),
            0xc4 => {
                let len = self.len_u8()?;
                return self.binary(len);
            }
            0xc5 => {
                let len = self.len_u16()?;
                return self.binary(len);
            }
            0xc6 => {
                let len = self.len_u32()?;
                return self.binary(len);
            }
            0xc7 => {
                let len = self.len_u8()?;
                return self.ext(len);
            }
            0xc8 => {
                let len = self.len_u16()?;
                return self.ext(len);
            }
            0xc9 => {
                let len = self.len_u32()?;
                return self.ext(len);
            }
            0xca => return Self::float(f32::from_be_bytes(self.be()?) as f64),
            0xcb => return Self::float(f64::from_be_bytes(self.be()?)),
            0xcc => J::Number((self.byte()? as u64).into()),
            0xcd => J::Number((u16::from_be_bytes(self.be()?) as u64).into()),
            0xce => J::Number((u32::from_be_bytes(self.be()?) as u64).into()),
            0xcf => J::Number(u64::from_be_bytes(self.be()?).into()),
            0xd0 => J::Number((self.byte()? as i8 as i64).into()),
            0xd1 => J::Number((i16::from_be_bytes(self.be()?) as i64).into()),
            0xd2 => J::Number((i32::from_be_bytes(self.be()?) as i64).into()),
            0xd3 => J::Number(i64::from_be_bytes(self.be()?).into()),
            0xd4 => return self.ext(1),
            0xd5 => return self.ext(2),
            0xd6 => return self.ext(4),
            0xd7 => return self.ext(8),
            0xd8 => return self.ext(16),
            0xd9 => {
                let len = self.len_u8()?;
                return self.string(len);
            }
            0xda => {
                let len = self.len_u16()?;
                return self.string(len);
            }
            0xdb => {
                let len = self.len_u32()?;
                return self.string(len);
            }
            0xdc => {
                let len = self.len_u16()?;
                return self.array(len, depth);
            }
            0xdd => {
                let len = self.len_u32()?;
                return self.array(len, depth);
            }
            0xde => {
                let len = self.len_u16()?;
                return self.map(len, depth);
            }
            0xdf => {
                let len = self.len_u32()?;
                return self.map(len, depth);
            }
            0xe0..=0xff => J::Number((marker as i8 as i64).into()),
        })
    }

    /// Consume one value without building it.
    fn skip(&mut self, depth: usize) -> Result<(), AppError> {
        if depth > MAX_DEPTH {
            return Err(msgpack_error("nesting too deep"));
        }
        let marker = self.byte()?;
        let (data, items) = match marker {
            0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => (0, 0),
            0x80..=0x8f => (0, 2 * (marker & 0x0f) as usize),
            0x90..=0x9f => (0, (marker & 0x0f) as usize),
            0xa0..=0xbf => ((marker & 0x1f) as usize, 0),
            0xc1 => return Err(msgpack_error("reserved marker 0xc1")),
            0xc4 | 0xd9 => (self.len_u8()?, 0),
            0xc5 | 0xda => (self.len_u16()?, 0),
            0xc6 | 0xdb => (self.len_u32()?, 0),
            0xc7 => (self.len_u8()? + 1, 0),
            0xc8 => (self.len_u16()? + 1, 0),
            0xc9 => (self.len_u32()? + 1, 0),
            0xcc | 0xd0 => (1, 0),
            0xcd | 0xd1 => (2, 0),
            0xca | 0xce | 0xd2 => (4, 0),
            0xcb | 0xcf | 0xd3 => (8, 0),
            0xd4 => (2, 0),
            0xd5 => (3, 0),
            0xd6 => (5, 0),
            0xd7 => (9, 0),
            0xd8 => (17, 0),
            0xdc => (0, self.len_u16()?),
            0xdd => (0, self.len_u32()?),
            0xde => (0, 2 * self.len_u16()?),
            0xdf => (0, 2 * self.len_u32()?),
        };
        self.take(data)?;
        for _ in 0..items {
            self.skip(depth + 1)?;
        }
        Ok(())
    }
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_pkcs7_padding() {
        let data = b"hello";
        let padded = pkcs7_pad(data, 16);
        assert_eq!(padded.len(), 16);
        assert_eq!(padded[5..], [11u8; 11]);
        let unpadded = pkcs7_unpad(&padded).unwrap();
        assert_eq!(unpadded, data);
    }
    #[test]
    fn test_cryptor_roundtrip() {
        let key_hex = "00112233445566778899aabbccddeeff";
        let iv_hex = "ffeeddccbbaa99887766554433221100";
        let cryptor = SekaiCryptor::from_hex(key_hex, iv_hex).unwrap();
        let original = serde_json::json!({
            "test": "value",
            "number": 42
        });
        let packed = cryptor.pack(&original).unwrap();
        let unpacked: serde_json::Value = cryptor.unpack(&packed).unwrap();
        assert_eq!(original, unpacked);
    }

    /// The rmpv-based conversion this decoder replaced, kept as the oracle.
    fn reference_decode(data: &[u8]) -> Result<serde_json::Value, ()> {
        fn conv(value: rmpv::Value) -> Result<serde_json::Value, ()> {
            use rmpv::Value;
            use serde_json::Value as J;
            Ok(match value {
                Value::Nil => J::Null,
                Value::Boolean(b) => J::Bool(b),
                Value::Integer(i) => {
                    if let Some(n) = i.as_i64() {
                        J::Number(n.into())
                    } else if let Some(n) = i.as_u64() {
                        J::Number(n.into())
                    } else {
                        J::Null
                    }
                }
                Value::F32(f) => J::Number(serde_json::Number::from_f64(f as f64).ok_or(())?),
                Value::F64(f) => J::Number(serde_json::Number::from_f64(f).ok_or(())?),
                Value::String(s) => J::String(s.into_str().unwrap_or_default()),
                Value::Binary(b) => J::String(base64_encode(&b)),
                Value::Array(arr) => J::Array(arr.into_iter().map(conv).collect::<Result<_, _>>()?),
                Value::Map(map) => {
                    let mut out = serde_json::Map::new();
                    for (k, v) in map {
                        let key = match k {
                            Value::String(s) => s.into_str().unwrap_or_default(),
                            Value::Integer(i) => i.to_string(),
                            _ => continue,
                        };
                        out.insert(key, conv(v)?);
                    }
                    J::Object(out)
                }
                Value::Ext(_, data) => J::String(base64_encode(&data)),
            })
        }
        let value = rmpv::decode::read_value(&mut std::io::Cursor::new(data)).map_err(|_| ())?;
        conv(value)
    }

    fn encode(value: &rmpv::Value) -> Vec<u8> {
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, value).unwrap();
        buf
    }

    fn assert_same(value: &rmpv::Value) {
        assert_same_bytes(&encode(value), &format!("{:?}", value));
    }

    fn assert_same_bytes(bytes: &[u8], value: &str) {
        let expected = reference_decode(bytes);
        let actual = decode_msgpack_value(bytes);
        match (expected, actual) {
            (Ok(e), Ok(a)) => {
                assert_eq!(e, a, "value mismatch for {:?}", value);
                // Key order must match as well (preserve_order).
                assert_eq!(
                    serde_json::to_string(&e).unwrap(),
                    serde_json::to_string(&a).unwrap()
                );
            }
            (Err(()), Err(_)) => {}
            (e, a) => panic!(
                "outcome mismatch for {:?}: {:?} vs {:?}",
                value,
                e,
                a.is_ok()
            ),
        }
    }

    #[test]
    fn decoder_matches_rmpv_on_every_format() {
        use rmpv::Value as V;
        let long_str = "x".repeat(70_000);
        let cases = vec![
            V::Nil,
            V::Boolean(true),
            V::Boolean(false),
            V::from(0),
            V::from(127),
            V::from(128),
            V::from(255),
            V::from(256),
            V::from(65_535),
            V::from(65_536),
            V::from(u32::MAX as u64),
            V::from(u32::MAX as u64 + 1),
            V::from(u64::MAX),
            V::from(-1),
            V::from(-32),
            V::from(-33),
            V::from(-128),
            V::from(-129),
            V::from(-32_768),
            V::from(-32_769),
            V::from(i32::MIN as i64),
            V::from(i32::MIN as i64 - 1),
            V::from(i64::MIN),
            V::F32(1.5),
            V::F32(-0.1),
            V::F64(0.987_654_321),
            V::F64(f64::NAN),
            V::F32(f32::INFINITY),
            V::from(""),
            V::from("あいうえお"),
            V::from("y".repeat(40)),
            V::from("z".repeat(300)),
            V::from(long_str.as_str()),
            V::Binary(vec![]),
            V::Binary(vec![1, 2, 3]),
            V::Binary(vec![7; 300]),
            V::Binary(vec![9; 70_000]),
            V::Ext(1, vec![1]),
            V::Ext(2, vec![1, 2]),
            V::Ext(3, vec![1, 2, 3, 4]),
            V::Ext(4, vec![0; 8]),
            V::Ext(5, vec![0; 16]),
            V::Ext(6, vec![0; 3]),
            V::Ext(7, vec![0; 300]),
            V::Ext(-8, vec![0; 70_000]),
            V::Array(vec![]),
            V::Array((0..20).map(V::from).collect()),
            V::Array((0..70_000).map(V::from).collect()),
            V::Map(vec![]),
            V::Map(vec![
                (V::from("b"), V::from(1)),
                (V::from("a"), V::from(2)),
                (V::from(7), V::from("int key")),
                (V::from(-3), V::from("neg key")),
                (V::Boolean(true), V::from("dropped")),
                (V::Nil, V::F64(f64::NAN)),
                (V::Array(vec![V::from(1)]), V::from("dropped")),
                (V::from("b"), V::from("duplicate keeps first position")),
            ]),
            V::Map(
                (0..40)
                    .map(|i| (V::from(format!("k{i}")), V::from(i)))
                    .collect(),
            ),
            V::Map((0..70_000).map(|i| (V::from(i), V::Nil)).collect()),
            V::Array(vec![V::Map(vec![(
                V::from("nested"),
                V::Array(vec![V::Nil, V::F32(f32::NAN)]),
            )])]),
        ];
        for case in &cases {
            assert_same(case);
        }
        // Invalid UTF-8 as a value and as a map key.
        assert_same_bytes(&[0xa2, 0xff, 0xfe], "invalid utf8 str");
        assert_same_bytes(&[0x81, 0xa1, 0xc3, 0x01], "invalid utf8 key");
    }

    #[test]
    fn decoder_matches_rmpv_on_random_values() {
        // Deterministic xorshift so failures are reproducible.
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }
        }
        fn gen(rng: &mut Rng, depth: u32) -> rmpv::Value {
            use rmpv::Value as V;
            let pick = rng.next() % if depth > 4 { 9 } else { 12 };
            match pick {
                0 => V::Nil,
                1 => V::Boolean(rng.next() % 2 == 0),
                2 => V::from(rng.next() as i64 >> (rng.next() % 64)),
                3 => V::from(rng.next() >> (rng.next() % 64)),
                4 => V::F64(f64::from_bits(rng.next())),
                5 => V::F32(f32::from_bits(rng.next() as u32)),
                6 => V::from("s".repeat((rng.next() % 50) as usize)),
                7 => V::Binary(vec![1; (rng.next() % 40) as usize]),
                8 => V::Ext(
                    (rng.next() % 100) as i8,
                    vec![2; (rng.next() % 20) as usize],
                ),
                9 | 10 => V::Array((0..rng.next() % 6).map(|_| gen(rng, depth + 1)).collect()),
                _ => V::Map(
                    (0..rng.next() % 6)
                        .map(|_| {
                            let key = match rng.next() % 4 {
                                0 => V::from(rng.next() as i64 >> 40),
                                1 => V::Nil,
                                _ => V::from(format!("k{}", rng.next() % 8)),
                            };
                            (key, gen(rng, depth + 1))
                        })
                        .collect(),
                ),
            }
        }
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..5_000 {
            assert_same(&gen(&mut rng, 0));
        }
    }

    #[test]
    fn decoder_rejects_truncated_and_hostile_input() {
        let full = encode(&rmpv::Value::Array(vec![
            rmpv::Value::from("hello"),
            rmpv::Value::from(1_000_000),
        ]));
        for cut in 0..full.len() {
            assert!(decode_msgpack_value(&full[..cut]).is_err(), "cut at {cut}");
        }
        // A huge declared length must not allocate up front or panic.
        assert!(decode_msgpack_value(&[0xdd, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode_msgpack_value(&[0xdf, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode_msgpack_value(&[0xdb, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode_msgpack_value(&[0xc1]).is_err());
        // Deep nesting is bounded instead of overflowing the stack.
        let deep = vec![0x91u8; 100_000];
        assert!(decode_msgpack_value(&deep).is_err());
        // Trailing bytes are ignored like rmpv did.
        assert_eq!(
            decode_msgpack_value(&[0x01, 0xc1]).unwrap(),
            serde_json::json!(1)
        );
    }
}
