//! Built-in pure-Rust CTF crypto solver & Python solve-script generator.
//! Supports single-byte XOR brute-force, repeating XOR, RC4, TEA/XTEA/XXTEA decrypt,
//! custom-alphabet Base64, ROT13, byte-order packing, and ready-to-run Python templates.

use edgetools_revkit2_rs::json::JsonValue;

use crate::project::parse_hex_bytes;

const STD_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const TEA_DELTA: u32 = 0x9E37_79B9;

pub fn bytes_to_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn bytes_to_ascii_lossy(data: &[u8]) -> String {
    data.iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

pub fn py_bytes_literal(data: &[u8]) -> String {
    let parts: Vec<String> = data.iter().map(|b| format!("0x{:02x}", b)).collect();
    format!("bytes([{}])", parts.join(", "))
}

pub fn parse_key_flexible(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("hex:").or_else(|| trimmed.strip_prefix("HEX:")) {
        return parse_hex_bytes(hex);
    }
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        return parse_hex_bytes(hex);
    }
    if trimmed.is_empty() {
        return Err("key must not be empty".to_string());
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn score_plaintext(buf: &[u8]) -> i32 {
    let mut score = 0i32;
    for &b in buf {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' => score += 4,
            b'0'..=b'9' => score += 3,
            b' ' | b'_' | b'-' | b'{' | b'}' | b'.' | b':' => score += 3,
            0x21..=0x7e => score += 1,
            b'\n' | b'\r' | b'\t' => score += 2,
            0 => score -= 2,
            _ => score -= 4,
        }
    }
    let low = String::from_utf8_lossy(buf).to_ascii_lowercase();
    for kw in ["flag{", "ctf{", "dasctf{", "nssctf{", "pctf{", "picoctf{", "hitcon{", "enter", "correct", "wrong", "success"] {
        if low.contains(kw) {
            score += 40;
        }
    }
    score
}

pub fn xor_bruteforce(data: &[u8]) -> Vec<(u8, i32, String)> {
    let mut results: Vec<(u8, i32, String)> = (1u8..=255u8)
        .map(|k| {
            let xored: Vec<u8> = data.iter().map(|&b| b ^ k).collect();
            let s = score_plaintext(&xored);
            (k, s, bytes_to_ascii_lossy(&xored))
        })
        .collect();
    results.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    results.truncate(10);
    results
}

pub fn xor_repeat(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

pub fn rc4_crypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for i in 0..256 {
        s[i] = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xff;
        s.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = (i + 1) & 0xff;
        j = (j + s[i] as usize) & 0xff;
        s.swap(i, j);
        let k = s[(s[i] as usize + s[j] as usize) & 0xff];
        out.push(b ^ k);
    }
    out
}

fn key_to_u32x4(key: &[u8]) -> Result<[u32; 4], String> {
    if key.len() != 16 {
        return Err(format!("TEA/XTEA/XXTEA requires a 16-byte key (got {} bytes; prefix hex: for raw hex)", key.len()));
    }
    Ok([
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
    ])
}

pub fn tea_decrypt(data: &[u8], key: &[u8], rounds: u32) -> Result<Vec<u8>, String> {
    let k = key_to_u32x4(key)?;
    if data.len() < 8 || data.len() % 8 != 0 {
        return Err("TEA data length must be a non-zero multiple of 8 bytes".to_string());
    }
    let r = rounds.clamp(1, 256);
    let mut out = Vec::with_capacity(data.len());
    for blk in data.chunks_exact(8) {
        let mut v0 = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]);
        let mut v1 = u32::from_le_bytes([blk[4], blk[5], blk[6], blk[7]]);
        let mut sum = TEA_DELTA.wrapping_mul(r);
        for _ in 0..r {
            v1 = v1.wrapping_sub(
                v0.wrapping_shl(4).wrapping_add(k[2])
                    ^ v0.wrapping_add(sum)
                    ^ v0.wrapping_shr(5).wrapping_add(k[3]),
            );
            v0 = v0.wrapping_sub(
                v1.wrapping_shl(4).wrapping_add(k[0])
                    ^ v1.wrapping_add(sum)
                    ^ v1.wrapping_shr(5).wrapping_add(k[1]),
            );
            sum = sum.wrapping_sub(TEA_DELTA);
        }
        out.extend_from_slice(&v0.to_le_bytes());
        out.extend_from_slice(&v1.to_le_bytes());
    }
    Ok(out)
}

pub fn xtea_decrypt(data: &[u8], key: &[u8], rounds: u32) -> Result<Vec<u8>, String> {
    let k = key_to_u32x4(key)?;
    if data.len() < 8 || data.len() % 8 != 0 {
        return Err("XTEA data length must be a non-zero multiple of 8 bytes".to_string());
    }
    let r = rounds.clamp(1, 256);
    let mut out = Vec::with_capacity(data.len());
    for blk in data.chunks_exact(8) {
        let mut v0 = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]);
        let mut v1 = u32::from_le_bytes([blk[4], blk[5], blk[6], blk[7]]);
        let mut sum = TEA_DELTA.wrapping_mul(r);
        for _ in 0..r {
            v1 = v1.wrapping_sub(
                ((v0.wrapping_shl(4) ^ v0.wrapping_shr(5)).wrapping_add(v0))
                    ^ sum.wrapping_add(k[((sum >> 11) & 3) as usize]),
            );
            sum = sum.wrapping_sub(TEA_DELTA);
            v0 = v0.wrapping_sub(
                ((v1.wrapping_shl(4) ^ v1.wrapping_shr(5)).wrapping_add(v1))
                    ^ sum.wrapping_add(k[(sum & 3) as usize]),
            );
        }
        out.extend_from_slice(&v0.to_le_bytes());
        out.extend_from_slice(&v1.to_le_bytes());
    }
    Ok(out)
}

pub fn xxtea_decrypt(data: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    let k = key_to_u32x4(key)?;
    if data.len() < 8 || data.len() % 4 != 0 {
        return Err("XXTEA data length must be >= 8 and a multiple of 4 bytes".to_string());
    }
    let mut v: Vec<u32> = data
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let n = v.len();
    let rounds = 6 + 52 / n;
    let mut sum = (rounds as u32).wrapping_mul(TEA_DELTA);
    let mut y = v[0];
    for _ in 0..rounds {
        let e = ((sum >> 2) & 3) as usize;
        for p in (1..n).rev() {
            let z = v[p - 1];
            let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                ^ ((sum ^ y).wrapping_add(k[(p & 3) ^ e] ^ z));
            v[p] = v[p].wrapping_sub(mx);
            y = v[p];
        }
        let z = v[n - 1];
        let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
            ^ ((sum ^ y).wrapping_add(k[e] ^ z));
        v[0] = v[0].wrapping_sub(mx);
        y = v[0];
        sum = sum.wrapping_sub(TEA_DELTA);
    }
    let mut out = Vec::with_capacity(data.len());
    for word in v {
        out.extend_from_slice(&word.to_le_bytes());
    }
    Ok(out)
}

pub fn custom_b64_decode(input_bytes: &[u8], alphabet: &str) -> Result<Vec<u8>, String> {
    let alpha = if alphabet.trim().is_empty() {
        STD_B64.as_slice()
    } else {
        alphabet.trim().as_bytes()
    };
    if alpha.len() != 64 {
        return Err(format!("Base64 alphabet must be exactly 64 ASCII chars (got {})", alpha.len()));
    }
    let mut map = [255u8; 256];
    for (i, &c) in alpha.iter().enumerate() {
        map[c as usize] = i as u8;
    }
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for &b in input_bytes {
        if b == b'=' || b.is_ascii_whitespace() || b == 0 {
            if b == b'=' {
                break;
            }
            continue;
        }
        let v = map[b as usize];
        if v == 255 {
            continue;
        }
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn rot13(data: &[u8]) -> Vec<u8> {
    data.iter()
        .map(|&b| match b {
            b'a'..=b'z' => b'a' + (b - b'a' + 13) % 26,
            b'A'..=b'Z' => b'A' + (b - b'A' + 13) % 26,
            _ => b,
        })
        .collect()
}

pub fn solve_crypto(
    algo: &str,
    data: &[u8],
    key_raw: &str,
    alphabet: &str,
    rounds: u32,
) -> Result<JsonValue, String> {
    let low = algo.trim().to_ascii_lowercase();
    if low == "xor_bruteforce" {
        let top = xor_bruteforce(data);
        let items: Vec<JsonValue> = top
            .into_iter()
            .map(|(k, score, text)| {
                JsonValue::obj(vec![
                    ("key", JsonValue::str_val(format!("0x{:02x}", k))),
                    ("score", JsonValue::Uint(score.max(0) as u64)),
                    ("ascii", JsonValue::str_val(text)),
                ])
            })
            .collect();
        let py = format!(
            "data = {}\nfor k in range(1, 256):\n    out = bytes(b ^ k for b in data)\n    if b'flag' in out.lower() or all(32 <= c < 127 for c in out):\n        print(f'0x{{k:02x}}:', out)\n",
            py_bytes_literal(data)
        );
        return Ok(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("algo", JsonValue::str_val("xor_bruteforce")),
            ("candidates", JsonValue::Array(items)),
            ("python", JsonValue::str_val(py)),
        ]));
    }

    let (out_bytes, py_script): (Vec<u8>, String) = match low.as_str() {
        "xor_repeat" => {
            let key = parse_key_flexible(key_raw)?;
            let out = xor_repeat(data, &key);
            let py = format!(
                "data = {}\nkey = {}\nprint(bytes(b ^ key[i % len(key)] for i, b in enumerate(data)))\n",
                py_bytes_literal(data),
                py_bytes_literal(&key)
            );
            (out, py)
        }
        "rc4" => {
            let key = parse_key_flexible(key_raw)?;
            let out = rc4_crypt(data, &key);
            let py = format!(
                "def rc4(data, key):\n    S = list(range(256))\n    j = 0\n    for i in range(256):\n        j = (j + S[i] + key[i % len(key)]) & 0xff\n        S[i], S[j] = S[j], S[i]\n    i = j = 0\n    out = bytearray()\n    for b in data:\n        i = (i + 1) & 0xff\n        j = (j + S[i]) & 0xff\n        S[i], S[j] = S[j], S[i]\n        out.append(b ^ S[(S[i] + S[j]) & 0xff])\n    return bytes(out)\n\ndata = {}\nkey = {}\nprint(rc4(data, key))\n",
                py_bytes_literal(data),
                py_bytes_literal(&key)
            );
            (out, py)
        }
        "tea" => {
            let key = parse_key_flexible(key_raw)?;
            let r = if rounds == 0 { 32 } else { rounds };
            let out = tea_decrypt(data, &key, r)?;
            let py = format!(
                "import struct\ndata = {}\nkey = struct.unpack('<4I', {})\nrounds = {}\nDELTA = 0x9E3779B9\nout = bytearray()\nfor off in range(0, len(data), 8):\n    v0, v1 = struct.unpack_from('<2I', data, off)\n    s = (DELTA * rounds) & 0xFFFFFFFF\n    for _ in range(rounds):\n        v1 = (v1 - (((v0 << 4) + key[2]) ^ (v0 + s) ^ ((v0 >> 5) + key[3]))) & 0xFFFFFFFF\n        v0 = (v0 - (((v1 << 4) + key[0]) ^ (v1 + s) ^ ((v1 >> 5) + key[1]))) & 0xFFFFFFFF\n        s = (s - DELTA) & 0xFFFFFFFF\n    out += struct.pack('<2I', v0, v1)\nprint(bytes(out))\n",
                py_bytes_literal(data),
                py_bytes_literal(&key),
                r
            );
            (out, py)
        }
        "xtea" => {
            let key = parse_key_flexible(key_raw)?;
            let r = if rounds == 0 { 32 } else { rounds };
            let out = xtea_decrypt(data, &key, r)?;
            let py = format!(
                "import struct\ndata = {}\nkey = struct.unpack('<4I', {})\nrounds = {}\nDELTA = 0x9E3779B9\nout = bytearray()\nfor off in range(0, len(data), 8):\n    v0, v1 = struct.unpack_from('<2I', data, off)\n    s = (DELTA * rounds) & 0xFFFFFFFF\n    for _ in range(rounds):\n        v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + key[(s >> 11) & 3]))) & 0xFFFFFFFF\n        s = (s - DELTA) & 0xFFFFFFFF\n        v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + key[s & 3]))) & 0xFFFFFFFF\n    out += struct.pack('<2I', v0, v1)\nprint(bytes(out))\n",
                py_bytes_literal(data),
                py_bytes_literal(&key),
                r
            );
            (out, py)
        }
        "xxtea" => {
            let key = parse_key_flexible(key_raw)?;
            let out = xxtea_decrypt(data, &key)?;
            let py = format!(
                "# XXTEA solved payload\nresult = {}\nprint(result)\n",
                py_bytes_literal(&out)
            );
            (out, py)
        }
        "base64_custom" => {
            let alpha = if alphabet.trim().is_empty() {
                std::str::from_utf8(STD_B64).unwrap_or("")
            } else {
                alphabet.trim()
            };
            let out = custom_b64_decode(data, alpha)?;
            let py = format!(
                "import base64\nSTD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'\nCUSTOM = {:?}\ntbl = str.maketrans(CUSTOM, STD)\ncipher = {:?}\nprint(base64.b64decode(cipher.translate(tbl)))\n",
                alpha,
                String::from_utf8_lossy(data).trim_end_matches('\0')
            );
            (out, py)
        }
        "rot13" => {
            let out = rot13(data);
            let py = format!(
                "import codecs\nprint(codecs.decode({:?}, 'rot_13'))\n",
                String::from_utf8_lossy(data)
            );
            (out, py)
        }
        "reverse" => {
            let mut out = data.to_vec();
            out.reverse();
            let py = format!("data = {}\nprint(data[::-1])\n", py_bytes_literal(data));
            (out, py)
        }
        other => {
            return Err(format!(
                "unknown algo '{}': expected xor_bruteforce, xor_repeat, rc4, tea, xtea, xxtea, base64_custom, rot13, or reverse",
                other
            ));
        }
    };

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("algo", JsonValue::str_val(low)),
        ("hex", JsonValue::str_val(bytes_to_hex(&out_bytes))),
        ("ascii", JsonValue::str_val(bytes_to_ascii_lossy(&out_bytes))),
        ("length", JsonValue::Uint(out_bytes.len() as u64)),
        ("python", JsonValue::str_val(py_script)),
    ]))
}
