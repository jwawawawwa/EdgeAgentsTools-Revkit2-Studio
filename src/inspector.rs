//! Convert a bounded user selection without interpreting addresses or reading the filesystem.
use crate::project::parse_hex_bytes;
use edgetools_revkit2_rs::json::JsonValue;

pub fn inspect(body: &JsonValue) -> Result<JsonValue, String> {
    let field = |key| body.get(key).and_then(JsonValue::as_str).unwrap_or("");
    let bytes = parse_hex_bytes(field("hex"))?;
    if bytes.len() > 4096 {
        return Err("Selection exceeds 4096 bytes".into());
    }
    let little = match field("order") {
        "le" => true,
        "be" => false,
        _ => return Err("Expected le or be".into()),
    };
    let kind = field("kind");
    let width = match kind {
        "u8" | "i8" => 1,
        "u16" | "i16" => 2,
        "u32" | "i32" | "f32" => 4,
        "u64" | "i64" | "f64" => 8,
        _ => return Err("Unknown numeric type".into()),
    };
    let numeric = |chunk: &[u8]| {
        let mut buf = [0_u8; 8];
        if little {
            buf[..width].copy_from_slice(chunk);
        } else {
            for (dst, src) in buf.iter_mut().zip(chunk.iter().rev()) {
                *dst = *src;
            }
        }
        let bits = u64::from_le_bytes(buf);
        match kind {
            "f32" => f32::from_bits(bits as u32).to_string(),
            "f64" => f64::from_bits(bits).to_string(),
            k if k.starts_with('i') => {
                let shift = 64 - width * 8;
                (((bits << shift) as i64) >> shift).to_string()
            }
            _ => bits.to_string(),
        }
    };
    // Decimal strings preserve all 64 bits when rendered by a JavaScript client.
    let values: Vec<_> = bytes.chunks_exact(width).map(numeric).collect();
    let utf16 = bytes
        .chunks_exact(2)
        .map(|p| {
            if little {
                u16::from_le_bytes([p[0], p[1]])
            } else {
                u16::from_be_bytes([p[0], p[1]])
            }
        })
        .collect::<Vec<_>>();
    Ok(JsonValue::obj(vec![
        ("values", JsonValue::str_val(values.join(", "))),
        (
            "tail",
            JsonValue::str_val((bytes.len() % width).to_string()),
        ),
        (
            "utf8",
            JsonValue::str_val(String::from_utf8_lossy(&bytes).into_owned()),
        ),
        (
            "utf16",
            JsonValue::str_val(String::from_utf16_lossy(&utf16)),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(hex: &str, kind: &str, order: &str) -> Result<JsonValue, String> {
        inspect(&JsonValue::obj(vec![
            ("hex", JsonValue::str_val(hex)),
            ("kind", JsonValue::str_val(kind)),
            ("order", JsonValue::str_val(order)),
        ]))
    }
    #[test]
    fn preserves_signedness_and_precision() {
        for (hex, kind, order, expected) in [
            (
                "ff ff ff ff ff ff ff ff",
                "u64",
                "le",
                "18446744073709551615",
            ),
            ("ff 7f 00 80", "i16", "le", "32767, -32768"),
            ("80 00 00 00", "i32", "be", "-2147483648"),
            ("3f 80 00 00", "f32", "be", "1"),
            ("ff", "i8", "be", "-1"),
        ] {
            let out = run(hex, kind, order).unwrap();
            assert_eq!(out.get("values").unwrap().as_str(), Some(expected));
        }
    }
    #[test]
    fn odd_selection_does_not_pad() {
        let out = run("00 41 ff", "u16", "be").unwrap();
        assert_eq!(out.get("tail").unwrap().as_str(), Some("1"));
        assert_eq!(out.get("utf16").unwrap().as_str(), Some("A"));
        assert!(run("zz", "i8", "be").is_err());
        assert!(run(&"00".repeat(4097), "i8", "be").is_err());
    }
}
