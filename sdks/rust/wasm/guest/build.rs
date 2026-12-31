use std::{env, fs, path::PathBuf};
fn main() {
    let source =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../src/bounds.rs");
    println!("cargo:rerun-if-changed={}", source.display());
    let text = fs::read_to_string(source).unwrap();
    let section = text
        .split("fn apply_override(")
        .nth(1)
        .unwrap()
        .split("// Accessors")
        .next()
        .unwrap();
    let mut names = Vec::new();
    for line in section.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix('"') {
            if let Some(end) = rest.find("\" =>") {
                names.push(rest[..end].to_string());
            }
        }
    }
    names.sort();
    names.dedup();
    assert!(!names.is_empty() && names.len() <= 64);
    let mut generated = format!("pub const BOUND_NAMES: &[&str] = &{:?};\n", names);
    generated
        .push_str("pub fn bound_value(b: &Bounds,name: &str)->Option<u64>{Some(match name {\n");
    for name in names {
        let value = match name.as_str() {
            "digest_bytes" => "Bounds::FIXED_DIGEST_BYTES".to_string(),
            "public_key_bytes" => "Bounds::FIXED_PUBLIC_KEY_BYTES".to_string(),
            "signature_bytes" => "Bounds::FIXED_SIGNATURE_BYTES".to_string(),
            _ => format!("b.{name}()"),
        };
        generated.push_str(&format!("{name:?}=>{value},\n"));
    }
    generated.push_str("_=>return None,})}\n");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("bound_names.rs"),
        generated,
    )
    .unwrap();
}
