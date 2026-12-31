//! Inspect only a real compiled core module under the reference engine policy.
use bounded_authority_verifier_wasm_host::inventory;
fn main() {
    let path = std::env::args_os().nth(1).expect("module path");
    let bytes = std::fs::read(path).expect("module bytes");
    match inventory(&bytes) {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("module inventory refused: {error:?}");
            std::process::exit(1);
        }
    }
}
