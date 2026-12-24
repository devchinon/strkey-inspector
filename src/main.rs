use std::process::ExitCode;
use strkey_inspector::{Kind, decode};

fn main() -> ExitCode {
    let Some(address) = std::env::args().nth(1) else {
        eprintln!("Usage: strkey-inspector <address>");
        return ExitCode::from(2);
    };
    let decoded = match decode(&address) {
        Ok(decoded) => decoded,
        Err(error) => {
            eprintln!("not valid: {error}");
            return ExitCode::FAILURE;
        }
    };
    println!("type      {}", decoded.kind.name());
    if decoded.kind == Kind::SecretSeed {
        println!("warning   this controls an account, and it may now be in your shell history");
        return ExitCode::SUCCESS;
    }
    let key: String = decoded.key.iter().map(|b| format!("{b:02x}")).collect();
    println!("key       {key}");
    if let Some(id) = decoded.muxed_id {
        println!("muxed id  {id}");
    }
    println!("checksum  {:#06x} ok", decoded.checksum);
    ExitCode::SUCCESS
}
