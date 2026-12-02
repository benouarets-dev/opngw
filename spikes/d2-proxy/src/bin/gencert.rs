//! Writes a self-signed certificate for `localhost` to `cert.pem` / `key.pem`.

fn main() -> anyhow::Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    std::fs::write("cert.pem", cert.cert.pem())?;
    std::fs::write("key.pem", cert.signing_key.serialize_pem())?;
    Ok(())
}
