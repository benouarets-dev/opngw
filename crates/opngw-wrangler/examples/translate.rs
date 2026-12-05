//! Translates a project directory as the control plane does (ADR-0122) and prints the result as
//! JSON: `cargo run -p opngw-wrangler --example translate -- <dir> [host]`.

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: translate <dir> [host]");
        std::process::exit(2);
    };
    let dir = std::path::Path::new(&dir);
    let files = opngw_wrangler::READ_FILES
        .iter()
        .filter_map(|f| {
            std::fs::read_to_string(dir.join(f))
                .ok()
                .map(|text| ((*f).to_owned(), text))
        })
        .collect();
    let translation = opngw_wrangler::translate(&opngw_wrangler::Input {
        files,
        host: args.next(),
    });
    println!(
        "{}",
        serde_json::to_string(&translation).unwrap_or_default()
    );
}
