// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

mod plugin;
mod profile;

use age_core::primitives::{bech32_decode, bech32_encode};
use bech32::Hrp;
use profile::{Identity, new_identity};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

const RECIPIENT_HRP: Hrp = Hrp::parse_unchecked("age1kaiburr");
const IDENTITY_HRP: Hrp = Hrp::parse_unchecked("AGE-PLUGIN-KAIBURR-");
// An identity file holds one identity line plus optional comments.
const MAX_IDENTITY_FILE: usize = 64 * 1024;
const USAGE: &str = "age-plugin-kaiburr keygen -o IDENTITY\nage-plugin-kaiburr recipient IDENTITY\nBoth commands write the public recipient to stdout.";

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn print_recipient(id: &Identity) -> io::Result<()> {
    writeln!(
        io::stdout().lock(),
        "{}",
        bech32_encode(RECIPIENT_HRP, &id.recipient().encode())
    )
}

fn keygen(path: &Path) -> io::Result<()> {
    let raw = new_identity().map_err(io::Error::other)?;
    let id = Identity::parse(&raw[..]).map_err(invalid)?;
    let mut text = Zeroizing::new(bech32_encode(IDENTITY_HRP, &raw[..]));
    text.make_ascii_uppercase();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    writeln!(tmp, "{}", text.as_str())?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    print_recipient(&id)
}

fn public_from_file(path: &Path) -> io::Result<()> {
    let mut text = Zeroizing::new(String::with_capacity(MAX_IDENTITY_FILE + 1));
    File::open(path)?
        .take(MAX_IDENTITY_FILE as u64 + 1)
        .read_to_string(&mut text)?;
    if text.len() > MAX_IDENTITY_FILE {
        return Err(invalid("expected one Kaiburr identity"));
    }
    let mut lines = text
        .lines()
        .filter(|s| !s.starts_with('#') && !s.is_empty());
    let line = lines
        .next()
        .filter(|_| lines.next().is_none())
        .ok_or_else(|| invalid("expected one Kaiburr identity"))?;
    let id = bech32_decode(
        line,
        |_| invalid("invalid identity checksum or encoding"),
        |hrp| {
            if hrp == IDENTITY_HRP {
                Ok(())
            } else {
                Err(invalid("invalid identity prefix"))
            }
        },
        |_, bytes| Identity::parse(&Zeroizing::new(bytes.collect::<Vec<_>>())).map_err(invalid),
    )?;
    print_recipient(&id)
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [op, flag, path] if op == "keygen" && flag == "-o" => keygen(path.as_ref()),
        [op, path] if op == "recipient" => public_from_file(path.as_ref()),
        [arg] => match arg.to_str().unwrap_or("") {
            "--version" | "-V" => writeln!(
                io::stdout(),
                "age-plugin-kaiburr {}",
                env!("CARGO_PKG_VERSION")
            ),
            "--help" | "-h" => writeln!(io::stdout(), "{USAGE}"),
            flag => {
                let machine = flag
                    .strip_prefix("--age-plugin=")
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, USAGE))?;
                age_plugin::run_state_machine(machine, plugin::Handler)
            }
        },
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}
