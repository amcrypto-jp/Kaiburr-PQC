// SPDX-License-Identifier: Apache-2.0
//! Mutually authenticated HTTP/1.1 and WebDAV examples. See README for CLI usage.
#![forbid(unsafe_code)]
use ring::digest::{SHA256, digest};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, CommonState, HandshakeKind, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection, StreamOwned, version,
};
use rustls_kaiburr::{ALL_GROUPS, Group};
use sha3::digest::{ExtendableOutput, Update};
use shake::Shake256;
use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const BODY: [u8; 1024] = [b'K'; 1024];

fn groups(spec: &str) -> Result<Vec<&'static Group>> {
    let mut selected = Vec::new();
    for name in spec.split(',') {
        let g = match name {
            "1792" => &Group::Kaiburr1792,
            "4608" => &Group::Kaiburr4608,
            "6144" => &Group::Kaiburr6144,
            _ => ALL_GROUPS
                .into_iter()
                .find(|g| g.tls_name() == name)
                .ok_or("unknown group")?,
        };
        if selected.contains(&g) {
            return Err("duplicate group".into());
        }
        selected.push(g);
    }
    Ok(selected)
}

fn provider(groups: &[&'static Group]) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = groups.iter().map(|g| *g as &dyn SupportedKxGroup).collect();
    Arc::new(provider)
}

fn trust(dir: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(dir.join("ca.pem"))?)?;
    Ok(roots)
}

fn identity(
    dir: &Path,
    role: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain = CertificateDer::pem_file_iter(dir.join(format!("{role}.pem")))?
        .collect::<std::result::Result<_, _>>()?;
    Ok((
        chain,
        PrivateKeyDer::from_pem_file(dir.join(format!("{role}.key")))?,
    ))
}

fn timeouts(socket: &TcpStream) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(10));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)
}

// Read CRLF-terminated HTTP fields with an aggregate bound, preserving body bytes.
fn headers(reader: &mut impl BufRead) -> Result<Vec<String>> {
    let mut remaining = 16 * 1024;
    let mut fields = Vec::new();
    loop {
        let mut line = String::new();
        let used = reader.by_ref().take(remaining).read_line(&mut line)? as u64;
        let field = line.strip_suffix("\r\n").ok_or("incomplete HTTP headers")?;
        if field.is_empty() {
            return Ok(fields);
        }
        fields.push(field.to_owned());
        remaining -= used;
        if remaining < 2 {
            return Err("HTTP headers too large".into());
        }
    }
}

fn header_is(headers: &[String], name: &str, value: &str) -> bool {
    headers.iter().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, val)| key.eq_ignore_ascii_case(name) && val.trim() == value)
    })
}

fn report(
    role: &str,
    tls: &CommonState,
    groups: &[&Group],
    method: &str,
    status: u16,
    payload: &[u8],
) -> Result<()> {
    let selected = tls
        .negotiated_key_exchange_group()
        .ok_or("no negotiated group")?
        .name();
    let group = groups
        .iter()
        .find(|g| g.name() == selected)
        .ok_or("unexpected negotiated group")?;
    if tls.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || tls.alpn_protocol() != Some(b"http/1.1")
        || tls.peer_certificates().is_none_or(|chain| chain.is_empty())
    {
        return Err("unexpected TLS version, ALPN or peer identity".into());
    }
    let kind = match tls.handshake_kind() {
        Some(HandshakeKind::Full) => "full",
        Some(HandshakeKind::FullWithHelloRetryRequest) => "hrr",
        _ => return Err("expected a fresh mutually authenticated handshake".into()),
    };
    let sha256: String = digest(&SHA256, payload)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!(
        "OK role={role} group={} id=0x{:04X} tls=1.3 alpn=http/1.1 handshake={kind} peer=verified method={method} http={status} bytes={} sha256={sha256}",
        group.tls_name(),
        u16::from(selected),
        payload.len()
    );
    Ok(())
}

fn exchange(
    address: SocketAddr,
    config: Arc<ClientConfig>,
    groups: &[&Group],
    method: &str,
    path: &str,
    payload: &[u8],
) -> Result<()> {
    let socket = TcpStream::connect_timeout(&address, Duration::from_secs(10))?;
    timeouts(&socket)?;
    let tls = ClientConnection::new(config, ServerName::try_from("server")?)?;
    let mut stream = StreamOwned::new(tls, socket);
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: server\r\nConnection: close\r\n"
    )?;
    if method == "PUT" {
        write!(stream, "Content-Length: {}\r\n\r\n", payload.len())?;
        stream.write_all(payload)?;
    } else {
        stream.write_all(b"\r\n")?;
    }
    stream.flush()?;
    let mut reader = BufReader::new(&mut stream);
    let response = headers(&mut reader)?;
    let status: u16 = response
        .first()
        .and_then(|line| line.strip_prefix("HTTP/1.1 "))
        .and_then(|line| line.split_ascii_whitespace().next())
        .ok_or("expected HTTP/1.1 status")?
        .parse()?;
    if !header_is(&response, "X-Lab-Verify", "SUCCESS") {
        return Err("server did not confirm client authentication".into());
    }
    if method == "PUT" {
        if !matches!(status, 201 | 204) {
            return Err(format!("unexpected PUT status {status}").into());
        }
    } else {
        if status != 200 || !header_is(&response, "Content-Length", &payload.len().to_string()) {
            return Err("unexpected GET status or payload length".into());
        }
        let mut buffer = [0; 8192];
        for expected in payload.chunks(buffer.len()) {
            let received = &mut buffer[..expected.len()];
            reader.read_exact(received)?;
            if received != expected {
                return Err("incorrect application payload".into());
            }
        }
    }
    report("client", &stream.conn, groups, method, status, payload)
}

fn client(address: SocketAddr, dir: &Path, groups: &[&'static Group], webdav: bool) -> Result<()> {
    let (cert, key) = identity(dir, "client")?;
    let mut config = ClientConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&version::TLS13])?
        .with_root_certificates(trust(dir)?)
        .with_client_auth_cert(cert, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    let config = Arc::new(config);
    if webdav {
        let path = format!("/rustls-{}.bin", groups[0].tls_name());
        let mut payload = vec![0; 1024 * 1024];
        let mut xof = Shake256::default();
        xof.update(b"Kaiburr interoperability lab: WebDAV");
        xof.finalize_xof_into(&mut payload);
        exchange(address, config.clone(), groups, "PUT", &path, &payload)?;
        exchange(address, config, groups, "GET", &path, &payload)
    } else {
        exchange(address, config, groups, "GET", "/probe.bin", &BODY)
    }
}

fn server(address: SocketAddr, dir: &Path, groups: &[&'static Group]) -> Result<()> {
    let provider = provider(groups);
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(trust(dir)?), provider.clone())
            .build()?;
    let (cert, key) = identity(dir, "server")?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = TcpListener::bind(address)?;
    println!("LISTEN {}", listener.local_addr()?);
    io::stdout().flush()?;
    let (socket, _) = listener.accept()?;
    timeouts(&socket)?;
    let tls = ServerConnection::new(config.into())?;
    let mut stream = StreamOwned::new(tls, socket);
    let request = headers(&mut BufReader::new(&mut stream))?;
    if request.first().map(String::as_str) != Some("GET /probe.bin HTTP/1.1") {
        return Err("expected GET /probe.bin".into());
    }
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nX-Lab-Verify: SUCCESS\r\nConnection: close\r\n\r\n")?;
    stream.write_all(&BODY)?;
    stream.conn.send_close_notify();
    stream.flush()?;
    report("server", &stream.conn, groups, "GET", 200, &BODY)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [role, suites, address, certs] = args.as_slice() else {
        return Err("usage: peer client|webdav|server 1792[,4608,6144] IP:PORT CERT_DIR".into());
    };
    let groups = groups(suites)?;
    match role.as_str() {
        "client" | "webdav" => client(
            address.parse()?,
            Path::new(certs),
            &groups,
            role == "webdav",
        ),
        "server" => server(address.parse()?, Path::new(certs), &groups),
        _ => Err("expected client, webdav or server".into()),
    }
}
