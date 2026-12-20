//! Loopback TLS origin that reports whether it accepted ECH from the Node binding.

use std::{
    error::Error,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use btls::{
    hpke::HpkeKey,
    pkey::PKey,
    ssl::{AlpnError, NameType, SslAcceptor, SslEchKeys, SslMethod, SslVersion, select_next_proto},
    x509::X509,
};
use phantom_testkit::tls::{TEST_ECH_KEYS, ech_config, ech_config_list};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};

const ORIGIN_NAME: &str = "origin.example.test";
const PUBLIC_NAME: &str = "public.example.test";
const HTTP1_ALPN: &[u8] = b"\x08http/1.1";
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const HEAD_LIMIT: u64 = 16 * 1024;

fn main() -> Result<(), Box<dyn Error>> {
    let key = &TEST_ECH_KEYS[0];
    let config = ech_config(1, key, PUBLIC_NAME);
    let mut ech_keys = SslEchKeys::builder()?;
    ech_keys.add_key(true, &config, HpkeKey::dhkem_p256_sha256(&key.private_key)?)?;

    let mut ca = CertificateParams::new(Vec::<String>::new())?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let root =
        CertifiedIssuer::self_signed(ca, KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?)?;
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut leaf_params =
        CertificateParams::new(vec![ORIGIN_NAME.to_owned(), PUBLIC_NAME.to_owned()])?;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.use_authority_key_identifier_extension = true;
    let leaf = leaf_params.signed_by(&leaf_key, &root)?;
    let certificate = X509::from_der(leaf.der())?;
    let private_key = PKey::private_key_from_pkcs8(&leaf_key.serialize_der())?;

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    acceptor.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    acceptor.set_certificate(&certificate)?;
    acceptor.set_private_key(&private_key)?;
    acceptor.add_extra_chain_cert(X509::from_der(root.der())?)?;
    acceptor.check_private_key()?;
    acceptor.set_alpn_select_callback(|_, offered| {
        select_next_proto(HTTP1_ALPN, offered).ok_or(AlpnError::NOACK)
    });
    acceptor.set_ech_keys(&ech_keys.build())?;
    let acceptor = acceptor.build();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let (stop, stopped) = mpsc::channel();
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        let _ = stop.send(());
        let _ = TcpStream::connect(address);
    });
    let ready = serde_json::json!({
        "port": address.port(),
        "rootDer": STANDARD.encode(root.der()),
        "echConfigList": STANDARD.encode(ech_config_list(&[config])),
    });
    writeln!(io::stdout().lock(), "{ready}")?;

    for socket in listener.incoming() {
        if stopped.try_recv().is_ok() {
            break;
        }
        if let Err(error) = serve(socket?, &acceptor) {
            eprintln!("{error}");
        }
    }
    Ok(())
}

fn serve(socket: TcpStream, acceptor: &SslAcceptor) -> Result<(), Box<dyn Error>> {
    socket.set_read_timeout(Some(CONNECTION_TIMEOUT))?;
    socket.set_write_timeout(Some(CONNECTION_TIMEOUT))?;

    let mut tls = acceptor.accept(socket)?;
    let accepted = tls.ssl().ech_accepted();
    let inner_name = match tls.ssl().servername(NameType::HOST_NAME) {
        Some(ORIGIN_NAME) => ORIGIN_NAME,
        Some(PUBLIC_NAME) => PUBLIC_NAME,
        _ => "",
    };
    let mut reader = BufReader::new((&mut tls).take(HEAD_LIMIT));
    let mut line = Vec::new();
    while reader.read_until(b'\n', &mut line)? != 0 {
        if line == b"\r\n" {
            write!(
                tls,
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\
                 x-phantom-ech-accepted: {accepted}\r\nx-phantom-inner-name: {inner_name}\r\n\r\nok"
            )?;
            tls.flush()?;
            tls.shutdown()?;
            break;
        }
        line.clear();
    }
    Ok(())
}
