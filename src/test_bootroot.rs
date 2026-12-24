use std::{
    fs,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use quinn::ClientConfig;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tempfile::TempDir;
use tracing_subscriber::fmt::{MakeWriter, writer::MutexGuardWriter};

use crate::{
    comm::{to_cert_chain, to_private_key, to_root_cert},
    server::{Certs, config_client},
};

static INIT: OnceLock<()> = OnceLock::new();

pub(crate) fn init_crypto() {
    INIT.get_or_init(|| {
        let _ = crate::server::server_crypto_provider().install_default();
    });
}

/// Returns a deliberately classical client provider that offers only X25519,
/// the party every Giganto server must refuse.
pub(crate) fn x25519_only_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// A rustls client configuration that still needs its roots and identity.
pub(crate) type TlsClientBuilder =
    rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>;

/// Returns a TLS 1.3 client builder over [`x25519_only_provider`].
pub(crate) fn x25519_only_tls_client() -> TlsClientBuilder {
    rustls::ClientConfig::builder_with_provider(x25519_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client config")
}

/// Runs one mTLS handshake over TCP to `addr` from a client built on
/// `config`, presenting `certs` and trusting its root store, with `localhost`
/// as the server name. Returns the client's local address, which the server
/// sees as the peer, with the outcome.
pub(crate) async fn tls_handshake(
    addr: SocketAddr,
    config: TlsClientBuilder,
    certs: &Certs,
) -> (
    SocketAddr,
    std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
) {
    let config = config
        .with_root_certificates(certs.root.clone())
        .with_client_auth_cert(certs.certs.clone(), certs.key.clone_key())
        .expect("build client TLS config");

    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("TCP connect");
    let local = tcp.local_addr().expect("client local addr");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    (local, connector.connect(server_name, tcp).await)
}

/// A log buffer a test reads back.
#[derive(Clone, Default)]
pub(crate) struct CaptureBuf(Arc<Mutex<Vec<u8>>>);

impl CaptureBuf {
    pub(crate) fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("capture lock")).into_owned()
    }
}

impl<'a> MakeWriter<'a> for CaptureBuf {
    type Writer = MutexGuardWriter<'a, Vec<u8>>;

    fn make_writer(&'a self) -> Self::Writer {
        self.0.make_writer()
    }
}

/// Captures this thread's log output until the guard is dropped.
///
/// `#[tokio::test]` runs on a current-thread runtime, so the tasks a test
/// spawns are polled on this thread and their events land in this
/// thread-local subscriber's buffer.
pub(crate) fn capture_logs() -> (CaptureBuf, tracing::subscriber::DefaultGuard) {
    crate::cancellation::hold_callsite_interest_open();
    let buf = CaptureBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(buf.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (buf, guard)
}

/// Waits, with a bound, until the captured log contains `needle`.
pub(crate) async fn wait_for_log(logs: &CaptureBuf, needle: &str) {
    let found = tokio::time::timeout(Duration::from_secs(5), async {
        let mut ticker = tokio::time::interval(Duration::from_millis(5));
        loop {
            ticker.tick().await;
            if logs.contents().contains(needle) {
                return;
            }
        }
    })
    .await;
    let contents = logs.contents();
    assert!(
        found.is_ok(),
        "log never contained {needle:?}; got: {contents}"
    );
}

/// Returns the captured lines logged at WARN that report a failed TLS
/// handshake from `peer`.
pub(crate) fn handshake_warnings(logs: &CaptureBuf, peer: SocketAddr) -> Vec<String> {
    let needle = format!("TLS handshake from {peer} failed:");
    logs.contents()
        .lines()
        .filter(|line| line.contains(" WARN ") && line.contains(&needle))
        .map(str::to_owned)
        .collect()
}

/// Asserts that a TCP TLS client built on `config` is refused by the server
/// at `addr`, and that the server logs exactly one WARN line naming that
/// client and containing `cause`.
pub(crate) async fn assert_tls_refused_with_one_warning(
    addr: SocketAddr,
    config: TlsClientBuilder,
    certs: &Certs,
    logs: &CaptureBuf,
    cause: &str,
) {
    let (peer, result) = tls_handshake(addr, config, certs).await;
    assert!(result.is_err(), "the handshake must be refused");

    wait_for_log(logs, &format!("TLS handshake from {peer} failed:")).await;
    let warnings = handshake_warnings(logs, peer);
    let contents = logs.contents();
    assert_eq!(
        warnings.len(),
        1,
        "exactly one WARN line per refused connection, got: {contents}"
    );
    assert!(
        warnings.iter().all(|line| line.contains(cause)),
        "the WARN line must name {cause}, got: {warnings:?}"
    );
}

/// Builds a QUIC client configuration like `config_client`, but over
/// [`x25519_only_provider`].
pub(crate) fn config_client_x25519_only(certs: &Certs) -> ClientConfig {
    let tls_config = x25519_only_tls_client()
        .with_root_certificates(certs.root.clone())
        .with_client_auth_cert(certs.certs.clone(), certs.key.clone_key())
        .expect("client auth cert");
    ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).expect("QUIC client config"),
    ))
}

#[derive(Clone, Copy)]
pub(crate) enum BundleOrder {
    IntermediateThenRoot,
    RootThenIntermediate,
}

#[derive(Clone, Copy)]
pub(crate) enum PeerPresentation {
    LeafOnly,
    LeafAndIntermediate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TestNode {
    Node1,
    Node2,
    /// Not a Giganto node: a client of the cluster, `REconverge`.
    Reconverge,
}

pub(crate) struct BootrootChainFixture {
    _temp_dir: TempDir,
    pub(crate) server_leaf_path: String,
    pub(crate) server_chain_path: String,
    pub(crate) server_key_path: String,
    pub(crate) client_leaf_path: String,
    pub(crate) client_chain_path: String,
    pub(crate) client_key_path: String,
    pub(crate) intermediate_cert_path: String,
    pub(crate) root_cert_path: String,
    pub(crate) ca_bundle_intermediate_then_root_path: String,
    pub(crate) ca_bundle_root_then_intermediate_path: String,
    pub(crate) server_name: String,
}

pub(crate) struct BootrootNodeFixture {
    pub(crate) cert_path: String,
    pub(crate) key_path: String,
    pub(crate) ca_bundle_path: String,
    pub(crate) server_name: String,
}

pub(crate) struct BootrootClusterFixture {
    _temp_dir: TempDir,
    pub(crate) node1: BootrootNodeFixture,
    pub(crate) node2: BootrootNodeFixture,
    pub(crate) reconverge: BootrootNodeFixture,
}

pub(crate) struct BootrootDuplicatePeerFixture {
    _temp_dir: TempDir,
    pub(crate) server_name: String,
    pub(crate) server: BootrootNodeFixture,
    pub(crate) first_client: BootrootNodeFixture,
    pub(crate) second_client: BootrootNodeFixture,
}

impl BootrootNodeFixture {
    pub(crate) fn load_certs(&self) -> Certs {
        load_certs(&self.cert_path, &self.key_path, &self.ca_bundle_path)
    }
}

impl BootrootClusterFixture {
    pub(crate) fn node(&self, node: TestNode) -> &BootrootNodeFixture {
        match node {
            TestNode::Node1 => &self.node1,
            TestNode::Node2 => &self.node2,
            TestNode::Reconverge => &self.reconverge,
        }
    }
}

pub(crate) fn bootroot_chain_node1_fixture() -> &'static BootrootChainFixture {
    static FIXTURE: OnceLock<BootrootChainFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        build_bootroot_chain_fixture(
            "001.giganto.node1.example.test",
            "001.giganto.node1.example.test",
        )
    })
}

pub(crate) fn bootroot_chain_node1_client_certs() -> Certs {
    let fixture = bootroot_chain_node1_fixture();
    load_certs_with_ca_paths(
        &fixture.client_leaf_path,
        &fixture.client_key_path,
        std::slice::from_ref(&fixture.ca_bundle_intermediate_then_root_path),
    )
}

pub(crate) fn bootroot_chain_node1_server_certs() -> Certs {
    let fixture = bootroot_chain_node1_fixture();
    load_certs_with_ca_paths(
        &fixture.server_leaf_path,
        &fixture.server_key_path,
        std::slice::from_ref(&fixture.ca_bundle_intermediate_then_root_path),
    )
}

pub(crate) fn bootroot_cluster_fixture() -> &'static BootrootClusterFixture {
    static FIXTURE: OnceLock<BootrootClusterFixture> = OnceLock::new();
    FIXTURE.get_or_init(build_bootroot_cluster_fixture)
}

pub(crate) fn bootroot_cluster_server_name(node: TestNode) -> &'static str {
    &bootroot_cluster_fixture().node(node).server_name
}

pub(crate) fn bootroot_cluster_certs(node: TestNode) -> Certs {
    bootroot_cluster_fixture().node(node).load_certs()
}

pub(crate) fn load_certs(cert_path: &str, key_path: &str, ca_path: &str) -> Certs {
    load_certs_with_ca_paths(cert_path, key_path, &[ca_path.to_string()])
}

pub(crate) fn load_certs_with_ca_paths(
    cert_path: &str,
    key_path: &str,
    ca_paths: &[String],
) -> Certs {
    let cert_pem = fs::read(cert_path).expect("read cert");
    let key_pem = fs::read(key_path).expect("read key");
    let root = to_root_cert(ca_paths).expect("read ca bundle");

    Certs {
        certs: to_cert_chain(&cert_pem).expect("parse cert"),
        key: to_private_key(&key_pem).expect("parse key"),
        root,
    }
}

pub(crate) fn config_client_without_cert(ca_paths: &[String]) -> ClientConfig {
    init_crypto();
    let root = to_root_cert(ca_paths).expect("read ca bundle");
    ClientConfig::with_root_certificates(Arc::new(root)).expect("client config")
}

pub(crate) fn config_client_for_tests(certs: &Certs) -> ClientConfig {
    init_crypto();
    config_client(certs).expect("client config")
}

pub(crate) fn load_server_client_certs(
    fixture: &BootrootChainFixture,
    bundle_order: BundleOrder,
    peer_presentation: PeerPresentation,
) -> (Certs, Certs) {
    let ca_path = match bundle_order {
        BundleOrder::IntermediateThenRoot => &fixture.ca_bundle_intermediate_then_root_path,
        BundleOrder::RootThenIntermediate => &fixture.ca_bundle_root_then_intermediate_path,
    };

    let (server_cert_path, client_cert_path) = match peer_presentation {
        PeerPresentation::LeafOnly => (&fixture.server_leaf_path, &fixture.client_leaf_path),
        PeerPresentation::LeafAndIntermediate => {
            (&fixture.server_chain_path, &fixture.client_chain_path)
        }
    };

    (
        load_certs(server_cert_path, &fixture.server_key_path, ca_path),
        load_certs(client_cert_path, &fixture.client_key_path, ca_path),
    )
}

fn new_ca_params(common_name: &str, is_ca: IsCa) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = is_ca;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    params.use_authority_key_identifier_extension = true;
    params
}

fn new_leaf_params(
    common_name: &str,
    dns_name: &str,
    extended_key_usages: Vec<ExtendedKeyUsagePurpose>,
) -> CertificateParams {
    let mut params = CertificateParams::new(vec![dns_name.to_string()]).expect("cert params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.extended_key_usages = extended_key_usages;
    params.use_authority_key_identifier_extension = true;
    params
}

fn write_node_fixture(
    temp_dir: &TempDir,
    file_prefix: &str,
    cert_pem: &str,
    key_pem: &str,
    ca_bundle_path: &str,
    server_name: &str,
) -> BootrootNodeFixture {
    let cert_path = temp_dir.path().join(format!("{file_prefix}-cert.pem"));
    let key_path = temp_dir.path().join(format!("{file_prefix}-key.pem"));
    fs::write(&cert_path, cert_pem).expect("write node cert");
    fs::write(&key_path, key_pem).expect("write node key");

    BootrootNodeFixture {
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        ca_bundle_path: ca_bundle_path.to_string(),
        server_name: server_name.to_string(),
    }
}

pub(crate) fn build_bootroot_chain_fixture(
    client_common_name: &str,
    client_dns_name: &str,
) -> BootrootChainFixture {
    build_bootroot_chain_fixture_with_server_name(
        "001.data-store.node1.example.test",
        client_common_name,
        client_dns_name,
    )
}

pub(crate) fn build_bootroot_chain_fixture_with_server_name(
    server_name: &str,
    client_common_name: &str,
    client_dns_name: &str,
) -> BootrootChainFixture {
    let root_key = KeyPair::generate().expect("generate root key");
    let root = CertifiedIssuer::self_signed(
        new_ca_params(
            "Bootroot Root CA",
            IsCa::Ca(BasicConstraints::Unconstrained),
        ),
        root_key,
    )
    .expect("build root CA");

    let intermediate_key = KeyPair::generate().expect("generate intermediate key");
    let intermediate = CertifiedIssuer::signed_by(
        new_ca_params(
            "Bootroot Intermediate CA",
            IsCa::Ca(BasicConstraints::Constrained(0)),
        ),
        intermediate_key,
        &root,
    )
    .expect("build intermediate CA");

    let server_key = KeyPair::generate().expect("generate server key");
    let server_cert = new_leaf_params(
        server_name,
        server_name,
        vec![ExtendedKeyUsagePurpose::ServerAuth],
    )
    .signed_by(&server_key, &intermediate)
    .expect("build server cert");

    let client_key = KeyPair::generate().expect("generate client key");
    let client_cert = new_leaf_params(
        client_common_name,
        client_dns_name,
        vec![ExtendedKeyUsagePurpose::ClientAuth],
    )
    .signed_by(&client_key, &intermediate)
    .expect("build client cert");

    let temp_dir = tempfile::tempdir().expect("temp dir");
    let server_leaf_path = temp_dir.path().join("server-leaf.pem");
    let server_chain_path = temp_dir.path().join("server-chain.pem");
    let server_key_path = temp_dir.path().join("server-key.pem");
    let client_leaf_path = temp_dir.path().join("client-leaf.pem");
    let client_chain_path = temp_dir.path().join("client-chain.pem");
    let client_key_path = temp_dir.path().join("client-key.pem");
    let intermediate_cert_path = temp_dir.path().join("intermediate.pem");
    let root_cert_path = temp_dir.path().join("root.pem");
    let ca_bundle_intermediate_then_root_path =
        temp_dir.path().join("ca-bundle-intermediate-root.pem");
    let ca_bundle_root_then_intermediate_path =
        temp_dir.path().join("ca-bundle-root-intermediate.pem");

    fs::write(&server_leaf_path, server_cert.pem()).expect("write server leaf");
    fs::write(
        &server_chain_path,
        format!("{}{}", server_cert.pem(), intermediate.pem()),
    )
    .expect("write server chain");
    fs::write(&server_key_path, server_key.serialize_pem()).expect("write server key");
    fs::write(&client_leaf_path, client_cert.pem()).expect("write client leaf");
    fs::write(
        &client_chain_path,
        format!("{}{}", client_cert.pem(), intermediate.pem()),
    )
    .expect("write client chain");
    fs::write(&client_key_path, client_key.serialize_pem()).expect("write client key");
    fs::write(&intermediate_cert_path, intermediate.pem()).expect("write intermediate cert");
    fs::write(&root_cert_path, root.pem()).expect("write root cert");
    fs::write(
        &ca_bundle_intermediate_then_root_path,
        format!("{}{}", intermediate.pem(), root.pem()),
    )
    .expect("write canonical ca bundle");
    fs::write(
        &ca_bundle_root_then_intermediate_path,
        format!("{}{}", root.pem(), intermediate.pem()),
    )
    .expect("write reversed ca bundle");

    BootrootChainFixture {
        _temp_dir: temp_dir,
        server_leaf_path: server_leaf_path.to_string_lossy().into_owned(),
        server_chain_path: server_chain_path.to_string_lossy().into_owned(),
        server_key_path: server_key_path.to_string_lossy().into_owned(),
        client_leaf_path: client_leaf_path.to_string_lossy().into_owned(),
        client_chain_path: client_chain_path.to_string_lossy().into_owned(),
        client_key_path: client_key_path.to_string_lossy().into_owned(),
        intermediate_cert_path: intermediate_cert_path.to_string_lossy().into_owned(),
        root_cert_path: root_cert_path.to_string_lossy().into_owned(),
        ca_bundle_intermediate_then_root_path: ca_bundle_intermediate_then_root_path
            .to_string_lossy()
            .into_owned(),
        ca_bundle_root_then_intermediate_path: ca_bundle_root_then_intermediate_path
            .to_string_lossy()
            .into_owned(),
        server_name: server_name.to_string(),
    }
}

pub(crate) fn build_bootroot_cluster_fixture() -> BootrootClusterFixture {
    let root_key = KeyPair::generate().expect("generate root key");
    let root = CertifiedIssuer::self_signed(
        new_ca_params(
            "Bootroot Root CA",
            IsCa::Ca(BasicConstraints::Unconstrained),
        ),
        root_key,
    )
    .expect("build root CA");

    let intermediate_key = KeyPair::generate().expect("generate intermediate key");
    let intermediate = CertifiedIssuer::signed_by(
        new_ca_params(
            "Bootroot Intermediate CA",
            IsCa::Ca(BasicConstraints::Constrained(0)),
        ),
        intermediate_key,
        &root,
    )
    .expect("build intermediate CA");

    let temp_dir = tempfile::tempdir().expect("temp dir");
    let intermediate_cert_path = temp_dir.path().join("cluster-intermediate.pem");
    let root_cert_path = temp_dir.path().join("cluster-root.pem");
    let ca_bundle_path = temp_dir.path().join("cluster-ca-bundle.pem");

    fs::write(&intermediate_cert_path, intermediate.pem()).expect("write intermediate cert");
    fs::write(&root_cert_path, root.pem()).expect("write root cert");
    fs::write(
        &ca_bundle_path,
        format!("{}{}", intermediate.pem(), root.pem()),
    )
    .expect("write ca bundle");

    let node1_server_name = "001.giganto.node1.example.test";
    let node1_key = KeyPair::generate().expect("generate node1 key");
    let node1_cert = new_leaf_params(
        node1_server_name,
        node1_server_name,
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    )
    .signed_by(&node1_key, &intermediate)
    .expect("build node1 cert");
    let node1 = write_node_fixture(
        &temp_dir,
        "node1",
        &node1_cert.pem(),
        &node1_key.serialize_pem(),
        &ca_bundle_path.to_string_lossy(),
        node1_server_name,
    );

    let node2_server_name = "001.giganto.node2.example.test";
    let node2_key = KeyPair::generate().expect("generate node2 key");
    let node2_cert = new_leaf_params(
        node2_server_name,
        node2_server_name,
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    )
    .signed_by(&node2_key, &intermediate)
    .expect("build node2 cert");
    let node2 = write_node_fixture(
        &temp_dir,
        "node2",
        &node2_cert.pem(),
        &node2_key.serialize_pem(),
        &ca_bundle_path.to_string_lossy(),
        node2_server_name,
    );

    let reconverge_name = "001.reconverge.node3.example.test";
    let reconverge_key = KeyPair::generate().expect("generate reconverge key");
    let reconverge_cert = new_leaf_params(
        reconverge_name,
        reconverge_name,
        vec![ExtendedKeyUsagePurpose::ClientAuth],
    )
    .signed_by(&reconverge_key, &intermediate)
    .expect("build reconverge cert");
    let reconverge = write_node_fixture(
        &temp_dir,
        "reconverge",
        &reconverge_cert.pem(),
        &reconverge_key.serialize_pem(),
        &ca_bundle_path.to_string_lossy(),
        reconverge_name,
    );

    BootrootClusterFixture {
        _temp_dir: temp_dir,
        node1,
        node2,
        reconverge,
    }
}

pub(crate) fn build_bootroot_duplicate_peer_fixture(
    server_name: &str,
    first_client_dns_name: &str,
    second_client_dns_name: &str,
) -> BootrootDuplicatePeerFixture {
    let root_key = KeyPair::generate().expect("generate root key");
    let root = CertifiedIssuer::self_signed(
        new_ca_params(
            "Bootroot Root CA",
            IsCa::Ca(BasicConstraints::Unconstrained),
        ),
        root_key,
    )
    .expect("build root CA");

    let intermediate_key = KeyPair::generate().expect("generate intermediate key");
    let intermediate = CertifiedIssuer::signed_by(
        new_ca_params(
            "Bootroot Intermediate CA",
            IsCa::Ca(BasicConstraints::Constrained(0)),
        ),
        intermediate_key,
        &root,
    )
    .expect("build intermediate CA");

    let temp_dir = tempfile::tempdir().expect("temp dir");
    let intermediate_cert_path = temp_dir.path().join("duplicate-intermediate.pem");
    let root_cert_path = temp_dir.path().join("duplicate-root.pem");
    let ca_bundle_path = temp_dir.path().join("duplicate-ca-bundle.pem");

    fs::write(&intermediate_cert_path, intermediate.pem()).expect("write intermediate cert");
    fs::write(&root_cert_path, root.pem()).expect("write root cert");
    fs::write(
        &ca_bundle_path,
        format!("{}{}", intermediate.pem(), root.pem()),
    )
    .expect("write ca bundle");

    let server_key = KeyPair::generate().expect("generate server key");
    let server_cert = new_leaf_params(
        server_name,
        server_name,
        vec![ExtendedKeyUsagePurpose::ServerAuth],
    )
    .signed_by(&server_key, &intermediate)
    .expect("build server cert");
    let server = write_node_fixture(
        &temp_dir,
        "duplicate-server",
        &server_cert.pem(),
        &server_key.serialize_pem(),
        &ca_bundle_path.to_string_lossy(),
        server_name,
    );

    let first_client_key = KeyPair::generate().expect("generate first client key");
    let first_client_cert = new_leaf_params(
        first_client_dns_name,
        first_client_dns_name,
        vec![ExtendedKeyUsagePurpose::ClientAuth],
    )
    .signed_by(&first_client_key, &intermediate)
    .expect("build first client cert");
    let first_client = write_node_fixture(
        &temp_dir,
        "duplicate-client-1",
        &first_client_cert.pem(),
        &first_client_key.serialize_pem(),
        &ca_bundle_path.to_string_lossy(),
        first_client_dns_name,
    );

    let second_client_key = KeyPair::generate().expect("generate second client key");
    let second_client_cert = new_leaf_params(
        second_client_dns_name,
        second_client_dns_name,
        vec![ExtendedKeyUsagePurpose::ClientAuth],
    )
    .signed_by(&second_client_key, &intermediate)
    .expect("build second client cert");
    let second_client = write_node_fixture(
        &temp_dir,
        "duplicate-client-2",
        &second_client_cert.pem(),
        &second_client_key.serialize_pem(),
        &ca_bundle_path.to_string_lossy(),
        second_client_dns_name,
    );

    BootrootDuplicatePeerFixture {
        _temp_dir: temp_dir,
        server_name: server_name.to_string(),
        server,
        first_client,
        second_client,
    }
}

/// One generation of a bootroot CA: a root, and the intermediate it issued,
/// which issues the node certificates.
///
/// A CA rotation puts two of these in the bundle at once; the endpoint entry
/// has to present the intermediate of the one that issued the current node
/// certificate.
pub(crate) struct CaGeneration {
    pub(crate) root: CertifiedIssuer<'static, KeyPair>,
    pub(crate) intermediate: CertifiedIssuer<'static, KeyPair>,
    intermediate_params: CertificateParams,
    intermediate_key_pem: String,
}

/// A node certificate with its private key.
pub(crate) struct NodeCert {
    pub(crate) cert_pem: String,
    pub(crate) key_pem: String,
    pub(crate) der: rustls::pki_types::CertificateDer<'static>,
}

impl CaGeneration {
    /// A generation whose root and intermediate are named after `label`.
    pub(crate) fn new(label: &str) -> Self {
        Self::build(label, &format!("{label} Intermediate CA"), None)
    }

    /// A generation whose intermediate has the subject `intermediate_cn` and
    /// the Subject Key Identifier `key_id`, so that two generations built
    /// with the same two differ only in their keys.
    pub(crate) fn with_intermediate_identity(
        label: &str,
        intermediate_cn: &str,
        key_id: &[u8],
    ) -> Self {
        Self::build(label, intermediate_cn, Some(key_id.to_vec()))
    }

    fn build(label: &str, intermediate_cn: &str, key_id: Option<Vec<u8>>) -> Self {
        Self::with_algorithm(
            label,
            intermediate_cn,
            key_id,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
    }

    /// Builds a generation using `algorithm` for the root and intermediate.
    pub(crate) fn with_algorithm(
        label: &str,
        intermediate_cn: &str,
        key_id: Option<Vec<u8>>,
        algorithm: &'static rcgen::SignatureAlgorithm,
    ) -> Self {
        let root = CertifiedIssuer::self_signed(
            new_ca_params(
                &format!("{label} Root CA"),
                IsCa::Ca(BasicConstraints::Unconstrained),
            ),
            KeyPair::generate_for(algorithm).expect("generate root key"),
        )
        .expect("build root CA");

        let mut intermediate_params =
            new_ca_params(intermediate_cn, IsCa::Ca(BasicConstraints::Constrained(0)));
        if let Some(key_id) = key_id {
            intermediate_params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(key_id);
        }
        let intermediate_key = KeyPair::generate_for(algorithm).expect("generate intermediate key");
        let intermediate_key_pem = intermediate_key.serialize_pem();
        let intermediate =
            CertifiedIssuer::signed_by(intermediate_params.clone(), intermediate_key, &root)
                .expect("build intermediate CA");

        Self {
            root,
            intermediate,
            intermediate_params,
            intermediate_key_pem,
        }
    }

    /// Returns the PEM of the intermediate followed by the root, the bundle
    /// bootroot writes.
    pub(crate) fn bundle_pem(&self) -> String {
        format!("{}{}", self.intermediate.pem(), self.root.pem())
    }

    /// Issues the intermediate's certificate again, with the same subject,
    /// key and Subject Key Identifier but another serial number, so that both
    /// certificates verify what the intermediate signs.
    pub(crate) fn reissued_intermediate_pem(&self) -> String {
        let mut params = self.intermediate_params.clone();
        params.serial_number = Some(rcgen::SerialNumber::from(u64::MAX));
        let key = KeyPair::from_pem(&self.intermediate_key_pem).expect("reload intermediate key");
        params
            .signed_by(&key, &self.root)
            .expect("reissue intermediate CA")
            .pem()
    }

    /// Issues a node certificate for `dns_name` from the intermediate,
    /// carrying an Authority Key Identifier.
    pub(crate) fn issue_node_cert(&self, dns_name: &str) -> NodeCert {
        issue_node_cert(dns_name, true, &self.intermediate)
    }

    /// The same, without an Authority Key Identifier.
    pub(crate) fn issue_node_cert_without_aki(&self, dns_name: &str) -> NodeCert {
        issue_node_cert(dns_name, false, &self.intermediate)
    }

    /// Issues a node certificate for `dns_name` directly from the root.
    pub(crate) fn issue_node_cert_from_root(&self, dns_name: &str) -> NodeCert {
        issue_node_cert(dns_name, true, &self.root)
    }
}

fn issue_node_cert(
    dns_name: &str,
    authority_key_id: bool,
    issuer: &rcgen::Issuer<'_, KeyPair>,
) -> NodeCert {
    let mut params = new_leaf_params(
        dns_name,
        dns_name,
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    );
    params.use_authority_key_identifier_extension = authority_key_id;
    let key = KeyPair::generate_for(issuer.key().algorithm()).expect("generate node key");
    let cert = params.signed_by(&key, issuer).expect("issue node cert");
    NodeCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        der: cert.der().clone(),
    }
}

/// Writes `cert` (the leaf alone, as bootroot writes it) and its key to
/// `cert.pem` and `key.pem` under `dir`, and `ca_bundle` to `ca.pem`, and
/// returns their paths. Writing again to the same `dir` replaces the files,
/// as a rotation does.
pub(crate) fn write_node_files(
    dir: &std::path::Path,
    cert: &NodeCert,
    ca_bundle: &str,
) -> crate::tls_reload::CertPaths {
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let (cert_path, key_path, ca_path) = (path("cert.pem"), path("key.pem"), path("ca.pem"));
    fs::write(&cert_path, &cert.cert_pem).expect("write node cert");
    fs::write(&key_path, &cert.key_pem).expect("write node key");
    fs::write(&ca_path, ca_bundle).expect("write ca bundle");
    crate::tls_reload::CertPaths {
        cert_path,
        key_path,
        ca_certs_paths: vec![ca_path],
    }
}

/// The seed of the fake endpoint's Ed25519 key.
pub(crate) const ENDPOINT_SEED: [u8; 32] = [7; 32];

/// Returns the TLS configuration of a fake endpoint, built the way senta
/// builds it: trusting only `trust_roots`, presenting its self-signed Ed25519
/// certificate, over `provider` and offering `alpn`.
pub(crate) fn endpoint_client_config_over(
    provider: Arc<rustls::crypto::CryptoProvider>,
    trust_roots: &[String],
    alpn: &[u8],
) -> rustls::ClientConfig {
    endpoint_client_config_with_key(provider, trust_roots, alpn, &ENDPOINT_SEED)
}

/// The same, with the Ed25519 key `seed`.
pub(crate) fn endpoint_client_config_with_key(
    provider: Arc<rustls::crypto::CryptoProvider>,
    trust_roots: &[String],
    alpn: &[u8],
    seed: &[u8; 32],
) -> rustls::ClientConfig {
    use senta_protocol::auth::tls::{
        endpoint_certificate, endpoint_client_config, endpoint_private_key,
    };

    let cert = endpoint_certificate(seed, jiff::Timestamp::now()).expect("endpoint certificate");
    let key = endpoint_private_key(seed).expect("endpoint private key");
    endpoint_client_config(provider, trust_roots, cert, key.into(), alpn)
        .expect("endpoint client config")
}

/// Returns the TLS configuration of a fake endpoint with the Ed25519 key
/// `seed`, over Giganto's own provider and offering the telemetry ALPN.
pub(crate) fn endpoint_client_config_for(
    trust_roots: &[String],
    seed: &[u8; 32],
) -> rustls::ClientConfig {
    endpoint_client_config_with_key(
        Arc::new(crate::server::server_crypto_provider()),
        trust_roots,
        senta_protocol::auth::tls::TELEMETRY_ALPN,
        seed,
    )
}

/// Returns the SHA-256 of the `SubjectPublicKeyInfo` of the fake endpoint key
/// `seed`, the hash the active list names it by.
pub(crate) fn endpoint_spki(seed: &[u8; 32]) -> [u8; 32] {
    use senta_protocol::auth::tls::{endpoint_certificate, spki_hash_from_certificate};

    let cert = endpoint_certificate(seed, jiff::Timestamp::now()).expect("endpoint certificate");
    spki_hash_from_certificate(&cert).expect("an endpoint certificate parses")
}

/// The same, over Giganto's own provider and offering the telemetry ALPN.
pub(crate) fn endpoint_client_config_trusting(trust_roots: &[String]) -> rustls::ClientConfig {
    endpoint_client_config_over(
        Arc::new(crate::server::server_crypto_provider()),
        trust_roots,
        senta_protocol::auth::tls::TELEMETRY_ALPN,
    )
}

/// Connects a fake endpoint built on `config` to `addr`, verifying the server
/// as `server_name`.
pub(crate) async fn endpoint_connect(
    addr: SocketAddr,
    config: rustls::ClientConfig,
    server_name: &str,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let server_name =
        rustls::pki_types::ServerName::try_from(server_name.to_owned()).expect("server name");
    connector.connect(server_name, tcp).await
}

/// Returns the chain the server presented on `stream`.
pub(crate) fn presented_chain(
    stream: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    stream
        .get_ref()
        .1
        .peer_certificates()
        .expect("the server presented certificates")
        .iter()
        .map(|cert| cert.clone().into_owned())
        .collect()
}

#[tokio::test]
async fn wait_for_log_waits_for_a_line_logged_later() {
    let (logs, _guard) = capture_logs();
    let log_later = async {
        tokio::task::yield_now().await;
        tracing::info!("logged after the first check");
    };
    tokio::join!(
        wait_for_log(&logs, "logged after the first check"),
        log_later
    );
}
