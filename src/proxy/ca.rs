use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::future::Future;
use std::io;
#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use hudsucker::certificate_authority::{CertificateAuthority, RcgenAuthority};
use hudsucker::rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use hudsucker::rustls::ServerConfig;
use hyper::http::uri::Authority;
use moka::future::Cache;

/// Default leaf certificate LRU cache capacity.
pub const LEAF_CERT_CACHE_CAP: u64 = 1_500;

/// Observable metrics for leaf certificate caching.
#[derive(Debug, Default)]
pub struct CaMetrics {
    pub ca_hits: AtomicU64,
    pub ca_misses: AtomicU64,
    pub ca_evictions: AtomicU64,
}

/// Custom `CertificateAuthority` wrapping an uncached `RcgenAuthority` with an observable
/// 1,500-entry `moka` cache.
#[derive(Clone)]
pub struct PushupCa {
    inner: Arc<RcgenAuthority>,
    issuer: Arc<Issuer<'static, KeyPair>>,
    cache: Cache<Authority, Arc<ServerConfig>>,
    metrics: Arc<CaMetrics>,
}

impl PushupCa {
    /// Loads an existing `<data_dir>/ca.{crt,key}` pair or generates a new Root CA with `0600` key permissions.
    pub fn load_or_create(data_dir: &Path) -> io::Result<(PathBuf, PathBuf, Self)> {
        fs::create_dir_all(data_dir)?;
        let cert_path = data_dir.join("ca.crt");
        let key_path = data_dir.join("ca.key");

        let (cert_pem, key_pem) = if cert_path.exists() && key_path.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
            }
            (
                fs::read_to_string(&cert_path)?,
                fs::read_to_string(&key_path)?,
            )
        } else {
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "pushup Local Proxy CA");
            dn.push(DnType::OrganizationName, "pushup");
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

            let key_pair = KeyPair::generate().map_err(io::Error::other)?;
            let cert = params.self_signed(&key_pair).map_err(io::Error::other)?;
            let cert_pem = cert.pem();
            let key_pem = key_pair.serialize_pem();

            // Write both halves via temp files, then rename into place so a
            // crash cannot leave cert/key from different generations mixed.
            let cert_tmp = PathBuf::from(format!("{}.tmp", cert_path.display()));
            let key_tmp = PathBuf::from(format!("{}.tmp", key_path.display()));
            fs::write(&cert_tmp, &cert_pem)?;
            write_private_key(&key_tmp, key_pem.as_bytes())?;
            fs::rename(&key_tmp, &key_path)?;
            fs::rename(&cert_tmp, &cert_path)?;
            (cert_pem, key_pem)
        };

        let key_pair = KeyPair::from_pem(&key_pem).map_err(io::Error::other)?;
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key_pair).map_err(io::Error::other)?;
        // Pass cache_size = 0 to RcgenAuthority so only our outer moka cache stores leaf configs.
        let inner = Arc::new(RcgenAuthority::new(
            issuer,
            0,
            aws_lc_rs::default_provider(),
        ));
        // Second issuer handle for IP-literal leaves (hudsucker always emits
        // DNS SANs, which strict clients reject for IP hosts).
        let issuer_key = KeyPair::from_pem(&key_pem).map_err(io::Error::other)?;
        let issuer =
            Arc::new(Issuer::from_ca_cert_pem(&cert_pem, issuer_key).map_err(io::Error::other)?);

        let metrics = Arc::new(CaMetrics::default());
        let metrics_evict = metrics.clone();
        let cache = Cache::builder()
            .max_capacity(LEAF_CERT_CACHE_CAP)
            .eviction_listener(move |_k, _v, _cause| {
                metrics_evict.ca_evictions.fetch_add(1, Ordering::Relaxed);
            })
            .build();

        Ok((
            cert_path,
            key_path,
            Self {
                inner,
                issuer,
                cache,
                metrics,
            },
        ))
    }

    pub fn metrics(&self) -> &Arc<CaMetrics> {
        &self.metrics
    }

    /// Leaf certificate for IP-literal authorities with a proper iPAddress
    /// SAN (hudsucker's RcgenAuthority only ever emits DNS SANs).
    fn gen_ip_cert(
        issuer: &Issuer<'static, KeyPair>,
        authority: &Authority,
        ip: std::net::IpAddr,
    ) -> CertificateDer<'static> {
        let mut params = CertificateParams::default();
        let mut serial_bytes = [0u8; 8];
        getrandom::fill(&mut serial_bytes).expect("getrandom failed");
        params.serial_number = Some(u64::from_be_bytes(serial_bytes).into());

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, authority.host());
        params.distinguished_name = dn;
        params.subject_alt_names.push(SanType::IpAddress(ip));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        params
            .signed_by(issuer.key(), issuer)
            .expect("Failed to sign IP leaf certificate")
            .into()
    }

    fn gen_ip_server_config(
        issuer: &Issuer<'static, KeyPair>,
        authority: &Authority,
        ip: std::net::IpAddr,
    ) -> Arc<ServerConfig> {
        let cert = Self::gen_ip_cert(issuer, authority, ip);
        let private_key =
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(issuer.key().serialize_der()));

        let mut server_cfg =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("Failed to specify protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], private_key)
                .expect("Failed to build ServerConfig");
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(server_cfg)
    }
}

impl CertificateAuthority for PushupCa {
    fn gen_server_config(
        &self,
        authority: &Authority,
    ) -> impl Future<Output = Arc<ServerConfig>> + Send {
        let authority = authority.clone();
        let cache = self.cache.clone();
        let inner = self.inner.clone();
        let issuer = self.issuer.clone();
        let metrics = self.metrics.clone();
        async move {
            if let Some(cfg) = cache.get(&authority).await {
                metrics.ca_hits.fetch_add(1, Ordering::Relaxed);
                return cfg;
            }
            metrics.ca_misses.fetch_add(1, Ordering::Relaxed);
            let cfg = match authority.host().parse::<std::net::IpAddr>() {
                Ok(ip) => PushupCa::gen_ip_server_config(&issuer, &authority, ip),
                Err(_) => inner.gen_server_config(&authority).await,
            };
            cache.insert(authority, cfg.clone()).await;
            cfg
        }
    }
}

fn write_private_key(path: &Path, data: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Tighten a pre-existing loose file BEFORE truncating/writing secrets.
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        f.flush()?;
        // `mode` applies only at creation; tighten pre-existing loose files too.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ca_creates_0600_key_reloads_and_tracks_lru_metrics() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path, ca) = PushupCa::load_or_create(dir.path()).unwrap();
        assert!(cert_path.exists());
        assert!(key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let auth: Authority = "example.com:443".parse().unwrap();
        let _ = ca.gen_server_config(&auth).await;
        let _ = ca.gen_server_config(&auth).await;
        assert_eq!(ca.metrics().ca_misses.load(Ordering::Relaxed), 1);
        assert_eq!(ca.metrics().ca_hits.load(Ordering::Relaxed), 1);

        // Reload existing CA files.
        let (_, _, reloaded) = PushupCa::load_or_create(dir.path()).unwrap();
        let _ = reloaded.gen_server_config(&auth).await;
        assert_eq!(reloaded.metrics().ca_misses.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn ip_authority_leaf_has_ip_san() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
        let auth: Authority = "127.0.0.1:18443".parse().unwrap();
        let der = PushupCa::gen_ip_cert(&ca.issuer, &auth, "127.0.0.1".parse().unwrap())
            .as_ref()
            .to_vec();
        let der = der.as_slice();
        // iPAddress GeneralName encoding: tag [7] primitive (0x87), len 4, addr bytes.
        let needle: [u8; 6] = [0x87, 0x04, 127, 0, 0, 1];
        assert!(
            der.windows(needle.len()).any(|w| w == needle),
            "IP-literal leaf must carry an iPAddress SAN"
        );
    }
}
