use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::Error;

#[derive(Clone, Debug)]
pub enum Roots {
    Bundled,
    PemFile(PathBuf),
    Certs(Vec<CertificateDer<'static>>),
}

#[derive(Clone)]
pub struct ClientConfig(pub(crate) Arc<rustls::ClientConfig>);

#[derive(Clone)]
pub struct ServerConfig(pub(crate) Arc<rustls::ServerConfig>);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(Error::Config(format!(
            "{}: no certificates",
            path.display()
        )));
    }
    Ok(certs)
}

impl ClientConfig {
    pub fn new(roots: &Roots, alpn: &[&[u8]]) -> Result<ClientConfig, Error> {
        let mut store = RootCertStore::empty();
        match roots {
            Roots::Bundled => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            Roots::PemFile(path) => {
                store.add_parsable_certificates(pem_certs(path)?);
            }
            Roots::Certs(certs) => {
                for c in certs {
                    store.add(c.clone())?;
                }
            }
        }
        if store.is_empty() {
            return Err(Error::Config("no usable root certificates".into()));
        }
        let mut c = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(store)
            .with_no_client_auth();
        c.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(ClientConfig(Arc::new(c)))
    }
}

impl ServerConfig {
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        alpn: &[&[u8]],
    ) -> Result<ServerConfig, Error> {
        let mut c = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        c.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(ServerConfig(Arc::new(c)))
    }

    pub fn from_pem(chain: &Path, key: &Path, alpn: &[&[u8]]) -> Result<ServerConfig, Error> {
        let key = PrivateKeyDer::from_pem_file(key)
            .map_err(|e| Error::Config(format!("{}: {e}", key.display())))?;
        ServerConfig::new(pem_certs(chain)?, key, alpn)
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("alpn", &self.0.alpn_protocols)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("alpn", &self.0.alpn_protocols)
            .finish_non_exhaustive()
    }
}
