//! Settings, read from the environment. The names match Flectar's own server
//! where it has the same setting.

use ipnet::IpNet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

const MIB: u64 = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Config {
    /// The address devices use. Logins are bound to it.
    pub public_url: String,
    pub listen: SocketAddr,
    pub database: PathBuf,
    /// Where sealed files go; without it the server stores none.
    pub files_dir: Option<PathBuf>,
    /// Peers whose `X-Forwarded-For` is believed.
    pub trusted_proxies: Vec<IpNet>,
    /// Groups the server holds at most; new ones are refused past it.
    pub max_groups: Option<u64>,
    pub max_devices: u32,
    pub max_group_bytes: u64,
    pub max_file_bytes: u64,
    pub max_group_file_bytes: u64,
    /// Uploads are refused once the disk has less room than this.
    pub min_free_bytes: u64,
}

impl Config {
    pub fn new(public_url: &str, listen: SocketAddr, database: PathBuf) -> Self {
        Self {
            public_url: public_url.trim_end_matches('/').to_owned(),
            listen,
            database,
            files_dir: None,
            trusted_proxies: Vec::new(),
            max_groups: None,
            max_devices: 25,
            max_group_bytes: 64 * MIB,
            max_file_bytes: 26 * MIB,
            max_group_file_bytes: 512 * MIB,
            min_free_bytes: 512 * MIB,
        }
    }

    pub fn database_dir(&self) -> &Path {
        self.database
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    pub fn from_env() -> Result<Self, String> {
        let public_url = var("PUBLIC_URL")
            .ok_or("FLECTAR_MAIL_SYNC_PUBLIC_URL must be set to the address devices use")?;
        let host = public_url
            .strip_prefix("https://")
            .or_else(|| public_url.strip_prefix("http://"))
            .ok_or("FLECTAR_MAIL_SYNC_PUBLIC_URL must start with https:// or http://")?;
        if host.is_empty() || host.contains(['?', '#', '@', ' ']) {
            return Err("FLECTAR_MAIL_SYNC_PUBLIC_URL is not a plain server address".into());
        }
        let defaults = Self::new(
            &public_url,
            parse("LISTEN", SocketAddr::from(([127, 0, 0, 1], 8080)))?,
            var("DATABASE").unwrap_or_else(|| "sync.db".into()).into(),
        );
        let trusted_proxies = var("TRUSTED_PROXIES")
            .unwrap_or_default()
            .split([',', ' '])
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                entry
                    .parse::<IpNet>()
                    .or_else(|_| entry.parse::<std::net::IpAddr>().map(IpNet::from))
                    .map_err(|_| {
                        format!("FLECTAR_MAIL_SYNC_TRUSTED_PROXIES: {entry} is not a network")
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            files_dir: var("FILES_DIR").map(PathBuf::from),
            trusted_proxies,
            max_groups: match parse("MAX_GROUPS", 0)? {
                0 => None,
                groups => Some(groups),
            },
            max_devices: parse("MAX_DEVICES", defaults.max_devices)?,
            max_group_bytes: parse("MAX_GROUP_BYTES", defaults.max_group_bytes)?,
            max_file_bytes: parse("MAX_FILE_BYTES", defaults.max_file_bytes)?,
            max_group_file_bytes: parse("MAX_GROUP_FILE_BYTES", defaults.max_group_file_bytes)?,
            min_free_bytes: parse("MIN_FREE_BYTES", defaults.min_free_bytes)?,
            ..defaults
        })
    }
}

fn var(name: &str) -> Option<String> {
    std::env::var(format!("FLECTAR_MAIL_SYNC_{name}"))
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn parse<T: FromStr>(name: &str, default: T) -> Result<T, String> {
    match var(name) {
        None => Ok(default),
        Some(value) => value
            .parse()
            .map_err(|_| format!("FLECTAR_MAIL_SYNC_{name}: {value} is not valid")),
    }
}
