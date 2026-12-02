//! Country and autonomous system of client addresses for the rule fields `ip.country`, `ip.asn`
//! and `ip.as_org` (ADR-0019 addendum). Reads databases in the `MaxMind` DB format (`.mmdb`) that
//! the operator places on the node: `MaxMind` `GeoLite2`/`GeoIP2` Country and ASN, DB-IP Lite or
//! `IPinfo` Lite. Several files are combined (e.g. one for countries, one for networks); the first file
//! that knows a value wins. Changed files are reloaded every minute without a restart.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use maxminddb::Reader;
use serde::Deserialize;
use tokio::sync::watch;

/// How often the files are checked for changes.
const RELOAD_INTERVAL: Duration = Duration::from_secs(60);

/// Country and network of an address (owned, see [`opngw_waf::expr::Geo`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoInfo {
    /// ISO 3166-1 alpha-2 code in upper case, empty if unknown.
    pub country: String,
    /// Autonomous system number, 0 if unknown.
    pub asn: u32,
    /// Organization of the autonomous system, empty if unknown.
    pub as_org: String,
}

impl GeoInfo {
    /// The view the rule expressions read.
    #[must_use]
    pub fn view(&self) -> opngw_waf::expr::Geo<'_> {
        opngw_waf::expr::Geo {
            country: &self.country,
            asn: self.asn,
            as_org: &self.as_org,
        }
    }
}

/// The fields we read; the layouts of the common providers differ.
#[derive(Debug, Default, Deserialize)]
struct Record<'a> {
    /// `MaxMind` and DB-IP: `country.iso_code`.
    #[serde(borrow, default)]
    country: Option<Country<'a>>,
    /// `IPinfo` Lite.
    #[serde(default)]
    country_code: Option<&'a str>,
    /// `MaxMind` and DB-IP ASN databases.
    #[serde(default)]
    autonomous_system_number: Option<u32>,
    #[serde(default)]
    autonomous_system_organization: Option<&'a str>,
    /// `IPinfo` Lite: `"AS13335"`.
    #[serde(default)]
    asn: Option<&'a str>,
    #[serde(default)]
    as_name: Option<&'a str>,
}

#[derive(Debug, Default, Deserialize)]
struct Country<'a> {
    #[serde(default)]
    iso_code: Option<&'a str>,
}

#[derive(Debug)]
struct Database {
    path: PathBuf,
    modified: Option<SystemTime>,
    reader: Reader<Vec<u8>>,
}

/// Opened country and network databases.
#[derive(Debug)]
pub struct GeoIp {
    databases: ArcSwap<Vec<Arc<Database>>>,
}

/// A database could not be opened.
#[derive(Debug, thiserror::Error)]
#[error("GeoIP database {path}: {message}")]
pub struct GeoIpError {
    path: String,
    message: String,
}

fn open(path: &Path) -> Result<Database, GeoIpError> {
    let error = |message: String| GeoIpError {
        path: path.display().to_string(),
        message,
    };
    let modified = std::fs::metadata(path)
        .map_err(|e| error(e.to_string()))?
        .modified()
        .ok();
    let reader = Reader::open_readfile(path).map_err(|e| error(e.to_string()))?;
    Ok(Database {
        path: path.to_owned(),
        modified,
        reader,
    })
}

impl GeoIp {
    /// Opens the files.
    ///
    /// # Errors
    ///
    /// Returns an error if a file cannot be read or is not a `MaxMind` DB.
    pub fn open(paths: &[PathBuf]) -> Result<Self, GeoIpError> {
        let databases = paths
            .iter()
            .map(|p| open(p).map(Arc::new))
            .collect::<Result<Vec<_>, _>>()?;
        for db in &databases {
            let meta = db.reader.metadata();
            tracing::info!(path = %db.path.display(), r#type = %meta.database_type, "GeoIP database loaded");
        }
        Ok(Self {
            databases: ArcSwap::from_pointee(databases),
        })
    }

    /// Country and network of `ip`; unknown parts stay empty.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> GeoInfo {
        // IPv4-mapped IPv6 clients are looked up as IPv4 (also works with IPv4-only databases).
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        let mut info = GeoInfo::default();
        for db in self.databases.load().iter() {
            let Ok(result) = db.reader.lookup(ip) else {
                continue;
            };
            let Ok(Some(record)) = result.decode::<Record<'_>>() else {
                continue;
            };
            if info.country.is_empty() {
                let code = record
                    .country
                    .and_then(|c| c.iso_code)
                    .or(record.country_code)
                    .unwrap_or_default();
                if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) {
                    info.country = code.to_ascii_uppercase();
                }
            }
            if info.asn == 0 {
                info.asn = record
                    .autonomous_system_number
                    .or_else(|| {
                        record
                            .asn
                            .and_then(|a| a.strip_prefix("AS").unwrap_or(a).parse().ok())
                    })
                    .unwrap_or(0);
            }
            if info.as_org.is_empty() {
                record
                    .autonomous_system_organization
                    .or(record.as_name)
                    .unwrap_or_default()
                    .clone_into(&mut info.as_org);
            }
        }
        info
    }

    /// Reopens files whose modification time changed; a broken new file keeps the old one.
    pub fn reload(&self) {
        let current = self.databases.load();
        let mut changed = false;
        let next = current
            .iter()
            .map(|db| {
                let modified = std::fs::metadata(&db.path)
                    .ok()
                    .and_then(|m| m.modified().ok());
                if modified == db.modified {
                    return Arc::clone(db);
                }
                match open(&db.path) {
                    Ok(fresh) => {
                        tracing::info!(path = %db.path.display(), "GeoIP database reloaded");
                        changed = true;
                        Arc::new(fresh)
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "GeoIP database not reloaded, keeping the old one");
                        Arc::clone(db)
                    }
                }
            })
            .collect();
        if changed {
            self.databases.store(Arc::new(next));
        }
    }

    /// Checks the files for changes until `stop` turns true.
    pub async fn watch(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(RELOAD_INTERVAL);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let geo = Arc::clone(&self);
                    let _ = tokio::task::spawn_blocking(move || geo.reload()).await;
                }
                _ = stop.changed() => return,
            }
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
#[allow(
    clippy::missing_panics_doc,
    clippy::expect_used,
    clippy::must_use_candidate,
    clippy::single_match_else
)]
pub mod testdb {
    //! Writes small MaxMind DB files for tests (IPv4 trees, 24-bit records), so no third-party
    //! database has to live in the repository.

    use std::net::Ipv4Addr;

    /// A value in the `MaxMind` DB data format.
    #[derive(Debug)]
    pub enum Value {
        /// UTF-8 string.
        Str(&'static str),
        /// Unsigned 32-bit integer.
        U32(u32),
        /// Map with string keys.
        Map(Vec<(&'static str, Value)>),
    }

    fn control(out: &mut Vec<u8>, kind: u8, size: usize) {
        // Sizes from 29 to 284 take one extra byte.
        let size = u8::try_from(size).expect("small test values");
        let (head, extra) = if size < 29 {
            (size, None)
        } else {
            (29, Some(size - 29))
        };
        if kind <= 7 {
            out.push((kind << 5) | head);
        } else {
            out.push(head);
            out.push(kind - 7);
        }
        out.extend(extra);
    }

    fn encode(out: &mut Vec<u8>, value: &Value) {
        match value {
            Value::Str(s) => {
                control(out, 2, s.len());
                out.extend_from_slice(s.as_bytes());
            }
            Value::U32(n) => {
                let bytes = n.to_be_bytes();
                let skip = bytes.iter().take_while(|b| **b == 0).count();
                control(out, 6, 4 - skip);
                out.extend_from_slice(&bytes[skip..]);
            }
            Value::Map(entries) => {
                control(out, 7, entries.len());
                for (key, value) in entries {
                    encode(out, &Value::Str(key));
                    encode(out, value);
                }
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Slot {
        Empty,
        Node(usize),
        Data(usize),
    }

    /// A database mapping IPv4 networks to records.
    pub fn build(networks: &[(Ipv4Addr, u8, Value)], database_type: &'static str) -> Vec<u8> {
        let mut data = Vec::new();
        let mut nodes: Vec<[Slot; 2]> = vec![[Slot::Empty; 2]];
        for (addr, prefix, value) in networks {
            let offset = data.len();
            encode(&mut data, value);
            let bits = u32::from(*addr);
            let mut node = 0;
            for depth in 0..*prefix {
                let bit = usize::from(bits >> (31 - depth) & 1 == 1);
                if depth + 1 == *prefix {
                    nodes[node][bit] = Slot::Data(offset);
                } else {
                    node = match nodes[node][bit] {
                        Slot::Node(next) => next,
                        _ => {
                            nodes.push([Slot::Empty; 2]);
                            let next = nodes.len() - 1;
                            nodes[node][bit] = Slot::Node(next);
                            next
                        }
                    };
                }
            }
        }
        let count = nodes.len();
        let mut out = Vec::new();
        for node in &nodes {
            for slot in node {
                let record = match *slot {
                    Slot::Empty => count,
                    Slot::Node(next) => next,
                    Slot::Data(offset) => count + 16 + offset,
                };
                let record = u32::try_from(record).expect("small test tree");
                out.extend_from_slice(&record.to_be_bytes()[1..]);
            }
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        let mut meta = Vec::new();
        control(&mut meta, 7, 9);
        let u16_field = |meta: &mut Vec<u8>, key: &'static str, value: u16| {
            encode(meta, &Value::Str(key));
            let bytes = value.to_be_bytes();
            control(meta, 5, 2);
            meta.extend_from_slice(&bytes);
        };
        encode(&mut meta, &Value::Str("node_count"));
        encode(&mut meta, &Value::U32(u32::try_from(count).expect("small")));
        u16_field(&mut meta, "record_size", 24);
        u16_field(&mut meta, "ip_version", 4);
        u16_field(&mut meta, "binary_format_major_version", 2);
        u16_field(&mut meta, "binary_format_minor_version", 0);
        encode(&mut meta, &Value::Str("database_type"));
        encode(&mut meta, &Value::Str(database_type));
        encode(&mut meta, &Value::Str("languages"));
        control(&mut meta, 11, 0);
        encode(&mut meta, &Value::Str("description"));
        encode(&mut meta, &Value::Map(Vec::new()));
        encode(&mut meta, &Value::Str("build_epoch"));
        control(&mut meta, 9, 1);
        meta.push(1);
        out.extend_from_slice(&meta);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testdb::{Value, build};
    use super::*;

    /// Directory removed after the test.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("opngw-geoip-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn country(code: &'static str) -> Value {
        Value::Map(vec![(
            "country",
            Value::Map(vec![("iso_code", Value::Str(code))]),
        )])
    }

    #[test]
    fn combines_country_and_asn_databases_and_reloads() {
        let dir = TempDir::new();
        let countries = write(
            dir.path(),
            "country.mmdb",
            &build(
                &[
                    ([203, 0, 113, 0].into(), 24, country("DE")),
                    ([198, 51, 100, 0].into(), 24, country("US")),
                ],
                "GeoLite2-Country",
            ),
        );
        let asn = write(
            dir.path(),
            "asn.mmdb",
            &build(
                &[(
                    [203, 0, 113, 0].into(),
                    25,
                    Value::Map(vec![
                        ("autonomous_system_number", Value::U32(64_500)),
                        (
                            "autonomous_system_organization",
                            Value::Str("Example Networks"),
                        ),
                    ]),
                )],
                "GeoLite2-ASN",
            ),
        );
        let geo = GeoIp::open(&[countries.clone(), asn]).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            geo.lookup(ip("203.0.113.9")),
            GeoInfo {
                country: "DE".into(),
                asn: 64_500,
                as_org: "Example Networks".into()
            }
        );
        // Outside the ASN network: country only; mapped IPv6 like IPv4; unknown stays empty.
        assert_eq!(geo.lookup(ip("203.0.113.200")).asn, 0);
        assert_eq!(geo.lookup(ip("::ffff:198.51.100.1")).country, "US");
        assert_eq!(geo.lookup(ip("192.0.2.1")), GeoInfo::default());
        assert_eq!(geo.lookup(ip("2001:db8::1")), GeoInfo::default());

        // A new file replaces the old one; a broken file keeps it.
        std::fs::write(
            &countries,
            build(&[([203, 0, 113, 0].into(), 24, country("fr"))], "x"),
        )
        .unwrap();
        bump(&countries);
        geo.reload();
        assert_eq!(geo.lookup(ip("203.0.113.9")).country, "FR");
        std::fs::write(&countries, b"broken").unwrap();
        bump(&countries);
        geo.reload();
        assert_eq!(geo.lookup(ip("203.0.113.9")).country, "FR");
        assert!(GeoIp::open(&[countries]).is_err());
    }

    #[test]
    fn reads_ipinfo_layout() {
        let dir = TempDir::new();
        let path = write(
            dir.path(),
            "ipinfo.mmdb",
            &build(
                &[(
                    [192, 0, 2, 0].into(),
                    24,
                    Value::Map(vec![
                        ("country_code", Value::Str("CH")),
                        ("asn", Value::Str("AS64501")),
                        ("as_name", Value::Str("Example AG")),
                    ]),
                )],
                "ipinfo lite",
            ),
        );
        let geo = GeoIp::open(&[path]).unwrap();
        let info = geo.lookup("192.0.2.7".parse().unwrap());
        assert_eq!((info.country.as_str(), info.asn), ("CH", 64_501));
        assert_eq!(info.as_org, "Example AG");
    }

    /// Moves the modification time forward (file systems with coarse timestamps).
    fn bump(path: &Path) {
        let file = std::fs::File::options().write(true).open(path).unwrap();
        let later = SystemTime::now() + Duration::from_secs(5);
        file.set_modified(later).unwrap();
    }
}
