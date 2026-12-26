//! The geo databases: where they are, how they get there, and what of them is
//! in use.
//!
//! mihomo compat: component/geodata/init.go, component/mmdb/mmdb.go and
//! component/updater/update_geo.go. Only what something refers to is loaded,
//! and downloaded if there is none. Unlike in mihomo, a database that cannot
//! be had is no reason not to start.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use tokio::time::Instant;
use tracing::{error, info, warn};

use super::geoip::{Asns, Countries};
use super::geosite::Sites;
use crate::config::MiemieConfig;
use crate::resource::http::HttpClient;
use crate::resource::{touch, write_file};

/// mihomo compat: component/updater/update_core.go defaultHttpTimeout.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(90);

/// How long to wait before a missing database is asked for again. This doubles
/// each time, up to an hour.
const FIRST_RETRY: Duration = Duration::from_secs(10);
const LAST_RETRY: Duration = Duration::from_secs(3600);

/// Where to download a database, `geoip`, `mmdb`, `asn` or `geosite`.
///
/// mihomo compat: config.go GeoXUrl with the defaults of DefaultRawConfig.
pub fn url(config: &MiemieConfig, name: &str) -> String {
    let urls = config.geox_url.as_ref();
    match urls.and_then(|urls| urls.get(name)) {
        Some(url) if !url.is_empty() => url.clone(),
        _ => {
            let file = match name {
                "geoip" => "geoip.dat",
                "mmdb" => "geoip.metadb",
                "asn" => "GeoLite2-ASN.mmdb",
                _ => "geosite.dat",
            };
            format!("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/{file}")
        }
    }
}

/// How often the databases are to be updated, if they are.
///
/// mihomo compat: update_geo.go RegisterGeoUpdater.
pub fn update_interval(config: &MiemieConfig) -> Option<Duration> {
    if !config.geo_auto_update {
        return None;
    }
    let hours = config.geo_update_interval;
    if hours <= 0 {
        error!("[GEO] Invalid update interval: {hours}");
        return None;
    }
    Some(Duration::from_secs((hours as u64).saturating_mul(3600)))
}

/// What is looked up in each of the databases.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Lookups {
    /// `lan` is none of them.
    pub countries: BTreeSet<String>,
    pub asns: BTreeSet<String>,
    /// Lists of domains.
    pub sites: BTreeSet<String>,
}

/// The databases as far as they are in use.
pub struct GeoData {
    home_dir: PathBuf,
    countries: Database<Countries>,
    asns: Database<Asns>,
    sites: Database<Sites>,
    /// Everything that was asked for so far.
    lookups: Mutex<Lookups>,
    /// Whether the first attempt to download what is missing is yet to come.
    is_pending: AtomicBool,
    /// Held while databases are being loaded or updated.
    changing: tokio::sync::Mutex<()>,
}

impl GeoData {
    pub fn new(config: &MiemieConfig, home_dir: &Path) -> Self {
        let url = |name| url(config, name);
        Self {
            home_dir: home_dir.to_path_buf(),
            countries: match config.geodata_mode {
                true => Database::new("GeoIP", &["GeoIP.dat"], url("geoip"), Countries::from_dat),
                false => {
                    let files = &["geoip.metadb", "geoip.db", "Country.mmdb"];
                    Database::new("MMDB", files, url("mmdb"), Countries::from_mmdb)
                }
            },
            asns: Database::new(
                "ASN",
                &["ASN.mmdb", "GeoLite2-ASN.mmdb"],
                url("asn"),
                Asns::parse,
            ),
            sites: Database::new("GeoSite", &["GeoSite.dat"], url("geosite"), Sites::parse),
            lookups: Mutex::default(),
            is_pending: AtomicBool::default(),
            changing: tokio::sync::Mutex::default(),
        }
    }

    /// See to it that `more` can be looked up besides what was asked for
    /// before. What is not in the home directory, or broken, is downloaded,
    /// once there is an `http` to do that with. Whether everything is there is
    /// returned.
    pub async fn load(&self, more: Lookups, http: Option<&HttpClient>) -> bool {
        let _changing = self.changing.lock().await;
        let lookups = {
            let mut lookups = self.lookups.lock();
            lookups.countries.extend(more.countries);
            lookups.asns.extend(more.asns);
            lookups.sites.extend(more.sites);
            lookups.clone()
        };
        let home_dir = &self.home_dir;
        let (countries, asns, sites) = tokio::join!(
            self.countries.load(home_dir, &lookups.countries, http),
            self.asns.load(home_dir, &lookups.asns, http),
            self.sites.load(home_dir, &lookups.sites, http),
        );
        let mut is_loaded = true;
        for loaded in [countries, asns, sites] {
            is_loaded &= loaded.unwrap_or_else(|e| {
                error!("{e:#}: until it is there, whatever refers to it matches nothing");
                false
            });
        }
        let is_pending = !is_loaded && http.is_none();
        self.is_pending.store(is_pending, Ordering::Relaxed);
        is_loaded
    }

    /// Whether databases are still on their way for the first time.
    pub fn is_pending(&self) -> bool {
        self.is_pending.load(Ordering::Relaxed)
    }

    /// Download the databases in use anew. On an error they stay as they are.
    ///
    /// mihomo compat: update_geo.go UpdateGeoDatabases.
    pub async fn update(&self, http: &HttpClient) -> Result<()> {
        info!("[GEO] Start updating GEO database");
        let Ok(_changing) = self.changing.try_lock() else {
            bail!("GEO database is updating, skip");
        };
        info!("[GEO] Updating GEO database");
        let lookups = self.lookups.lock().clone();
        let home_dir = &self.home_dir;
        let (countries, asns, sites) = tokio::join!(
            self.countries.update(home_dir, &lookups.countries, http),
            self.asns.update(home_dir, &lookups.asns, http),
            self.sites.update(home_dir, &lookups.sites, http),
        );
        let updated = countries.and(asns).and(sites);
        if let Err(e) = &updated {
            error!("[GEO] update GEO database error: {e:#}");
        }
        updated
    }

    /// Download what is missing until it is there, and everything that is in
    /// use whenever `interval` has passed.
    ///
    /// mihomo compat: update_geo.go RegisterGeoUpdater, which gives up if the
    /// first update of files that are too old fails.
    pub async fn keep_updated(&self, interval: Option<Duration>, http: &HttpClient) {
        let after = |wait| Instant::now().checked_add(wait);
        let mut pause = FIRST_RETRY;
        let mut is_loaded = self.load(Lookups::default(), Some(http)).await;
        let mut update = interval.and_then(|i| after(i.saturating_sub(self.age())));
        loop {
            let retry = (!is_loaded).then(|| after(pause)).flatten();
            let Some(next) = retry.into_iter().chain(update).min() else {
                return;
            };
            tokio::time::sleep_until(next).await;
            if update == Some(next) {
                info!("[GEO] updating database every {interval:?}");
                // What went wrong is in the log.
                is_loaded |= self.update(http).await.is_ok();
                update = interval.and_then(after);
            } else {
                is_loaded = self.load(Lookups::default(), Some(http)).await;
                pause = (2 * pause).min(LAST_RETRY);
            }
        }
    }

    /// How long ago the oldest of the files in use was known to be current.
    fn age(&self) -> Duration {
        let ages = [
            self.countries.age(&self.home_dir),
            self.asns.age(&self.home_dir),
            self.sites.age(&self.home_dir),
        ];
        ages.into_iter().flatten().max().unwrap_or_default()
    }

    /// Whether `ip` is in `country`, in lower case.
    pub fn is_in_country(&self, ip: IpAddr, country: &str) -> bool {
        self.countries
            .ask(|countries| countries.matches(ip, country))
            == Some(true)
    }

    /// See [`Countries::count`].
    pub fn country_size(&self, country: &str) -> usize {
        let count = self.countries.ask(|countries| countries.count(country));
        count.unwrap_or_default()
    }

    /// The number of the autonomous system `ip` belongs to, 0 if there is
    /// none; `None` if there is no database to tell.
    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        self.asns.ask(|asns| asns.number(ip))
    }

    /// Whether `domain` is in the list `reference` stands for.
    pub fn is_in_site(&self, domain: &str, reference: &str) -> bool {
        self.sites.ask(|sites| sites.matches(domain, reference)) == Some(true)
    }

    /// See [`Sites::count`].
    pub fn site_size(&self, reference: &str) -> usize {
        self.sites.ask(|sites| sites.count(reference)).unwrap_or(0)
    }
}

type Parse<T> = fn(Bytes, &BTreeSet<String>) -> Result<T>;

struct Database<T> {
    /// What messages call it.
    name: &'static str,
    /// What its file may be called, in any case. A new one gets the first name.
    files: &'static [&'static str],
    url: String,
    /// Reads what is wanted from the file.
    parse: Parse<T>,
    loaded: RwLock<Option<Loaded<T>>>,
}

struct Loaded<T> {
    wanted: BTreeSet<String>,
    content: T,
}

impl<T> Database<T> {
    fn new(
        name: &'static str,
        files: &'static [&'static str],
        url: String,
        parse: Parse<T>,
    ) -> Self {
        Self {
            name,
            files,
            url,
            parse,
            loaded: RwLock::new(None),
        }
    }

    /// Where the file is, or is to be.
    ///
    /// mihomo compat: constant/path.go MMDB, ASN, GeoIP and GeoSite.
    fn path(&self, home_dir: &Path) -> PathBuf {
        let entries = std::fs::read_dir(home_dir).into_iter().flatten().flatten();
        let file = entries
            .filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_dir()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| {
                self.files
                    .iter()
                    .any(|file| file.eq_ignore_ascii_case(name))
            })
            .min();
        home_dir.join(file.as_deref().unwrap_or(self.files[0]))
    }

    /// Whether all that is `wanted` can be looked up.
    fn covers(&self, wanted: &BTreeSet<String>) -> bool {
        let loaded = self.loaded.read();
        let loaded = loaded.as_ref().map(|loaded| &loaded.wanted);
        wanted.is_empty() || loaded.is_some_and(|loaded| wanted.is_subset(loaded))
    }

    /// See [`GeoData::load`].
    async fn load(
        &self,
        home_dir: &Path,
        wanted: &BTreeSet<String>,
        http: Option<&HttpClient>,
    ) -> Result<bool> {
        if self.covers(wanted) {
            return Ok(true);
        }
        let name = self.name;
        let path = self.path(home_dir);
        match tokio::fs::read(&path).await {
            Ok(content) => match self.set(content.into(), wanted) {
                Ok(()) => {
                    info!("Load {name} file: {}", path.display());
                    return Ok(true);
                }
                Err(e) => warn!("{name} invalid, to be downloaded: {e:#}"),
            },
            Err(e) => info!("Can't find {name}, to be downloaded: {e}"),
        }
        let Some(http) = http else {
            return Ok(false);
        };
        self.download(&path, wanted, http).await?;
        info!("Download {name} finish");
        Ok(true)
    }

    /// See [`GeoData::update`].
    async fn update(
        &self,
        home_dir: &Path,
        wanted: &BTreeSet<String>,
        http: &HttpClient,
    ) -> Result<()> {
        match wanted.is_empty() {
            true => Ok(()),
            false => self.download(&self.path(home_dir), wanted, http).await,
        }
    }

    /// Download the file and put it to use. Only one that makes sense gets to
    /// the disk.
    async fn download(
        &self,
        path: &Path,
        wanted: &BTreeSet<String>,
        http: &HttpClient,
    ) -> Result<()> {
        let name = self.name;
        let content = http
            .get(&self.url, DOWNLOAD_TIMEOUT)
            .await
            .with_context(|| format!("can't download {name} database file"))?;
        ensure!(
            !content.is_empty(),
            "can't download {name} database file: no data"
        );
        let is_known = tokio::fs::read(path).await.is_ok_and(|old| old == content);
        if is_known && self.covers(wanted) {
            // Its age says when it was last known to be current.
            let _ = touch(path);
            return Ok(());
        }
        let content = Bytes::from(content);
        self.set(content.clone(), wanted)
            .with_context(|| format!("invalid {name} database file"))?;
        write_file(path, &content)
            .await
            .with_context(|| format!("can't save {name} database file"))
    }

    fn set(&self, content: Bytes, wanted: &BTreeSet<String>) -> Result<()> {
        let loaded = Loaded {
            content: (self.parse)(content, wanted)?,
            wanted: wanted.clone(),
        };
        *self.loaded.write() = Some(loaded);
        Ok(())
    }

    fn ask<A>(&self, question: impl FnOnce(&T) -> A) -> Option<A> {
        let loaded = self.loaded.read();
        loaded.as_ref().map(|loaded| question(&loaded.content))
    }

    /// The age of the file; `None` if the database is not in use.
    fn age(&self, home_dir: &Path) -> Option<Duration> {
        self.loaded.read().as_ref()?;
        let modified = std::fs::metadata(self.path(home_dir))
            .ok()?
            .modified()
            .ok()?;
        modified.elapsed().ok()
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use serde_json::json;

    use super::super::dat::test_support::file;
    use super::super::geoip::test_support::{mmdb, network};
    use super::super::test_support::{countries, geosite};
    use super::*;
    use crate::resource::http::test_support::Server;

    const HOUR: Duration = Duration::from_secs(3600);

    /// The databases of a config that has `config` besides the URLs, each
    /// with a server of its own.
    struct Sources {
        geoip: Server,
        mmdb: Server,
        asn: Server,
        geosite: Server,
    }

    impl Sources {
        async fn start() -> Self {
            Self {
                geoip: Server::start(file(&[("CN", &[network("1.0.1.0/24")])])).await,
                mmdb: Server::start(countries("1.0.1.0/24")).await,
                asn: Server::start(mmdb(
                    "GeoLite2-ASN",
                    &[("1.1.1.0/24", json!({"autonomous_system_number": 13335}))],
                ))
                .await,
                geosite: Server::start(site("first.example")).await,
            }
        }

        fn databases(&self, config: &str, home_dir: &Path) -> GeoData {
            let [geoip, mmdb, asn, geosite] = self.all().map(|server| server.url("/"));
            let yaml = format!(
                "{config}\ngeox-url: {{geoip: '{geoip}', mmdb: '{mmdb}', asn: '{asn}', geosite: '{geosite}'}}"
            );
            GeoData::new(&MiemieConfig::parse_str(&yaml).unwrap(), home_dir)
        }

        fn all(&self) -> [&Server; 4] {
            [&self.geoip, &self.mmdb, &self.asn, &self.geosite]
        }

        /// How often each was asked.
        fn requests(&self) -> [usize; 4] {
            self.all().map(|server| server.requests().len())
        }
    }

    fn site(domain: &str) -> Vec<u8> {
        geosite(&[("X", domain), ("Y", "y.example")])
    }

    fn sites(references: &[&str]) -> Lookups {
        Lookups {
            sites: references.iter().map(|name| name.to_string()).collect(),
            ..Default::default()
        }
    }

    fn everything() -> Lookups {
        Lookups {
            countries: ["cn".to_string()].into(),
            asns: ["13335".to_string()].into(),
            ..sites(&["x"])
        }
    }

    fn ip(ip: &str) -> IpAddr {
        ip.parse().unwrap()
    }

    fn files(home_dir: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(home_dir).unwrap();
        let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<_> = names.collect();
        names.sort();
        names
    }

    /// Regression: the database for IP-ASN was never downloaded, and with
    /// `geodata-mode: true` the MMDB was used in place of GeoIP.dat.
    #[tokio::test]
    async fn missing_databases_are_downloaded_once() {
        for (config, names, requests) in [
            (
                "{}",
                ["ASN.mmdb", "GeoSite.dat", "geoip.metadb"],
                [0, 1, 1, 1],
            ),
            (
                "geodata-mode: true",
                ["ASN.mmdb", "GeoIP.dat", "GeoSite.dat"],
                [1, 0, 1, 1],
            ),
        ] {
            let home = tempfile::tempdir().unwrap();
            let sources = Sources::start().await;
            let config = config.trim_matches(&['{', '}']);
            let databases = sources.databases(config, home.path());
            // At boot there is nothing to download them with yet.
            assert!(!databases.load(everything(), None).await);
            assert!(databases.is_pending());
            assert_eq!(databases.asn(ip("1.1.1.1")), None);
            assert_eq!(sources.requests(), [0; 4]);

            let http = HttpClient::default();
            assert!(databases.load(Lookups::default(), Some(&http)).await);
            assert!(!databases.is_pending());
            assert_eq!(files(home.path()), names);
            for databases in [databases, sources.databases(config, home.path())] {
                assert!(databases.load(everything(), Some(&http)).await);
                assert!(databases.is_in_country(ip("1.0.1.1"), "cn"));
                assert!(!databases.is_in_country(ip("1.0.2.1"), "cn"));
                assert_eq!(databases.asn(ip("1.1.1.1")), Some(13335));
                assert!(databases.is_in_site("first.example", "x"));
                assert_eq!(databases.site_size("x"), 1);
            }
            assert_eq!(sources.requests(), requests);
        }
    }

    /// Regression: a rule about a country was enough to have the databases of
    /// all domains and all autonomous systems in memory.
    #[tokio::test]
    async fn only_what_is_looked_up_is_loaded() {
        let home = tempfile::tempdir().unwrap();
        let sources = Sources::start().await;
        let http = HttpClient::default();
        let write = |name: &str, content| std::fs::write(home.path().join(name), content).unwrap();
        write("GEOSITE.DAT", site("own.example"));
        write("country.mmdb", countries("1.0.2.0/24"));
        write("asn.mmdb", b"broken".to_vec());

        let databases = sources.databases("", home.path());
        assert!(databases.load(sites(&["x"]), Some(&http)).await);
        assert!(databases.is_in_site("own.example", "x"));
        assert!(!databases.is_in_site("y.example", "y"));
        assert!(!databases.is_in_country(ip("1.0.2.1"), "cn"));
        assert_eq!(databases.asn(ip("1.1.1.1")), None);
        let others = sources.databases("", home.path());
        let china = Lookups {
            countries: ["cn".to_string()].into(),
            ..Default::default()
        };
        assert!(others.load(china, Some(&http)).await);
        assert!(others.is_in_country(ip("1.0.2.1"), "cn"));
        assert!(!others.is_in_site("own.example", "x"));

        // What comes up later is added, from the file as long as there is one.
        assert!(databases.load(sites(&["y"]), Some(&http)).await);
        for (domain, reference) in [("own.example", "x"), ("y.example", "y")] {
            assert!(databases.is_in_site(domain, reference));
        }
        assert_eq!(sources.requests(), [0; 4]);

        // The broken one makes room for a good one.
        assert!(databases.load(everything(), Some(&http)).await);
        assert!(databases.is_in_country(ip("1.0.2.1"), "cn"));
        assert_eq!(databases.asn(ip("1.1.1.1")), Some(13335));
        assert_eq!(sources.requests(), [0, 0, 1, 0]);
        assert_eq!(
            files(home.path()),
            ["GEOSITE.DAT", "asn.mmdb", "country.mmdb"]
        );
    }

    /// Regression: whatever a server sent took the place of the file, also an
    /// error page, and only a reload of the config put it to use.
    ///
    /// mihomo compat: component/updater/update_geo.go.
    #[tokio::test]
    async fn an_update_takes_nothing_but_databases() {
        let home = tempfile::tempdir().unwrap();
        let sources = Sources::start().await;
        let http = HttpClient::default();
        let databases = sources.databases("", home.path());
        // Nothing is in use, so there is nothing to do.
        databases.update(&http).await.unwrap();
        assert_eq!(sources.requests(), [0; 4]);
        databases.load(sites(&["x"]), Some(&http)).await;

        let path = home.path().join("GeoSite.dat");
        let old = SystemTime::now() - 5 * HOUR;
        let set_old = || {
            let file = std::fs::File::options().write(true).open(&path);
            file.unwrap().set_modified(old).unwrap();
        };
        let prefix = "GeoSite database file: ";
        for (status, body, error) in [
            (200, &b"<html>not a database</html>"[..], "invalid "),
            (200, b"", "can't download "),
            (404, b"", "can't download "),
        ] {
            set_old();
            sources.geosite.answer_with(status, body);
            let updated = databases.update(&http).await.unwrap_err();
            assert!(format!("{updated:#}").starts_with(&format!("{error}{prefix}")));
            assert!(databases.is_in_site("first.example", "x"));
            assert_eq!(std::fs::read(&path).unwrap(), site("first.example"));
            assert!(databases.age() > 4 * HOUR);
        }

        // The same again counts as new, though.
        sources.geosite.answer(site("first.example"));
        databases.update(&http).await.unwrap();
        assert!(databases.age() < HOUR);

        sources.geosite.answer(site("second.example"));
        databases.update(&http).await.unwrap();
        assert!(databases.is_in_site("second.example", "x"));
        assert!(!databases.is_in_site("first.example", "x"));
        assert_eq!(std::fs::read(&path).unwrap(), site("second.example"));
        assert_eq!(files(home.path()), ["GeoSite.dat"]);

        let _changing = databases.changing.lock().await;
        let updated = databases.update(&http).await.unwrap_err();
        assert_eq!(updated.to_string(), "GEO database is updating, skip");
    }

    /// Regression: if the download of a database failed, it was missing until
    /// the next reload.
    #[tokio::test]
    async fn a_missing_database_is_asked_for_again() {
        let sources = Sources::start().await;
        sources.geosite.answer_with(503, "later");
        let home = tempfile::tempdir().unwrap();
        let databases = sources.databases("", home.path());
        databases.load(sites(&["x"]), None).await;
        let http = HttpClient::default();
        let time_flies = async {
            while sources.geosite.requests().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            sources.geosite.answer(site("a.example"));
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(1)).await;
                tokio::time::resume();
            }
        };
        tokio::select! {
            () = databases.keep_updated(None, &http) => {}
            () = time_flies => unreachable!(),
        }
        assert!(databases.is_in_site("a.example", "x"));
        assert_eq!(sources.requests(), [0, 0, 0, 2]);
    }

    /// Regression: as long as one of them could not be had, none was updated.
    #[tokio::test]
    async fn a_missing_database_does_not_hold_up_the_others() {
        let sources = Sources::start().await;
        sources.asn.answer_with(404, "gone");
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("GeoSite.dat"), site("own.example")).unwrap();
        let databases = sources.databases("", home.path());
        let lookups = Lookups {
            asns: ["13335".to_string()].into(),
            ..sites(&["x"])
        };
        databases.load(lookups, None).await;
        let http = HttpClient::default();
        let updates = async {
            while sources.geosite.requests().len() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            () = databases.keep_updated(Some(Duration::from_millis(200)), &http) => unreachable!(),
            updates = tokio::time::timeout(Duration::from_secs(10), updates) => updates.unwrap(),
        }
        assert!(databases.is_in_site("first.example", "x"));
    }

    /// Regression: `geo-auto-update` was ignored.
    ///
    /// mihomo compat: update_geo.go RegisterGeoUpdater.
    #[tokio::test]
    async fn old_databases_are_updated_at_once_and_then_every_interval() {
        let sources = Sources::start().await;
        let http = HttpClient::default();
        let interval = Duration::from_millis(400);
        for (age, first) in [(HOUR, Duration::ZERO), (Duration::ZERO, interval)] {
            let home = tempfile::tempdir().unwrap();
            let path = home.path().join("GeoSite.dat");
            std::fs::write(&path, site("own.example")).unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(SystemTime::now() - age).unwrap();
            let databases = sources.databases("", home.path());
            databases.load(sites(&["x"]), None).await;

            let start = std::time::Instant::now();
            let before = sources.geosite.requests().len();
            let mut updates = Vec::new();
            let watch = async {
                while updates.len() < 3 {
                    if sources.geosite.requests().len() > before + updates.len() {
                        updates.push(start.elapsed());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                () = databases.keep_updated(Some(interval), &http) => unreachable!(),
                () = watch => {}
            }
            for (at, update) in updates.iter().enumerate() {
                let due = first + interval * at as u32;
                // Writing takes a while, and so may the machine.
                assert!(*update + interval / 10 >= due && *update < due + 5 * interval);
            }
            assert!(databases.is_in_site("first.example", "x"));
        }

        let config = |yaml: &str| update_interval(&MiemieConfig::parse_str(yaml).unwrap());
        assert_eq!(config("{}"), None);
        assert_eq!(config("geo-auto-update: true"), Some(24 * HOUR));
        assert_eq!(
            config("{geo-auto-update: true, geo-update-interval: 6}"),
            Some(6 * HOUR)
        );
        assert_eq!(
            config("{geo-auto-update: true, geo-update-interval: 0}"),
            None
        );
        assert_eq!(
            config("{geo-auto-update: false, geo-update-interval: 6}"),
            None
        );
    }

    #[test]
    fn databases_come_from_where_the_config_says() {
        let config = MiemieConfig::parse_str("geox-url: {mmdb: 'https://x/y', asn: ''}").unwrap();
        let urls = ["geoip", "mmdb", "asn", "geosite"].map(|name| url(&config, name));
        let default = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/";
        assert_eq!(urls[1], "https://x/y");
        for (url, file) in [
            (&urls[0], "geoip.dat"),
            (&urls[2], "GeoLite2-ASN.mmdb"),
            (&urls[3], "geosite.dat"),
        ] {
            assert_eq!(url.strip_prefix(default), Some(file));
        }
    }
}
