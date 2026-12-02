//! Sonoff (eWeLink) relays in LAN mode: no cloud once their keys are known.
//!
//! Each device answers JSON on HTTP (port 8081): `POST /zeroconf/<command>`
//! with `{sequence, deviceid, selfApikey, data}`. For devices paired with an
//! eWeLink account (not « DIY »), `data` is AES-128-CBC encrypted with
//! `md5(devicekey)`, a random IV and PKCS#7 padding, both base64 (`iv`,
//! `encrypt: true`); the answer to a command carries the new state, encrypted
//! the same way. The key comes from the account (Home Assistant's SonoffLAN
//! keeps it) and is stored in Moli's vault as `key-<deviceid>`; a device
//! without a key is spoken to in clear (DIY mode).
//!
//! The devices announce their state over mDNS (`_ewelink._tcp`), which a
//! container behind a NAT does not hear. So every `poll_seconds` the driver
//! asks each device its TXT record by unicast (a query from a port other than
//! 5353 is answered to that port, which goes through the NAT); `info` (the
//! eWeLink commands give no state) then only says the device is there: any
//! eWeLink answer, even a refusal, means online. A device that answers
//! neither keeps the state its last command reported.
//!
//! Points: `on` for a single relay (`switch`), `on_1`… `on_N` for a device
//! with outlets (`switches`, outlet 0 is `on_1`). Protocol knowledge from
//! SonoffLAN (MIT): no code copied.

pub mod cloud;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt as _, BlockEncrypt as _, KeyInit as _};
use anyhow::{Context as _, bail};
use md5::{Digest as _, Md5};
use moli_core::{Access, Device, DeviceId, Kind, PointSpec, Semantic, Value};
use moli_runtime::{BoxFuture, CommandRequest, Driver, DriverCtx};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};

const DEFAULT_PORT: u16 = 8081;
/// A device's web server answers one request at a time: a busy one resets
/// the connection, and is asked again shortly after.
const TRIES: u32 = 3;
const BETWEEN_TRIES: Duration = Duration::from_millis(200);
/// Unreachable this many polls in a row: offline.
const OFFLINE_AFTER: u32 = 3;
const MAX_CHANNELS: u8 = 4;
const MDNS_PORT: u16 = 5353;
const MDNS_WAIT: Duration = Duration::from_millis(800);
const MDNS_TXT: u16 = 16;

fn default_poll() -> u64 {
    30
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Seconds between two readings (5 to 3600).
    #[serde(default = "default_poll")]
    pub poll_seconds: u64,
    #[serde(rename = "device", default)]
    pub devices: Vec<DeviceConfig>,
    /// The devices `moli-os sonoff import` filed from the eWeLink account
    /// (JSON), added to `device` (a `device` with the same id wins).
    #[serde(default)]
    pub devices_file: Option<std::path::PathBuf>,
}

/// A device the import filed: no key (it is in the vault), an address
/// given by hand or found on the network, none until then.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDevice {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub uiid: u64,
    /// `None`: not a relay Moli drives (kept to say so).
    pub channels: Option<u8>,
    #[serde(default)]
    pub channel_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicesFile {
    pub devices: Vec<FileDevice>,
}

/// What an import files: the devices (addresses already known kept), and
/// the keys for the vault (`key-<id>`).
pub fn merge_import(
    found: Vec<cloud::CloudDevice>,
    existing: Option<&DevicesFile>,
) -> (DevicesFile, Vec<(String, String)>) {
    let mut keys = Vec::new();
    let devices = found
        .into_iter()
        .map(|d| {
            if !d.devicekey.is_empty() {
                keys.push((format!("key-{}", d.id), d.devicekey.clone()));
            }
            let host = existing
                .and_then(|e| e.devices.iter().find(|x| x.id == d.id))
                .and_then(|x| x.host.clone());
            FileDevice {
                id: d.id,
                name: d.name,
                uiid: d.uiid,
                channels: d.channels,
                channel_names: d.channel_names,
                host,
            }
        })
        .collect();
    (DevicesFile { devices }, keys)
}

/// One line per device, for `--summary` and the end of an import.
pub fn import_summary(file: &DevicesFile) -> Vec<String> {
    file.devices
        .iter()
        .map(|d| {
            let kind = match d.channels {
                None => format!("not driven (uiid {})", d.uiid),
                Some(0) => "1 relay".to_owned(),
                Some(n) => format!("{n} outlets"),
            };
            let address = d.host.as_deref().unwrap_or("address to give");
            format!("{} | {} | {kind} | {address}", d.id, d.name)
        })
        .collect()
}

impl Config {
    /// `device` plus the devices file's relays that have an address.
    fn with_file(mut self) -> anyhow::Result<Self> {
        let Some(path) = self.devices_file.clone() else {
            return Ok(self);
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
                "{} is missing: moli-os sonoff import files it",
                path.display()
            ),
            Err(e) => return Err(e.into()),
        };
        let file: DevicesFile = serde_json::from_str(&text)
            .with_context(|| format!("{} is not a Sonoff devices file", path.display()))?;
        for d in file.devices {
            if self.devices.iter().any(|x| x.id == d.id) {
                continue;
            }
            let (Some(channels), Some(host)) = (d.channels, d.host) else {
                continue;
            };
            self.devices.push(DeviceConfig {
                id: d.id,
                host,
                name: Some(d.name).filter(|n| !n.is_empty()),
                channels,
                channel_names: d.channel_names,
            });
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    /// The eWeLink device id (`1000xxxxxx`).
    pub id: String,
    /// Its address, `192.168.x.y` or `192.168.x.y:8081`.
    pub host: String,
    #[serde(default)]
    pub name: Option<String>,
    /// 0: one relay (`switch`); 1 to 4: outlets (`switches`).
    #[serde(default)]
    pub channels: u8,
    /// The outlets' names, in order.
    #[serde(default)]
    pub channel_names: Vec<String>,
}

impl DeviceConfig {
    fn address(&self) -> anyhow::Result<(String, u16)> {
        match self.host.rsplit_once(':') {
            Some((host, port)) => Ok((host.to_owned(), port.parse().context("bad port")?)),
            None => Ok((self.host.clone(), DEFAULT_PORT)),
        }
    }
}

#[derive(Debug)]
pub struct Sonoff {
    config: Config,
    sequence: AtomicU64,
}

impl Sonoff {
    /// # Errors
    /// A polling period out of 5..=3600 s, no device, a device without id or
    /// host, more than four outlets, or the same id twice.
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let config = config.with_file()?;
        if !(5..=3600).contains(&config.poll_seconds) {
            bail!("poll_seconds {}: from 5 to 3600", config.poll_seconds);
        }
        if config.devices.is_empty() {
            bail!(
                "no device with an address: one [[driver.options.device]] per Sonoff, or a devices_file (moli-os sonoff import) with addresses"
            );
        }
        let mut seen = std::collections::HashSet::new();
        for d in &config.devices {
            if d.id.is_empty() || !d.id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                bail!("device id {:?}: letters and digits only", d.id);
            }
            if !seen.insert(d.id.clone()) {
                bail!("device {} declared twice", d.id);
            }
            if d.host.trim().is_empty() {
                bail!("device {}: host is needed", d.id);
            }
            d.address().with_context(|| format!("device {}", d.id))?;
            if d.channels > MAX_CHANNELS {
                bail!("device {}: at most {MAX_CHANNELS} channels", d.id);
            }
        }
        Ok(Self {
            config,
            sequence: AtomicU64::new(0),
        })
    }

    /// Milliseconds now, always above the previous one.
    fn next_sequence(&self) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut previous = self.sequence.load(Ordering::Relaxed);
        loop {
            let next = now.max(previous + 1);
            match self.sequence.compare_exchange_weak(
                previous,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next.to_string(),
                Err(actual) => previous = actual,
            }
        }
    }
}

impl Driver for Sonoff {
    fn kind(&self) -> &'static str {
        "sonoff"
    }

    fn run<'a>(&'a self, ctx: &'a mut DriverCtx) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(run(self, ctx))
    }
}

// ---- protocol (pure) ----

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[must_use]
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in text
        .bytes()
        .filter(|&c| c != b'=' && !c.is_ascii_whitespace())
    {
        let v = u32::try_from(B64.iter().position(|&t| t == c)?).ok()?;
        buf = ((buf << 6) | v) & 0x00FF_FFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xFF).ok()?);
        }
    }
    Some(out)
}

/// The AES key: `md5(devicekey)`.
#[must_use]
pub fn aes_key(devicekey: &str) -> [u8; 16] {
    Md5::digest(devicekey.as_bytes()).into()
}

/// `plain` encrypted (CBC, PKCS#7) with `key` and `iv`.
#[must_use]
pub fn encrypt(plain: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut data = plain.to_vec();
    let pad = 16 - data.len() % 16;
    data.extend(std::iter::repeat_n(u8::try_from(pad).unwrap_or(16), pad));
    let mut previous = *iv;
    for block in data.as_chunks_mut::<16>().0 {
        for (b, p) in block.iter_mut().zip(previous) {
            *b ^= p;
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
        previous = *block;
    }
    data
}

/// `data` decrypted (CBC, PKCS#7) with `key` and `iv`.
pub fn decrypt(data: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> anyhow::Result<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        bail!("encrypted data is not whole blocks");
    }
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut out = data.to_vec();
    let mut previous = *iv;
    for block in out.as_chunks_mut::<16>().0 {
        let encrypted = *block;
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
        for (b, p) in block.iter_mut().zip(previous) {
            *b ^= p;
        }
        previous = encrypted;
    }
    let pad = usize::from(*out.last().context("empty")?);
    if pad == 0
        || pad > 16
        || pad > out.len()
        || !out[out.len() - pad..]
            .iter()
            .all(|&b| usize::from(b) == pad)
    {
        bail!("wrong key (bad padding)");
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

/// The request body: `data` in clear without a key, encrypted with one.
#[must_use]
pub fn request_body(
    sequence: &str,
    deviceid: &str,
    data: &Json,
    key: Option<&[u8; 16]>,
    iv: &[u8; 16],
) -> Json {
    match key {
        None => json!({
            "sequence": sequence,
            "deviceid": deviceid,
            "selfApikey": "123",
            "data": data,
        }),
        Some(key) => json!({
            "sequence": sequence,
            "deviceid": deviceid,
            "selfApikey": "123",
            "iv": base64_encode(iv),
            "encrypt": true,
            "data": base64_encode(&encrypt(data.to_string().as_bytes(), key, iv)),
        }),
    }
}

/// What an answer says: `None` when it carries no state, an error when the
/// device refused.
pub fn answer_params(answer: &Json, key: Option<&[u8; 16]>) -> anyhow::Result<Option<Json>> {
    match answer["error"].as_i64() {
        Some(0) => {}
        Some(code) => bail!(moli_i18n::tr!("pilotes.sonoff.refus", code = code)),
        None => bail!("not an eWeLink answer"),
    }
    match (&answer["data"], answer["iv"].as_str(), key) {
        (Json::String(data), Some(iv), Some(key)) if !data.is_empty() => {
            let iv: [u8; 16] = base64_decode(iv)
                .and_then(|v| v.try_into().ok())
                .context("bad iv")?;
            let data = base64_decode(data).context("bad data")?;
            let mut plain = decrypt(&data, key, &iv)?;
            // Some firmware pads with 0x02 inside the JSON; the RF bridge
            // writes `"rfTrig0"="…"`.
            while plain.last() == Some(&0x02) {
                plain.pop();
            }
            let text = String::from_utf8_lossy(&plain).replace("\"=\"", "\":\"");
            Ok(Some(
                serde_json::from_str(&text).context("decrypted data is not JSON")?,
            ))
        }
        (Json::Object(_), _, _) => Ok(Some(answer["data"].clone())),
        (Json::String(data), None, _) if !data.is_empty() => {
            Ok(serde_json::from_str(data).ok().filter(Json::is_object))
        }
        _ => Ok(None),
    }
}

/// An mDNS query for the TXT record of `eWeLink_<deviceid>._ewelink._tcp.local`.
pub fn mdns_query(id: u16, deviceid: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let instance = format!("eWeLink_{deviceid}");
    for label in [instance.as_str(), "_ewelink", "_tcp", "local"] {
        let bytes = &label.as_bytes()[..label.len().min(63)];
        q.push(u8::try_from(bytes.len()).unwrap_or(63));
        q.extend_from_slice(bytes);
    }
    q.push(0);
    q.extend_from_slice(&MDNS_TXT.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn skip_name(p: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *p.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            p.get(i + 1)?;
            return Some(i + 2);
        }
        i += 1 + usize::from(len);
    }
}

/// The `key=value` pairs of the TXT records in an mDNS answer to query `id`
/// (some responders answer with id 0).
pub fn mdns_txt(packet: &[u8], id: u16) -> Option<HashMap<String, String>> {
    let p = packet;
    let head = p.get(..12)?;
    let answer_id = u16::from_be_bytes([head[0], head[1]]);
    if head[2] & 0x80 == 0 || (answer_id != id && answer_id != 0) {
        return None;
    }
    let count = |at: usize| usize::from(u16::from_be_bytes([head[at], head[at + 1]]));
    let mut i = 12;
    for _ in 0..count(4) {
        i = skip_name(p, i)? + 4;
    }
    let mut out = HashMap::new();
    for _ in 0..count(6) + count(8) + count(10) {
        i = skip_name(p, i)?;
        let record = p.get(i..i + 10)?;
        let kind = u16::from_be_bytes([record[0], record[1]]);
        let len = usize::from(u16::from_be_bytes([record[8], record[9]]));
        let data = p.get(i + 10..i + 10 + len)?;
        i += 10 + len;
        if kind != MDNS_TXT {
            continue;
        }
        let mut j = 0;
        while j < data.len() {
            let l = usize::from(data[j]);
            let entry = data.get(j + 1..j + 1 + l)?;
            if let Some((k, v)) = std::str::from_utf8(entry)
                .ok()
                .and_then(|e| e.split_once('='))
            {
                out.insert(k.to_owned(), v.to_owned());
            }
            j += 1 + l;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The state a TXT record carries (`data1`… `data4`, encrypted with `iv`
/// when `encrypt=true`).
pub fn txt_params<S: std::hash::BuildHasher>(
    txt: &HashMap<String, String, S>,
    key: Option<&[u8; 16]>,
) -> anyhow::Result<Option<Json>> {
    let data: String = (1..=4)
        .filter_map(|n| txt.get(&format!("data{n}")))
        .map(String::as_str)
        .collect();
    if data.is_empty() {
        return Ok(None);
    }
    let mut answer = json!({ "error": 0, "data": data });
    if txt.get("encrypt").is_some_and(|v| v == "true") {
        answer["iv"] = json!(txt.get("iv").context("encrypted TXT without iv")?);
    }
    answer_params(&answer, key)
}

/// The relays a state names: `on` from `switch`, `on_<n>` from `switches`.
#[must_use]
pub fn relays(params: &Json, channels: u8) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    if channels == 0 {
        if let Some(s) = params["switch"].as_str() {
            out.push(("on".to_owned(), s == "on"));
        }
        return out;
    }
    for item in params["switches"].as_array().into_iter().flatten() {
        let (Some(outlet), Some(s)) = (item["outlet"].as_u64(), item["switch"].as_str()) else {
            continue;
        };
        if outlet < u64::from(channels) {
            out.push((format!("on_{}", outlet + 1), s == "on"));
        }
    }
    out
}

/// The command for a point: (`/zeroconf/<path>`, data).
pub fn order_for(key: &str, on: bool, channels: u8) -> Option<(&'static str, Json)> {
    let state = if on { "on" } else { "off" };
    if channels == 0 {
        return (key == "on").then(|| ("switch", json!({ "switch": state })));
    }
    let n: u8 = key.strip_prefix("on_")?.parse().ok()?;
    (1..=channels).contains(&n).then(|| {
        (
            "switches",
            json!({ "switches": [{ "outlet": n - 1, "switch": state }] }),
        )
    })
}

// ---- driver ----

fn device(ctx: &DriverCtx, id: &DeviceId, config: &DeviceConfig) -> Device {
    let point = |key: String, label: String| PointSpec {
        key: key.into(),
        label: label.into(),
        semantic: Semantic::Other,
        kind: Kind::Binary,
        access: Access {
            read: true,
            write: true,
        },
        unit: None,
    };
    let points = if config.channels == 0 {
        vec![point("on".into(), moli_i18n::tr!("pilotes.sonoff.relais"))]
    } else {
        (1..=config.channels)
            .map(|n| {
                let label = config
                    .channel_names
                    .get(usize::from(n - 1))
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| moli_i18n::tr!("pilotes.sonoff.canal", n = n));
                point(format!("on_{n}"), label)
            })
            .collect()
    };
    Device {
        id: id.clone(),
        instance: ctx.instance().clone(),
        native_name: config
            .name
            .clone()
            .unwrap_or_else(|| config.id.clone())
            .into(),
        manufacturer: Some("Sonoff".into()),
        model: None,
        description: None,
        native_room: None,
        members: Vec::new(),
        points,
    }
}

async fn post(host: &str, port: u16, path: &str, body: &Json) -> anyhow::Result<Json> {
    let mut last = None;
    for attempt in 0..TRIES {
        if attempt > 0 {
            tokio::time::sleep(BETWEEN_TRIES).await;
        }
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("/zeroconf/{path}"))
            .header("host", format!("{host}:{port}"))
            .header("content-type", "application/json")
            .header("connection", "close")
            .body(http_body_util::Full::new(moli_net::Body::from(
                body.to_string(),
            )))?;
        match moli_net::plain(host, port, request).await {
            Ok((status, bytes)) if status.is_success() => {
                return serde_json::from_slice(&bytes).context("the answer is not JSON");
            }
            Ok((status, _)) => last = Some(anyhow::anyhow!("HTTP {status}")),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no answer")))
}

fn random_iv() -> anyhow::Result<[u8; 16]> {
    let mut iv = [0u8; 16];
    SystemRandom::new()
        .fill(&mut iv)
        .map_err(|_| anyhow::anyhow!("no randomness"))?;
    Ok(iv)
}

struct Unit {
    config: DeviceConfig,
    id: DeviceId,
    key: Option<[u8; 16]>,
    failures: u32,
    online: Option<bool>,
    /// Whether the unicast mDNS answer was already logged (yes or no).
    mdns_told: Option<bool>,
}

impl Sonoff {
    async fn send(&self, unit: &Unit, path: &str, data: &Json) -> anyhow::Result<Option<Json>> {
        let (host, port) = unit.config.address()?;
        let body = request_body(
            &self.next_sequence(),
            &unit.config.id,
            data,
            unit.key.as_ref(),
            &random_iv()?,
        );
        let answer = post(&host, port, path, &body).await?;
        answer_params(&answer, unit.key.as_ref())
    }

    /// `info`, to know the device is there: any eWeLink answer, even a
    /// refusal (single relays say 422), means it is.
    async fn reach(&self, unit: &Unit) -> anyhow::Result<Option<Json>> {
        let (host, port) = unit.config.address()?;
        let body = request_body(
            &self.next_sequence(),
            &unit.config.id,
            &json!({}),
            unit.key.as_ref(),
            &random_iv()?,
        );
        let answer = post(&host, port, "info", &body).await?;
        if answer["error"].as_i64().is_none() {
            bail!("not an eWeLink answer");
        }
        Ok(answer_params(&answer, unit.key.as_ref()).ok().flatten())
    }

    /// The device's TXT record, asked by unicast mDNS.
    async fn ask_txt(&self, unit: &Unit) -> Option<HashMap<String, String>> {
        let (host, _) = unit.config.address().ok()?;
        let ip: IpAddr = host.parse().ok()?;
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .ok()?;
        let id = u16::try_from(self.next_sequence().parse::<u64>().ok()? % 65_521).ok()? + 1;
        let query = mdns_query(id, &unit.config.id);
        let mut buf = [0u8; 2048];
        for _ in 0..2 {
            socket.send_to(&query, (ip, MDNS_PORT)).await.ok()?;
            let deadline = tokio::time::Instant::now() + MDNS_WAIT;
            while let Ok(Ok((n, _))) =
                tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await
            {
                if let Some(txt) = mdns_txt(&buf[..n], id)
                    && txt.get("id").is_none_or(|v| v == &unit.config.id)
                {
                    return Some(txt);
                }
            }
        }
        None
    }
}

fn publish(ctx: &DriverCtx, unit: &Unit, params: &Json) {
    for (key, on) in relays(params, unit.config.channels) {
        ctx.set_state(&unit.id, &key, Value::Bool(on));
    }
}

fn availability(ctx: &DriverCtx, unit: &mut Unit, online: bool) {
    if unit.online != Some(online) {
        unit.online = Some(online);
        ctx.set_availability(&unit.id, online);
    }
}

async fn poll(sonoff: &Sonoff, ctx: &DriverCtx, unit: &mut Unit) {
    let txt = sonoff.ask_txt(unit).await;
    let state = txt.as_ref().map(|t| txt_params(t, unit.key.as_ref()));
    let heard = matches!(state, Some(Ok(Some(_))));
    if unit.mdns_told != Some(heard) {
        unit.mdns_told = Some(heard);
        match &state {
            Some(Err(e)) => {
                tracing::info!(instance = %ctx.instance(), device = %unit.config.id, error = %format!("{e:#}"), "sonoff state over mDNS unreadable");
            }
            _ => {
                tracing::info!(instance = %ctx.instance(), device = %unit.config.id, heard, "sonoff state over unicast mDNS");
            }
        }
    }
    if let Some(Ok(Some(params))) = state {
        unit.failures = 0;
        availability(ctx, unit, true);
        publish(ctx, unit, &params);
        return;
    }
    match sonoff.reach(unit).await {
        Ok(params) => {
            unit.failures = 0;
            availability(ctx, unit, true);
            if let Some(params) = params {
                publish(ctx, unit, &params);
            }
        }
        Err(e) => {
            unit.failures = unit.failures.saturating_add(1);
            if unit.failures == 1 {
                tracing::info!(instance = %ctx.instance(), device = %unit.config.id, error = %format!("{e:#}"), "sonoff device did not answer");
            }
            if unit.failures == OFFLINE_AFTER {
                tracing::warn!(instance = %ctx.instance(), device = %unit.config.id, error = %format!("{e:#}"), "sonoff device unreachable");
                availability(ctx, unit, false);
            }
        }
    }
}

async fn order(
    sonoff: &Sonoff,
    ctx: &DriverCtx,
    units: &mut [Unit],
    command: &CommandRequest,
) -> Result<(), String> {
    let Some(unit) = units.iter_mut().find(|u| u.id == command.device.id) else {
        return Err(moli_i18n::tr!("pilotes.sonoff.inconnu"));
    };
    let Value::Bool(on) = command.value else {
        return Err(moli_i18n::tr!(
            "pilotes.sonoff.lecture_seule",
            point = command.key
        ));
    };
    let Some((path, data)) = order_for(&command.key, on, unit.config.channels) else {
        return Err(moli_i18n::tr!(
            "pilotes.sonoff.lecture_seule",
            point = command.key
        ));
    };
    match sonoff.send(unit, path, &data).await {
        Ok(params) => {
            unit.failures = 0;
            availability(ctx, unit, true);
            match params {
                Some(params) => publish(ctx, unit, &params),
                // No state in the answer: the device obeyed (error 0).
                None => ctx.set_state(&unit.id, &command.key, Value::Bool(on)),
            }
            Ok(())
        }
        Err(e) => Err(format!("{e:#}")),
    }
}

async fn run(sonoff: &Sonoff, ctx: &mut DriverCtx) -> anyhow::Result<()> {
    let mut units: Vec<Unit> = sonoff
        .config
        .devices
        .iter()
        .map(|d| {
            let key = ctx.secret(&format!("key-{}", d.id)).map(|k| aes_key(k.trim()));
            let id = ctx.device_id(&d.id);
            ctx.upsert_device(device(ctx, &id, d));
            if key.is_none() {
                tracing::info!(instance = %ctx.instance(), device = %d.id, "sonoff device without a key: spoken to in clear (DIY mode)");
            }
            Unit {
                config: d.clone(),
                id,
                key,
                failures: 0,
                online: None,
                mdns_told: None,
            }
        })
        .collect();
    ctx.ready();
    let every = Duration::from_secs(sonoff.config.poll_seconds);
    loop {
        for unit in &mut units {
            poll(sonoff, ctx, unit).await;
        }
        let deadline = tokio::time::Instant::now() + every;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => break,
                command = ctx.next_command() => {
                    let Some(command) = command else { return Ok(()) };
                    let result = order(sonoff, ctx, &mut units, &command).await;
                    command.reply(result);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "00000000-0000-4000-8000-000000000000";

    fn config(devices: Vec<DeviceConfig>) -> Config {
        Config {
            poll_seconds: 30,
            devices,
            devices_file: None,
        }
    }

    fn dev(id: &str, channels: u8) -> DeviceConfig {
        DeviceConfig {
            id: id.into(),
            host: "192.168.77.20".into(),
            name: None,
            channels,
            channel_names: Vec::new(),
        }
    }

    #[test]
    fn base64_goes_both_ways() {
        for text in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            let enc = base64_encode(text.as_bytes());
            assert_eq!(base64_decode(&enc).unwrap(), text.as_bytes(), "{text}");
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert!(base64_decode("Zm8*").is_none());
    }

    #[test]
    fn the_key_is_the_md5_of_the_devicekey() {
        // md5("abc"), the RFC 1321 test vector.
        assert_eq!(
            aes_key("abc"),
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );
    }

    #[test]
    fn aes_cbc_matches_the_nist_vector() {
        // NIST SP 800-38A, F.2.1 CBC-AES128.Encrypt, first block.
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let plain = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let out = encrypt(&plain, &key, &iv);
        assert_eq!(
            &out[..16],
            &[
                0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9,
                0x19, 0x7d
            ]
        );
        assert_eq!(out.len(), 32, "a whole block of padding after a full block");
        assert_eq!(decrypt(&out, &key, &iv).unwrap(), plain);
        assert!(decrypt(&out, &aes_key("autre"), &iv).is_err());
    }

    #[test]
    fn an_encrypted_request_and_its_answer_round_trip() {
        let key = aes_key(KEY);
        let iv = [7u8; 16];
        let data = json!({"switches": [{"outlet": 2, "switch": "on"}]});
        let body = request_body("1700000000000", "1000aaaaaa", &data, Some(&key), &iv);
        assert_eq!(body["encrypt"], true);
        assert_eq!(body["selfApikey"], "123");
        assert_eq!(body["iv"], base64_encode(&iv));
        let back = decrypt(
            &base64_decode(body["data"].as_str().unwrap()).unwrap(),
            &key,
            &iv,
        )
        .unwrap();
        assert_eq!(serde_json::from_slice::<Json>(&back).unwrap(), data);
        // The device answers with its state, encrypted the same way.
        let state = br#"{"switches":[{"switch":"on","outlet":0},{"switch":"off","outlet":1}]}"#;
        let answer = json!({
            "seq": 12, "error": 0,
            "iv": base64_encode(&iv),
            "data": base64_encode(&encrypt(state, &key, &iv)),
        });
        let params = answer_params(&answer, Some(&key)).unwrap().unwrap();
        assert_eq!(
            relays(&params, 2),
            vec![("on_1".to_owned(), true), ("on_2".to_owned(), false)]
        );
    }

    #[test]
    fn a_clear_request_has_no_iv() {
        let body = request_body("1", "1000aaaaaa", &json!({"switch": "off"}), None, &[0; 16]);
        assert_eq!(body["data"]["switch"], "off");
        assert!(body.get("iv").is_none());
    }

    #[test]
    fn answers_without_state_or_refused() {
        assert_eq!(
            answer_params(&json!({"seq": 1, "error": 0}), None).unwrap(),
            None
        );
        assert!(answer_params(&json!({"seq": 1, "error": 400}), None).is_err());
        assert!(answer_params(&json!({"foo": 1}), None).is_err());
        let clear = json!({"error": 0, "data": "{\"switch\":\"on\"}"});
        let params = answer_params(&clear, None).unwrap().unwrap();
        assert_eq!(relays(&params, 0), vec![("on".to_owned(), true)]);
    }

    #[test]
    fn trailing_padding_bytes_and_the_rf_bridge_quirk_are_mended() {
        let key = aes_key(KEY);
        let iv = [1u8; 16];
        let mut state = br#"{"rfTrig0"="2026-12-02T00:00:00.000Z","switch":"on"}"#.to_vec();
        state.extend([2, 2]);
        let answer = json!({"error": 0, "iv": base64_encode(&iv), "data": base64_encode(&encrypt(&state, &key, &iv))});
        let params = answer_params(&answer, Some(&key)).unwrap().unwrap();
        assert_eq!(params["switch"], "on");
    }

    #[test]
    fn relays_and_orders() {
        let one = json!({"switch": "off", "startup": "stay"});
        assert_eq!(relays(&one, 0), vec![("on".to_owned(), false)]);
        let four = json!({"switches": [
            {"switch": "on", "outlet": 0}, {"switch": "off", "outlet": 1},
            {"switch": "on", "outlet": 3}, {"switch": "on", "outlet": 5}
        ]});
        assert_eq!(
            relays(&four, 4),
            vec![
                ("on_1".to_owned(), true),
                ("on_2".to_owned(), false),
                ("on_4".to_owned(), true)
            ]
        );
        assert_eq!(
            order_for("on", true, 0),
            Some(("switch", json!({"switch": "on"})))
        );
        assert_eq!(
            order_for("on_3", false, 4),
            Some((
                "switches",
                json!({"switches": [{"outlet": 2, "switch": "off"}]})
            ))
        );
        assert_eq!(order_for("on_5", true, 4), None);
        assert_eq!(order_for("on_1", true, 0), None);
        assert_eq!(order_for("on", true, 2), None);
    }

    /// An mDNS answer: the question echoed, a PTR, then the TXT record
    /// whose name points back at the question (compression).
    fn answer(id: u16, entries: &[&str]) -> Vec<u8> {
        let q = mdns_query(id, "1000aaaaaa");
        let mut p = q[..12].to_vec();
        p[2] = 0x84;
        p[6..8].copy_from_slice(&2u16.to_be_bytes());
        p.extend_from_slice(&q[12..]);
        // PTR _ewelink._tcp.local -> the instance (pointer to offset 12).
        p.extend_from_slice(&[0xC0, 12 + 1 + 18]);
        p.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120, 0, 2, 0xC0, 12]);
        let mut txt = Vec::new();
        for e in entries {
            txt.push(u8::try_from(e.len()).unwrap());
            txt.extend_from_slice(e.as_bytes());
        }
        p.extend_from_slice(&[0xC0, 12, 0, 16, 0x80, 1, 0, 0, 0, 120]);
        p.extend_from_slice(&u16::try_from(txt.len()).unwrap().to_be_bytes());
        p.extend_from_slice(&txt);
        p
    }

    #[test]
    fn the_mdns_query_asks_the_txt_record() {
        let q = mdns_query(0x1234, "1000aaaaaa");
        assert_eq!(&q[..6], &[0x12, 0x34, 0, 0, 0, 1]);
        assert_eq!(&q[12..31], b"\x12eWeLink_1000aaaaaa");
        assert!(q.ends_with(b"\x05local\x00\x00\x10\x00\x01"));
    }

    #[test]
    fn a_txt_answer_gives_the_state() {
        let key = aes_key(KEY);
        let iv = [9u8; 16];
        let state = br#"{"switches":[{"switch":"on","outlet":2}]}"#;
        let data = base64_encode(&encrypt(state, &key, &iv));
        let (a, b) = data.split_at(10);
        let entries = [
            "id=1000aaaaaa".to_owned(),
            "encrypt=true".to_owned(),
            format!("iv={}", base64_encode(&iv)),
            format!("data1={a}"),
            format!("data2={b}"),
        ];
        let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
        let txt = mdns_txt(&answer(77, &entries), 77).unwrap();
        assert_eq!(txt["id"], "1000aaaaaa");
        let params = txt_params(&txt, Some(&key)).unwrap().unwrap();
        assert_eq!(relays(&params, 4), vec![("on_3".to_owned(), true)]);
        assert!(
            mdns_txt(&answer(77, &entries), 78).is_none(),
            "another query"
        );
        assert!(
            mdns_txt(&answer(77, &entries)[..40], 77).is_none(),
            "cut short"
        );
    }

    #[test]
    fn a_clear_txt_answer_gives_the_state() {
        let txt = mdns_txt(&answer(5, &["data1={\"switch\":\"off\"}"]), 5).unwrap();
        let params = txt_params(&txt, None).unwrap().unwrap();
        assert_eq!(relays(&params, 0), vec![("on".to_owned(), false)]);
        assert!(txt_params(&HashMap::new(), None).unwrap().is_none());
    }

    #[test]
    fn an_import_keeps_the_known_addresses_and_files_the_keys() {
        let found = vec![
            cloud::CloudDevice {
                id: "1000aaaaaa".into(),
                name: "Tv".into(),
                uiid: 4,
                channels: Some(4),
                channel_names: vec!["a".into(), "b".into(), "c".into(), "d".into()],
                devicekey: "k1".into(),
            },
            cloud::CloudDevice {
                id: "1000bbbbbb".into(),
                name: "RF".into(),
                uiid: 28,
                channels: None,
                channel_names: Vec::new(),
                devicekey: "k2".into(),
            },
        ];
        let before = DevicesFile {
            devices: vec![FileDevice {
                id: "1000aaaaaa".into(),
                name: "old".into(),
                uiid: 4,
                channels: Some(4),
                channel_names: Vec::new(),
                host: Some("192.168.77.20".into()),
            }],
        };
        let (file, keys) = merge_import(found, Some(&before));
        assert_eq!(file.devices[0].host.as_deref(), Some("192.168.77.20"));
        assert_eq!(file.devices[0].name, "Tv");
        assert_eq!(file.devices[1].host, None);
        assert_eq!(
            keys,
            [
                ("key-1000aaaaaa".to_owned(), "k1".to_owned()),
                ("key-1000bbbbbb".to_owned(), "k2".to_owned())
            ]
        );
        let lines = import_summary(&file);
        assert!(lines[0].contains("4 outlets") && lines[0].contains("192.168.77.20"));
        assert!(lines[1].contains("not driven (uiid 28)") && lines[1].contains("address to give"));
    }

    #[test]
    fn the_devices_file_adds_the_relays_with_an_address() {
        let dir = std::env::temp_dir().join(format!("moli-sonoff-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sonoff.json");
        let file = DevicesFile {
            devices: vec![
                FileDevice {
                    id: "1000aaaaaa".into(),
                    name: "Tv".into(),
                    uiid: 4,
                    channels: Some(4),
                    channel_names: Vec::new(),
                    host: Some("192.168.77.21".into()),
                },
                FileDevice {
                    id: "1000bbbbbb".into(),
                    name: "Sans adresse".into(),
                    uiid: 1,
                    channels: Some(0),
                    channel_names: Vec::new(),
                    host: None,
                },
                FileDevice {
                    id: "1000cccccc".into(),
                    name: "RF".into(),
                    uiid: 28,
                    channels: None,
                    channel_names: Vec::new(),
                    host: Some("192.168.77.22".into()),
                },
                FileDevice {
                    id: "1000dddddd".into(),
                    name: "Doublon".into(),
                    uiid: 1,
                    channels: Some(0),
                    channel_names: Vec::new(),
                    host: Some("192.168.77.23".into()),
                },
            ],
        };
        std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
        let mut c = config(vec![dev("1000dddddd", 0)]);
        c.devices_file = Some(path.clone());
        let s = Sonoff::new(c).unwrap();
        let ids: Vec<&str> = s.config.devices.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, ["1000dddddd", "1000aaaaaa"]);
        assert_eq!(
            s.config.devices[0].host, "192.168.77.20",
            "the configuration wins"
        );
        let mut missing = config(Vec::new());
        missing.devices_file = Some(dir.join("absent.json"));
        assert!(Sonoff::new(missing).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_wrong_configuration_is_refused() {
        assert!(Sonoff::new(config(vec![dev("1000aaaaaa", 0)])).is_ok());
        assert!(Sonoff::new(config(vec![])).is_err());
        assert!(Sonoff::new(config(vec![dev("1000aaaaaa", 5)])).is_err());
        assert!(Sonoff::new(config(vec![dev("1000aaaaaa", 0), dev("1000aaaaaa", 2)])).is_err());
        assert!(Sonoff::new(config(vec![dev("../x", 0)])).is_err());
        let mut bad_port = dev("1000aaaaaa", 0);
        bad_port.host = "192.168.77.20:port".into();
        assert!(Sonoff::new(config(vec![bad_port])).is_err());
        let mut slow = config(vec![dev("1000aaaaaa", 0)]);
        slow.poll_seconds = 1;
        assert!(Sonoff::new(slow).is_err());
    }

    #[test]
    fn the_sequence_always_grows() {
        let s = Sonoff::new(config(vec![dev("1000aaaaaa", 0)])).unwrap();
        let a: u64 = s.next_sequence().parse().unwrap();
        let b: u64 = s.next_sequence().parse().unwrap();
        assert!(b > a);
    }

    #[test]
    fn an_address_with_or_without_its_port() {
        let mut d = dev("1000aaaaaa", 0);
        assert_eq!(d.address().unwrap(), ("192.168.77.20".to_owned(), 8081));
        d.host = "192.168.77.21:8082".into();
        assert_eq!(d.address().unwrap(), ("192.168.77.21".to_owned(), 8082));
    }
}
