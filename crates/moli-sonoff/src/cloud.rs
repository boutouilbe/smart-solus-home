//! The eWeLink cloud (CoolKit open platform, API v2), asked once at import:
//! the account's devices, their names, outlets and `devicekey` (the LAN key).
//! Nothing here runs while Moli serves: the relays are spoken to on the LAN.
//!
//! The login is the platform's OAuth 2.0 page, for an application created in
//! the eWeLink developer centre (dev.ewelink.cc; free for the Sonoff brand):
//! its `app_id` and `app_secret` sit in the vault. The person logs in on
//! eWeLink's own page; Moli never sees the password. Requests carry
//! `Authorization: Sign <base64 HMAC-SHA256(app_secret, body)>` before the
//! login, `Bearer <access token>` after. Protocol knowledge from the
//! platform's documentation and the MIT-licensed `ewelink-api-next`; no code
//! taken.

use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Context as _, bail};
use http::{Method, Request};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};

const LOGIN_PAGE: &str = "https://c2ccdn.coolkit.cc/oauth/index.html";
const PAGE: u32 = 30;
const LIMIT: Duration = Duration::from_secs(15);

/// The application of the eWeLink developer centre Moli logs in through.
#[derive(Clone, Debug)]
pub struct App {
    pub id: String,
    pub secret: String,
}

/// `base64(HMAC-SHA256(secret, message))`, the platform's signature.
pub fn sign(secret: &str, message: &str) -> String {
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        message.as_bytes(),
    );
    crate::base64_encode(tag.as_ref())
}

fn query_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn query_unescape(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match u8::from_str_radix(&value[i + 1..i + 3], 16) {
                Ok(b) => {
                    out.push(b);
                    i += 3;
                    continue;
                }
                Err(_) => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The eWeLink login page for `app`, back to `redirect` with a code.
pub fn login_url(app: &App, redirect: &str, state: &str, seq: u64, nonce: &str) -> String {
    let authorization = sign(&app.secret, &format!("{}_{seq}", app.id));
    format!(
        "{LOGIN_PAGE}?clientId={}&redirectUrl={}&grantType=authorization_code&state={}&nonce={}&seq={seq}&authorization={}",
        query_escape(&app.id),
        query_escape(redirect),
        query_escape(state),
        query_escape(nonce),
        query_escape(&authorization),
    )
}

/// The code and region of the address eWeLink sent the browser back to.
pub fn callback(url: &str) -> anyhow::Result<(String, String)> {
    let query = url.split_once('?').map_or(url, |(_, q)| q);
    let query = query.split('#').next().unwrap_or(query);
    let (mut code, mut region) = (None, None);
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "code" => code = Some(query_unescape(v)),
            "region" => region = Some(query_unescape(v)),
            _ => {}
        }
    }
    let code = code
        .filter(|c| !c.is_empty())
        .context("no code in the address")?;
    let region = region
        .filter(|r| !r.is_empty())
        .context("no region in the address")?;
    if !region.bytes().all(|b| b.is_ascii_lowercase()) {
        bail!("region {region:?}: unexpected");
    }
    Ok((code, region))
}

/// The API host of a region (`eu`, `us`, `as`, `cn`).
pub fn api_host(region: &str) -> String {
    let tld = if region == "cn" { "cn" } else { "cc" };
    format!("{region}-apia.coolkit.{tld}")
}

/// A device as the import files it (its key goes to the vault).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDevice {
    pub id: String,
    pub name: String,
    pub uiid: u64,
    /// 0: one relay; 1 to 4: outlets. `None`: not a relay Moli drives.
    pub channels: Option<u8>,
    pub channel_names: Vec<String>,
    #[serde(skip)]
    pub devicekey: String,
}

/// How many outlets a model has (its `uiid`), from what the account says.
pub fn channels(uiid: u64, params: &Json) -> Option<u8> {
    match uiid {
        1 | 6 | 14 | 24 | 27 | 32 | 77 | 78 | 81 | 107 | 112 | 138 => Some(0),
        2 | 7 | 29 => Some(2),
        3 | 8 | 30 => Some(3),
        4 | 9 | 31 => Some(4),
        _ if params["switch"].is_string() && !params["switches"].is_array() => Some(0),
        _ => None,
    }
}

/// The devices of one page of `GET /v2/device/thing` (groups left out).
pub fn things(data: &Json) -> Vec<CloudDevice> {
    let empty = Vec::new();
    data["thingList"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter(|t| matches!(t["itemType"].as_u64(), Some(1 | 2)))
        .filter_map(|t| {
            let d = &t["itemData"];
            let id = d["deviceid"].as_str()?.to_owned();
            let uiid = d["extra"]["uiid"].as_u64().unwrap_or(0);
            let channels = channels(uiid, &d["params"]);
            let names = &d["tags"]["ck_channel_name"];
            let channel_names = (0..channels.unwrap_or(0))
                .map(|n| {
                    names[n.to_string()]
                        .as_str()
                        .unwrap_or_default()
                        .trim()
                        .to_owned()
                })
                .collect();
            Some(CloudDevice {
                id,
                name: d["name"].as_str().unwrap_or_default().trim().to_owned(),
                uiid,
                channels,
                channel_names,
                devicekey: d["devicekey"].as_str().unwrap_or_default().to_owned(),
            })
        })
        .collect()
}

async fn call(
    host: &str,
    request: Request<http_body_util::Full<moli_net::Body>>,
) -> anyhow::Result<Json> {
    let (_, body) = moli_net::web(host, 443, true, request, LIMIT, 4 << 20).await?;
    let answer: Json = serde_json::from_slice(&body).context("eWeLink: not JSON")?;
    match answer["error"].as_i64() {
        Some(0) => Ok(answer["data"].clone()),
        code => bail!(
            "eWeLink {}: {}",
            code.map_or_else(|| "?".to_owned(), |c| c.to_string()),
            answer["msg"].as_str().unwrap_or("refused")
        ),
    }
}

fn nonce() -> String {
    let mut bytes = [0u8; 6];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The account's devices: the login code exchanged for a token, then every
/// page of the thing list.
pub async fn import(
    app: &App,
    redirect: &str,
    code: &str,
    region: &str,
) -> anyhow::Result<Vec<CloudDevice>> {
    let host = api_host(region);
    let body = json!({ "code": code, "redirectUrl": redirect, "grantType": "authorization_code" });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v2/user/oauth/token")
        .header("X-CK-Appid", &app.id)
        .header("X-CK-Nonce", nonce())
        .header(
            "Authorization",
            format!("Sign {}", sign(&app.secret, &body.to_string())),
        );
    let token = call(&host, moli_net::json_body(request, &body)?)
        .await
        .context("the login code was refused (it lasts a few minutes, and only once)")?;
    let access = token["accessToken"]
        .as_str()
        .context("eWeLink gave no access token")?
        .to_owned();
    let mut devices = Vec::new();
    let mut begin: i64 = -9_999_999;
    loop {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/v2/device/thing?num={PAGE}&beginIndex={begin}"))
            .header("X-CK-Appid", &app.id)
            .header("X-CK-Nonce", nonce())
            .header("Authorization", format!("Bearer {access}"));
        let data = call(&host, moli_net::empty(request)?).await?;
        let page = data["thingList"].as_array().map_or(0, Vec::len);
        devices.extend(things(&data));
        let total = data["total"].as_u64().unwrap_or(0);
        let last = data["thingList"]
            .as_array()
            .and_then(|l| l.last())
            .and_then(|t| t["index"].as_i64());
        match last {
            Some(index) if page > 0 && (devices.len() as u64) < total && index != begin => {
                begin = index;
            }
            _ => break,
        }
    }
    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signature_is_the_rfc_4231_hmac_in_base64() {
        assert_eq!(
            sign("Jefe", "what do ya want for nothing?"),
            "W9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM="
        );
    }

    #[test]
    fn the_login_page_carries_the_signed_client() {
        let app = App {
            id: "Jefe".into(),
            secret: "Jefe".into(),
        };
        let url = login_url(
            &app,
            "https://example.com/cb?x=1",
            "sonoff",
            1_700_000_000_000,
            "ab12",
        );
        assert!(url.starts_with("https://c2ccdn.coolkit.cc/oauth/index.html?clientId=Jefe&"));
        assert!(url.contains("redirectUrl=https%3A%2F%2Fexample.com%2Fcb%3Fx%3D1&"));
        assert!(url.contains("&seq=1700000000000&"));
        let expected = query_escape(&sign("Jefe", "Jefe_1700000000000"));
        assert!(url.ends_with(&format!("&authorization={expected}")));
    }

    #[test]
    fn the_callback_gives_code_and_region() {
        assert_eq!(
            callback("https://example.com/cb?code=a%2Bb&region=eu&state=sonoff").unwrap(),
            ("a+b".to_owned(), "eu".to_owned())
        );
        assert!(callback("https://example.com/cb?region=eu").is_err());
        assert!(callback("https://example.com/cb?code=x&region=e%2Fu").is_err());
        assert_eq!(api_host("eu"), "eu-apia.coolkit.cc");
        assert_eq!(api_host("cn"), "cn-apia.coolkit.cn");
    }

    #[test]
    fn the_thing_list_gives_the_relays() {
        let data = json!({ "total": 4, "thingList": [
            { "itemType": 1, "index": 3, "itemData": {
                "deviceid": "1000aaaaaa", "name": " Tv + Ext ", "devicekey": "k1",
                "extra": { "uiid": 4 }, "params": { "switches": [] },
                "tags": { "ck_channel_name": { "0": "Strip", "1": "Projecteurs ", "2": "Terrasse" } } } },
            { "itemType": 2, "index": 2, "itemData": {
                "deviceid": "1000bbbbbb", "name": "Encens", "devicekey": "k2",
                "extra": { "uiid": 1 }, "params": { "switch": "off" } } },
            { "itemType": 1, "index": 1, "itemData": {
                "deviceid": "1000cccccc", "name": "RF", "devicekey": "k3",
                "extra": { "uiid": 28 }, "params": {} } },
            { "itemType": 3, "index": 0, "itemData": { "id": "group" } }
        ]});
        let list = things(&data);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].name, "Tv + Ext");
        assert_eq!(list[0].channels, Some(4));
        assert_eq!(
            list[0].channel_names,
            ["Strip", "Projecteurs", "Terrasse", ""]
        );
        assert_eq!(list[0].devicekey, "k1");
        assert_eq!(list[1].channels, Some(0));
        assert!(list[1].channel_names.is_empty());
        assert_eq!(list[2].channels, None, "an RF bridge is not a relay");
    }
}
