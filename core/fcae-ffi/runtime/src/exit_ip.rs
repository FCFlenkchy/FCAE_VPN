//! Public exit-IP lookup for the Home card.
//!
//! The fetch lives in the core, not in the UI shell: the shell asks once per
//! tunnel through `fcae_fetch_exit_ip` and paints the answer, but never speaks
//! HTTP of its own. Cloudflare's trace endpoint answers over HTTPS with a few
//! hundred bytes of `key=value` lines -- the address a peer sees and the ISO
//! country behind the flag. Two family-forced echo endpoints fill in the other
//! address family: each name resolves to one family only, so whichever
//! address the connection used is the one reported. A family the network
//! cannot reach comes back empty and the card prints a dash for it.

use std::net::IpAddr;
use std::time::Duration;

/// `ip=` and `loc=` come back on lines of their own; nothing else in the
/// response is read.
const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
/// A-only and AAAA-only echo hosts: the DNS answer forces the family.
const IPV4_URL: &str = "https://ipv4.icanhazip.com";
const IPV6_URL: &str = "https://ipv6.icanhazip.com";

/// One lookup's answer: both public address families and where they resolve.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExitIp {
    /// The public IPv4 address, empty when the network has no v4 route.
    pub ip4: String,
    /// The public IPv6 address, empty when the network has no v6 route.
    pub ip6: String,
    /// ISO 3166-1 alpha-2, uppercased. Empty when the response omits `loc=`.
    pub country: String,
}

/// Why a lookup produced no answer. The FFI maps this onto `CoreError`, so the
/// UI gets a status code and `fcae_last_error()` a sentence.
#[derive(Debug, thiserror::Error)]
pub enum ExitIpError {
    #[error("failed to build HTTP client: {0}")]
    Client(String),
    #[error("trace request failed: {0}")]
    Request(String),
    #[error("trace response carries no ip= line")]
    MissingIp,
}

fn client() -> Result<reqwest::Client, ExitIpError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(4))
        .build()
        .map_err(|e| ExitIpError::Client(e.to_string()))
}

fn user_agent() -> (&'static str, &'static str) {
    ("User-Agent", "FCAE-VPN/1.6.0")
}

/// Ask Cloudflare and parse the answer. The trace is required: without it
/// there is no country for the flag and no address to classify.
async fn fetch_trace(client: &reqwest::Client) -> Result<(String, String), ExitIpError> {
    let (k, v) = user_agent();
    let text = client
        .get(TRACE_URL)
        .header(k, v)
        .send()
        .await
        .map_err(|e| ExitIpError::Request(e.to_string()))?
        .error_for_status()
        .map_err(|e| ExitIpError::Request(e.to_string()))?
        .text()
        .await
        .map_err(|e| ExitIpError::Request(e.to_string()))?;
    parse_trace(&text)
}

/// Best effort: one plain-text address from a family-forced echo host.
/// Empty string on any failure -- a missing family is a dash on the card,
/// not a failed lookup.
async fn fetch_family(client: &reqwest::Client, url: &str, want_v6: bool) -> String {
    let (k, v) = user_agent();
    let text = match client.get(url).header(k, v).send().await {
        Ok(resp) => match resp.error_for_status() {
            Ok(resp) => resp.text().await.unwrap_or_default(),
            Err(_) => return String::new(),
        },
        Err(_) => return String::new(),
    };
    let candidate = text.trim();
    match candidate.parse::<IpAddr>() {
        Ok(addr) if addr.is_ipv6() == want_v6 => candidate.to_string(),
        _ => String::new(),
    }
}

/// Pull `ip=` and `loc=` out of a trace body. A body without `ip=` is not an
/// answer, so it fails rather than handing the card an empty string.
fn parse_trace(body: &str) -> Result<(String, String), ExitIpError> {
    let mut ip = None;
    let mut country = None;
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("loc=") {
            country = Some(v.trim().to_uppercase());
        }
    }
    Ok((
        ip.ok_or(ExitIpError::MissingIp)?,
        country.unwrap_or_default(),
    ))
}

/// True when the address text parses as IPv6. Unparseable text counts as v4:
/// the trace has always returned a parseable address, and the tolerant guess
/// keeps a future surprise on the row that most hosts use.
fn looks_v6(addr: &str) -> bool {
    addr.parse::<IpAddr>()
        .map(|a| a.is_ipv6())
        .unwrap_or(false)
}

/// The full lookup: the trace (required) and both family echoes in parallel,
/// so the wall clock is the slowest single request, not the sum.
async fn fetch_lookup() -> Result<ExitIp, ExitIpError> {
    let client = client()?;
    let (trace, v4, v6) = tokio::join!(
        fetch_trace(&client),
        fetch_family(&client, IPV4_URL, false),
        fetch_family(&client, IPV6_URL, true),
    );
    let (primary, country) = trace?;
    // The trace's own address wins its family row: it is the address the
    // country on the card belongs to.
    let (ip4, ip6) = if looks_v6(&primary) {
        (v4, primary)
    } else {
        (primary, v6)
    };
    Ok(ExitIp { ip4, ip6, country })
}

/// Blocking lookup for a plain worker thread: builds a small current-thread
/// reactor for the requests, the same shape the update checker uses, so no
/// global runtime has to exist for the UI to learn its address.
pub fn fetch_blocking() -> Result<ExitIp, ExitIpError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ExitIpError::Client(e.to_string()))?;
    rt.block_on(fetch_lookup())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_body_parses_ip_and_loc() {
        let body = "ip=185.213.154.66\nloc=NL\nw=1.2.3.4\n";
        let (ip, cc) = parse_trace(body).expect("parse");
        assert_eq!(ip, "185.213.154.66");
        assert_eq!(cc, "NL");
    }

    #[test]
    fn missing_ip_is_an_error() {
        assert!(matches!(
            parse_trace("loc=NL\n"),
            Err(ExitIpError::MissingIp)
        ));
    }

    #[test]
    fn loc_is_uppercased_and_optional() {
        let (_, cc) = parse_trace("ip=203.0.113.9\nloc=nl\n").expect("parse");
        assert_eq!(cc, "NL");
        let (_, bare) = parse_trace("ip=203.0.113.9\n").expect("parse");
        assert_eq!(bare, "");
    }

    #[test]
    fn family_classification() {
        assert!(looks_v6("2a03:2b80:11:2::9c"));
        assert!(!looks_v6("185.213.154.66"));
        assert!(!looks_v6("not-an-address"));
    }
}
