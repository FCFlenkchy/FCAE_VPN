//! Public exit-IP lookup for the Home card.
//!
//! The fetch lives in the core, not in the UI shell: the shell polls the
//! route-aware cache through `fcae_poll_exit_ip` and paints its answer, but
//! never speaks HTTP of its own. IPv4 and IPv6 are looked up at the same time,
//! each family through its own family-forced providers, while Cloudflare's
//! trace supplies the ISO country behind the flag (and a fallback address if
//! an echo provider is down). A family the network cannot reach comes back
//! empty and the card prints a dash for it.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fcae_abi::{
    FCAE_EXIT_IP_DISCONNECTED, FCAE_EXIT_IP_FAILED, FCAE_EXIT_IP_LOADING,
    FCAE_EXIT_IP_READY,
};
use parking_lot::Mutex;

use crate::session::RouteSnapshot;

/// `ip=` and `loc=` come back on lines of their own; nothing else in the
/// response is read.
const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
/// A-only and AAAA-only echo hosts. The DNS answer forces the family; both
/// providers for each family race in parallel, so a single dead provider never
/// blanks a row. IPv4 and IPv6 run at the same time, in one lookup.
const IPV4_URLS: [&str; 2] = ["https://v4.api.ipify.org", "https://ipv4.icanhazip.com"];
const IPV6_URLS: [&str; 2] = ["https://v6.api.ipify.org", "https://ipv6.icanhazip.com"];

/// Bounds so a missing family stops the refresh spinner quickly instead of
/// keeping the card loading until every timed-out request drains.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const FAMILY_TIMEOUT: Duration = Duration::from_millis(3000);
const TRACE_TIMEOUT: Duration = Duration::from_millis(3500);
/// How long to wait on a still-pending family once the trace is settled and at
/// least one address is already known.
const PARTIAL_GRACE: Duration = Duration::from_millis(1000);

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

/// The final listener of the active session, if a lookup is to be sent through
/// it. `socks` is true for SOCKS5 and false for an HTTP CONNECT listener.
///
/// There is deliberately no direct fallback here. A connected lookup that
/// cannot use its session listener fails instead of reporting the device's
/// real address, which would make the Home card look connected when it is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitIpProxy {
    pub listener: SocketAddr,
    pub socks: bool,
}

impl ExitIpProxy {
    fn url(self) -> String {
        // socks5h, rather than socks5, makes the proxy resolve the destination
        // hostname. That is important for a VPN exit with its own DNS path.
        let scheme = if self.socks { "socks5h" } else { "http" };
        format!("{scheme}://{}", self.listener)
    }
}

fn client(proxy: Option<ExitIpProxy>) -> Result<reqwest::Client, ExitIpError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .connect_timeout(CONNECT_TIMEOUT);
    if let Some(proxy) = proxy {
        let proxy = reqwest::Proxy::all(proxy.url())
            .map_err(|e| ExitIpError::Client(e.to_string()))?;
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(|e| ExitIpError::Client(e.to_string()))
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
        .timeout(TRACE_TIMEOUT)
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
    let text = match client.get(url).header(k, v).timeout(FAMILY_TIMEOUT).send().await {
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

/// Race the family-forced hosts and keep the first valid answer: a single
/// unreachable echo host no longer blanks a family the network does have, and
/// a slow first host no longer makes the row wait for its whole timeout before
/// the second host is even tried. A network with no route for the family still
/// yields an empty string once every host has failed.
async fn fetch_family_any(client: &reqwest::Client, urls: &[&str], want_v6: bool) -> String {
    let mut pending: Vec<_> = urls
        .iter()
        .map(|url| Box::pin(fetch_family(client, url, want_v6)))
        .collect();
    while !pending.is_empty() {
        let (result, _, remaining) = futures::future::select_all(pending).await;
        if !result.is_empty() {
            return result;
        }
        pending = remaining;
    }
    String::new()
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

/// Run all requests concurrently, reporting each result as it lands so an
/// unavailable family never delays the first paint.
async fn fetch_lookup<F>(client: &reqwest::Client, publish: F) -> Result<ExitIp, ExitIpError>
where
    F: Fn(&ExitIp),
{
    collect_lookup(
        fetch_trace(client),
        fetch_family_any(client, &IPV4_URLS, false),
        fetch_family_any(client, &IPV6_URLS, true),
        publish,
    )
    .await
}

/// Outcome of one lookup, kept stable across partial updates: each address
/// family is chosen once (first valid answer wins) and never swapped for a
/// different provider's address mid-lookup, so the card cannot show one IP and
/// then flinch to another while the remaining requests finish.
struct Chosen {
    ip4: String,
    ip6: String,
    country: String,
}

impl Chosen {
    fn new() -> Self {
        Self {
            ip4: String::new(),
            ip6: String::new(),
            country: String::new(),
        }
    }

    fn apply_trace(&mut self, ip: &str, country: &str) {
        if self.country.is_empty() {
            self.country = country.to_string();
        }
        if looks_v6(ip) {
            if self.ip6.is_empty() {
                self.ip6 = ip.to_string();
            }
        } else {
            if self.ip4.is_empty() {
                self.ip4 = ip.to_string();
            }
        }
    }

    fn apply_v4(&mut self, ip4: String) {
        if self.ip4.is_empty() && !ip4.is_empty() {
            self.ip4 = ip4;
        }
    }

    fn apply_v6(&mut self, ip6: String) {
        if self.ip6.is_empty() && !ip6.is_empty() {
            self.ip6 = ip6;
        }
    }

    fn info(&self) -> ExitIp {
        ExitIp {
            ip4: self.ip4.clone(),
            ip6: self.ip6.clone(),
            country: self.country.clone(),
        }
    }
}

async fn collect_lookup<T, V4, V6, F>(
    trace_future: T,
    v4_future: V4,
    v6_future: V6,
    publish: F,
) -> Result<ExitIp, ExitIpError>
where
    T: Future<Output = Result<(String, String), ExitIpError>>,
    V4: Future<Output = String>,
    V6: Future<Output = String>,
    F: Fn(&ExitIp),
{
    tokio::pin!(trace_future, v4_future, v6_future);

    let mut trace_done = false;
    let mut v4_done = false;
    let mut v6_done = false;
    let mut chosen = Chosen::new();
    let mut last_published: Option<ExitIp> = None;
    let mut settle_at: Option<Instant> = None;

    loop {
        // Publish each improvement as it lands so an unavailable family never
        // delays the first paint, but never revise a family that already has
        // an address during this lookup.
        let info = chosen.info();
        if last_published.as_ref() != Some(&info) {
            publish(&info);
            last_published = Some(info.clone());
        }
        if trace_done && v4_done && v6_done {
            // Everything answered: an answer with neither family is a failure
            // the retry backoff should see, not a successful empty card.
            if info.ip4.is_empty() && info.ip6.is_empty() {
                return Err(ExitIpError::Request(
                    "no address family returned an answer".to_string(),
                ));
            }
            return Ok(info);
        }
        // Once the trace has settled and at least one address is known, wait
        // only a short grace period for a still-pending family. On a
        // single-stack network the missing family would otherwise keep the
        // spinner running until its full timeout expires.
        if settle_at.is_none()
            && trace_done
            && (!chosen.ip4.is_empty() || !chosen.ip6.is_empty())
        {
            settle_at = Some(Instant::now() + PARTIAL_GRACE);
        }
        if let Some(at) = settle_at {
            let now = Instant::now();
            if now >= at {
                return Ok(chosen.info());
            }
            let sleep = tokio::time::sleep(at - now);
            tokio::pin!(sleep);
            tokio::select! {
                result = &mut trace_future, if !trace_done => {
                    trace_done = true;
                    if let Ok((ip, country)) = result { chosen.apply_trace(&ip, &country); }
                }
                result = &mut v4_future, if !v4_done => {
                    v4_done = true;
                    chosen.apply_v4(result);
                }
                result = &mut v6_future, if !v6_done => {
                    v6_done = true;
                    chosen.apply_v6(result);
                }
                _ = &mut sleep => {
                    return Ok(chosen.info());
                }
            }
        } else {
            tokio::select! {
                result = &mut trace_future, if !trace_done => {
                    trace_done = true;
                    if let Ok((ip, country)) = result { chosen.apply_trace(&ip, &country); }
                }
                result = &mut v4_future, if !v4_done => {
                    v4_done = true;
                    chosen.apply_v4(result);
                }
                result = &mut v6_future, if !v6_done => {
                    v6_done = true;
                    chosen.apply_v6(result);
                }
            }
        }
    }
}

/// Blocking lookup for a plain worker thread: builds a small current-thread
/// reactor for the requests, the same shape the update checker uses, so no
/// global runtime has to exist for the UI to learn its address.
///
/// `proxy` is `None` only for the explicit disconnected-real-IP lookup. The
/// shared UI cache passes the active session listener whenever it is connected.
pub fn fetch_blocking_through(proxy: Option<ExitIpProxy>) -> Result<ExitIp, ExitIpError> {
    let client = client(proxy)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ExitIpError::Client(e.to_string()))?;
    rt.block_on(fetch_lookup(&client, |_| {}))
}

/// Direct lookup retained for callers that explicitly want the device address.
/// New UI code should use the route-aware cache instead.
pub fn fetch_blocking() -> Result<ExitIp, ExitIpError> {
    fetch_blocking_through(None)
}

const RETRY_DELAY: Duration = Duration::from_secs(2);
const MAX_ATTEMPTS: u32 = 3;

/// The identity of one lookup, not merely its port. A reconnect can reuse a
/// port, so the generation and listener identify a route even while its
/// telemetry transitions from starting to connected.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RouteKey {
    generation: u64,
    listener: Option<(SocketAddr, bool)>,
    direct: bool,
}

impl RouteKey {
    fn for_route(route: &RouteSnapshot, show_real: bool) -> Option<Self> {
        let attached = route.connected || route.starting || route.listener.is_some();
        if attached {
            // An attached session must never silently become a direct lookup.
            // This also covers the interval where a listener is published
            // before telemetry changes to Connected.
            return route.listener.map(|listener| Self {
                generation: route.generation,
                listener: Some(listener),
                direct: false,
            });
        }
        if show_real {
            return Some(Self {
                generation: route.generation,
                listener: None,
                direct: true,
            });
        }
        None
    }

    fn worker_proxy(&self) -> Option<ExitIpProxy> {
        if self.direct {
            return None;
        }
        self.listener.map(|(listener, socks)| ExitIpProxy { listener, socks })
    }
}

struct Request {
    key: RouteKey,
    epoch: u64,
    /// Distinguishes two requests with the same route key. Route keys can
    /// return after a transient listener loss; an old worker must not satisfy
    /// the new request merely because the key and epoch match again.
    request_id: u64,
}

struct State {
    epoch: u64,
    next_request_id: u64,
    in_flight_request_id: u64,
    /// The route the next poll is asking about. It changes before an old
    /// worker is allowed to publish into the visible snapshot.
    key: Option<RouteKey>,
    result_key: Option<RouteKey>,
    status: u32,
    info: ExitIp,
    /// Only the newest request for a key is tracked. If a route changes while
    /// an old request is in flight, a new request may replace it; the old
    /// worker's completion is then ignored by the key/epoch check.
    in_flight: Option<RouteKey>,
    /// When the current request started, so a worker that vanishes without
    /// reporting cannot leave the card spinning forever.
    in_flight_since: Option<Instant>,
    refresh: bool,
    /// Number of requests started for the current key. Automatic retries stop
    /// after MAX_ATTEMPTS; a route change or explicit Refresh starts over.
    attempts: u32,
    retry_at: Option<Instant>,
}

impl State {
    fn new(epoch: u64) -> Self {
        Self {
            epoch,
            next_request_id: 0,
            in_flight_request_id: 0,
            key: None,
            result_key: None,
            status: FCAE_EXIT_IP_DISCONNECTED,
            info: ExitIp::default(),
            in_flight: None,
            in_flight_since: None,
            refresh: false,
            attempts: 0,
            retry_at: None,
        }
    }
}

pub struct Poll {
    pub generation: u64,
    pub state: u32,
    pub info: ExitIp,
}

impl Poll {
    fn loading(generation: u64, info: ExitIp) -> Self {
        Self {
            generation,
            state: FCAE_EXIT_IP_LOADING,
            info,
        }
    }

    fn idle(generation: u64, state: u32, info: ExitIp) -> Self {
        Self {
            generation,
            state,
            info,
        }
    }
}

/// Thread-safe cache shared by the UI frontend.
pub struct Cache {
    state: Mutex<State>,
    epoch: AtomicU64,
    /// Last built HTTP client, keyed by proxy URL ("direct" when there is no
    /// proxy). Refreshes and retries on the same route reuse it instead of
    /// rebuilding the TLS client on every lookup.
    client_cache: Mutex<Option<(String, reqwest::Client)>>,
}

impl Cache {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::new(0)),
            epoch: AtomicU64::new(0),
            client_cache: Mutex::new(None),
        }
    }

    fn client_for(&self, proxy: Option<ExitIpProxy>) -> Result<reqwest::Client, ExitIpError> {
        let key = proxy.map(|p| p.url()).unwrap_or_else(|| "direct".to_string());
        {
            let cache = self.client_cache.lock();
            if let Some((cached_key, cached)) = cache.as_ref() {
                if *cached_key == key {
                    return Ok(cached.clone());
                }
            }
        }
        let built = client(proxy)?;
        *self.client_cache.lock() = Some((key, built.clone()));
        Ok(built)
    }

    /// Invalidate both the visible value and every worker that may still be
    /// finishing. Used on lifecycle boundaries as well as route changes.
    pub fn reset(&self) {
        let epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        *self.state.lock() = State::new(epoch);
    }

    /// Ask for a fresh lookup on the next poll. If a request is already in
    /// flight, its result is discarded and the next poll starts a follow-up.
    pub fn refresh(&self) {
        let mut state = self.state.lock();
        state.refresh = true;
        state.retry_at = None;
    }

    pub fn poll(self: &Arc<Self>, route: &RouteSnapshot, show_real: bool) -> Poll {
        let key = RouteKey::for_route(route, show_real);
        let attached = route.connected || route.starting || route.listener.is_some();
        let desired = if key.is_some() || attached {
            FCAE_EXIT_IP_LOADING
        } else {
            FCAE_EXIT_IP_DISCONNECTED
        };
        let mut visible_info = ExitIp::default();
        let request = {
            let mut state = self.state.lock();
            if state.key != key {
                // A route is a new privacy boundary. In particular, never carry
                // an address or country from one listener/generation to another.
                state.key = key.clone();
                state.result_key = None;
                state.info = ExitIp::default();
                state.status = desired;
                state.retry_at = None;
                state.attempts = 0;
                state.in_flight = None;
                state.in_flight_since = None;
                state.in_flight_request_id = 0;
                // A new route fetches regardless of an old manual refresh.
                state.refresh = false;
            }

            if key.is_none() {
                // This includes both an attached route waiting for its listener
                // and a disconnected route whose real-IP display is disabled.
                // Neither may expose the previous route's answer.
                state.result_key = None;
                state.info = ExitIp::default();
                state.status = if attached { FCAE_EXIT_IP_LOADING } else { FCAE_EXIT_IP_DISCONNECTED };
                state.refresh = false;
                state.retry_at = None;
                state.in_flight = None;
                state.in_flight_since = None;
                state.in_flight_request_id = 0;
                return Poll::idle(route.generation, state.status, ExitIp::default());
            }
            let key = key.expect("checked above");

            if state.refresh {
                // Keep result_key/info: they are the last successful answer for
                // this exact route. The status says that a new lookup is pending,
                // while the UI can keep painting the last known flag and IP.
                // Supersede any in-flight worker immediately: its request id is
                // invalidated, so its eventual answer is ignored instead of
                // making Refresh wait out the previous request's timeout.
                state.status = FCAE_EXIT_IP_LOADING;
                state.retry_at = None;
                state.refresh = false;
                state.attempts = 0;
                state.in_flight = None;
                state.in_flight_since = None;
                state.in_flight_request_id = 0;
            }

            if state.result_key.as_ref() == Some(&key) {
                visible_info = state.info.clone();
            }

            if state.status == FCAE_EXIT_IP_READY
                && state.result_key.as_ref() == Some(&key)
                && !state.refresh
            {
                return Poll {
                    generation: route.generation,
                    state: FCAE_EXIT_IP_READY,
                    info: visible_info,
                };
            }

            if state.in_flight.as_ref() == Some(&key) {
                const IN_FLIGHT_LIMIT: Duration = Duration::from_secs(12);
                if state.in_flight_since.map_or(false, |since| since.elapsed() > IN_FLIGHT_LIMIT) {
                    // A worker that vanished without reporting (e.g. a panic)
                    // must not leave the card spinning forever. Mark the
                    // attempt failed; an explicit Refresh restarts it.
                    state.in_flight = None;
                    state.in_flight_since = None;
                    state.in_flight_request_id = 0;
                    state.status = FCAE_EXIT_IP_FAILED;
                    state.retry_at = None;
                } else {
                    return Poll {
                        generation: route.generation,
                        state: state.status,
                        info: visible_info,
                    };
                }
            }

            if state.status == FCAE_EXIT_IP_FAILED && !state.refresh {
                match state.retry_at {
                    // Wait out the bounded backoff; do not spin a thread per
                    // render frame while a lookup is failing. The last known
                    // same-route answer remains visible during the backoff.
                    Some(at) if Instant::now() < at => {
                        return Poll::idle(route.generation, FCAE_EXIT_IP_FAILED, visible_info);
                    }
                    // None means that MAX_ATTEMPTS was exhausted. Only an
                    // explicit Refresh or a new route may try again.
                    None => return Poll::idle(route.generation, FCAE_EXIT_IP_FAILED, visible_info),
                    Some(_) => {}
                }
            }

            state.refresh = false;
            // Do not clear result_key/info here. A retry is not a route change;
            // replace the cached answer only when a new lookup completes.
            state.status = FCAE_EXIT_IP_LOADING;
            state.retry_at = None;
            state.attempts = state.attempts.saturating_add(1);
            state.in_flight = Some(key.clone());
            state.in_flight_since = Some(Instant::now());
            state.next_request_id = state.next_request_id.wrapping_add(1);
            state.in_flight_request_id = state.next_request_id;
            Request {
                key,
                epoch: state.epoch,
                request_id: state.in_flight_request_id,
            }
        };

        self.spawn(request);
        Poll::loading(route.generation, visible_info)
    }

    fn spawn(self: &Arc<Self>, request: Request) {
        let cache = self.clone();
        let client = match self.client_for(request.key.worker_proxy()) {
            Ok(client) => client,
            Err(error) => {
                // Could not even build the HTTP client: fail the attempt now
                // instead of spawning a worker that can only report the same.
                self.finish(request, Err(error));
                return;
            }
        };
        let error_key = request.key.clone();
        let error_epoch = request.epoch;
        let error_request_id = request.request_id;
        let spawned = std::thread::Builder::new()
            .name("fcae-exit-ip".into())
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| ExitIpError::Client(e.to_string()))
                    .and_then(|rt| rt.block_on(fetch_lookup(&client, |info| {
                        cache.publish(&request, info);
                    })));
                cache.finish(request, result);
            });
        if let Err(error) = spawned {
            self.spawn_failed(error_key, error_epoch, error_request_id, error);
        }
    }

    fn publish(&self, request: &Request, info: &ExitIp) {
        let mut state = self.state.lock();
        if state.epoch != request.epoch
            || state.in_flight.as_ref() != Some(&request.key)
            || state.in_flight_request_id != request.request_id
            || state.key.as_ref() != Some(&request.key)
            || state.refresh
        {
            return;
        }
        // Partial progress must not blank a row that already had an answer for
        // this exact route: a refresh keeps showing the previous IPv4/IPv6 and
        // flag until each new value actually arrives. `finish()` writes the
        // final answer in full, including a family the network no longer has.
        let same_route = state.result_key.as_ref() == Some(&request.key);
        let previous = &state.info;
        let merged = ExitIp {
            ip4: if info.ip4.is_empty() && same_route { previous.ip4.clone() } else { info.ip4.clone() },
            ip6: if info.ip6.is_empty() && same_route { previous.ip6.clone() } else { info.ip6.clone() },
            country: if info.country.is_empty() && same_route {
                previous.country.clone()
            } else {
                info.country.clone()
            },
        };
        state.info = merged;
        state.result_key = Some(request.key.clone());
    }

    fn finish(&self, request: Request, result: Result<ExitIp, ExitIpError>) {
        let mut state = self.state.lock();
        if state.epoch != request.epoch
            || state.in_flight.as_ref() != Some(&request.key)
            || state.in_flight_request_id != request.request_id
        {
            return;
        }
        // The poll-side key check is the final guard: even if the route changed
        // without another poll, a stale result cannot be returned as current.
        if state.key.as_ref() != Some(&request.key) {
            state.in_flight = None;
            state.in_flight_since = None;
            state.in_flight_request_id = 0;
            return;
        }
        state.in_flight = None;
        state.in_flight_since = None;
        state.in_flight_request_id = 0;
        if state.refresh {
            // Refresh was requested while this request was running. Do not
            // publish its answer; the next poll starts the requested new one.
            // The previous same-route answer is still the last known answer and
            // remains available while that follow-up is loading.
            state.status = FCAE_EXIT_IP_LOADING;
            state.retry_at = None;
            return;
        }
        match result {
            Ok(info) if !info.ip4.is_empty() || !info.ip6.is_empty() => {
                state.info = info;
                state.result_key = Some(request.key);
                state.status = FCAE_EXIT_IP_READY;
                state.attempts = 0;
                state.retry_at = None;
            }
            _ => {
                // A failed refresh does not erase the last successful answer for
                // this route. It remains distinguishable from a fresh result by
                // the FAILED status, and is replaced by the next success.
                state.status = FCAE_EXIT_IP_FAILED;
                state.retry_at = if state.attempts < MAX_ATTEMPTS {
                    Some(Instant::now() + RETRY_DELAY)
                } else {
                    None
                };
            }
        }
    }

    fn spawn_failed(&self, key: RouteKey, epoch: u64, request_id: u64, _error: std::io::Error) {
        let mut state = self.state.lock();
        if state.epoch != epoch
            || state.in_flight.as_ref() != Some(&key)
            || state.in_flight_request_id != request_id
            || state.key.as_ref() != Some(&key)
        {
            return;
        }
        state.in_flight = None;
        state.in_flight_since = None;
        state.in_flight_request_id = 0;
        // Thread-spawn failure has the same presentation semantics as a network
        // failure: retain the last successful answer for this exact route.
        state.status = FCAE_EXIT_IP_FAILED;
        state.retry_at = if state.attempts < MAX_ATTEMPTS {
            Some(Instant::now() + RETRY_DELAY)
        } else {
            None
        };
    }
}


/// The process-wide exit-IP cache shared by the FFI and both UI layers.
///
/// Keeping the owner here means there is exactly one cache implementation and
/// one owner; the C ABI is only a marshalling boundary.
static GLOBAL_CACHE: once_cell::sync::OnceCell<Arc<Cache>> = once_cell::sync::OnceCell::new();

/// Return the shared cache, creating it on first use.
pub fn global() -> &'static Arc<Cache> {
    GLOBAL_CACHE.get_or_init(|| Arc::new(Cache::new()))
}

/// Invalidate the visible answer and any worker still finishing.
pub fn reset() {
    global().reset();
}

/// Request a fresh lookup on the next poll.
pub fn refresh() {
    global().refresh();
}

/// Poll the shared cache for one route snapshot.
pub fn poll(route: &RouteSnapshot, show_real: bool) -> Poll {
    global().poll(route, show_real)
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

    fn route(generation: u64, listener: Option<(&str, bool)>, connected: bool, starting: bool) -> RouteSnapshot {
        RouteSnapshot {
            generation,
            listener: listener.map(|(address, socks)| (address.parse().unwrap(), socks)),
            connected,
            starting,
        }
    }

    #[test]
    fn disabled_disconnected_poll_does_not_start_a_lookup() {
        let cache = Arc::new(Cache::new());
        let disconnected = route(7, None, false, false);
        let poll = cache.poll(&disconnected, false);
        assert_eq!(poll.state, FCAE_EXIT_IP_DISCONNECTED);
        assert!(poll.info.ip4.is_empty() && poll.info.ip6.is_empty());
        let state = cache.state.lock();
        assert!(state.in_flight.is_none(), "a hidden disconnected poll spawned a worker");
        assert!(state.result_key.is_none());
        assert!(state.info.ip4.is_empty() && state.info.ip6.is_empty());
    }

    #[test]
    fn attached_routes_use_the_listener_and_never_fall_back_to_direct() {
        let listener = ("127.0.0.1:12346", true);
        for attached in [
            route(8, Some(listener), true, false),
            route(8, Some(listener), false, true),
            route(8, Some(listener), false, false),
        ] {
            let key = RouteKey::for_route(&attached, true).expect("attached route key");
            assert!(!key.direct);
            let proxy = key.worker_proxy().expect("active listener proxy");
            assert_eq!(proxy.listener, "127.0.0.1:12346".parse().unwrap());
            assert!(proxy.socks);
        }

        // Even an explicit real-IP preference cannot turn an attached session
        // without a published listener into a direct Internet request.
        let waiting = route(9, None, true, true);
        assert!(RouteKey::for_route(&waiting, true).is_none());
        let cache = Arc::new(Cache::new());
        let poll = cache.poll(&waiting, true);
        assert_eq!(poll.state, FCAE_EXIT_IP_LOADING);
        assert!(cache.state.lock().in_flight.is_none());

        let detached = route(10, None, false, false);
        let direct = RouteKey::for_route(&detached, true).expect("opt-in direct route");
        assert!(direct.direct);
        assert!(direct.worker_proxy().is_none());
        assert!(RouteKey::for_route(&detached, false).is_none());
    }

    #[test]
    fn unchanged_ready_route_is_reused_without_another_worker() {
        let cache = Arc::new(Cache::new());
        let connected = route(11, Some(("127.0.0.1:12347", false)), true, false);
        let key = RouteKey::for_route(&connected, false).unwrap();
        let expected = ExitIp {
            ip4: "203.0.113.10".into(),
            ip6: "2001:db8::10".into(),
            country: "NL".into(),
        };
        {
            let mut state = cache.state.lock();
            state.key = Some(key.clone());
            state.result_key = Some(key);
            state.status = FCAE_EXIT_IP_READY;
            state.info = expected.clone();
        }
        let poll = cache.poll(&connected, false);
        assert_eq!(poll.state, FCAE_EXIT_IP_READY);
        assert_eq!(poll.info, expected);
        assert!(cache.state.lock().in_flight.is_none());
    }

    #[test]
    fn loading_and_failed_polls_keep_the_last_same_route_answer() {
        let cache = Arc::new(Cache::new());
        let route = route(15, Some(("127.0.0.1:12350", true)), true, false);
        let key = RouteKey::for_route(&route, false).unwrap();
        let expected = ExitIp {
            ip4: "203.0.113.20".into(),
            ip6: "2001:db8::20".into(),
            country: "SE".into(),
        };
        {
            let mut state = cache.state.lock();
            state.key = Some(key.clone());
            state.result_key = Some(key.clone());
            state.info = expected.clone();
            state.status = FCAE_EXIT_IP_LOADING;
            state.in_flight = Some(key.clone());
            state.in_flight_request_id = 7;
            state.next_request_id = 7;
        }
        let loading = cache.poll(&route, false);
        assert_eq!(loading.state, FCAE_EXIT_IP_LOADING);
        assert_eq!(loading.info, expected);
        cache.finish(
            Request { key, epoch: 0, request_id: 7 },
            Err(ExitIpError::MissingIp),
        );
        let failed = cache.poll(&route, false);
        assert_eq!(failed.state, FCAE_EXIT_IP_FAILED);
        assert_eq!(failed.info, expected);
    }

    #[test]
    fn stale_completion_cannot_publish_over_a_new_route() {
        let cache = Arc::new(Cache::new());
        let old_route = route(12, Some(("127.0.0.1:12348", true)), true, false);
        let old_key = RouteKey::for_route(&old_route, false).unwrap();
        let new_route = route(13, None, false, false);
        {
            let mut state = cache.state.lock();
            state.key = RouteKey::for_route(&new_route, false);
            state.in_flight = Some(old_key.clone());
            state.in_flight_request_id = 41;
            state.status = FCAE_EXIT_IP_LOADING;
        }
        cache.finish(
            Request { key: old_key, epoch: 0, request_id: 41 },
            Ok(ExitIp { ip4: "198.51.100.99".into(), ..ExitIp::default() }),
        );
        let state = cache.state.lock();
        assert_eq!(state.status, FCAE_EXIT_IP_LOADING);
        assert!(state.result_key.is_none());
        assert!(state.info.ip4.is_empty() && state.info.ip6.is_empty());
        assert!(state.in_flight.is_none());
    }

    #[test]
    fn stale_completion_cannot_satisfy_the_same_route_key_after_aba() {
        let cache = Arc::new(Cache::new());
        let route = route(14, Some(("127.0.0.1:12349", true)), true, false);
        let key = RouteKey::for_route(&route, false).unwrap();
        {
            let mut state = cache.state.lock();
            // The first request for this key finished its route lifetime, then
            // a second request for the same key started before worker one ended.
            state.key = Some(key.clone());
            state.in_flight = Some(key.clone());
            state.in_flight_request_id = 2;
            state.next_request_id = 2;
            state.status = FCAE_EXIT_IP_LOADING;
        }
        cache.finish(
            Request { key: key.clone(), epoch: 0, request_id: 1 },
            Ok(ExitIp { ip4: "198.51.100.100".into(), ..ExitIp::default() }),
        );
        let state = cache.state.lock();
        assert_eq!(state.status, FCAE_EXIT_IP_LOADING);
        assert!(state.result_key.is_none());
        assert!(state.info.ip4.is_empty() && state.info.ip6.is_empty());
        assert_eq!(state.in_flight, Some(key));
        assert_eq!(state.in_flight_request_id, 2);
    }
}
