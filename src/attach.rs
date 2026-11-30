//! `corrall attach`: the dashboard for a server that is already running.
//!
//! The TUI in `tui.rs` draws whatever its [`Backend`](crate::tui::Backend)
//! hands it. Inside the server that is the process's own pools and activity
//! channel; here it is a daemon reached over its control API: `/corrall/status`
//! and `/corrall/sessions` polled every couple of seconds, `/corrall/activity` tailed as server-sent
//! events, and `switch`/`reload`/`probe` posted on request. The daemon keeps
//! doing everything; this process holds no accounts and probes nothing.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::cli::AttachArgs;
use crate::config::Config;
use crate::proxy::server::{AccountChange, Activity, ACTIVITY_PING, FEED_HEADER, FEED_RESUMABLE};
use crate::security::safe_text;

/// How often the status document is re-fetched.
const STATUS_EVERY: Duration = Duration::from_secs(2);
/// A control call that takes longer than this on loopback is not coming back.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Reconnect delay for the activity feed: doubles from the first to the
/// second value.
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(10);
/// The server pings an idle feed every [`ACTIVITY_PING`]. A feed silent for
/// three of them has nobody on the other end, whatever the socket says.
const FEED_SILENT: Duration = Duration::from_secs(ACTIVITY_PING.as_secs() * 3);
/// A feed that is back within this long, with what it missed, is not worth a
/// line in the pane: a laptop's feed does that every time the laptop wakes.
const BRIEF_OUTAGE: Duration = Duration::from_secs(30);
/// How many events may wait for the pane before the feed holds back. The
/// pane draws once per event, far slower than a replay arrives, and past the
/// channel's size the oldest would be dropped.
const PANE_BACKLOG: usize = ACTIVITY_BUFFER / 2;
const ACTIVITY_BUFFER: usize = 512;
/// An SSE line longer than this is not one of ours; drop the buffer.
const LINE_MAX: usize = 1 << 20;

/// Entry point for the subcommand.
pub async fn run(args: AttachArgs) -> Result<()> {
    if !std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        bail!("attach draws a terminal dashboard; use `corrall status` (or `--json`) from a script");
    }
    let cfg = Config::load()?.ok_or_else(|| anyhow!("no config yet; run `corrall login` first"))?;
    let base = args.url.clone().unwrap_or_else(|| crate::cli::proxy_base(&cfg));
    let key = args.key.clone().unwrap_or_else(|| cfg.proxy.api_key.clone());
    // With no --url this is the server whose config file is on this machine,
    // so the dashboard may change that file as the CLI does.
    let remote = Remote::new(&base, &key)?.owning_config(args.url.is_none());
    // Fail here, plainly, rather than draw an empty dashboard around a
    // daemon that is not there.
    remote
        .fetch_status()
        .await
        .map_err(|e| anyhow!("no corrall answering at {base}: {e}\nStart one with `corrall server`, or point --url at the right address"))?;
    remote.start();
    let activity_file = args
        .activity_log
        .as_ref()
        .map(|p| {
            let f = std::fs::OpenOptions::new().create(true).append(true).open(p)?;
            crate::security::set_mode(std::path::Path::new(p), 0o600);
            Ok::<_, std::io::Error>(f)
        })
        .transpose()
        .context("opening --activity-log")?;
    let tui = crate::tui::Tui::new(crate::tui::Backend::Remote(remote), activity_file);
    // Nothing else in this process listens for shutdown; `q` just returns.
    let (tx, _rx) = tokio::sync::watch::channel(false);
    tui.run(tx).await
}

/// Whether a corrall server already answers at the address this config
/// names. Bare `corrall` asks before starting one: a second server could only
/// fail to bind, and what the user wants there is the dashboard.
pub async fn server_running(cfg: &Config) -> bool {
    let Ok(remote) = Remote::new(&crate::cli::proxy_base(cfg), &cfg.proxy.api_key) else { return false };
    // Another program on the port answers something else, or nothing.
    remote.get("/corrall/health").await.is_ok_and(|v| v.get("ok").and_then(Value::as_bool) == Some(true) && v.get("version").is_some())
}

/// What the poller last learned about the daemon.
struct Snapshot {
    status: Value,
    /// The sessions document, or `Null` from a daemon without the route.
    sessions: Value,
    fetched: Option<Instant>,
    error: Option<String>,
}

/// How the link to the daemon looks right now, for the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// The last status fetch succeeded this long ago.
    Fresh(Duration),
    /// Fetches are failing; the table shows the last good document.
    Lost { since: Duration, why: String },
    /// Nothing fetched yet.
    Connecting,
}

/// A running daemon seen through its control API.
#[derive(Clone)]
pub struct Remote {
    base: String,
    key: String,
    client: reqwest::Client,
    snap: Arc<Mutex<Snapshot>>,
    activity: broadcast::Sender<Activity>,
    /// Whether this machine's config file is the server's own.
    owns_config: bool,
    /// How long the feed may say nothing before it is taken for dead.
    feed_silent: Duration,
    /// How long the feed may be down before the pane is told.
    brief_outage: Duration,
}

/// What to do with the events a feed connection opens with, the ones the
/// server kept from before.
#[derive(Clone, Copy)]
enum Replay {
    /// The first connection: they are what led up to now.
    History,
    /// A reconnection to a server that resumes: they are what happened
    /// since the last event this one saw.
    Missed,
    /// A reconnection to a server that cannot resume: they are its whole
    /// history again, most of it on screen already.
    Skip,
}

/// A feed connection that has started to speak.
struct Feed {
    response: reqwest::Response,
    /// Its first bytes.
    opening: bytes::Bytes,
    /// Whether the server numbers its events and resumes after the one named
    /// in `Last-Event-ID`.
    resumable: bool,
}

/// A feed that is down.
struct Outage {
    /// When that was noticed. An `Instant` stands still while the machine
    /// sleeps, so this measures the time spent trying to get the feed back.
    noticed: Instant,
    /// When the feed was last heard from, by the wall clock, which does not
    /// stand still: how long the feed has really been away.
    last_heard: SystemTime,
    /// Why the connection ended, if one did.
    why: String,
    /// What the pane has been told about it.
    told: Told,
}

/// What the pane has been told about an outage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    Nothing,
    /// That the link is down.
    LinkDown,
    /// That the server answered, and refused.
    Refused,
}

/// How an attempt to open the feed failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The link is down: nothing answered, or nothing that is a feed. It may
    /// be back in a moment.
    Down,
    /// The server answered, and the answer was no. Waiting will not change it.
    Refused,
}

/// A feed that could not be opened.
struct NoFeed {
    kind: Failure,
    /// What is wrong, for the pane.
    problem: String,
}

impl Remote {
    /// `base` is the daemon's origin, `http://host:port`. Does no I/O.
    pub fn new(base: &str, key: &str) -> Result<Remote> {
        let base = base.trim_end_matches('/').to_string();
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            bail!("--url must start with http:// or https:// (got {})", safe_text(&base, 60));
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        // No upstream proxy and no overall timeout: the feed stays open for
        // as long as the dashboard is.
        let client =
            reqwest::Client::builder().use_rustls_tls().no_proxy().redirect(reqwest::redirect::Policy::none()).connect_timeout(CALL_TIMEOUT).build()?;
        let (activity, _) = broadcast::channel(ACTIVITY_BUFFER);
        Ok(Remote {
            base,
            key: key.to_string(),
            client,
            snap: Arc::new(Mutex::new(Snapshot { status: Value::Null, sessions: Value::Null, fetched: None, error: None })),
            activity,
            owns_config: false,
            feed_silent: FEED_SILENT,
            brief_outage: BRIEF_OUTAGE,
        })
    }

    pub fn owning_config(mut self, owns: bool) -> Remote {
        self.owns_config = owns;
        self
    }

    /// Whether the config file here is the one the server reads.
    pub fn owns_config(&self) -> bool {
        self.owns_config
    }

    /// Where this is attached, for the footer.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Start the status poller and the activity tail. Both run until the
    /// process exits.
    pub fn start(&self) {
        let me = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(STATUS_EVERY);
            loop {
                tick.tick().await;
                if me.fetch_status().await.is_ok() {
                    // A daemon from before the route answers 404; the table
                    // then says so instead of showing nothing.
                    let sessions = me.get("/corrall/sessions").await.ok().filter(|v| v.get("sessions").is_some());
                    me.snap.lock().sessions = sessions.unwrap_or(Value::Null);
                }
            }
        });
        let me = self.clone();
        tokio::spawn(async move { me.tail_activity().await });
    }

    /// The last status document (or `Null` before the first fetch).
    pub fn status(&self) -> Value {
        self.snap.lock().status.clone()
    }

    /// The last sessions document (`Null` when the daemon has none to give).
    pub fn sessions(&self) -> Value {
        self.snap.lock().sessions.clone()
    }

    pub fn link(&self) -> Link {
        let s = self.snap.lock();
        match (&s.error, s.fetched) {
            (None, Some(t)) => Link::Fresh(t.elapsed()),
            (Some(why), Some(t)) => Link::Lost { since: t.elapsed(), why: why.clone() },
            (Some(why), None) => Link::Lost { since: Duration::ZERO, why: why.clone() },
            (None, None) => Link::Connecting,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Activity> {
        self.activity.subscribe()
    }

    /// Fetch `/corrall/status` once and record the outcome.
    pub async fn fetch_status(&self) -> Result<Value> {
        match self.get("/corrall/status").await {
            Ok(v) => {
                let mut s = self.snap.lock();
                s.status = v.clone();
                s.fetched = Some(Instant::now());
                s.error = None;
                Ok(v)
            }
            Err(e) => {
                let msg = safe_text(&e.to_string(), 120);
                self.snap.lock().error = Some(msg.clone());
                Err(anyhow!("{msg}"))
            }
        }
    }

    /// `POST /corrall/switch`. Returns the account's name and, if the
    /// switch could not take effect yet, why.
    pub async fn switch(&self, pool: &str, id: &str) -> Result<(String, Option<String>)> {
        let r = self.post("/corrall/switch", json!({ "account": id, "pool": pool })).await?;
        if !r.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            bail!("{}", r.get("error").and_then(Value::as_str).unwrap_or("switch failed"));
        }
        let name = r.get("account").and_then(Value::as_str).unwrap_or(id).to_string();
        let blocked = r.get("blocked").and_then(Value::as_str).map(str::to_string);
        Ok((name, blocked))
    }

    /// `POST /corrall/pools/{pool}/accounts/{id}/{enable|disable|priority}`.
    /// Returns the account's name, with the table already re-fetched.
    pub async fn edit_account(&self, pool: &str, id: &str, change: AccountChange) -> Result<String> {
        use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
        let seg = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
        let (action, body) = match change {
            AccountChange::Enable => ("enable", json!({})),
            AccountChange::Disable => ("disable", json!({})),
            AccountChange::Priority(p) => ("priority", json!({ "priority": p })),
        };
        let r = self.post(&format!("/corrall/pools/{}/accounts/{}/{action}", seg(pool), seg(id)), body).await?;
        if !r.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            bail!("{}", r.get("error").and_then(Value::as_str).unwrap_or("the server refused"));
        }
        let _ = self.fetch_status().await;
        Ok(r.get("account").and_then(Value::as_str).unwrap_or(id).to_string())
    }

    /// `POST /corrall/reload`; the number of accounts the reload added.
    pub async fn reload(&self) -> Result<usize> {
        let r = self.post("/corrall/reload", json!({})).await?;
        if !r.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            bail!("{}", r.get("error").and_then(Value::as_str).unwrap_or("reload failed"));
        }
        Ok(r.get("added").and_then(Value::as_u64).unwrap_or(0) as usize)
    }

    /// `POST /corrall/probe`. The daemon's one-line answer either way: a
    /// refused probe (already running, too soon) is an outcome, not an error.
    pub async fn probe(&self) -> Result<String> {
        let r = self.post("/corrall/probe", json!({})).await?;
        if r.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Ok("probing all OAuth accounts…".into());
        }
        Ok(r.get("error").and_then(Value::as_str).unwrap_or("probe refused").to_string())
    }

    /// `POST /corrall/pools/{pool}/accounts/{id}/probe`. The server's one-line
    /// answer either way, like [`Self::probe`].
    pub async fn probe_account(&self, pool: &str, id: &str) -> Result<String> {
        use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
        let seg = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
        let r = self.post(&format!("/corrall/pools/{}/accounts/{}/probe", seg(pool), seg(id)), json!({})).await?;
        if r.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Ok("probing…".into());
        }
        Ok(r.get("error").and_then(Value::as_str).unwrap_or("probe refused").to_string())
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let r = self.client.get(format!("{}{path}", self.base)).header("x-api-key", &self.key).timeout(CALL_TIMEOUT).send().await?;
        Self::json_of(r).await
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let r = self.client.post(format!("{}{path}", self.base)).header("x-api-key", &self.key).timeout(CALL_TIMEOUT).json(&body).send().await?;
        Self::json_of(r).await
    }

    async fn json_of(r: reqwest::Response) -> Result<Value> {
        let status = r.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            bail!("HTTP 401: the proxy key was refused (pass --key)");
        }
        let v: Value = r.json().await.unwrap_or(Value::Null);
        // Control routes answer 200 with `ok: false` for a refused action and
        // 4xx/5xx for a bad request; both carry `error`.
        if !status.is_success() && v.get("error").is_none() {
            bail!("HTTP {status}");
        }
        Ok(v)
    }

    /// Follow `/corrall/activity` forever, reconnecting when it drops.
    ///
    /// A drop is routine: the feed of a laptop dies whenever the laptop
    /// sleeps. So each connection tells the server where the last one
    /// stopped and is sent what it missed, and an outage that is over within
    /// [`BRIEF_OUTAGE`] with nothing lost is not mentioned. A longer one gets
    /// one line when it has lasted that long and one when it ends.
    async fn tail_activity(&self) {
        let mut delay = RECONNECT_MIN;
        // The id of the last event handled, if this server gives its events
        // ids: where the next connection picks up.
        let mut last_id: Option<String> = None;
        let mut connected_before = false;
        let mut outage: Option<Outage> = None;
        loop {
            match self.open_feed(last_id.as_deref()).await {
                Ok(feed) => {
                    let replay = match (connected_before, feed.resumable) {
                        (false, _) => Replay::History,
                        (true, true) => Replay::Missed,
                        (true, false) => Replay::Skip,
                    };
                    if let Some(o) = outage.take() {
                        let away = SystemTime::now().duration_since(o.last_heard).unwrap_or_default();
                        match (replay, o.told) {
                            // An older server: there is no telling what went by.
                            (Replay::Skip, _) => self.say(&format!(
                                "WARN attach: activity feed was down for {} ({}); this server cannot replay what was missed",
                                span(away),
                                o.why
                            )),
                            // Over before it was worth a line: so is its end.
                            (_, Told::Nothing) => {}
                            (_, Told::LinkDown | Told::Refused) => self.say(&format!("attach: activity feed is back after {}", span(away))),
                        }
                    }
                    connected_before = true;
                    delay = RECONNECT_MIN;
                    let (why, last_heard) = self.pump(feed, replay, &mut last_id).await;
                    outage = Some(Outage { noticed: Instant::now(), last_heard, why, told: Told::Nothing });
                }
                Err(NoFeed { kind, problem }) => {
                    let o = outage.get_or_insert_with(|| Outage {
                        noticed: Instant::now(),
                        last_heard: SystemTime::now(),
                        why: String::new(),
                        told: Told::Nothing,
                    });
                    if worth_a_line(o.told, kind, o.noticed.elapsed(), self.brief_outage) {
                        o.told = match kind {
                            Failure::Down => Told::LinkDown,
                            Failure::Refused => Told::Refused,
                        };
                        self.say(&format!("WARN attach: {problem}; retrying"));
                    }
                }
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(RECONNECT_MAX);
        }
    }

    /// Ask for the feed and wait for its first bytes: the greeting a server
    /// sends at once. A 200 with nothing behind it is not a feed.
    async fn open_feed(&self, last_id: Option<&str>) -> std::result::Result<Feed, NoFeed> {
        let down = |why: String| NoFeed { kind: Failure::Down, problem: format!("activity feed is down ({why})") };
        let refused = |problem: String| NoFeed { kind: Failure::Refused, problem };
        let silent = || down(format!("silent for {}s", self.feed_silent.as_secs()));
        let mut req = self.client.get(format!("{}/corrall/activity", self.base)).header("x-api-key", &self.key);
        if let Some(id) = last_id {
            req = req.header("last-event-id", id);
        }
        // The client's own timeout covers connecting, not a server that
        // accepts and then says nothing.
        let mut response = match tokio::time::timeout(self.feed_silent, req.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(down(root_cause(&e))),
            Err(_) => return Err(silent()),
        };
        match response.status() {
            s if s.is_success() => {}
            // A daemon from before the feed existed. Status still polls, so
            // the table works; say why the pane is quiet.
            reqwest::StatusCode::NOT_FOUND => return Err(refused("this server predates /corrall/activity; update and restart it for a live pane".into())),
            s => return Err(refused(format!("activity feed refused (HTTP {s})"))),
        }
        let resumable = response.headers().get(FEED_HEADER).is_some_and(|v| v == FEED_RESUMABLE);
        let opening = match tokio::time::timeout(self.feed_silent, response.chunk()).await {
            Ok(Ok(Some(c))) => c,
            Ok(Ok(None)) => return Err(down("closed by server".into())),
            Ok(Err(e)) => return Err(down(root_cause(&e))),
            Err(_) => return Err(silent()),
        };
        Ok(Feed { response, opening, resumable })
    }

    /// Read one feed connection until it ends; returns why, and when it was
    /// last heard from. `last_id` follows the events as they are handled.
    async fn pump(&self, feed: Feed, replay: Replay, last_id: &mut Option<String>) -> (String, SystemTime) {
        let Feed { mut response, opening, .. } = feed;
        let mut parser = SseParser::default();
        let mut chunk = opening;
        loop {
            let last_heard = SystemTime::now();
            for ev in parser.feed(&chunk) {
                let a = match (Activity::from_json(&ev), replay) {
                    (Some(Activity::Past { .. }), Replay::Skip) | (None, _) => continue,
                    (Some(Activity::Past { at, event }), Replay::Missed) => Activity::Missed { at, event },
                    (Some(a), _) => a,
                };
                let _ = self.activity.send(a);
                self.let_the_pane_catch_up().await;
            }
            if let Some(id) = parser.last_id() {
                if last_id.as_deref() != Some(id) {
                    *last_id = Some(id.to_string());
                }
            }
            chunk = match tokio::time::timeout(self.feed_silent, response.chunk()).await {
                Ok(Ok(Some(c))) => c,
                Ok(Ok(None)) => return ("closed by server".into(), last_heard),
                Ok(Err(e)) => return (root_cause(&e), last_heard),
                // No event and no ping: the other end is gone and nothing
                // told this one, as after a sleep the server gave up during.
                Err(_) => return (format!("silent for {}s", self.feed_silent.as_secs()), last_heard),
            };
        }
    }

    /// Hold a replay back while the pane has [`PANE_BACKLOG`] events still to
    /// draw, so that the channel does not drop the oldest of them. Not for
    /// long: a pane that has stopped reading must not stop the feed.
    async fn let_the_pane_catch_up(&self) {
        for _ in 0..200 {
            if self.activity.len() < PANE_BACKLOG {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// A line about the link itself, into the same pane as the daemon's.
    fn say(&self, line: &str) {
        let _ = self.activity.send(Activity::Log(line.to_string()));
    }
}

/// Whether a failed attempt to get the feed back is news for the pane.
/// `told` is what it has been told about this outage, `trying` how long the
/// feed has been down, in time spent trying, and `brief` how long that may be
/// before it is worth mentioning.
fn worth_a_line(told: Told, failure: Failure, trying: Duration, brief: Duration) -> bool {
    match (told, failure) {
        // A dead link is news once it has lasted,
        (Told::Nothing, Failure::Down) => trying >= brief,
        // and only once, however long it goes on.
        (Told::LinkDown, Failure::Down) => false,
        // A refusal is news at once, also after a line about the link:
        // waiting will not change it.
        (Told::Nothing | Told::LinkDown, Failure::Refused) => true,
        // Once that is said there is nothing to add.
        (Told::Refused, _) => false,
    }
}

/// The cause at the bottom of an error. reqwest's own text says where it
/// gave up ("error decoding response body", or the whole URL); the cause
/// says what happened (connection reset, no route to host).
fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut cause = e;
    while let Some(next) = cause.source() {
        cause = next;
    }
    safe_text(&cause.to_string(), 80)
}

/// A length of time in a few characters: `40s`, `12m`, `7h13m`.
fn span(d: Duration) -> String {
    match d.as_secs() {
        s @ 0..=59 => format!("{s}s"),
        s @ 60..=3599 => format!("{}m", s / 60),
        s => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

/// Server-sent events, the little we use: `data:` lines accumulate, a blank
/// line ends an event, an `id:` line names the event it comes with, `:`
/// comments are skipped. Everything else is ignored.
#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    data: Vec<String>,
    /// The `id:` of the event being read, and of the last one finished.
    id: Option<String>,
    last_id: Option<String>,
}

impl SseParser {
    /// Feed bytes; get back every complete event they finished, as JSON.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Value> {
        let mut out = Vec::new();
        self.buf.extend_from_slice(chunk);
        while let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=nl).collect();
            let line = String::from_utf8_lossy(&line[..nl]).trim_end_matches('\r').to_string();
            if line.is_empty() {
                // An id counts once its event is complete, data or none.
                if let Some(id) = self.id.take() {
                    self.last_id = Some(id);
                }
                if !self.data.is_empty() {
                    let joined = self.data.join("\n");
                    self.data.clear();
                    if let Ok(v) = serde_json::from_str::<Value>(&joined) {
                        out.push(v);
                    }
                }
            } else if let Some(d) = line.strip_prefix("data:") {
                self.data.push(d.strip_prefix(' ').unwrap_or(d).to_string());
            } else if let Some(id) = line.strip_prefix("id:") {
                self.id = Some(id.strip_prefix(' ').unwrap_or(id).to_string());
            }
        }
        if self.buf.len() > LINE_MAX {
            self.buf.clear();
            self.data.clear();
            self.id = None;
        }
        out
    }

    /// The id of the last complete event that had one: what a listener
    /// sends as `Last-Event-ID` to be told what came after it.
    pub fn last_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_reassembles_events_across_chunks_and_skips_comments() {
        let mut p = SseParser::default();
        assert!(p.feed(b": corrall activity\n\n").is_empty());
        let mut got = p.feed(b"data: {\"type\":\"log\",\"li");
        assert!(got.is_empty());
        got.extend(p.feed(b"ne\":\"hello\"}\r\n\r\n: ping\n\ndata: {\"type\":\"end\",\"id\":\"a\",\"ok\":true}\n"));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["line"], "hello");
        let rest = p.feed(b"\n");
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0]["type"], "end");
    }

    #[test]
    fn sse_parser_drops_garbage_that_is_not_json() {
        let mut p = SseParser::default();
        assert!(p.feed(b"data: not json\n\n").is_empty());
        assert!(p.feed(b"event: hello\nid: 1\n\n").is_empty());
    }

    #[test]
    fn sse_parser_keeps_the_id_of_the_last_complete_event() {
        let mut p = SseParser::default();
        assert_eq!(p.last_id(), None);
        // A position with no event to it.
        assert!(p.feed(b": corrall activity\n\nid: 7-0\n\n").is_empty());
        assert_eq!(p.last_id(), Some("7-0"));
        // An id counts when its event is complete, not before.
        assert!(p.feed(b"id: 7-1\ndata: {\"type\":\"log\",\"line\":\"a\"}\n").is_empty());
        assert_eq!(p.last_id(), Some("7-0"));
        assert_eq!(p.feed(b"\n").len(), 1);
        assert_eq!(p.last_id(), Some("7-1"));
        // An event without one, and a ping, leave it where it was.
        assert_eq!(p.feed(b"data: {\"type\":\"log\",\"line\":\"b\"}\n\n: ping\n\n").len(), 1);
        assert_eq!(p.last_id(), Some("7-1"));
    }

    #[test]
    fn spans_read_in_a_few_characters() {
        let span = |secs| span(Duration::from_secs(secs));
        assert_eq!((span(0), span(59), span(60), span(3599)), ("0s".into(), "59s".into(), "1m".into(), "59m".into()));
        assert_eq!((span(3600), span(7 * 3600 + 13 * 60 + 5)), ("1h00m".to_string(), "7h13m".to_string()));
    }

    #[test]
    fn a_dead_link_is_news_once_it_lasts_and_an_answer_at_once() {
        let (short, long) = (Duration::from_secs(5), BRIEF_OUTAGE);
        let worth_a_line = |told, failure, trying| worth_a_line(told, failure, trying, BRIEF_OUTAGE);
        assert!(!worth_a_line(Told::Nothing, Failure::Down, short), "a laptop waking up");
        assert!(worth_a_line(Told::Nothing, Failure::Down, long));
        assert!(worth_a_line(Told::Nothing, Failure::Refused, short), "a 401 is not going to pass");
        // One line per outage about the link, however long it goes on.
        assert!(!worth_a_line(Told::LinkDown, Failure::Down, long * 10));
        // Then the server comes back and refuses: that is something else.
        assert!(worth_a_line(Told::LinkDown, Failure::Refused, long));
        assert!(!worth_a_line(Told::Refused, Failure::Refused, long) && !worth_a_line(Told::Refused, Failure::Down, long));
    }

    const GREETING: &str = ": corrall activity\n\n";

    /// A feed response as the server sends it, `resumable` or as a server
    /// from before event ids did, with `body` behind it.
    fn feed(resumable: bool, body: &str) -> String {
        let header = if resumable { "x-corrall-feed: resumable\r\n" } else { "" };
        format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n{header}connection: close\r\n\r\n{body}")
    }

    /// One feed event, with an id and a time when given.
    fn event(id: Option<&str>, line: &str, at: Option<i64>) -> String {
        let id = id.map(|id| format!("id: {id}\n")).unwrap_or_default();
        let at = at.map(|at| format!(",\"at\":{at}")).unwrap_or_default();
        format!("{id}data: {{\"type\":\"log\",\"line\":\"{line}\"{at}}}\n\n")
    }

    /// A stand-in for the server: each connection is sent the next response
    /// of the script, then closed, or left open and silent if the response
    /// ends in `<hold>`. Yields the head of each request as it arrives,
    /// lowercased.
    async fn feed_server(script: Vec<String>) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (heads, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut held = Vec::new();
            for response in script {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await.unwrap() {
                        0 => break,
                        n => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = heads.send(String::from_utf8_lossy(&head).to_lowercase());
                let (response, hold) = match response.strip_suffix("<hold>") {
                    Some(r) => (r, true),
                    None => (response.as_str(), false),
                };
                sock.write_all(response.as_bytes()).await.unwrap();
                match hold {
                    true => held.push(sock),
                    false => drop(sock),
                }
            }
            // Out of script: whoever comes next finds nobody listening.
            drop(listener);
            std::future::pending::<()>().await;
        });
        (base, rx)
    }

    /// The feed of a `Remote` tailing `base`, without its status poller.
    fn tail(base: &str, feed_silent: Duration) -> broadcast::Receiver<Activity> {
        tail_patient(base, feed_silent, BRIEF_OUTAGE)
    }

    /// The same, of a `Remote` that calls an outage brief for `brief_outage`.
    fn tail_patient(base: &str, feed_silent: Duration, brief_outage: Duration) -> broadcast::Receiver<Activity> {
        let mut remote = Remote::new(base, "k").unwrap();
        remote.feed_silent = feed_silent;
        remote.brief_outage = brief_outage;
        let rx = remote.subscribe();
        tokio::spawn(async move { remote.tail_activity().await });
        rx
    }

    /// The next thing the pane is sent, in a few words.
    async fn next(rx: &mut broadcast::Receiver<Activity>) -> String {
        next_within(rx, Duration::from_secs(5)).await
    }

    /// The same, for a wait that is known to be long.
    async fn next_within(rx: &mut broadcast::Receiver<Activity>, patience: Duration) -> String {
        fn line(a: &Activity) -> String {
            match a {
                Activity::Log(line) => line.clone(),
                other => format!("{other:?}"),
            }
        }
        match tokio::time::timeout(patience, rx.recv()).await.expect("the feed kept flowing").expect("nothing was dropped") {
            Activity::Past { at, event } => format!("past@{at} {}", line(&event)),
            Activity::Missed { at, event } => format!("missed@{at} {}", line(&event)),
            a => line(&a),
        }
    }

    /// The feed of a laptop drops whenever the laptop sleeps. Coming back,
    /// it says where it stopped, shows what it is sent as what it missed,
    /// and does not make a line of the drop.
    #[tokio::test]
    async fn a_dropped_feed_picks_up_where_it_stopped_without_a_word() {
        let (base, mut heads) = feed_server(vec![
            feed(true, &[GREETING, &event(Some("5-1"), "one", Some(1000)), &event(Some("5-2"), "two", None)].concat()),
            feed(true, &[GREETING, &event(Some("5-3"), "three", Some(2000)), &event(Some("5-4"), "four", None)].concat()),
            // Nothing missed this time: only where the feed stands.
            feed(true, &[GREETING, "id: 5-4\n\n", &event(None, "five", None)].concat()),
        ])
        .await;
        let mut rx = tail(&base, FEED_SILENT);
        assert!(!heads.recv().await.unwrap().contains("last-event-id"), "the first connection has no position to name");
        assert_eq!(next(&mut rx).await, "past@1000 one");
        assert_eq!(next(&mut rx).await, "two");
        assert!(heads.recv().await.unwrap().contains("last-event-id: 5-2"));
        assert_eq!(next(&mut rx).await, "missed@2000 three");
        assert_eq!(next(&mut rx).await, "four");
        assert!(heads.recv().await.unwrap().contains("last-event-id: 5-4"));
        assert_eq!(next(&mut rx).await, "five");
    }

    /// A server from before the feed had ids sends its whole history to
    /// every connection. That is on screen already, and what went by while
    /// the feed was down is not in it for certain, so the pane says so.
    #[tokio::test]
    async fn a_server_that_cannot_resume_gets_one_line_for_the_gap() {
        let (base, mut heads) = feed_server(vec![
            feed(false, &[GREETING, &event(None, "one", Some(1000)), &event(None, "two", None)].concat()),
            feed(false, &[GREETING, &event(None, "one", Some(1000)), &event(None, "three", None)].concat()),
        ])
        .await;
        let mut rx = tail(&base, FEED_SILENT);
        assert_eq!(next(&mut rx).await, "past@1000 one");
        assert_eq!(next(&mut rx).await, "two");
        let gap = next(&mut rx).await;
        assert!(
            gap.starts_with("WARN attach: activity feed was down for ") && gap.ends_with("(closed by server); this server cannot replay what was missed"),
            "{gap}"
        );
        assert_eq!(next(&mut rx).await, "three", "the history is not shown twice");
        heads.recv().await.unwrap();
        assert!(!heads.recv().await.unwrap().contains("last-event-id"));
    }

    /// The server is updated under an open dashboard: the old one gave no
    /// ids, the new one says it resumes. All it has is from after the
    /// restart, so all of it was missed, and none of it is a gap.
    #[tokio::test]
    async fn a_server_updated_under_an_open_dashboard_is_believed() {
        let (base, _heads) = feed_server(vec![
            feed(false, &[GREETING, &event(None, "one", None)].concat()),
            feed(true, &[GREETING, &event(Some("9-1"), "two", Some(2000)), &event(Some("9-2"), "three", None)].concat()),
        ])
        .await;
        let mut rx = tail(&base, FEED_SILENT);
        assert_eq!(next(&mut rx).await, "one");
        assert_eq!(next(&mut rx).await, "missed@2000 two");
        assert_eq!(next(&mut rx).await, "three");
    }

    /// After a sleep the server gave up during, the socket here is still
    /// open and nothing will ever arrive on it. The pings going quiet is
    /// what says so.
    #[tokio::test]
    async fn a_feed_gone_silent_is_reconnected() {
        let (base, mut heads) = feed_server(vec![
            feed(true, &[GREETING, &event(Some("5-1"), "one", None), "<hold>"].concat()),
            feed(true, &[GREETING, &event(Some("5-2"), "two", Some(2000)), "<hold>"].concat()),
        ])
        .await;
        let mut rx = tail(&base, Duration::from_millis(300));
        assert_eq!(next(&mut rx).await, "one");
        heads.recv().await.unwrap();
        assert!(heads.recv().await.unwrap().contains("last-event-id: 5-1"));
        assert_eq!(next(&mut rx).await, "missed@2000 two");
    }

    /// An outage that outlasts its welcome gets two lines in all: one when it
    /// has gone on long enough to mention, however many attempts fail after
    /// that, and one when the feed is back.
    #[tokio::test]
    async fn a_long_outage_gets_one_line_when_it_has_lasted_and_one_when_it_ends() {
        let (base, mut heads) = feed_server(vec![
            feed(true, &[GREETING, &event(Some("5-1"), "one", None)].concat()),
            // The reconnect delays are real: these fail about 1s and 3s into
            // the outage, and the feed is back about 7s in.
            "<hold>".to_string(),
            "<hold>".to_string(),
            feed(true, &[GREETING, &event(Some("5-2"), "two", Some(2000)), "<hold>"].concat()),
        ])
        .await;
        let mut rx = tail_patient(&base, Duration::from_millis(200), Duration::from_millis(500));
        assert_eq!(next(&mut rx).await, "one");
        let down = next(&mut rx).await;
        assert!(down.starts_with("WARN attach: activity feed is down (silent for ") && down.ends_with("; retrying"), "{down}");
        // The second attempt to fail says nothing: the next line is the end.
        let back = next_within(&mut rx, Duration::from_secs(15)).await;
        assert!(back.starts_with("attach: activity feed is back after "), "{back}");
        assert_eq!(next(&mut rx).await, "missed@2000 two");
        for _ in 0..3 {
            heads.recv().await.unwrap();
        }
        assert!(heads.recv().await.unwrap().contains("last-event-id: 5-1"), "the outage did not lose the feed's place");
    }

    /// A server that takes the request and never answers it, and one that
    /// answers 200 with nothing behind it, are attempts that failed, not
    /// feeds: the next connection is still the first, and shows the history.
    #[tokio::test]
    async fn a_connection_that_never_speaks_is_not_a_feed() {
        for no_feed in ["<hold>".to_string(), feed(true, "")] {
            let (base, _heads) = feed_server(vec![no_feed, feed(true, &[GREETING, &event(Some("5-1"), "one", Some(1000)), "<hold>"].concat())]).await;
            let mut rx = tail(&base, Duration::from_millis(300));
            assert_eq!(next(&mut rx).await, "past@1000 one");
        }
    }

    /// The pane draws once per event; a replay arrives all at once. More of
    /// it than the channel holds must wait for the pane, not push the
    /// oldest events out.
    #[tokio::test]
    async fn a_replay_longer_than_the_channel_waits_for_the_pane() {
        let events = ACTIVITY_BUFFER + 150;
        let replay: String = (1..=events).map(|n| event(Some(&format!("5-{n}")), &format!("event {n}"), Some(1000))).collect();
        let (base, _heads) = feed_server(vec![feed(true, &[GREETING, &replay, "<hold>"].concat())]).await;
        let mut rx = tail(&base, FEED_SILENT);
        // The pane is busy with something else for a moment.
        tokio::time::sleep(Duration::from_millis(300)).await;
        for n in 1..=events {
            assert_eq!(next(&mut rx).await, format!("past@1000 event {n}"));
        }
    }

    #[test]
    fn remote_requires_a_scheme() {
        assert!(Remote::new("127.0.0.1:3456", "k").is_err());
        assert!(Remote::new("http://127.0.0.1:3456/", "k").is_ok());
        assert_eq!(Remote::new("http://127.0.0.1:3456/", "k").unwrap().base(), "http://127.0.0.1:3456");
    }
}
