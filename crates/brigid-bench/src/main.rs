//! `brigid-bench`: the load test of a running brig·id server
//! (spec `editions.md` §2, "Sizes"; core#135, server-seedling#78,
//! server-grove#8).
//!
//! It speaks to the server over HTTP as browsers and a site would, with
//! passkeys in software, so it measures any edition the same way:
//!
//! 1. **Fill**: sign up `--accounts` accounts, each with its recovery code and
//!    `--identities` identities, as the onboarding does.
//! 2. **Limits** (with `--limits`): one account taken to the limits on
//!    identities and passkeys, signed in again and again; and a burst of
//!    sign-ups from one address.
//! 3. **Peak**: for `--duration` seconds, start `--rate` operations per
//!    second, each a person signing in to a site: the authorization request,
//!    the passkey sign-in, the linking page, the approval, the token.
//!
//! The server must trust `X-Forwarded-For` (`security.trust_forwarded_for`)
//! and its sign-up must be open: each request comes from an address of its
//! own, so the limits per address stay out of the measure, except in the
//! burst that measures them. The site is registered beforehand
//! (`<edition> client add`), and passed with `--client-id`.
//!
//! The result is one JSON document on standard output; progress is on
//! standard error. Latencies are what the server took, measured from here:
//! the time of each request, never the time the software passkey takes to
//! sign. `sign_in` is the two requests of the passkey ceremony, the figure
//! `editions.md` holds under 300 ms at the 95th percentile.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs_proto::{
    CreationChallengeResponse, PublicKeyCredential, RequestChallengeResponse,
    ResidentKeyRequirement,
};

/// RFC 7636, appendix B: a valid pair, the same for every request.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[derive(Parser, Clone)]
#[command(name = "brigid-bench", about, version)]
struct Args {
    /// Where the server listens, e.g. `http://127.0.0.1:8080`.
    #[arg(long)]
    url: Url,
    /// The server's public origin, sent as `Origin` and checked by the
    /// passkey ceremonies (its `server.public_url`). Default: `--url`.
    #[arg(long)]
    origin: Option<Url>,
    /// Accounts to create before the peak.
    #[arg(long, default_value_t = 100)]
    accounts: u32,
    /// Identities of each account.
    #[arg(long, default_value_t = 10)]
    identities: u32,
    /// Sign-ups running at once during the fill.
    #[arg(long, default_value_t = 8)]
    fill_concurrency: usize,
    /// Operations started per second during the peak.
    #[arg(long, default_value_t = 0.3)]
    rate: f64,
    /// Length of the peak, in seconds.
    #[arg(long, default_value_t = 3600)]
    duration: u64,
    /// The `client_id` of a site registered with `client add`, whose
    /// redirect URI is `--redirect-uri`.
    #[arg(long)]
    client_id: String,
    /// Its secret; none for a public client.
    #[arg(long)]
    client_secret: Option<String>,
    /// A redirect URI of that site.
    #[arg(long, default_value = "http://localhost/callback")]
    redirect_uri: String,
    /// Also measure the limits: an account at `--max-identities` identities
    /// and `--max-passkeys` passkeys, and a burst of `--burst` sign-ups from
    /// one address. Set the server's limits to those values first.
    #[arg(long)]
    limits: bool,
    #[arg(long, default_value_t = 200)]
    max_identities: u32,
    #[arg(long, default_value_t = 50)]
    max_passkeys: u32,
    #[arg(long, default_value_t = 20)]
    burst: u32,
    /// Sign-ins of the account at the limits.
    #[arg(long, default_value_t = 100)]
    heavy_sign_ins: u32,
    /// The processors the server is held to, written in the report
    /// (load-test.sh passes its `SERVER_CPUS`).
    #[arg(long)]
    server_cpus: Option<String>,
}

/// One account and the passkey that signs in to it.
struct Account {
    dev: Mutex<SoftPasskey>,
    credential_id: String,
    account_id: Uuid,
    identities: Vec<Uuid>,
}

struct Bench {
    http: reqwest::Client,
    args: Args,
    url: Url,
    origin: String,
    origin_url: Url,
    /// The next address requests come from: 10.0.0.1, 10.0.0.2, …
    next_ip: AtomicU32,
}

/// What one request returned.
struct Answer {
    status: StatusCode,
    cookie: Option<String>,
    location: Option<String>,
    body: Value,
    took: Duration,
}

#[derive(Debug)]
struct Failure(String);

impl<E: std::fmt::Display> From<E> for Failure {
    fn from(e: E) -> Self {
        Self(e.to_string())
    }
}

type Result<T> = std::result::Result<T, Failure>;

fn expect(answer: &Answer, want: StatusCode, what: &str) -> Result<()> {
    if answer.status == want {
        Ok(())
    } else {
        Err(Failure(format!(
            "{what}: {} {}",
            answer.status, answer.body
        )))
    }
}

impl Bench {
    fn ip(&self) -> String {
        Ipv4Addr::from(self.next_ip.fetch_add(1, Ordering::Relaxed)).to_string()
    }

    /// A request as the interface makes it: with `Origin`, a session cookie
    /// when there is one, from an address of its own.
    async fn call(
        &self,
        method: Method,
        path: &str,
        cookie: Option<&str>,
        body: Option<Value>,
        ip: Option<&str>,
    ) -> Result<Answer> {
        let mut req = self
            .http
            .request(method, self.url.join(path)?)
            .header("origin", &self.origin)
            .header(
                "x-forwarded-for",
                ip.map_or_else(|| self.ip(), str::to_string),
            );
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        if let Some(b) = body {
            req = req
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&b)?);
        }
        self.send(req).await
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<Answer> {
        let start = Instant::now();
        let resp = req.send().await?;
        let status = resp.status();
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let cookie = header("set-cookie").and_then(|c| c.split(';').next().map(str::to_string));
        let location = header("location");
        let bytes = resp.bytes().await?;
        let took = start.elapsed();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(Answer {
            status,
            cookie,
            location,
            body,
            took,
        })
    }

    /// A sign-up, its recovery code and its identities. Returns the account
    /// and the time the two requests of the passkey ceremony took.
    async fn sign_up(&self, identities: u32, ip: Option<&str>) -> Result<(Account, Duration)> {
        let begin = self
            .call(
                Method::POST,
                "/auth/register/begin",
                None,
                Some(json!({})),
                ip,
            )
            .await?;
        expect(&begin, StatusCode::OK, "register/begin")?;
        let session_id = begin.body["session_id"].clone();
        let mut ccr: CreationChallengeResponse =
            serde_json::from_value(begin.body["challenge"].clone())?;
        let account_id = Uuid::from_slice(ccr.public_key.user.id.as_ref())?;
        relax_for_soft_passkey(&mut ccr);
        let mut dev = SoftPasskey::new(true);
        let credential = dev
            .do_registration(self.origin_url.clone(), ccr)
            .map_err(|e| Failure(format!("software passkey: {e:?}")))?;
        let finish = self
            .call(
                Method::POST,
                "/auth/register/finish",
                None,
                Some(json!({ "session_id": session_id, "credential": credential })),
                ip,
            )
            .await?;
        expect(&finish, StatusCode::NO_CONTENT, "register/finish")?;
        let ceremony = begin.took + finish.took;

        let mut account = Account {
            dev: Mutex::new(dev),
            credential_id: credential.id.clone(),
            account_id,
            identities: Vec::new(),
        };
        let (cookie, _) = self.sign_in(&account).await?;
        let code = self
            .call(
                Method::POST,
                "/account/recovery-code",
                Some(&cookie),
                None,
                None,
            )
            .await?;
        expect(&code, StatusCode::OK, "recovery-code")?;
        for n in 0..identities {
            let made = self
                .call(
                    Method::POST,
                    "/account/identities",
                    Some(&cookie),
                    Some(json!({ "name": format!("Identity {n}"), "logo": "icon:ph:user" })),
                    None,
                )
                .await?;
            expect(&made, StatusCode::CREATED, "identities")?;
            account
                .identities
                .push(serde_json::from_value(made.body["id"].clone())?);
        }
        Ok((account, ceremony))
    }

    /// The passkey sign-in: returns the session cookie and the time of its
    /// two requests.
    async fn sign_in(&self, account: &Account) -> Result<(String, Duration)> {
        let begin = self
            .call(
                Method::POST,
                "/auth/login/begin",
                None,
                Some(json!({})),
                None,
            )
            .await?;
        expect(&begin, StatusCode::OK, "login/begin")?;
        let session_id = begin.body["session_id"].clone();
        let rcr: RequestChallengeResponse =
            serde_json::from_value(begin.body["challenge"].clone())?;
        let credential = self.answer(account, &account.credential_id, rcr)?;
        let finish = self
            .call(
                Method::POST,
                "/auth/login/finish",
                None,
                Some(json!({ "session_id": session_id, "credential": credential })),
                None,
            )
            .await?;
        expect(&finish, StatusCode::NO_CONTENT, "login/finish")?;
        let cookie = finish
            .cookie
            .ok_or_else(|| Failure("login/finish opened no session".into()))?;
        Ok((cookie, begin.took + finish.took))
    }

    /// What a discoverable passkey answers. `SoftPasskey` keeps no resident
    /// key: it is told which credential to use, and the answer gets the user
    /// handle a real authenticator returns, the account id.
    fn answer(
        &self,
        account: &Account,
        credential_id: &str,
        mut rcr: RequestChallengeResponse,
    ) -> Result<PublicKeyCredential> {
        rcr.public_key.allow_credentials =
            serde_json::from_value(json!([{ "type": "public-key", "id": credential_id }]))?;
        rcr.mediation = None;
        let mut dev = account.dev.lock().map_err(|_| Failure("poisoned".into()))?;
        let mut credential = dev
            .do_authentication(self.origin_url.clone(), rcr)
            .map_err(|e| Failure(format!("software passkey: {e:?}")))?;
        credential.response.user_handle = Some(account.account_id.as_bytes().to_vec());
        Ok(credential)
    }

    /// A person signing in to the site, from its authorization request to the
    /// token its server takes.
    async fn sign_in_to_site(&self, account: &Account, n: u64) -> Result<Timings> {
        let start = Instant::now();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("scope", "openid"),
                ("client_id", self.args.client_id.as_str()),
                ("redirect_uri", self.args.redirect_uri.as_str()),
                ("state", "bench"),
                ("nonce", &format!("n-{n}")),
                ("code_challenge", PKCE_CHALLENGE),
                ("code_challenge_method", "S256"),
            ])
            .finish();
        // From the site, in the browser: no Origin, no cookie.
        let authorize = self
            .send(
                self.http
                    .get(self.url.join(&format!("/authorize?{query}"))?)
                    .header("x-forwarded-for", self.ip()),
            )
            .await?;
        expect(&authorize, StatusCode::SEE_OTHER, "authorize")?;
        let location = authorize.location.unwrap_or_default();
        let request = location
            .strip_prefix("/continue/?request=")
            .ok_or_else(|| Failure(format!("authorize sent to {location}")))?
            .to_string();

        let (cookie, sign_in) = self.sign_in(account).await?;

        let page = self
            .call(
                Method::GET,
                &format!("/auth/authorize/{request}"),
                Some(&cookie),
                None,
                None,
            )
            .await?;
        expect(&page, StatusCode::OK, "the linking page")?;
        let identity = account.identities[(n as usize) % account.identities.len().max(1)];
        let approve = self
            .call(
                Method::POST,
                &format!("/auth/authorize/{request}/approve"),
                Some(&cookie),
                Some(json!({ "identity_id": identity })),
                None,
            )
            .await?;
        expect(&approve, StatusCode::OK, "approve")?;
        let redirect = Url::parse(approve.body["redirect_to"].as_str().unwrap_or_default())?;
        let code = redirect
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .ok_or_else(|| Failure("no code in the redirect".into()))?;

        // From the site's server: a form, no Origin.
        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code),
            ("redirect_uri", self.args.redirect_uri.clone()),
            ("code_verifier", PKCE_VERIFIER.to_string()),
        ];
        let mut req = self
            .http
            .post(self.url.join("/token")?)
            .header("x-forwarded-for", self.ip())
            .header("content-type", "application/x-www-form-urlencoded");
        match &self.args.client_secret {
            Some(secret) => req = req.basic_auth(&self.args.client_id, Some(secret)),
            None => form.push(("client_id", self.args.client_id.clone())),
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let token = self.send(req.body(body)).await?;
        expect(&token, StatusCode::OK, "token")?;
        if !token.body["id_token"].is_string() {
            return Err(Failure("no id_token".into()));
        }
        Ok(Timings {
            authorize: authorize.took,
            sign_in,
            linking_page: page.took,
            approve: approve.took,
            token: token.took,
            total: start.elapsed(),
        })
    }

    /// Adds a passkey to a signed-in account. `Ok(false)` once the server
    /// refuses: the limit is reached.
    async fn add_passkey(&self, account: &Account, cookie: &str) -> Result<bool> {
        let begin = self
            .call(
                Method::POST,
                "/auth/passkeys/add/begin",
                Some(cookie),
                Some(json!({ "user_id": account.account_id })),
                None,
            )
            .await?;
        if begin.status != StatusCode::OK {
            return Ok(false);
        }
        let mut ccr: CreationChallengeResponse =
            serde_json::from_value(begin.body["challenge"].clone())?;
        relax_for_soft_passkey(&mut ccr);
        let credential = SoftPasskey::new(true)
            .do_registration(self.origin_url.clone(), ccr)
            .map_err(|e| Failure(format!("software passkey: {e:?}")))?;
        let finish = self
            .call(
                Method::POST,
                "/auth/passkeys/add/finish",
                None,
                Some(json!({ "session_id": begin.body["session_id"], "credential": credential })),
                None,
            )
            .await?;
        Ok(finish.status == StatusCode::OK)
    }
}

/// The server asks for a discoverable credential; `SoftPasskey` refuses
/// such a request, and the finish does not depend on it.
fn relax_for_soft_passkey(ccr: &mut CreationChallengeResponse) {
    if let Some(selection) = ccr.public_key.authenticator_selection.as_mut() {
        selection.resident_key = Some(ResidentKeyRequirement::Discouraged);
        selection.require_resident_key = false;
    }
}

/// The parts of one sign-in to a site.
#[derive(Clone, Copy)]
struct Timings {
    authorize: Duration,
    sign_in: Duration,
    linking_page: Duration,
    approve: Duration,
    token: Duration,
    total: Duration,
}

/// Latencies of one kind, summarised.
fn summary(mut v: Vec<Duration>) -> Value {
    if v.is_empty() {
        return json!({ "count": 0 });
    }
    v.sort_unstable();
    let ms = |d: Duration| (d.as_secs_f64() * 1e5).round() / 100.0;
    let at = |p: f64| ms(v[(((v.len() as f64) * p).ceil() as usize).clamp(1, v.len()) - 1]);
    let mean = v.iter().sum::<Duration>() / v.len() as u32;
    json!({
        "count": v.len(),
        "mean_ms": ms(mean),
        "p50_ms": at(0.50),
        "p95_ms": at(0.95),
        "p99_ms": at(0.99),
        "max_ms": ms(*v.last().unwrap()),
    })
}

/// What this tool runs on, from Linux's own files.
fn machine() -> Value {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let cpu = read("/proc/cpuinfo")
        .lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string());
    let mem_kb = read("/proc/meminfo")
        .lines()
        .find(|l| l.starts_with("MemTotal"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u64>().ok());
    json!({
        "cpu": cpu,
        "threads": std::thread::available_parallelism().map(|n| n.get()).ok(),
        "memory_mib": mem_kb.map(|k| k / 1024),
        "kernel": read("/proc/sys/kernel/osrelease").trim(),
    })
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    if let Err(Failure(e)) = run(args).await {
        eprintln!("brigid-bench: {e}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<()> {
    let origin_url = args.origin.clone().unwrap_or_else(|| args.url.clone());
    let origin = origin_url.origin().ascii_serialization();
    let bench = Arc::new(Bench {
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?,
        url: args.url.clone(),
        origin,
        origin_url,
        next_ip: AtomicU32::new(u32::from(Ipv4Addr::new(10, 0, 0, 1))),
        args: args.clone(),
    });

    let server = bench
        .call(Method::GET, "/auth/server", None, None, None)
        .await?;
    expect(&server, StatusCode::OK, "auth/server")?;
    if server.body["policy"] != "open" {
        return Err(Failure(format!(
            "sign-up is {} on this server: set it open (`<edition> signup open`)",
            server.body["policy"]
        )));
    }
    eprintln!(
        "{} {} at {}",
        server.body["edition"], server.body["version"], args.url
    );

    // 1. Fill.
    eprintln!(
        "fill: {} accounts with {} identities each",
        args.accounts, args.identities
    );
    let fill_start = Instant::now();
    let done = Arc::new(AtomicU64::new(0));
    let mut accounts = Vec::with_capacity(args.accounts as usize);
    let mut sign_ups = Vec::with_capacity(args.accounts as usize);
    let mut set = tokio::task::JoinSet::new();
    let mut started = 0;
    while (accounts.len() as u32) < args.accounts {
        while started < args.accounts && set.len() < args.fill_concurrency {
            let (b, d) = (Arc::clone(&bench), Arc::clone(&done));
            let total = args.accounts;
            set.spawn(async move {
                let r = b.sign_up(b.args.identities, None).await;
                let n = d.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 100 == 0 || n == u64::from(total) {
                    eprintln!("  {n}/{total}");
                }
                r
            });
            started += 1;
        }
        let (account, took) = set.join_next().await.expect("a task is running")??;
        accounts.push(Arc::new(account));
        sign_ups.push(took);
    }
    let fill_time = fill_start.elapsed();
    let fill = json!({
        "accounts": args.accounts,
        "identities": u64::from(args.accounts) * u64::from(args.identities),
        "seconds": fill_time.as_secs_f64(),
        "accounts_per_second": f64::from(args.accounts) / fill_time.as_secs_f64(),
        "sign_up": summary(sign_ups),
    });

    // 2. Limits.
    let limits = if args.limits {
        Some(measure_limits(&bench).await?)
    } else {
        None
    };

    // 3. Peak.
    eprintln!("peak: {} per second for {} s", args.rate, args.duration);
    let period = Duration::from_secs_f64(1.0 / args.rate);
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let peak_start = Instant::now();
    let end = peak_start + Duration::from_secs(args.duration);
    let mut set = tokio::task::JoinSet::new();
    let mut n: u64 = 0;
    let mut last_report = Instant::now();
    while Instant::now() < end {
        tick.tick().await;
        let account = Arc::clone(&accounts[(n as usize * 7919) % accounts.len()]);
        let b = Arc::clone(&bench);
        let i = n;
        set.spawn(async move { b.sign_in_to_site(&account, i).await });
        n += 1;
        if last_report.elapsed() > Duration::from_secs(60) {
            eprintln!("  {:>5} s: {n} started", peak_start.elapsed().as_secs());
            last_report = Instant::now();
        }
    }
    let mut ok: Vec<Timings> = Vec::new();
    let mut errors: std::collections::BTreeMap<String, u64> = Default::default();
    while let Some(r) = set.join_next().await {
        match r? {
            Ok(t) => ok.push(t),
            Err(Failure(e)) => {
                let kind = e.split(':').next().unwrap_or("error").to_string();
                *errors.entry(kind).or_default() += 1;
            }
        }
    }
    let peak_time = peak_start.elapsed();
    let part = |f: fn(&Timings) -> Duration| summary(ok.iter().map(f).collect());
    let sign_in_p95_ms = {
        let mut v: Vec<Duration> = ok.iter().map(|t| t.sign_in).collect();
        v.sort_unstable();
        v.get(((v.len() as f64 * 0.95).ceil() as usize).saturating_sub(1))
            .map(|d| d.as_secs_f64() * 1000.0)
    };
    let peak = json!({
        "rate_per_second": args.rate,
        "seconds": peak_time.as_secs_f64(),
        "started": n,
        "succeeded": ok.len(),
        "errors": errors,
        "sign_in": part(|t| t.sign_in),
        "authorize": part(|t| t.authorize),
        "linking_page": part(|t| t.linking_page),
        "approve": part(|t| t.approve),
        "token": part(|t| t.token),
        "sign_in_to_a_site": part(|t| t.total),
        "sign_in_p95_under_300_ms": sign_in_p95_ms.map(|p| p < 300.0),
    });

    let report = json!({
        "server": server.body,
        "machine": machine(),
        "server_cpus": args.server_cpus.clone().unwrap_or_else(|| "all".into()),
        "fill": fill,
        "limits": limits,
        "peak": peak,
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// An account taken to the limits, and a burst of sign-ups from one
/// address.
async fn measure_limits(bench: &Arc<Bench>) -> Result<Value> {
    let args = &bench.args;
    eprintln!(
        "limits: one account with {} identities and {} passkeys",
        args.max_identities, args.max_passkeys
    );
    let (heavy, _) = bench.sign_up(args.max_identities, None).await?;
    let (cookie, _) = bench.sign_in(&heavy).await?;
    let mut passkeys = 1;
    while passkeys < args.max_passkeys && bench.add_passkey(&heavy, &cookie).await? {
        passkeys += 1;
    }
    // One more of each must be refused.
    let refused_identity = bench
        .call(
            Method::POST,
            "/account/identities",
            Some(&cookie),
            Some(json!({ "name": "One too many", "logo": "icon:ph:user" })),
            None,
        )
        .await?
        .status
        != StatusCode::CREATED;
    let refused_passkey = !bench.add_passkey(&heavy, &cookie).await?;

    let mut sign_in = Vec::new();
    let mut list = Vec::new();
    for _ in 0..args.heavy_sign_ins {
        let (cookie, took) = bench.sign_in(&heavy).await?;
        sign_in.push(took);
        let identities = bench
            .call(
                Method::GET,
                "/account/identities",
                Some(&cookie),
                None,
                None,
            )
            .await?;
        expect(&identities, StatusCode::OK, "identities")?;
        list.push(identities.took);
    }

    eprintln!(
        "limits: a burst of {} sign-ups from one address",
        args.burst
    );
    let ip = "192.0.2.1";
    let mut accepted = 0;
    let mut refusal = Vec::new();
    for _ in 0..args.burst {
        let start = Instant::now();
        match bench.sign_up(0, Some(ip)).await {
            Ok(_) => accepted += 1,
            Err(_) => refusal.push(start.elapsed()),
        }
    }

    Ok(json!({
        "account": {
            "identities": heavy.identities.len(),
            "passkeys": passkeys,
            "one_more_identity_refused": refused_identity,
            "one_more_passkey_refused": refused_passkey,
            "sign_in": summary(sign_in),
            "list_identities": summary(list),
        },
        "burst_from_one_address": {
            "tried": args.burst,
            "accepted": accepted,
            "refused": refusal.len(),
            "refusal": summary(refusal),
        },
    }))
}
