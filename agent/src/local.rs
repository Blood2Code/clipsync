//! A page on this computer only, to see what is being synced on the network: `http://127.0.0.1:<port>/`.
//!
//! Used with "sync directly on this network", where nothing goes to the server and so nothing shows on the web page.
//! - Listens on the loopback address only, so no other device can reach it.
//! - Opening the page goes through a one-time code (valid 60 s). The app does not put it on a command line (other users
//!   can read those): it writes a tiny redirect file only the current user can read and opens that file. The code is
//!   exchanged for a page that holds a session secret in its own memory and sends it as a request header. There is no cookie
//!   (cookies are shared between all ports of 127.0.0.1, so another local web server would receive it), nothing long-lived is
//!   stored, a new page replaces the previous session, and a session ends after 8 hours. Another web page cannot read the
//!   clips: a browser lets any site make requests to 127.0.0.1, but it cannot add our header without a CORS preflight, which
//!   we never allow. The `Host` header must be ours, which stops DNS rebinding.
//! - Read-only, no CORS headers, nothing is stored on disk: the list lives in memory until the app quits.
//! - The page puts clip text into the document with `textContent`, never as HTML.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};

pub const PREFERRED_PORT: u16 = 47821;
const KEEP: usize = 100;
/// Longest text shown per clip on the page.
const SHOW_CHARS: usize = 20_000;
const MAX_REQUEST: usize = 8192;
const MAX_CONNECTIONS: usize = 16;

#[derive(Clone, Debug)]
pub struct Entry {
    pub id: String,
    pub text: String,
    pub created_at: String,
    /// true for clips that came from another device, false for the ones this computer sent
    pub incoming: bool,
}

/// The clips shown on the page, newest first.
#[derive(Clone, Default)]
pub struct Store(Arc<Mutex<VecDeque<Entry>>>);

impl Store {
    pub fn push(&self, e: Entry) {
        let mut q = self.0.lock().unwrap();
        if q.iter().any(|x| x.id == e.id) {
            return;
        }
        q.push_front(e);
        q.truncate(KEEP);
    }
    pub fn remove(&self, id: &str) {
        self.0.lock().unwrap().retain(|e| e.id != id);
    }
    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
    fn json(&self) -> String {
        let q = self.0.lock().unwrap();
        let items: Vec<_> = q
            .iter()
            .map(|e| {
                serde_json::json!({
                    "id": e.id,
                    "text": e.text.chars().take(SHOW_CHARS).collect::<String>(),
                    "at": e.created_at,
                    "dir": if e.incoming { "in" } else { "out" },
                })
            })
            .collect();
        serde_json::json!({ "clips": items }).to_string()
    }
}

fn random_hex(n: usize) -> String {
    use rand::RngExt;
    let mut b = vec![0u8; n];
    rand::rng().fill(&mut b[..]);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const NONCE_LIFE: Duration = Duration::from_secs(60);
const SESSION_LIFE: Duration = Duration::from_secs(8 * 3600);

/// Who may read the clips: the page that was opened with a one-time code, and nobody else.
pub struct Access {
    nonces: Mutex<Vec<(String, std::time::Instant)>>,
    /// at most one session: opening the page again ends the previous one
    session: Mutex<Option<(String, std::time::Instant)>>,
}

impl Access {
    pub fn new() -> Arc<Access> {
        Arc::new(Access { nonces: Mutex::new(Vec::new()), session: Mutex::new(None) })
    }

    /// An address that works once, within a minute.
    pub fn open_url(&self, port: u16) -> String {
        let nonce = random_hex(16);
        let mut n = self.nonces.lock().unwrap();
        n.retain(|(_, t)| t.elapsed() < NONCE_LIFE);
        n.truncate(8);
        n.push((nonce.clone(), std::time::Instant::now()));
        format!("http://127.0.0.1:{port}/open/{nonce}")
    }

    /// A new session if the one-time code is good (the code is used up either way).
    fn redeem(&self, nonce: &str) -> Option<String> {
        let mut n = self.nonces.lock().unwrap();
        n.retain(|(_, t)| t.elapsed() < NONCE_LIFE);
        let i = n.iter().position(|(x, _)| x == nonce)?;
        n.remove(i);
        let session = random_hex(16);
        *self.session.lock().unwrap() = Some((session.clone(), std::time::Instant::now()));
        Some(session)
    }

    fn session_ok(&self, presented: Option<&str>) -> bool {
        let s = self.session.lock().unwrap();
        match (&*s, presented) {
            (Some((secret, at)), Some(p)) => at.elapsed() < SESSION_LIFE && secret == p,
            _ => false,
        }
    }
}

/// A one-line redirect page that only the current user can read, to open instead of passing the address (with its
/// one-time code) as a command-line argument. Overwrites the previous one.
pub fn launcher_file(dir: &std::path::Path, url: &str) -> std::io::Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("open-local-page.html");
    let _ = std::fs::remove_file(&path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path)?;
    std::io::Write::write_all(&mut f, format!("<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={url}\"><title>ClipSync</title>").as_bytes())?;
    Ok(path)
}

/// Starts serving on 127.0.0.1 (the preferred port if it is free, else any) until `stop`. Returns the port.
pub async fn serve(store: Store, access: Arc<Access>, stop: watch::Receiver<bool>) -> std::io::Result<u16> {
    let listener = match TcpListener::bind(("127.0.0.1", PREFERRED_PORT)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(("127.0.0.1", 0)).await?,
    };
    let port = listener.local_addr()?.port();
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tokio::spawn(async move {
        let mut stop = stop;
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                r = listener.accept() => {
                    let Ok((stream, _)) = r else { continue };
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let (store, access) = (store.clone(), access.clone());
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), handle(stream, &store, &access, port)).await;
                        drop(permit);
                    });
                }
            }
        }
    });
    Ok(port)
}

struct Reply {
    status: &'static str,
    ctype: &'static str,
    body: String,
}

impl Reply {
    fn not_found() -> Reply {
        Reply { status: "404 Not Found", ctype: "text/plain; charset=utf-8", body: String::new() }
    }
    fn ok(ctype: &'static str, body: String) -> Reply {
        Reply { status: "200 OK", ctype, body }
    }
}

async fn handle(mut s: TcpStream, store: &Store, access: &Access, port: u16) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut chunk).await?;
        if n == 0 || buf.len() + n > MAX_REQUEST {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let r = route(&buf, store, access, port);
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'\r\nConnection: close\r\n\r\n",
        r.status,
        r.ctype,
        r.body.len()
    );
    s.write_all(head.as_bytes()).await?;
    s.write_all(r.body.as_bytes()).await?;
    s.shutdown().await
}

fn route(raw: &[u8], store: &Store, access: &Access, port: u16) -> Reply {
    let Ok(text) = std::str::from_utf8(raw) else { return Reply::not_found() };
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    let header = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    // only our own address: a page on another site that points its name at 127.0.0.1 is refused
    let host_ok = header("host").is_some_and(|h| {
        let h = h.to_ascii_lowercase();
        h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
    });
    if method != "GET" || !host_ok {
        return Reply::not_found();
    }
    let path = target.split('?').next().unwrap_or("");
    if let Some(nonce) = path.strip_prefix("/open/") {
        return match access.redeem(nonce) {
            Some(session) => Reply::ok("text/html; charset=utf-8", PAGE.replace("__SESSION__", &session)),
            None => Reply::not_found(),
        };
    }
    // the data needs the session secret as a header: a cross-site page cannot send it without a CORS preflight
    if path == "/api/clips" && access.session_ok(header("x-clipsync-session")) {
        return Reply::ok("application/json", store.json());
    }
    Reply::not_found()
}

const PAGE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ClipSync on this network</title>
<style>
body{font:15px/1.45 -apple-system,system-ui,sans-serif;margin:0;background:#121212;color:#ececec}
main{max-width:760px;margin:0 auto;padding:24px 16px 60px}
h1{font-size:20px;margin:0 0 4px}.sub{color:#9a9a9a;margin:0 0 20px;font-size:13px}
.clip{background:#1b1b1b;border:1px solid #2a2a2a;border-radius:10px;padding:10px 12px;margin:0 0 10px}
.meta{display:flex;gap:8px;align-items:center;color:#9a9a9a;font-size:12px;margin-bottom:6px}
.tag{border-radius:999px;padding:1px 8px;font-size:11px}.in{background:#1f3d2b;color:#5fd08a}.out{background:#3d2f8f;color:#cfc7ff}
pre{white-space:pre-wrap;word-break:break-word;margin:0;font:13px/1.45 ui-monospace,Menlo,monospace}
button{margin-left:auto;background:#262626;color:#ececec;border:1px solid #3a3a3a;border-radius:6px;padding:2px 10px;cursor:pointer}
.empty{color:#9a9a9a;text-align:center;padding:40px 0}
</style></head><body><main>
<h1>ClipSync on this network</h1>
<p class="sub">Only this computer can open this page. Clips travel directly between your devices on the same network and are not sent to the server, so they do not appear on the web page. The list is kept in memory until the app quits.</p>
<div id="list"></div></main>
<script>
const SESSION='__SESSION__';
const list=document.getElementById('list');let last='';
function render(clips){
  const sig=JSON.stringify(clips.map(c=>c.id));if(sig===last)return;last=sig;
  list.replaceChildren();
  if(!clips.length){const d=document.createElement('div');d.className='empty';d.textContent='Nothing yet. Copy something on a device that is on this network.';list.append(d);return}
  for(const c of clips){
    const box=document.createElement('div');box.className='clip';
    const meta=document.createElement('div');meta.className='meta';
    const tag=document.createElement('span');tag.className='tag '+(c.dir==='in'?'in':'out');tag.textContent=c.dir==='in'?'from another device':'from this computer';
    const when=document.createElement('span');const t=new Date(c.at);when.textContent=isNaN(t)?'':t.toLocaleTimeString();
    const btn=document.createElement('button');btn.textContent='Copy';btn.onclick=()=>navigator.clipboard.writeText(c.text).then(()=>{btn.textContent='Copied';setTimeout(()=>btn.textContent='Copy',1200)});
    meta.append(tag,when,btn);
    const pre=document.createElement('pre');pre.textContent=c.text;
    box.append(meta,pre);list.append(box);
  }
}
async function tick(){try{const r=await fetch('/api/clips',{cache:'no-store',headers:{'X-ClipSync-Session':SESSION}});if(r.ok)render((await r.json()).clips)}catch(e){}}
tick();setInterval(tick,2000);
</script></body></html>"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &str, host: &str, session: Option<&str>) -> Vec<u8> {
        let c = session.map(|c| format!("X-ClipSync-Session: {c}\r\n")).unwrap_or_default();
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{c}\r\n").into_bytes()
    }

    fn nonce_of(url: &str) -> String {
        url.rsplit('/').next().unwrap().to_string()
    }

    fn session_in(page: &str) -> String {
        page.split("const SESSION='").nth(1).unwrap().split('\'').next().unwrap().to_string()
    }

    #[test]
    fn a_one_time_code_opens_the_page_and_only_that_page_can_read_the_clips() {
        let store = Store::default();
        store.push(Entry { id: "1".into(), text: "<script>alert(1)</script> hello".into(), created_at: "2026-01-01T00:00:00Z".into(), incoming: true });
        let access = Access::new();
        let host = "127.0.0.1:5000";
        assert_eq!(route(&req("/", host, None), &store, &access, 5000).status, "404 Not Found");
        assert_eq!(route(&req("/api/clips", host, None), &store, &access, 5000).status, "404 Not Found");
        let nonce = nonce_of(&access.open_url(5000));
        let page = route(&req(&format!("/open/{nonce}"), "localhost:5000", None), &store, &access, 5000);
        assert_eq!(page.status, "200 OK");
        assert!(page.body.contains("textContent") && !page.body.contains("alert(1)") && !page.body.contains("__SESSION__"));
        let session = session_in(&page.body);
        assert_eq!(session.len(), 32);
        assert_eq!(route(&req(&format!("/open/{nonce}"), host, None), &store, &access, 5000).status, "404 Not Found", "the code is used up");
        assert_eq!(route(&req("/open/00000000000000000000000000000000", host, None), &store, &access, 5000).status, "404 Not Found");
        let api = route(&req("/api/clips", host, Some(&session)), &store, &access, 5000);
        assert_eq!(api.status, "200 OK");
        assert!(api.body.contains("<script>alert(1)</script> hello"), "clip text is data in JSON, never markup in the page");
        // the secret is required, in the header only (a cookie or a query string is not accepted)
        assert_eq!(route(&req("/api/clips", host, Some("nope")), &store, &access, 5000).status, "404 Not Found");
        assert_eq!(route(&req(&format!("/api/clips?s={session}"), host, None), &store, &access, 5000).status, "404 Not Found");
        assert_eq!(route(format!("GET /api/clips HTTP/1.1\r\nHost: {host}\r\nCookie: cs={session}\r\n\r\n").as_bytes(), &store, &access, 5000).status, "404 Not Found");
        assert_eq!(route(&req("/api/clips", "evil.example:5000", Some(&session)), &store, &access, 5000).status, "404 Not Found");
        assert_eq!(route(&req("/api/clips", "127.0.0.1:6000", Some(&session)), &store, &access, 5000).status, "404 Not Found");
        assert_eq!(route(format!("POST /api/clips HTTP/1.1\r\nHost: {host}\r\nX-ClipSync-Session: {session}\r\n\r\n").as_bytes(), &store, &access, 5000).status, "404 Not Found");
        assert_eq!(route(&[0xff, 0xfe], &store, &access, 5000).status, "404 Not Found");
        // opening the page again ends the previous session
        let again = nonce_of(&access.open_url(5000));
        let page2 = route(&req(&format!("/open/{again}"), host, None), &store, &access, 5000);
        assert_eq!(route(&req("/api/clips", host, Some(&session)), &store, &access, 5000).status, "404 Not Found");
        assert_eq!(route(&req("/api/clips", host, Some(&session_in(&page2.body))), &store, &access, 5000).status, "200 OK");
    }

    #[test]
    fn codes_and_sessions_expire() {
        let a = Access::new();
        let first = nonce_of(&a.open_url(1));
        for _ in 0..20 {
            a.open_url(1);
        }
        assert!(a.nonces.lock().unwrap().len() <= 9);
        a.nonces.lock().unwrap().iter_mut().for_each(|(_, t)| *t = std::time::Instant::now() - Duration::from_secs(61));
        assert!(a.redeem(&first).is_none(), "a code older than a minute is refused");
        let n = nonce_of(&a.open_url(1));
        let s = a.redeem(&n).unwrap();
        assert!(a.session_ok(Some(&s)));
        a.session.lock().unwrap().as_mut().unwrap().1 = std::time::Instant::now() - SESSION_LIFE - Duration::from_secs(1);
        assert!(!a.session_ok(Some(&s)), "a session ends after 8 hours");
    }

    #[test]
    fn the_launcher_file_is_private_and_holds_the_redirect() {
        let dir = std::env::temp_dir().join(format!("clipsync-launch-{}", std::process::id()));
        let p = launcher_file(&dir, "http://127.0.0.1:1/open/abc").unwrap();
        assert!(std::fs::read_to_string(&p).unwrap().contains("url=http://127.0.0.1:1/open/abc"));
        let p2 = launcher_file(&dir, "http://127.0.0.1:1/open/def").unwrap();
        assert!(std::fs::read_to_string(&p2).unwrap().contains("def"), "overwritten");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p2).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_list_is_bounded_deduplicated_and_clearable() {
        let s = Store::default();
        for i in 0..150 {
            s.push(Entry { id: i.to_string(), text: "x".into(), created_at: String::new(), incoming: false });
        }
        s.push(Entry { id: "149".into(), text: "again".into(), created_at: String::new(), incoming: false });
        assert_eq!(s.0.lock().unwrap().len(), KEEP);
        s.remove("149");
        assert_eq!(s.0.lock().unwrap().front().unwrap().id, "148");
        s.clear();
        assert!(s.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn works_over_a_real_socket() {
        let store = Store::default();
        store.push(Entry { id: "a".into(), text: "salom".into(), created_at: "2026-01-01T00:00:00Z".into(), incoming: false });
        let access = Access::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let port = serve(store, access.clone(), stop_rx).await.unwrap();
        async fn get(port: u16, path: &str, extra: &str) -> String {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n").as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        }
        assert!(get(port, "/api/clips", "").await.starts_with("HTTP/1.1 404"));
        let url = access.open_url(port);
        let page = get(port, url.strip_prefix(&format!("http://127.0.0.1:{port}")).unwrap(), "").await;
        assert!(page.starts_with("HTTP/1.1 200") && !page.to_lowercase().contains("set-cookie"), "{page}");
        let session = session_in(&page);
        let r = get(port, "/api/clips", &format!("X-ClipSync-Session: {session}\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("salom") && r.contains("no-store") && !r.to_lowercase().contains("access-control"), "{r}");
        let _ = stop_tx.send(true);
    }
}
