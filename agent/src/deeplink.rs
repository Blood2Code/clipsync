//! `clipsync://pair?...` links: the web page opens one, the operating system starts (or tells) this program, and the
//! program signs in with it. Three small pieces:
//!   * [`register`] tells the OS that this program handles `clipsync://` (per user, no admin rights),
//!   * [`forward`] hands a link to an already running copy (only one copy may run),
//!   * [`listen`] receives links from a second copy, on a loopback port protected by a random token.
//! A link is never trusted: the caller asks the user before signing in with it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

pub const SCHEME_PREFIX: &str = "clipsync://";

/// The link among the command line arguments, if any.
pub fn url_from_args(args: impl Iterator<Item = String>) -> Option<String> {
    args.skip(1).find(|a| a.starts_with(SCHEME_PREFIX)).filter(|a| a.len() <= 4096)
}

fn ipc_path() -> PathBuf {
    crate::config::data_dir().join("ipc")
}

fn proof(token: &str, nonce: &str, role: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("{token}|{nonce}|{role}").as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn read_trimmed(r: &mut impl BufRead) -> Option<String> {
    let mut l = String::new();
    r.read_line(&mut l).ok()?;
    Some(l.trim().to_string())
}

/// Give the link to the running copy. Both sides prove they know the secret in the private `ipc` file before the link
/// is sent, so a stranger that merely listens on the port never receives it. True if the running copy took it.
pub fn forward(url: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(ipc_path()) else { return false };
    let mut lines = text.lines();
    let (Some(port), Some(token)) = (lines.next().and_then(|p| p.parse::<u16>().ok()), lines.next()) else { return false };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let cnonce = uuid::Uuid::new_v4().to_string();
    if s.write_all(format!("{cnonce}\n").as_bytes()).is_err() {
        return false;
    }
    let Ok(clone) = s.try_clone() else { return false };
    let mut reader = BufReader::new(clone);
    let (Some(snonce), Some(server_proof)) = (read_trimmed(&mut reader), read_trimmed(&mut reader)) else { return false };
    if server_proof != proof(token, &cnonce, "server") {
        return false; // not the copy that wrote the file
    }
    if s.write_all(format!("{}\n{url}\n", proof(token, &snonce, "client")).as_bytes()).is_err() {
        return false;
    }
    read_trimmed(&mut reader).as_deref() == Some("ok")
}

/// Accept links from second copies. `on_url` is called on a helper thread for every accepted link.
pub fn listen(on_url: impl Fn(String) + Send + 'static) {
    let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) else { return };
    let Ok(port) = listener.local_addr().map(|a| a.port()) else { return };
    let token = uuid::Uuid::new_v4().to_string();
    let path = ipc_path();
    let _ = std::fs::create_dir_all(path.parent().unwrap_or(&PathBuf::from(".")));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut f) => {
                let _ = f.write_all(format!("{port}\n{token}\n").as_bytes());
            }
            Err(_) => return,
        }
    }
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
            let Ok(clone) = conn.try_clone() else { continue };
            let mut reader = BufReader::new(clone.take(8192));
            let Some(cnonce) = read_trimmed(&mut reader) else { continue };
            let snonce = uuid::Uuid::new_v4().to_string();
            if conn.write_all(format!("{snonce}\n{}\n", proof(&token, &cnonce, "server")).as_bytes()).is_err() {
                continue;
            }
            let (Some(client_proof), Some(url)) = (read_trimmed(&mut reader), read_trimmed(&mut reader)) else { continue };
            if client_proof == proof(&token, &snonce, "client") && url.starts_with(SCHEME_PREFIX) && url.len() <= 4096 {
                on_url(url);
                let _ = conn.write_all(b"ok\n");
            }
        }
    });
}

/// Register this program as the handler of `clipsync://` for the current user. Cheap when nothing changed.
pub fn register() {
    let Ok(exe) = std::env::current_exe() else { return };
    let marker = crate::config::data_dir().join("deeplink-registered");
    let exe_text = exe.to_string_lossy().to_string();
    if std::fs::read_to_string(&marker).map(|m| m == exe_text).unwrap_or(false) && registration_present() {
        return;
    }
    if register_for_os(&exe).is_ok() {
        let _ = std::fs::create_dir_all(marker.parent().unwrap_or(&PathBuf::from(".")));
        let _ = std::fs::write(&marker, exe_text);
    }
}

#[cfg(target_os = "macos")]
fn applet_path() -> PathBuf {
    crate::config::data_dir().join("ClipSync Link.app")
}

#[cfg(target_os = "macos")]
fn registration_present() -> bool {
    applet_path().exists()
}

#[cfg(windows)]
fn registration_present() -> bool {
    true
}

#[cfg(all(unix, not(target_os = "macos")))]
fn registration_present() -> bool {
    desktop_file().exists()
}

#[cfg(target_os = "macos")]
fn register_for_os(exe: &std::path::Path) -> Result<(), String> {
    use std::process::Command;
    // A tiny AppleScript application owns the scheme (macOS delivers links to applications as events, which a plain
    // executable cannot receive). It only passes the link to this program.
    let app = applet_path();
    let _ = std::fs::remove_dir_all(&app);
    let quote = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    let script = format!(
        "on open location theURL\ndo shell script quoted form of {} & \" \" & quoted form of theURL & \" >/dev/null 2>&1 &\"\nend open location\n",
        quote(&exe.to_string_lossy())
    );
    let src = crate::config::data_dir().join("link.applescript");
    std::fs::write(&src, script).map_err(|e| e.to_string())?;
    let ok = |st: std::io::Result<std::process::ExitStatus>| st.map(|s| s.success()).unwrap_or(false);
    if !ok(Command::new("/usr/bin/osacompile").arg("-o").arg(&app).arg(&src).status()) {
        return Err("osacompile failed".into());
    }
    let _ = std::fs::remove_file(&src);
    let plist = app.join("Contents/Info.plist");
    for cmd in [
        "Add :CFBundleURLTypes array",
        "Add :CFBundleURLTypes:0 dict",
        "Add :CFBundleURLTypes:0:CFBundleURLName string uz.joinlab.clipsync.link",
        "Add :CFBundleURLTypes:0:CFBundleURLSchemes array",
        "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string clipsync",
        "Add :LSUIElement bool true",
        "Set :LSUIElement true",
    ] {
        let _ = Command::new("/usr/libexec/PlistBuddy").arg("-c").arg(cmd).arg(&plist).status();
    }
    // the edited bundle needs a fresh (ad-hoc) signature, then Launch Services must learn about it
    let _ = Command::new("/usr/bin/codesign").args(["--force", "--deep", "-s", "-"]).arg(&app).status();
    let lsregister = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
    let _ = Command::new(lsregister).arg("-f").arg(&app).status();
    Ok(())
}

#[cfg(windows)]
fn register_for_os(exe: &std::path::Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    let reg = |args: &[&str]| {
        Command::new("reg").arg("add").args(args).arg("/f").creation_flags(0x0800_0000).status().map(|s| s.success()).unwrap_or(false)
    };
    let command = format!("\"{}\" \"%1\"", exe.display());
    let ok = reg(&[r"HKCU\Software\Classes\clipsync", "/ve", "/d", "URL:ClipSync"])
        && reg(&[r"HKCU\Software\Classes\clipsync", "/v", "URL Protocol", "/d", ""])
        && reg(&[r"HKCU\Software\Classes\clipsync\shell\open\command", "/ve", "/d", &command]);
    if ok { Ok(()) } else { Err("could not write the registry".into()) }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn desktop_file() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".local/share"));
    base.join("applications/clipsync-agent.desktop")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn register_for_os(exe: &std::path::Path) -> Result<(), String> {
    let path = desktop_file();
    std::fs::create_dir_all(path.parent().ok_or("no applications folder")?).map_err(|e| e.to_string())?;
    let exec = exe.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
    std::fs::write(
        &path,
        format!("[Desktop Entry]\nType=Application\nName=ClipSync\nExec=\"{exec}\" %u\nNoDisplay=true\nMimeType=x-scheme-handler/clipsync;\n"),
    )
    .map_err(|e| e.to_string())?;
    let _ = std::process::Command::new("xdg-mime").args(["default", "clipsync-agent.desktop", "x-scheme-handler/clipsync"]).status();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_link_in_arguments() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter();
        assert_eq!(url_from_args(args(&["agent", "clipsync://pair?s=1"])), Some("clipsync://pair?s=1".into()));
        assert_eq!(url_from_args(args(&["agent"])), None);
        assert_eq!(url_from_args(args(&["agent", "https://x"])), None);
    }

    #[test]
    fn a_second_copy_reaches_the_first_and_a_wrong_token_does_not() {
        let _env = crate::config::TEST_HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("clipsync-ipc-{}", uuid::Uuid::new_v4()));
        std::env::set_var("CLIPSYNC_HOME", &dir);
        let (tx, rx) = std::sync::mpsc::channel();
        listen(move |u| { let _ = tx.send(u); });
        assert!(forward("clipsync://pair?s=x"));
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "clipsync://pair?s=x");
        // a client that does not know the secret gets no further than the challenge
        let text = std::fs::read_to_string(ipc_path()).unwrap();
        let port: u16 = text.lines().next().unwrap().parse().unwrap();
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        s.write_all(b"nonce\nwrong\nclipsync://pair?s=evil\n").unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(500)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
