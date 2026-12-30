// LaunchAgent management + `ensure` (the always-on mode).
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sha256;
use crate::sys;

pub const LABEL: &str = "local.agpatch";

fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".into()))
}

pub fn state_dir() -> PathBuf {
    home().join("Library").join("Application Support").join("agpatch")
}

pub fn backup_dir() -> PathBuf {
    state_dir().join("backups")
}

pub fn launch_agents_dir() -> PathBuf {
    home().join("Library").join("LaunchAgents")
}

pub fn plist_path() -> PathBuf {
    launch_agents_dir().join(format!("{}.plist", LABEL))
}

pub fn log_path() -> PathBuf {
    home().join("Library").join("Logs").join("agpatch.log")
}

fn paused_marker() -> PathBuf {
    state_dir().join("paused")
}

fn uid() -> String {
    match sys::run("id", &["-u"]) {
        Ok((0, o, _)) => o.trim().to_string(),
        _ => "501".to_string(),
    }
}

pub fn pause() {
    let d = state_dir();
    let _ = fs::create_dir_all(&d);
    let _ = fs::write(paused_marker(), "paused\n");
}

pub fn resume() {
    let _ = fs::remove_file(paused_marker());
}

pub fn is_paused() -> bool {
    paused_marker().exists()
}

pub fn agent_installed() -> bool {
    plist_path().exists()
}

pub fn agent_loaded() -> bool {
    let target = format!("gui/{}/{}", uid(), LABEL);
    matches!(sys::run("launchctl", &["print", &target]), Ok((0, _, _)))
}

pub fn print_status() {
    if agent_installed() {
        println!("agent: installed ({})", plist_path().display());
    } else {
        println!("agent: not installed (run `agpatch install-agent`)");
    }
    println!(
        "background: {} | paused: {}",
        if agent_loaded() { "loaded" } else { "not loaded" },
        if is_paused() { "yes" } else { "no" }
    );
    if let Some(st) = read_state() {
        println!(
            "last run: state={} sha256={} attempt={}",
            st.state,
            if st.sha256.is_empty() { "-" } else { &st.sha256 },
            st.attempt
        );
    }
    println!("backups: {}", backup_dir().display());
}

struct StateFile {
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    state: String,
    sha256: String,
    attempt: u64,
}

fn state_path() -> PathBuf {
    state_dir().join("state.json")
}

fn read_state() -> Option<StateFile> {
    let txt = fs::read_to_string(state_path()).ok()?;
    Some(StateFile {
        size: sys::json_u64(&txt, "size")?,
        mtime_sec: sys::json_u64(&txt, "mtime_sec")? as i64,
        mtime_nsec: sys::json_u64(&txt, "mtime_nsec")? as i64,
        state: sys::json_str(&txt, "state")?,
        sha256: sys::json_str(&txt, "sha256").unwrap_or_default(),
        attempt: sys::json_u64(&txt, "attempt")?,
    })
}

fn write_state(st: &StateFile) {
    let d = state_dir();
    let _ = fs::create_dir_all(&d);
    let txt = format!(
        "{{\"size\":{},\"mtime_sec\":{},\"mtime_nsec\":{},\"state\":\"{}\",\"sha256\":\"{}\",\"attempt\":{}}}\n",
        st.size, st.mtime_sec, st.mtime_nsec, st.state, st.sha256, st.attempt
    );
    let _ = fs::write(state_path(), txt);
}

fn mtime_parts(md: &fs::Metadata) -> (i64, i64) {
    match md.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos() as i64),
            Err(_) => (0, 0),
        },
        Err(_) => (0, 0),
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// `ensure`: fast no-op unless the binary changed or is not patched yet.
pub fn cmd_ensure() -> i32 {
    if is_paused() {
        return 0;
    }
    let bin = match sys::resolve_bin(None) {
        Ok(b) => b,
        Err(e) => {
            println!("agpatch ensure: {}", e);
            return 1;
        }
    };
    crate::health::run(&bin);
    let md = match fs::metadata(&bin) {
        Ok(m) => m,
        Err(e) => {
            println!("agpatch ensure: stat {}: {}", bin.display(), e);
            return 1;
        }
    };
    let (size, (msec, mnsec)) = (md.len(), mtime_parts(&md));
    if let Some(st) = read_state() {
        if st.size == size && st.mtime_sec == msec && st.mtime_nsec == mnsec {
            if st.state == "patched" {
                return 0;
            }
            if now_secs().saturating_sub(st.attempt) < 300 {
                return 0;
            }
        }
    }
    eprintln!(
        "agpatch ensure: {} ({}): running apply",
        now_secs(),
        bin.display()
    );
    let bin_s = bin.to_string_lossy().into_owned();
    let rc = sys::cmd_apply(Some(&bin_s), &backup_dir(), false, false, false);
    let md2 = fs::metadata(&bin).ok();
    let (size2, (msec2, mnsec2)) = match &md2 {
        Some(m) => (m.len(), mtime_parts(m)),
        None => (size, (msec, mnsec)),
    };
    let sha = if rc == 0 {
        sha256::hash_file(&bin).map(|(h, _)| h).unwrap_or_default()
    } else {
        String::new()
    };
    write_state(&StateFile {
        size: size2,
        mtime_sec: msec2,
        mtime_nsec: mnsec2,
        state: if rc == 0 { "patched".into() } else { "stock".into() },
        sha256: sha,
        attempt: now_secs(),
    });
    rc
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

fn render_plist(exe: &Path, log: &Path, watch: Option<&Path>) -> String {
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    s.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    s.push_str("<plist version=\"1.0\">\n<dict>\n");
    s.push_str(&format!("  <key>Label</key><string>{}</string>\n", LABEL));
    s.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    s.push_str(&format!("    <string>{}</string>\n", xml_escape(&exe.to_string_lossy())));
    s.push_str("    <string>ensure</string>\n  </array>\n");
    s.push_str("  <key>RunAtLoad</key><true/>\n");
    s.push_str("  <key>StartInterval</key><integer>300</integer>\n");
    if let Some(w) = watch {
        s.push_str("  <key>WatchPaths</key>\n  <array>\n");
        s.push_str(&format!("    <string>{}</string>\n", xml_escape(&w.to_string_lossy())));
        s.push_str("  </array>\n");
    }
    s.push_str(&format!(
        "  <key>StandardOutPath</key><string>{}</string>\n",
        xml_escape(&log.to_string_lossy())
    ));
    s.push_str(&format!(
        "  <key>StandardErrorPath</key><string>{}</string>\n",
        xml_escape(&log.to_string_lossy())
    ));
    s.push_str("  <key>ProcessType</key><string>Background</string>\n");
    s.push_str("</dict>\n</plist>\n");
    s
}

fn watch_path_for(exe: &Path) -> Option<PathBuf> {
    // If the patcher lives next to the cask binary, watch the Caskroom dir.
    let cask = PathBuf::from("/opt/homebrew/Caskroom/antigravity-cli");
    if let Ok(b) = sys::resolve_bin(None) {
        if b.starts_with(&cask) {
            return Some(cask);
        }
    }
    let _ = exe;
    None
}

pub fn cmd_install_agent() -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: cannot resolve current executable: {}", e);
            return 1;
        }
    };
    let agents = launch_agents_dir();
    if let Err(e) = fs::create_dir_all(&agents) {
        eprintln!("ERROR: cannot create {}: {}", agents.display(), e);
        return 1;
    }
    if let Some(parent) = log_path().parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::create_dir_all(backup_dir());
    let watch = watch_path_for(&exe);
    let plist = render_plist(&exe, &log_path(), watch.as_deref());
    let path = plist_path();
    if let Err(e) = fs::write(&path, plist) {
        eprintln!("ERROR: cannot write {}: {}", path.display(), e);
        return 1;
    }
    let u = uid();
    let domain = format!("gui/{}", u);
    let target = format!("gui/{}/{}", u, LABEL);
    let _ = sys::run("launchctl", &["bootout", &target]);
    match sys::run("launchctl", &["bootstrap", &domain, &path.to_string_lossy()]) {
        Ok((0, _, _)) => {}
        Ok((_, o, e)) => {
            eprintln!("ERROR: launchctl bootstrap failed: {} {}", o.trim(), e.trim());
            return 1;
        }
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    }
    let _ = sys::run("launchctl", &["kickstart", "-k", &target]);
    println!("installed LaunchAgent: {}", path.display());
    println!("program: {} ensure", exe.display());
    println!("log: {}", log_path().display());
    println!("runs: at login, every 300s, and when the Caskroom dir changes");
    0
}

pub fn cmd_uninstall_agent() -> i32 {
    let u = uid();
    let target = format!("gui/{}/{}", u, LABEL);
    let _ = sys::run("launchctl", &["bootout", &target]);
    let path = plist_path();
    if path.exists() {
        if let Err(e) = fs::remove_file(&path) {
            eprintln!("ERROR: cannot remove {}: {}", path.display(), e);
            return 1;
        }
        println!("removed {}", path.display());
    } else {
        println!("agent was not installed");
    }
    0
}
