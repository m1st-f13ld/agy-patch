// Keeps the shared agy server healthy across network/VPN changes.
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::agent;
use crate::sys;

fn daemon_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/".into());
    PathBuf::from(home)
        .join(".gemini")
        .join("antigravity-cli")
        .join("daemon")
}

fn health_file() -> PathBuf {
    agent::state_dir().join("health.json")
}

fn current_server_pid() -> Option<u32> {
    let txt = fs::read_to_string(daemon_dir().join("cli-server.json")).ok()?;
    sys::json_u64(&txt, "pid").map(|p| p as u32)
}

fn pid_alive(pid: u32) -> bool {
    let p = pid.to_string();
    matches!(sys::run("/bin/kill", &["-0", p.as_str()]), Ok((0, _, _)))
}

fn kill_pid(pid: u32) {
    let p = pid.to_string();
    let _ = sys::run("/bin/kill", &["-TERM", p.as_str()]);
    std::thread::sleep(Duration::from_millis(800));
    if pid_alive(pid) {
        let _ = sys::run("/bin/kill", &["-KILL", p.as_str()]);
    }
}

fn server_run_pids() -> Vec<u32> {
    let (code, out, _) = match sys::run("/usr/bin/pgrep", &["-f", "server run"]) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    if code != 0 {
        return Vec::new();
    }
    let mut pids = Vec::new();
    for line in out.lines() {
        let pid: u32 = match line.trim().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let p = pid.to_string();
        if let Ok((0, cmd, _)) = sys::run("/bin/ps", &["-ww", "-o", "command=", "-p", p.as_str()]) {
            if cmd.contains("antigravity") && cmd.contains("server run") {
                pids.push(pid);
            }
        }
    }
    pids
}

fn egress_interface() -> Option<String> {
    let (code, out, _) = sys::run("/sbin/route", &["-n", "get", "1.1.1.1"]).ok()?;
    if code != 0 {
        return None;
    }
    for line in out.lines() {
        if let Some(rest) = line.trim().strip_prefix("interface:") {
            let iface = rest.trim();
            if !iface.is_empty() {
                return Some(iface.to_string());
            }
        }
    }
    None
}

fn iface_addr(iface: &str) -> String {
    match sys::run("/sbin/ifconfig", &[iface]) {
        Ok((0, out, _)) => {
            for line in out.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("inet ") {
                    if let Some(addr) = rest.split_whitespace().next() {
                        return addr.to_string();
                    }
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

fn read_last_egress() -> Option<(String, String)> {
    let txt = fs::read_to_string(health_file()).ok()?;
    Some((
        sys::json_str(&txt, "iface")?,
        sys::json_str(&txt, "addr").unwrap_or_default(),
    ))
}

fn write_last_egress(iface: &str, addr: &str) {
    let _ = fs::create_dir_all(agent::state_dir());
    let txt = format!("{{\"iface\":\"{}\",\"addr\":\"{}\"}}\n", iface, addr);
    let _ = fs::write(health_file(), txt);
}

fn restart_server(exe: &Path) -> bool {
    let (code, _o, _e) = sys::run_with_timeout(
        exe,
        &["server", "restart", "--force"],
        &[("AGY_CLI_DISABLE_AUTO_UPDATE", "true")],
        Duration::from_secs(20),
    );
    code == 0
}

// Kills orphaned server-run processes and restarts the tracked server when the
// default egress interface changes (e.g. a VPN coming up), so a stale daemon
// holding sockets from a previous route stops reporting an ineligible location.
pub fn run(exe: &Path) -> i32 {
    let current = current_server_pid();
    for pid in server_run_pids() {
        if Some(pid) != current {
            eprintln!("agpatch health: killing orphan agy server (pid {})", pid);
            kill_pid(pid);
        }
    }

    if let Some(iface) = egress_interface() {
        let addr = iface_addr(&iface);
        let prev = read_last_egress();
        write_last_egress(&iface, &addr);
        if let Some((prev_iface, prev_addr)) = prev {
            if prev_iface != iface || prev_addr != addr {
                if let Some(pid) = current {
                    if pid_alive(pid) {
                        eprintln!(
                            "agpatch health: egress {} {} -> {} {}; restarting agy server (pid {})",
                            prev_iface, prev_addr, iface, addr, pid
                        );
                        if !restart_server(exe) {
                            eprintln!("agpatch health: server restart failed");
                        }
                    }
                }
            }
        }
    }

    0
}
