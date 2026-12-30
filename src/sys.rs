// apply / restore / external tooling (codesign, xattr, launchd helpers).
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::analyze::{collect, print_state, State};
use crate::img::GoBin;
use crate::sha256;

pub fn run(program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{}: {}", program, e))?;
    let code = out.status.code().unwrap_or(-1);
    Ok((
        code,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

pub fn verify_signature(path: &Path) -> Result<(), String> {
    let (code, _o, e) = run("/usr/bin/codesign", &["--verify", "--strict", &path.to_string_lossy()])?;
    if code != 0 {
        return Err(format!(
            "codesign --verify failed: {}",
            format!("{} {}", e.trim(), "").trim()
        ));
    }
    Ok(())
}

pub fn verify_vendor(path: &Path) -> Result<(), String> {
    verify_signature(path)?;
    let (code, o, e) = run(
        "/usr/bin/codesign",
        &["-dv", "--verbose=2", &path.to_string_lossy()],
    )?;
    if code != 0 {
        return Err(format!("codesign -dv failed: {}", e.trim()));
    }
    let mut combined = o;
    combined.push('\n');
    combined.push_str(&e);
    if !combined
        .lines()
        .any(|l| l.trim() == "TeamIdentifier=EQHXZ8M8AV")
    {
        return Err("binary is not signed by Google (TeamIdentifier mismatch)".into());
    }
    Ok(())
}

pub fn code_sign(path: &Path) -> Result<(), String> {
    let _ = run("/usr/bin/xattr", &["-c", &path.to_string_lossy()]);
    let (code, o, e) = run(
        "/usr/bin/codesign",
        &["--force", "--sign", "-", &path.to_string_lossy()],
    )?;
    if code != 0 {
        return Err(format!(
            "codesign failed: {}",
            if e.trim().is_empty() { o.trim() } else { e.trim() }
        ));
    }
    Ok(())
}

pub fn copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    if let Ok((code, _, _)) = run(
        "/bin/cp",
        &["-c", &src.to_string_lossy(), &dst.to_string_lossy()],
    ) {
        if code == 0 {
            return Ok(());
        }
    }
    fs::copy(src, dst)
        .map(|_| ())
        .map_err(|e| format!("copy {} -> {}: {}", src.display(), dst.display(), e))
}

pub fn expand_home(s: &str) -> PathBuf {
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(s)
}

pub fn resolve_bin(arg: Option<&str>) -> Result<PathBuf, String> {
    if let Some(a) = arg {
        let p = expand_home(a);
        if !p.exists() {
            return Err(format!("binary not found: {}", p.display()));
        }
        return Ok(p);
    }
    let w = PathBuf::from("/opt/homebrew/bin/agy");
    if w.exists() {
        if let Ok(txt) = fs::read_to_string(&w) {
            for line in txt.lines() {
                if let Some(pos) = line.find("exec \"") {
                    let rest = &line[pos + 6..];
                    if let Some(end) = rest.find('"') {
                        let cand = PathBuf::from(&rest[..end]);
                        if cand.exists() {
                            return Ok(cand);
                        }
                    }
                }
            }
        }
    }
    let root = PathBuf::from("/opt/homebrew/Caskroom/antigravity-cli");
    if let Ok(rd) = fs::read_dir(&root) {
        let mut cands: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path().join("antigravity"))
            .filter(|p| p.is_file())
            .collect();
        cands.sort_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok());
        if let Some(best) = cands.pop() {
            return Ok(best);
        }
    }
    Err("cannot locate antigravity binary; pass --bin".into())
}

pub fn version_from_path(p: &Path) -> String {
    let parts: Vec<String> = p
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    for (i, part) in parts.iter().enumerate() {
        if part.starts_with("antigravity-cli") && i + 1 < parts.len() {
            return parts[i + 1].split(',').next().unwrap_or("unknown").to_string();
        }
    }
    "unknown".into()
}

pub fn json_str(txt: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let i = txt.find(&pat)?;
    let rest = &txt[i + pat.len()..];
    let c = rest.find(':')?;
    let rest = rest[c + 1..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

pub fn json_u64(txt: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\"", key);
    let i = txt.find(&pat)?;
    let rest = &txt[i + pat.len()..];
    let c = rest.find(':')?;
    let rest = rest[c + 1..].trim_start();
    let end = rest
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

pub fn now_local() -> String {
    match run("/bin/date", &["+%Y-%m-%d %H:%M:%S"]) {
        Ok((_, o, _)) => o.trim().to_string(),
        Err(_) => String::new(),
    }
}

// Runs a binary with a timeout, stdout/stderr captured via temp files (avoids pipe deadlocks).
pub fn run_with_timeout(
    program: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    limit: Duration,
) -> (i32, String, String) {
    let tmp = std::env::temp_dir();
    let pid = std::process::id();
    let outf = tmp.join(format!("agpatch-{}-out.txt", pid));
    let errf = tmp.join(format!("agpatch-{}-err.txt", pid));
    let of = match File::create(&outf) {
        Ok(f) => f,
        Err(e) => return (-1, String::new(), format!("temp file: {}", e)),
    };
    let ef = match File::create(&errf) {
        Ok(f) => f,
        Err(e) => return (-1, String::new(), format!("temp file: {}", e)),
    };
    let mut cmd = Command::new(program);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::from(of));
    cmd.stderr(Stdio::from(ef));
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&outf);
            let _ = fs::remove_file(&errf);
            return (-1, String::new(), format!("spawn: {}", e));
        }
    };
    let start = Instant::now();
    let mut timed_out = false;
    let code: i32 = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if start.elapsed() > limit {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break 124;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                let _ = child.kill();
                break -1;
            }
        }
    };
    let out = fs::read_to_string(&outf).unwrap_or_default();
    let mut err = fs::read_to_string(&errf).unwrap_or_default();
    if timed_out {
        err.push_str("timeout");
    }
    let _ = fs::remove_file(&outf);
    let _ = fs::remove_file(&errf);
    (code, out, err)
}

pub fn run_models(path: &Path, limit_secs: u64) -> (i32, String, String) {
    run_with_timeout(
        path,
        &["models"],
        &[("AGY_CLI_DISABLE_AUTO_UPDATE", "true")],
        Duration::from_secs(limit_secs),
    )
}

pub fn cmd_apply(
    bin_arg: Option<&str>,
    backup_dir: &Path,
    test: bool,
    verbose: bool,
    dry: bool,
) -> i32 {
    let bin = match resolve_bin(bin_arg) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    println!("binary: {}", bin.display());
    let mut img = match GoBin::load(&bin) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    let res = match collect(&img, verbose) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    print_state(&res, &img, verbose);
    if res.state == State::Patched {
        println!("already patched; nothing to do");
        return 0;
    }
    if res.state != State::Stock {
        eprintln!(
            "ERROR: binary state is {}; expected stock (use restore first)",
            res.state.as_str()
        );
        return 1;
    }
    if let Err(e) = verify_vendor(&bin) {
        eprintln!("ERROR: {}", e);
        return 1;
    }
    let orig_sha = sha256::digest_hex(&img.data);

    let mut prev_end: i64 = -1;
    for g in &res.stock {
        let off = g.offset;
        let p = &g.patch;
        if p.is_empty() {
            eprintln!("ERROR: empty patch for {}", g.label);
            return 1;
        }
        if !(img.meta.text_off <= off && off + p.len() as i64 <= img.meta.text_end) {
            eprintln!("ERROR: patch outside __text: {}", g.label);
            return 1;
        }
        if off < prev_end {
            eprintln!("ERROR: overlapping patches at 0x{:x}", off);
            return 1;
        }
        let o = off as usize;
        img.data[o..o + p.len()].copy_from_slice(p);
        prev_end = off + p.len() as i64;
    }
    let res2 = match collect(&img, verbose) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: after patch: {}", e);
            return 1;
        }
    };
    println!("after patch (in memory):");
    print_state(&res2, &img, false);
    if !(res2.state == State::Patched && res2.stock.is_empty()) {
        eprintln!("ERROR: in-memory patched binary did not verify as fully patched");
        return 1;
    }
    if dry {
        println!("dry run: nothing written");
        return 0;
    }

    let version = version_from_path(&bin);
    if let Err(e) = fs::create_dir_all(backup_dir) {
        eprintln!("ERROR: cannot create {}: {}", backup_dir.display(), e);
        return 1;
    }
    let bname = format!("antigravity-{}-{}.stock", version, &orig_sha[..12]);
    let bpath = backup_dir.join(&bname);
    if bpath.exists() {
        match sha256::hash_file(&bpath) {
            Ok((h, _)) if h == orig_sha => {}
            Ok((h, _)) => {
                eprintln!(
                    "ERROR: existing backup hash mismatch: {} ({} != {})",
                    bpath.display(),
                    h,
                    orig_sha
                );
                return 1;
            }
            Err(e) => {
                eprintln!("ERROR: {}", e);
                return 1;
            }
        }
    } else {
        if let Err(e) = copy_file(&bin, &bpath) {
            eprintln!("ERROR: {}", e);
            return 1;
        }
        match sha256::hash_file(&bpath) {
            Ok((h, sz)) if h == orig_sha => {
                let meta = format!(
                    "{{\n  \"source\": \"{}\",\n  \"version\": \"{}\",\n  \"sha256\": \"{}\",\n  \"size\": {},\n  \"created\": \"{}\"\n}}\n",
                    bin.display(),
                    version,
                    orig_sha,
                    sz,
                    now_local()
                );
                let _ = fs::write(backup_dir.join(format!("{}.json", bname)), meta);
            }
            Ok((h, _)) => {
                let _ = fs::remove_file(&bpath);
                eprintln!("ERROR: backup copy hash mismatch ({} != {})", h, orig_sha);
                return 1;
            }
            Err(e) => {
                eprintln!("ERROR: {}", e);
                return 1;
            }
        }
    }
    println!("backup: {}", bpath.display());

    let fname = bin
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "antigravity".into());
    let stage = bin.with_file_name(format!(".{}.agpatch.{}.tmp", fname, std::process::id()));
    let write_res = (|| -> Result<(), String> {
        let mut f =
            File::create(&stage).map_err(|e| format!("create {}: {}", stage.display(), e))?;
        f.write_all(&img.data)
            .map_err(|e| format!("write {}: {}", stage.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("fsync {}: {}", stage.display(), e))?;
        let perm = fs::metadata(&bin)
            .map_err(|e| format!("stat {}: {}", bin.display(), e))?
            .permissions();
        fs::set_permissions(&stage, perm).map_err(|e| format!("chmod stage: {}", e))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&stage);
        eprintln!("ERROR: {}", e);
        return 1;
    }
    if let Err(e) = code_sign(&stage) {
        let _ = fs::remove_file(&stage);
        eprintln!("ERROR: {}", e);
        return 1;
    }
    if let Err(e) = verify_signature(&stage) {
        let _ = fs::remove_file(&stage);
        eprintln!("ERROR: {}", e);
        return 1;
    }
    println!("staged, signed: {}", stage.display());
    if test {
        println!("smoke test: agy models (patched staged binary) ...");
        let (rc, out, err) = run_models(&stage, 180);
        println!("exit={}", rc);
        if !out.trim().is_empty() {
            println!("{}", out.trim_end());
        }
        if !err.trim().is_empty() {
            println!("stderr: {}", err.trim_end());
        }
        if out.contains("Eligibility check failed") || err.contains("Eligibility check failed") {
            println!("smoke test still shows eligibility failure; installed binary left untouched");
            println!("staged file kept at: {}", stage.display());
            return 2;
        }
    }
    if let Err(e) = fs::rename(&stage, &bin) {
        eprintln!("ERROR: install failed: {}", e);
        return 1;
    }
    if let Err(e) = verify_signature(&bin) {
        eprintln!("ERROR: {}", e);
        return 1;
    }
    let img3 = match GoBin::load(&bin) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    let res3 = match collect(&img3, false) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    println!("installed: {}", bin.display());
    print_state(&res3, &img3, false);
    if res3.state != State::Patched {
        eprintln!("ERROR: installed binary did not verify as patched");
        return 1;
    }
    0
}

pub fn cmd_restore(bin_arg: Option<&str>, backup_dir: &Path, pause_after: bool) -> i32 {
    let bin = match resolve_bin(bin_arg) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    let version = version_from_path(&bin);
    let prefix = format!("antigravity-{}-", version);
    let mut cands: Vec<PathBuf> = match fs::read_dir(backup_dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                let n = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                n.starts_with(&prefix) && n.ends_with(".stock")
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    cands.sort_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok());
    let bpath = match cands.pop() {
        Some(p) => p,
        None => {
            eprintln!(
                "ERROR: no stock backup for {} in {}",
                version,
                backup_dir.display()
            );
            return 1;
        }
    };
    let meta_p = backup_dir.join(format!(
        "{}.json",
        bpath.file_name().unwrap().to_string_lossy()
    ));
    let bsha = match sha256::hash_file(&bpath) {
        Ok((h, _)) => h,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    if let Ok(txt) = fs::read_to_string(&meta_p) {
        if let Some(sh) = json_str(&txt, "sha256") {
            if sh != bsha {
                eprintln!("ERROR: backup hash mismatch: {}", bpath.display());
                return 1;
            }
        }
    }
    let bimg = match GoBin::load(&bpath) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    let bres = match collect(&bimg, false) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    if bres.state != State::Stock {
        eprintln!(
            "ERROR: backup is not stock (state {})",
            bres.state.as_str()
        );
        return 1;
    }
    if let Err(e) = verify_vendor(&bpath) {
        eprintln!("ERROR: {}", e);
        return 1;
    }
    let fname = bin
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "antigravity".into());
    let stage = bin.with_file_name(format!(".{}.agrestore.{}.tmp", fname, std::process::id()));
    if let Err(e) = copy_file(&bpath, &stage) {
        eprintln!("ERROR: {}", e);
        return 1;
    }
    if let Ok(md) = fs::metadata(&bin) {
        let _ = fs::set_permissions(&stage, md.permissions());
    }
    if let Err(e) = fs::rename(&stage, &bin) {
        let _ = fs::remove_file(&stage);
        eprintln!("ERROR: {}", e);
        return 1;
    }
    if let Err(e) = verify_vendor(&bin) {
        eprintln!("ERROR: {}", e);
        return 1;
    }
    println!("restored stock binary from {}", bpath.display());
    print_state(&bres, &bimg, false);
    if pause_after {
        crate::agent::pause();
        println!("background agent paused (run `agpatch resume` to re-enable)");
    }
    0
}
