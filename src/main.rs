mod agent;
mod analyze;
mod arm64;
mod health;
mod img;
mod sha256;
mod sys;

use std::path::PathBuf;
use std::process::exit;

use img::GoBin;

extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
}

// Restore the default SIGPIPE behaviour so piping into `head` terminates
// quietly instead of aborting on a broken stdout pipe.
fn init_sigpipe() {
    unsafe {
        signal(13, 0);
    }
}

fn usage() -> &'static str {
    "agpatch - Antigravity CLI eligibility patcher (macOS arm64)

USAGE:
  agpatch <command> [options]

COMMANDS:
  status             show binary sha256, gate state and agent status
  health             kill orphan agy servers and re-bind after VPN/route changes
  dry                analyze and verify the patch in memory (writes nothing)
  apply              back up, patch, ad-hoc re-sign, smoke test, install
  restore            restore the stock binary from backups/ [--pause]
  ensure             patch only if the binary changed (used by the LaunchAgent)
  pause | resume     temporarily disable / re-enable the background agent
  install-agent      install and load ~/Library/LaunchAgents/local.agpatch.plist
  uninstall-agent    unload and remove the LaunchAgent
  version            print version

OPTIONS:
  --bin <path>       path to the antigravity binary (default: from brew wrapper)
  --backup-dir <dir> stock backups dir (default: ~/Library/Application Support/agpatch/backups)
  --no-test          skip the `agy models` smoke test on the staged binary
  -v, --verbose      verbose analysis output
  -h, --help         show this help
"
}

fn cmd_status(bin_arg: Option<&str>, verbose: bool) -> i32 {
    let bin = match sys::resolve_bin(bin_arg) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    let img = match GoBin::load(&bin) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    println!("binary: {}", bin.display());
    println!("sha256: {}", sha256::digest_hex(&img.data));
    match analyze::collect(&img, verbose) {
        Ok(res) => analyze::print_state(&res, &img, verbose),
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    }
    agent::print_status();
    0
}

fn cmd_health(bin_arg: Option<&str>) -> i32 {
    let bin = match sys::resolve_bin(bin_arg) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    health::run(&bin)
}

fn main() {
    init_sigpipe();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print!("{}", usage());
        exit(2);
    }
    let cmd = args[0].as_str();
    let mut bin_arg: Option<String> = None;
    let mut backup_dir_arg: Option<String> = None;
    let mut no_test = false;
    let mut verbose = false;
    let mut pause_after = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bin" => {
                i += 1;
                if i < args.len() {
                    bin_arg = Some(args[i].clone());
                }
            }
            "--backup-dir" => {
                i += 1;
                if i < args.len() {
                    backup_dir_arg = Some(args[i].clone());
                }
            }
            "--no-test" => no_test = true,
            "-v" | "--verbose" => verbose = true,
            "--pause" => pause_after = true,
            other => {
                eprintln!("unknown option: {}", other);
                exit(2);
            }
        }
        i += 1;
    }
    let backup_dir: PathBuf = backup_dir_arg
        .map(|s| sys::expand_home(&s))
        .unwrap_or_else(agent::backup_dir);
    let code = match cmd {
        "status" => cmd_status(bin_arg.as_deref(), verbose),
        "health" => cmd_health(bin_arg.as_deref()),
        "dry" => sys::cmd_apply(bin_arg.as_deref(), &backup_dir, false, verbose, true),
        "apply" => sys::cmd_apply(bin_arg.as_deref(), &backup_dir, !no_test, verbose, false),
        "restore" => sys::cmd_restore(bin_arg.as_deref(), &backup_dir, pause_after),
        "ensure" => agent::cmd_ensure(),
        "pause" => {
            agent::pause();
            println!("paused");
            0
        }
        "resume" => {
            agent::resume();
            println!("resumed");
            0
        }
        "install-agent" => agent::cmd_install_agent(),
        "uninstall-agent" => agent::cmd_uninstall_agent(),
        "version" => {
            println!("agpatch {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "help" | "-h" | "--help" => {
            print!("{}", usage());
            0
        }
        other => {
            eprintln!("unknown command: {}", other);
            print!("{}", usage());
            2
        }
    };
    exit(code);
}
