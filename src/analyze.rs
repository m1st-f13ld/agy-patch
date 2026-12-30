// Gate analyzers: locate the eligibility gates purely from the Go pclntab
// symbol table, so the patch is re-derived for each build. All positions are
// file offsets.
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::arm64::*;
use crate::img::{find_all, find_all_any, GoBin};

const AR64_UL_STOCK: [u8; 8] = [0x90, 0x0b, 0x40, 0xf9, 0xff, 0x63, 0x30, 0xeb];
const AR64_UL_PATCH: [u8; 8] = [0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];

const CLI_DEFAULTS: [u32; 4] = [0xb240_03e2, 0x3200_03e2, 0xd280_0022, 0x5280_0022];
const MOV_X2_XZR: u32 = 0xaa1f_03e2;
const MOV_W0_0: u32 = 0x5280_0000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum St {
    Stock,
    Patched,
}

impl St {
    pub fn as_str(&self) -> &'static str {
        match self {
            St::Stock => "stock",
            St::Patched => "patched",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Stock,
    Patched,
    Partial,
    Unknown,
}

impl State {
    pub fn as_str(&self) -> &'static str {
        match self {
            State::Stock => "stock",
            State::Patched => "patched",
            State::Partial => "partial",
            State::Unknown => "unknown",
        }
    }
}

#[derive(Clone)]
pub struct Gate {
    pub label: String,
    pub offset: i64,
    pub state: St,
    pub patch: Vec<u8>,
}

pub struct Res {
    pub gates: Vec<Gate>,
    pub stock: Vec<Gate>,
    pub patched: Vec<Gate>,
    pub state: State,
}

pub struct FuncRef {
    pub name: String,
    pub start: i64,
    pub end: i64,
}

fn name_matches(name: &str, sym: &str) -> bool {
    if name == sym {
        return true;
    }
    if !name.ends_with(sym) {
        return false;
    }
    let b = name.as_bytes();
    let k = sym.len();
    if b.len() <= k {
        return false;
    }
    matches!(b[b.len() - k - 1], b'/' | b'.')
}

pub fn find_funcs(img: &GoBin, sym: &str) -> Vec<FuncRef> {
    let mut out = Vec::new();
    for (a, e, n) in &img.meta.funcs {
        if name_matches(n, sym) {
            out.push(FuncRef {
                name: n.clone(),
                start: img.foff(*a),
                end: img.foff(*e),
            });
        }
    }
    out.sort_by_key(|f| f.start);
    out
}

fn early_return_nil(img: &GoBin, start: i64, end: i64) -> bool {
    if start + 4 > end {
        return false;
    }
    let mut pos = start;
    if let Some(t) = d_b(img.u32_at(start), start) {
        if t + 4 <= end {
            pos = t;
        }
    }
    let lim = (pos + 0x28).min(end);
    let mut zero = false;
    let mut o = pos;
    while o + 4 <= lim {
        let w = img.u32_at(o);
        if (w & 0xfc00_0000) == 0x9400_0000 || (w & 0xffff_fc1f) == 0xd63f_0000 {
            return false;
        }
        if matches!(w, 0xaa1f_03e0 | 0x2a1f_03e0 | 0xd280_0000 | 0x5280_0000) {
            zero = true;
        }
        if w == 0xd65f_03c0 {
            return zero;
        }
        o += 4;
    }
    false
}

struct FreeHit {
    addr: i64,
    patched: bool,
    patch_word: u32,
    has_inelig: bool,
    allowed: bool,
}

enum FtRes {
    Missing,
    Stock(i64, Vec<u8>),
    Patched(i64),
    Ambiguous,
    Corrupted,
}

fn analyze_free_tier_func(img: &GoBin, s: i64, e: i64, debug: bool) -> FtRes {
    let e = e.min(img.data.len() as i64);
    if s >= e {
        return FtRes::Missing;
    }
    let mut cands: Vec<FreeHit> = Vec::new();
    let mut p = s;
    while p + 20 <= e {
        let w0 = img.u32_at(p);
        if (w0 & 0x7fff_fc1f) != 0x7100_241f {
            p += 4;
            continue;
        }
        let w1 = img.u32_at(p + 4);
        let mut t_opt = d_bne(w1, p + 4);
        let mut patched = false;
        if t_opt.is_none() {
            t_opt = d_b(w1, p + 4);
            patched = t_opt.is_some();
        }
        let t = match t_opt {
            Some(t) => t,
            None => {
                p += 4;
                continue;
            }
        };
        let delta = t - (p + 4);
        if delta % 4 != 0 {
            p += 4;
            continue;
        }
        let off26 = delta / 4;
        if !(-(1i64 << 25) <= off26 && off26 < (1i64 << 25)) {
            p += 4;
            continue;
        }
        let pw = 0x1400_0000u32 | ((off26 as u32) & 0x03ff_ffff);
        if s <= t && t < p {
            let lim = (p + 0x48).min(e - 8);
            let mut tail: Option<i64> = None;
            let mut inter = 0;
            let mut q = p + 8;
            while q <= lim {
                let a = img.u32_at(q);
                let c = img.u32_at(q + 4);
                if (a & 0x7fff_fc1f) == 0x7101_c81f && d_bne(c, q + 4) == Some(t) {
                    tail = Some(q + 8);
                    break;
                }
                if d_bne(a, q) == Some(t) {
                    inter += 1;
                }
                q += 4;
            }
            let tail = match tail {
                Some(x) if inter >= 1 => x,
                _ => {
                    p += 4;
                    continue;
                }
            };
            let mut exits: Vec<i64> = Vec::new();
            let mut r = t;
            let rlim = (t + 0x30).min(p);
            while r < rlim {
                if let Some(dst) = d_cond(img.u32_at(r), r) {
                    if dst >= tail {
                        exits.push(dst);
                    }
                }
                r += 4;
            }
            if exits.is_empty() {
                p += 4;
                continue;
            }
            let brk = exits.iter().all(|&x| x == tail);
            let ret = !brk && early_return_nil(img, tail, e);
            let allowed = brk || ret;
            let has = !allowed && exits.iter().any(|&x| x > tail);
            cands.push(FreeHit {
                addr: p + 4,
                patched,
                patch_word: pw,
                has_inelig: has,
                allowed,
            });
            p += 4;
            continue;
        }
        let tramp_max = (p + 0x50).min(e);
        if t <= p + 4 || t >= tramp_max {
            p += 4;
            continue;
        }
        let lim = (p + 0x48).min(e - 8);
        let mut tail: Option<i64> = None;
        let mut loop_t: Option<i64> = None;
        let mut inter = 0;
        let mut q = p + 8;
        while q <= lim {
            let a = img.u32_at(q);
            let c = img.u32_at(q + 4);
            if (a & 0x7fff_fc1f) == 0x7101_c81f && (c & 0xff00_001f) == 0x5400_0000 {
                let bt = q + 4 + sext((c >> 5) & 0x7ffff, 19) * 4;
                if s <= bt && bt < p {
                    loop_t = Some(bt);
                    tail = Some(q + 8);
                    break;
                }
            }
            if d_bne(a, q) == Some(t) {
                inter += 1;
            }
            q += 4;
        }
        let (tail, loop_t) = match (tail, loop_t) {
            (Some(a), Some(b)) if inter >= 1 => (a, b),
            _ => {
                p += 4;
                continue;
            }
        };
        if !(tail <= t && t < (tail + 0x18).min(e)) {
            p += 4;
            continue;
        }
        let mut te: Option<i64> = None;
        let mut o = t;
        let tlim = (t + 0x18).min(e - 4);
        while o <= tlim {
            let w = img.u32_at(o);
            if (w & 0xfc00_0000) == 0x9400_0000
                || (w & 0xffff_fc1f) == 0xd63f_0000
                || w == 0xd65f_03c0
            {
                break;
            }
            if d_b(w, o) == Some(loop_t) {
                te = Some(o + 4);
                break;
            }
            o += 4;
        }
        let te = match te {
            Some(x) => x,
            None => {
                p += 4;
                continue;
            }
        };
        let mut has = false;
        let mut r = loop_t;
        let rlim = (loop_t + 0x48).min(p);
        while r < rlim {
            if let Some(dst) = d_cond(img.u32_at(r), r) {
                if dst >= te && dst < e {
                    has = true;
                    break;
                }
            }
            r += 4;
        }
        if !has {
            p += 4;
            continue;
        }
        cands.push(FreeHit {
            addr: p + 4,
            patched,
            patch_word: pw,
            has_inelig: true,
            allowed: false,
        });
        p += 4;
    }
    if debug && !cands.is_empty() {
        let items: Vec<String> = cands
            .iter()
            .map(|c| {
                format!(
                    "(0x{:x}, {}, {})",
                    c.addr,
                    if c.patched { "patched" } else { "stock" },
                    if c.has_inelig {
                        "match"
                    } else if c.allowed {
                        "allow"
                    } else {
                        "skip"
                    }
                )
            })
            .collect();
        println!("    free-tier candidates: [{}]", items.join(", "));
    }
    let inel: Vec<&FreeHit> = cands.iter().filter(|c| c.has_inelig).collect();
    let allowed: Vec<&FreeHit> = cands
        .iter()
        .filter(|c| !c.has_inelig && c.allowed)
        .collect();
    if inel.is_empty() {
        return FtRes::Missing;
    }
    if inel.len() > 1 {
        return FtRes::Ambiguous;
    }
    if allowed.iter().any(|c| c.patched) {
        return FtRes::Corrupted;
    }
    let hit = inel[0];
    if hit.patched {
        FtRes::Patched(hit.addr)
    } else {
        FtRes::Stock(hit.addr, hit.patch_word.to_le_bytes().to_vec())
    }
}

fn analyze_selected_tier(img: &GoBin, s: i64, e: i64) -> FtRes {
    let e = e.min(img.data.len() as i64);
    if s >= e {
        return FtRes::Missing;
    }
    let mut cbz_hits: Vec<(i64, Vec<u8>)> = Vec::new();
    let mut br_hits: Vec<i64> = Vec::new();
    let mut p = s;
    while p + 4 <= e {
        let w = img.u32_at(p);
        if (w & 0x7f00_0000) == 0x3400_0000 {
            let t = p + sext((w >> 5) & 0x7ffff, 19) * 4;
            if p < t && t < e && early_return_nil(img, t, e) {
                let delta = t - p;
                if delta % 4 == 0 {
                    let off26 = delta / 4;
                    if -(1i64 << 25) <= off26 && off26 < (1i64 << 25) {
                        let pw = 0x1400_0000u32 | ((off26 as u32) & 0x03ff_ffff);
                        cbz_hits.push((p, pw.to_le_bytes().to_vec()));
                    }
                }
            }
            p += 4;
            continue;
        }
        if let Some(t) = d_b(w, p) {
            if p < t && t < e && early_return_nil(img, t, e) {
                br_hits.push(p);
            }
        }
        p += 4;
    }
    if cbz_hits.len() > 1 {
        return FtRes::Ambiguous;
    }
    if !cbz_hits.is_empty() {
        let (o, b) = cbz_hits.remove(0);
        return FtRes::Stock(o, b);
    }
    if br_hits.len() > 1 {
        return FtRes::Ambiguous;
    }
    if !br_hits.is_empty() {
        return FtRes::Patched(br_hits[0]);
    }
    FtRes::Missing
}

fn region_calls_callee(img: &GoBin, pos: i64, callee: i64) -> bool {
    let end = (pos + 64).min(img.data.len() as i64);
    let mut at = pos;
    while at + 4 <= end {
        if bl_target(img.u32_at(at), at) == Some(callee) {
            return true;
        }
        at += 4;
    }
    false
}

enum RegRes {
    Missing,
    Ambiguous,
    Stock { off: i64, patch: Vec<u8> },
    Patched { off: i64 },
}

fn analyze_region_func(img: &GoBin, fnr: &FuncRef, callee: i64) -> RegRes {
    let s = fnr.start;
    let e = fnr.end.min(img.data.len() as i64);
    if s + 8 > e {
        return RegRes::Missing;
    }
    let mut hits: Vec<RegRes> = Vec::new();
    let mut p = s + 4;
    while p + 8 <= e {
        let w = img.u32_at(p);
        if let Some((f, b)) = d_ldrb8(w) {
            let c = d_cbz(img.u32_at(p - 4), p - 4);
            let t = d_tbnz0(img.u32_at(p + 4), p + 4);
            if let (Some(c), Some(t)) = (c, t) {
                if c.1 == b
                    && t.1 == f
                    && t.0 == c.0
                    && region_calls_callee(img, p + 8, callee)
                {
                    hits.push(RegRes::Stock {
                        off: p,
                        patch: (0x5280_0020u32 | f).to_le_bytes().to_vec(),
                    });
                }
            }
            p += 4;
            continue;
        }
        if let Some(m) = d_movz_w1(w) {
            let c = d_cbz(img.u32_at(p - 4), p - 4);
            let t = d_tbnz0(img.u32_at(p + 4), p + 4);
            if let (Some(c), Some(t)) = (c, t) {
                if t.1 == m && t.0 == c.0 && region_calls_callee(img, p + 8, callee) {
                    hits.push(RegRes::Patched { off: p });
                }
            }
        }
        p += 4;
    }
    if hits.is_empty() {
        return RegRes::Missing;
    }
    if hits.len() > 1 {
        return RegRes::Ambiguous;
    }
    hits.remove(0)
}

fn literal_vas_set(img: &GoBin, needle: &[u8]) -> HashSet<u64> {
    let mut out = HashSet::new();
    for k in find_all_any(&img.data, needle, 0) {
        out.insert(img.fva(k as i64));
    }
    out
}

fn literals_loaded(img: &GoBin, lo: i64, hi: i64, litvas: &HashSet<u64>) -> bool {
    let mut pages: [Option<u64>; 32] = [None; 32];
    let mut pos = lo;
    while pos + 4 <= hi {
        let w = img.u32_at(pos);
        let rd = (w & 31) as usize;
        if (w & 0x9f00_0000) == 0x9000_0000 {
            let imm = (((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3);
            let page = (img.fva(pos) & !0xfff)
                .wrapping_add((sext(imm, 21) as u64).wrapping_shl(12));
            pages[rd] = Some(page);
        } else if (w & 0xffc0_0000) == 0x9100_0000 {
            let rn = ((w >> 5) & 31) as usize;
            if let Some(pg) = pages[rn] {
                let dest = pg.wrapping_add(((w >> 10) & 0xfff) as u64);
                if litvas.contains(&dest) {
                    return true;
                }
            }
        }
        pos += 4;
    }
    false
}

enum UlRes {
    Absent,
    Stock { off: i64, patch: Vec<u8> },
    Patched { off: i64 },
}

fn analyze_unified(img: &GoBin) -> Result<UlRes, String> {
    let fs = find_funcs(img, "authclient.unifiedLoginEnabled");
    if fs.is_empty() {
        return Ok(UlRes::Absent);
    }
    if fs.len() != 1 {
        return Err("authclient.unifiedLoginEnabled is not unique".into());
    }
    let fnr = &fs[0];
    let start = fnr.start;
    let end = fnr.end.min(img.data.len() as i64);
    let code = &img.data[start as usize..end as usize];
    if code.len() < 32 {
        return Err("unifiedLoginEnabled function is too small".into());
    }
    let mut helpers: Vec<i64> = Vec::new();
    for sym in ["os.Getenv", "strings.TrimSpace", "strings.ToLower"] {
        let hs = find_funcs(img, sym);
        if hs.len() != 1 {
            return Err(format!("unifiedLoginEnabled helper not found uniquely: {}", sym));
        }
        helpers.push(hs[0].start);
    }
    let is_stock = if code.starts_with(&AR64_UL_PATCH) {
        false
    } else if code.starts_with(&AR64_UL_STOCK) {
        true
    } else {
        return Err(format!(
            "unifiedLoginEnabled entry prologue does not match: {}",
            crate::sha256::hex(&code[..8.min(code.len())])
        ));
    };
    let w8 = u32::from_le_bytes([code[8], code[9], code[10], code[11]]);
    if (w8 & 0xff00_001f) != 0x5400_0009 {
        return Err("unifiedLoginEnabled stack-check branch does not match".into());
    }
    let rel = sext((w8 >> 5) & 0x7ffff, 19) * 4;
    if !(12 <= 8 + rel && 8 + rel < code.len() as i64) {
        return Err("unifiedLoginEnabled stack-check target out of range".into());
    }
    let mut idx = 0usize;
    let mut getenv_pos: Option<i64> = None;
    let mut pos = start + 12;
    while pos + 4 <= end && idx < 3 {
        if bl_target(img.u32_at(pos), pos) == Some(helpers[idx]) {
            if idx == 0 {
                getenv_pos = Some(pos);
            }
            idx += 1;
        }
        pos += 4;
    }
    if idx != 3 {
        return Err("unifiedLoginEnabled call chain does not match".into());
    }
    let getenv_pos = getenv_pos.ok_or_else(|| "unifiedLoginEnabled: no os.Getenv call".to_string())?;
    let litvas = literal_vas_set(img, b"AGY_UNIFIED_LOGIN");
    if !literals_loaded(img, start, getenv_pos, &litvas) {
        return Err("unifiedLoginEnabled does not load AGY_UNIFIED_LOGIN".into());
    }
    if is_stock {
        Ok(UlRes::Stock {
            off: start,
            patch: AR64_UL_PATCH.to_vec(),
        })
    } else {
        Ok(UlRes::Patched { off: start })
    }
}

fn cli_call_target(ins: u32, pos: i64, env: i64) -> bool {
    (ins & 0xfc00_0000) == 0x9400_0000 && pos + sext(ins & 0x03ff_ffff, 26) * 4 == env
}

// -> Some((is_call, site_end))
fn cli_site_start(img: &GoBin, idx: i64, end: i64, env: i64) -> Option<(bool, i64)> {
    let mut ret0s: Vec<i64> = Vec::new();
    let limit = (end - 3).min(idx + 28);
    let mut pos = idx + 4;
    while pos < limit {
        let ins = img.u32_at(pos);
        if cli_call_target(ins, pos, env) {
            return Some((true, pos));
        }
        if ins == MOV_W0_0 {
            ret0s.push(pos);
        }
        if control_flow(ins) {
            break;
        }
        pos += 4;
    }
    if ret0s.len() == 1 {
        return Some((false, ret0s[0]));
    }
    None
}

fn cli_block_start(img: &GoBin, idx: i64, start: i64) -> i64 {
    let limit = start.max(idx - 24);
    let mut bs = idx;
    let mut cursor = idx;
    while cursor >= limit + 4 {
        cursor -= 4;
        if control_flow(img.u32_at(cursor)) {
            break;
        }
        bs = cursor;
    }
    bs
}

// -> (write_pos, write_insn, read_after)
fn cli_default_load(img: &GoBin, end_pos: i64, start: i64) -> (Option<i64>, Option<u32>, bool) {
    let limit = start.max(end_pos - 96);
    let mut cursor = end_pos;
    let mut read_after = false;
    while cursor >= limit + 4 {
        cursor -= 4;
        let ins = img.u32_at(cursor);
        if control_flow(ins) {
            break;
        }
        let (reads, writes) = r2_effect(ins);
        if writes {
            return (Some(cursor), Some(ins), read_after);
        }
        if reads {
            read_after = true;
        }
    }
    (None, None, read_after)
}

fn analyze_unified_cli(img: &GoBin) -> Result<(String, Vec<Gate>, Vec<Gate>), String> {
    let envs = find_funcs(img, "env.IsOnOrDefault");
    if envs.is_empty() {
        return Ok(("absent".into(), Vec::new(), Vec::new()));
    }
    if envs.len() != 1 {
        return Err("env.IsOnOrDefault is not unique".into());
    }
    let env = envs[0].start;
    let uls = find_funcs(img, "authclient.unifiedLoginEnabled");
    let ul_bounds = if uls.len() == 1 {
        Some((uls[0].start, uls[0].end))
    } else {
        None
    };
    let litvas = literal_vas_set(img, b"AGY_UNIFIED_LOGIN");
    if litvas.is_empty() {
        return Ok(("absent".into(), Vec::new(), Vec::new()));
    }
    let text_off = img.meta.text_off;
    let text_end = img.meta.text_end;
    let mut cands: BTreeSet<usize> = BTreeSet::new();
    for word in [0xd280_0221u32, 0x5280_0221u32] {
        for k in find_all(&img.data, &word.to_le_bytes(), text_off as usize, text_end as usize, text_off as usize) {
            cands.insert(k);
        }
    }
    let mut stock: Vec<Gate> = Vec::new();
    let mut patched: Vec<Gate> = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();
    for k in cands {
        let idx = k as i64;
        if let Some((us, ue)) = ul_bounds {
            if idx >= us && idx < ue {
                continue;
            }
        }
        let (is_call, site_end) = match cli_site_start(img, idx, text_end, env) {
            Some(x) => x,
            None => continue,
        };
        if seen.contains(&site_end) {
            continue;
        }
        let bs = cli_block_start(img, idx, text_off);
        if !literals_loaded(img, bs, site_end, &litvas) {
            continue;
        }
        let (dp, di, ra) = cli_default_load(img, site_end, text_off);
        if is_call {
            match di {
                Some(w) if CLI_DEFAULTS.contains(&w) => {
                    seen.insert(site_end);
                    if ra {
                        stock.push(Gate {
                            label: "cli-unified-env-call".into(),
                            offset: site_end,
                            state: St::Stock,
                            patch: MOV_W0_0.to_le_bytes().to_vec(),
                        });
                    } else {
                        let dp = dp.ok_or_else(|| "cli-unified-env: default load position missing".to_string())?;
                        stock.push(Gate {
                            label: "cli-unified-env".into(),
                            offset: dp,
                            state: St::Stock,
                            patch: MOV_X2_XZR.to_le_bytes().to_vec(),
                        });
                    }
                }
                Some(w) if w == MOV_X2_XZR && !ra => {
                    seen.insert(site_end);
                    let dp = dp.ok_or_else(|| "cli-unified-env: default load position missing".to_string())?;
                    patched.push(Gate {
                        label: "cli-unified-env".into(),
                        offset: dp,
                        state: St::Patched,
                        patch: Vec::new(),
                    });
                }
                _ => {
                    return Err(format!(
                        "CLI unified-login defaultVal encoding mismatch at 0x{:x}",
                        img.fva(idx)
                    ));
                }
            }
        } else if let Some(w) = di {
            if CLI_DEFAULTS.contains(&w) && ra {
                seen.insert(site_end);
                patched.push(Gate {
                    label: "cli-unified-env-call".into(),
                    offset: site_end,
                    state: St::Patched,
                    patch: Vec::new(),
                });
            }
        }
    }
    if !stock.is_empty() && !patched.is_empty() {
        return Err("mixed patched and unpatched CLI AGY_UNIFIED_LOGIN sites".into());
    }
    let state = if !stock.is_empty() {
        "stock"
    } else if !patched.is_empty() {
        "patched"
    } else {
        "absent"
    };
    Ok((state.to_string(), stock, patched))
}

enum FtOutcome {
    Missing,
    Stock(i64, Vec<u8>),
    Patched(i64),
}

fn analyze_freetier(img: &GoBin, debug: bool) -> Result<FtOutcome, String> {
    let mut funcs: Vec<FuncRef> = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();
    for sym in ["checkFreeTierEligibility", "ValidateAndOnboardAccount"] {
        for f in find_funcs(img, sym) {
            if seen.insert(f.start) {
                funcs.push(f);
            }
        }
    }
    let mut hits: Vec<FtOutcome> = Vec::new();
    for f in &funcs {
        let e = f.end.min(img.data.len() as i64);
        match analyze_free_tier_func(img, f.start, e, debug) {
            FtRes::Ambiguous => return Err(format!("free-tier gate ambiguous in {}", f.name)),
            FtRes::Corrupted => return Err(format!("free-tier gate corrupted in {}", f.name)),
            FtRes::Stock(a, p) => hits.push(FtOutcome::Stock(a, p)),
            FtRes::Patched(a) => hits.push(FtOutcome::Patched(a)),
            FtRes::Missing => {}
        }
    }
    if hits.is_empty() {
        for f in find_funcs(img, "checkFreeTierEligibility") {
            let e = f.end.min(img.data.len() as i64);
            match analyze_selected_tier(img, f.start, e) {
                FtRes::Ambiguous => return Err(format!("selected-tier gate ambiguous in {}", f.name)),
                FtRes::Stock(a, p) => hits.push(FtOutcome::Stock(a, p)),
                FtRes::Patched(a) => hits.push(FtOutcome::Patched(a)),
                FtRes::Corrupted | FtRes::Missing => {}
            }
        }
    }
    if hits.is_empty() {
        return Ok(FtOutcome::Missing);
    }
    if hits.len() > 1 {
        return Err(format!("free-tier gate matched {} times", hits.len()));
    }
    Ok(hits.remove(0))
}

pub fn collect(img: &GoBin, debug: bool) -> Result<Res, String> {
    let mut gates: Vec<Gate> = Vec::new();

    let inelig = find_funcs(img, "backend.IneligibilityFromResult");
    if inelig.len() != 1 {
        return Err("backend.IneligibilityFromResult not found uniquely".into());
    }
    let callee = inelig[0].start;
    for (sym, label) in [
        (
            "backend.(*ServerBackend).handleAuthResult.func1",
            "region-login",
        ),
        (
            "backend.(*ServerBackend).checkConsumerPlanEligibility",
            "region-consumer",
        ),
    ] {
        let fs = find_funcs(img, sym);
        if fs.len() != 1 {
            return Err(format!(
                "{}: expected exactly one function, got {}",
                label,
                fs.len()
            ));
        }
        match analyze_region_func(img, &fs[0], callee) {
            RegRes::Missing => return Err(format!("{}: gate not found in function", label)),
            RegRes::Ambiguous => return Err(format!("{}: ambiguous gate shape", label)),
            RegRes::Stock { off, patch } => gates.push(Gate {
                label: label.into(),
                offset: off,
                state: St::Stock,
                patch,
            }),
            RegRes::Patched { off } => gates.push(Gate {
                label: label.into(),
                offset: off,
                state: St::Patched,
                patch: Vec::new(),
            }),
        }
    }

    match analyze_freetier(img, debug)? {
        FtOutcome::Stock(off, patch) => gates.push(Gate {
            label: "free-tier".into(),
            offset: off,
            state: St::Stock,
            patch,
        }),
        FtOutcome::Patched(off) => gates.push(Gate {
            label: "free-tier".into(),
            offset: off,
            state: St::Patched,
            patch: Vec::new(),
        }),
        FtOutcome::Missing => return Err("free-tier gate: missing".into()),
    }

    match analyze_unified(img)? {
        UlRes::Stock { off, patch } => gates.push(Gate {
            label: "unified-login".into(),
            offset: off,
            state: St::Stock,
            patch,
        }),
        UlRes::Patched { off } => gates.push(Gate {
            label: "unified-login".into(),
            offset: off,
            state: St::Patched,
            patch: Vec::new(),
        }),
        UlRes::Absent => {}
    }

    let (_cli_state, cli_stock, cli_patched) = analyze_unified_cli(img)?;
    gates.extend(cli_stock);
    gates.extend(cli_patched);

    let mut uniq: BTreeMap<i64, Gate> = BTreeMap::new();
    for g in gates {
        if let Some(o) = uniq.get(&g.offset) {
            if o.state != g.state || o.patch != g.patch {
                return Err(format!("conflicting gates at offset 0x{:x}", g.offset));
            }
            continue;
        }
        uniq.insert(g.offset, g);
    }
    let gates: Vec<Gate> = uniq.into_values().collect();
    let stock: Vec<Gate> = gates
        .iter()
        .filter(|g| g.state == St::Stock)
        .cloned()
        .collect();
    let patched: Vec<Gate> = gates
        .iter()
        .filter(|g| g.state == St::Patched)
        .cloned()
        .collect();
    let state = if !stock.is_empty() && !patched.is_empty() {
        State::Partial
    } else if !stock.is_empty() {
        State::Stock
    } else if !patched.is_empty() {
        State::Patched
    } else {
        State::Unknown
    };
    Ok(Res {
        gates,
        stock,
        patched,
        state,
    })
}

pub fn print_state(res: &Res, img: &GoBin, verbose: bool) {
    println!(
        "state: {} ({} stock, {} patched, {} gates)",
        res.state.as_str(),
        res.stock.len(),
        res.patched.len(),
        res.gates.len()
    );
    let singles: Vec<&Gate> = res
        .gates
        .iter()
        .filter(|g| !g.label.starts_with("cli-"))
        .collect();
    let cli: Vec<&Gate> = res.gates.iter().filter(|g| g.label.starts_with("cli-")).collect();
    for g in singles {
        println!(
            "  {:<8} {:<16} file=0x{:x} va=0x{:x} patch={}",
            g.state.as_str(),
            g.label,
            g.offset,
            img.fva(g.offset),
            if g.patch.is_empty() {
                "-".to_string()
            } else {
                crate::sha256::hex(&g.patch)
            }
        );
    }
    if !cli.is_empty() {
        let states: BTreeSet<&str> = cli.iter().map(|g| g.state.as_str()).collect();
        let states = states.into_iter().collect::<Vec<_>>().join("/");
        let lo = cli.iter().map(|g| g.offset).min().unwrap();
        let hi = cli.iter().map(|g| g.offset).max().unwrap();
        println!(
            "  {:<8} {:<16} {} sites (file 0x{:x} .. 0x{:x})",
            states,
            "unified-cli",
            cli.len(),
            lo,
            hi
        );
        if verbose {
            for g in cli {
                println!(
                    "      {:<8} {:<22} file=0x{:x} va=0x{:x} patch={}",
                    g.state.as_str(),
                    g.label,
                    g.offset,
                    img.fva(g.offset),
                    if g.patch.is_empty() {
                        "-".to_string()
                    } else {
                        crate::sha256::hex(&g.patch)
                    }
                );
            }
        }
    }
}
