// Mach-O + Go pclntab reader.
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone)]
pub struct Seg {
    #[allow(dead_code)]
    pub vmaddr: u64,
    #[allow(dead_code)]
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
}

#[derive(Clone)]
pub struct Sect {
    pub addr: u64,
    pub size: u64,
    pub off: u64,
}

#[derive(Clone)]
pub struct Meta {
    pub segs: HashMap<String, Seg>,
    pub sects: HashMap<(String, String), Sect>,
    pub funcs: Vec<(u64, u64, String)>,
    pub addrs: Vec<u64>,
    pub base: u64,
    pub text_off: i64,
    pub text_end: i64,
}

pub struct GoBin {
    pub data: Vec<u8>,
    pub meta: Meta,
}

fn rd_u32(d: &[u8], o: usize) -> Result<u32, String> {
    d.get(o..o + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| format!("malformed Mach-O: cannot read u32 at 0x{:x}", o))
}

fn rd_u64(d: &[u8], o: usize) -> Result<u64, String> {
    d.get(o..o + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| format!("malformed Mach-O: cannot read u64 at 0x{:x}", o))
}

fn rd_i32(d: &[u8], o: usize) -> Result<i32, String> {
    d.get(o..o + 4)
        .map(|s| i32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| format!("malformed Mach-O: cannot read i32 at 0x{:x}", o))
}

fn cstr16(d: &[u8], o: usize) -> String {
    let raw = d.get(o..o + 16).unwrap_or(&[]);
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

pub fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let last = hay.len() - needle.len();
    let first = needle[0];
    let mut i = 0;
    while i <= last {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn find_all(d: &[u8], needle: &[u8], from: usize, to: usize, align_base: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || to > d.len() || from >= to {
        return out;
    }
    let last = to - needle.len();
    let mut i = from;
    while i <= last {
        if &d[i..i + needle.len()] == needle && (i - align_base) % 4 == 0 {
            out.push(i);
        }
        i += 1;
    }
    out
}

pub fn find_all_any(d: &[u8], needle: &[u8], from: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() {
        return out;
    }
    let mut pos = from;
    while pos + needle.len() <= d.len() {
        match find_subslice(&d[pos..], needle) {
            Some(rel) => {
                let k = pos + rel;
                out.push(k);
                pos = k + 1;
            }
            None => break,
        }
    }
    out
}

impl GoBin {
    pub fn load(path: &Path) -> Result<GoBin, String> {
        let data =
            std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        Self::parse(data)
    }

    pub fn with_data(&self, data: Vec<u8>) -> GoBin {
        GoBin {
            data,
            meta: self.meta.clone(),
        }
    }

    pub fn foff(&self, va: u64) -> i64 {
        va.wrapping_sub(self.meta.base) as i64
    }

    pub fn fva(&self, off: i64) -> u64 {
        (off as u64).wrapping_add(self.meta.base)
    }

    pub fn u32_at(&self, off: i64) -> u32 {
        let o = off as usize;
        u32::from_le_bytes([
            self.data[o],
            self.data[o + 1],
            self.data[o + 2],
            self.data[o + 3],
        ])
    }

    fn parse(data: Vec<u8>) -> Result<GoBin, String> {
        let meta = {
            let d: &[u8] = &data;
            if d.len() < 32 {
                return Err("file too small for Mach-O header".into());
            }
            let magic = rd_u32(d, 0)?;
            if magic != 0xfeed_facf {
                return Err(format!("not a 64-bit Mach-O (magic 0x{:08x})", magic));
            }
            let ncmds = rd_u32(d, 16)? as usize;
            let mut segs: HashMap<String, Seg> = HashMap::new();
            let mut sects: HashMap<(String, String), Sect> = HashMap::new();
            let mut off = 32usize;
            for _ in 0..ncmds {
                let cmd = rd_u32(d, off)?;
                let cmdsize = rd_u32(d, off + 4)? as usize;
                if cmdsize < 8 {
                    return Err(format!("bad load command size 0x{:x}", cmdsize));
                }
                if cmd == 0x19 {
                    let segname = cstr16(d, off + 8);
                    let vmaddr = rd_u64(d, off + 24)?;
                    let vmsize = rd_u64(d, off + 32)?;
                    let fileoff = rd_u64(d, off + 40)?;
                    let filesize = rd_u64(d, off + 48)?;
                    let nsects = rd_u32(d, off + 64)? as usize;
                    segs.insert(
                        segname.clone(),
                        Seg {
                            vmaddr,
                            vmsize,
                            fileoff,
                            filesize,
                        },
                    );
                    let mut so = off + 72;
                    for _ in 0..nsects {
                        let sname = cstr16(d, so);
                        let saddr = rd_u64(d, so + 32)?;
                        let ssize = rd_u64(d, so + 40)?;
                        let soff = rd_u32(d, so + 48)? as u64;
                        sects.insert(
                            (segname.clone(), sname),
                            Sect {
                                addr: saddr,
                                size: ssize,
                                off: soff,
                            },
                        );
                        so += 80;
                    }
                }
                off += cmdsize;
            }

            let text_key = ("__TEXT".to_string(), "__text".to_string());
            let text = sects
                .get(&text_key)
                .ok_or_else(|| "Mach-O: no __TEXT,__text section".to_string())?;
            let text_off = text.off as i64;
            let text_end = (text.off + text.size) as i64;

            let tseg = segs
                .get("__TEXT")
                .ok_or_else(|| "Mach-O: no __TEXT segment".to_string())?;
            let base = tseg.vmaddr.wrapping_sub(tseg.fileoff);

            // locate the Go pclntab
            let needle = [0xf1u8, 0xff, 0xff, 0xff];
            let mut keys: Vec<&(String, String)> = sects
                .keys()
                .filter(|k| k.1.contains("gopcln"))
                .collect();
            if keys.is_empty() {
                keys = sects.keys().collect();
            }
            keys.sort();
            let mut found: Option<usize> = None;
            for k in keys {
                let s = &sects[k];
                let start = s.off as usize;
                let end = (s.off + s.size) as usize;
                if start >= end || end > d.len() {
                    continue;
                }
                if let Some(rel) = find_subslice(&d[start..end], &needle) {
                    found = Some(start + rel);
                    break;
                }
            }
            let pcln_off = found.ok_or_else(|| "Go pclntab magic not found".to_string())?;
            if pcln_off + 72 > d.len() {
                return Err("Go pclntab header truncated".into());
            }
            let h = &d[pcln_off..pcln_off + 72];
            let ps = h[7] as usize;
            if ps != 8 {
                return Err(format!("unsupported pclntab pointer size {}", ps));
            }
            let w = |o: usize, n: usize| -> u64 {
                let mut v = 0u64;
                for i in 0..n {
                    v |= (h[o + i] as u64) << (8 * i);
                }
                v
            };
            let nfunc = w(8, ps) as usize;
            let text_start0 = w(8 + 2 * ps, ps);
            let funcname_off = w(8 + 3 * ps, ps);
            let pcln_relative = w(8 + 7 * ps, ps);

            let mut ts = text_start0;
            if ts == 0 {
                let textaddr = text.addr;
                let modkey = ("__DATA".to_string(), "__go_module".to_string());
                let s = sects
                    .get(&modkey)
                    .ok_or_else(|| "textStart missing and no __DATA,__go_module".to_string())?;
                let words = (s.size / 8) as usize;
                let mut found_ts = None;
                for i in 0..words {
                    let wv = rd_u64(d, s.off as usize + 8 * i)?;
                    if wv == textaddr {
                        found_ts = Some(wv);
                        break;
                    }
                }
                ts = found_ts.ok_or_else(|| "textStart not found in moduledata".to_string())?;
            }

            let ftab = pcln_off + pcln_relative as usize;
            let mut funcs: Vec<(u64, u64, String)> = Vec::with_capacity(nfunc);
            let mut addrs: Vec<u64> = Vec::with_capacity(nfunc);
            for i in 0..nfunc {
                let entryoff = rd_u32(d, ftab + 8 * i)?;
                let funcoff = rd_u32(d, ftab + 8 * i + 4)?;
                let endoff = rd_u32(d, ftab + 8 * (i + 1))?;
                let fbase = ftab + funcoff as usize;
                let nameoff = rd_i32(d, fbase + 4)?;
                let p = (pcln_off as i64 + funcname_off as i64 + nameoff as i64) as usize;
                if p >= d.len() {
                    return Err("pclntab function name offset out of range".into());
                }
                let mut e = p;
                while e < d.len() && d[e] != 0 {
                    e += 1;
                }
                let name = String::from_utf8_lossy(&d[p..e]).into_owned();
                let start = ts + entryoff as u64;
                addrs.push(start);
                funcs.push((start, ts + endoff as u64, name));
            }

            Meta {
                segs,
                sects,
                funcs,
                addrs,
                base,
                text_off,
                text_end,
            }
        };
        Ok(GoBin { data, meta })
    }
}
