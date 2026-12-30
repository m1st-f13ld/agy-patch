// Small ARM64 instruction decoders used by the gate analyzers.
// All positions are file offsets (i64) to match the analyzer logic.

pub fn sext(v: u32, bits: u32) -> i64 {
    let v = (v as i64) & ((1i64 << bits) - 1);
    if v & (1i64 << (bits - 1)) != 0 {
        v - (1i64 << bits)
    } else {
        v
    }
}

pub fn d_bne(w: u32, pos: i64) -> Option<i64> {
    if (w & 0xff00_001f) != 0x5400_0001 {
        return None;
    }
    Some(pos + sext((w >> 5) & 0x7ffff, 19) * 4)
}

pub fn d_cond(w: u32, pos: i64) -> Option<i64> {
    if (w & 0xff00_0010) != 0x5400_0000 {
        return None;
    }
    Some(pos + sext((w >> 5) & 0x7ffff, 19) * 4)
}

pub fn d_b(w: u32, pos: i64) -> Option<i64> {
    if (w & 0xfc00_0000) != 0x1400_0000 {
        return None;
    }
    Some(pos + sext(w & 0x03ff_ffff, 26) * 4)
}

// cbz/cbnz xR, target  -> (target, reg)
pub fn d_cbz(w: u32, pos: i64) -> Option<(i64, u32)> {
    if (w & 0xff00_0000) != 0xb400_0000 {
        return None;
    }
    Some((pos + sext((w >> 5) & 0x7ffff, 19) * 4, w & 0x1f))
}

// ldrb wF, [xB, #8]  -> (wF, xB)
pub fn d_ldrb8(w: u32) -> Option<(u32, u32)> {
    if (w & 0xffff_fc00) != 0x3940_2000 {
        return None;
    }
    Some((w & 0x1f, (w >> 5) & 0x1f))
}

// tbnz wR, #0, target -> (target, reg)
pub fn d_tbnz0(w: u32, pos: i64) -> Option<(i64, u32)> {
    if (w & 0xff00_0000) != 0x3700_0000 {
        return None;
    }
    let bit = ((w >> 19) & 0x1f) | (((w >> 31) & 1) << 5);
    if bit != 0 {
        return None;
    }
    Some((pos + sext((w >> 5) & 0x3fff, 14) * 4, w & 0x1f))
}

// movz wR, #1 -> Some(R)
pub fn d_movz_w1(w: u32) -> Option<u32> {
    if (w & 0xffff_ffe0) != 0x5280_0020 {
        return None;
    }
    let r = w & 0x1f;
    if r == 31 {
        None
    } else {
        Some(r)
    }
}

pub fn bl_target(w: u32, pos: i64) -> Option<i64> {
    if (w & 0xfc00_0000) != 0x9400_0000 {
        return None;
    }
    Some(pos + sext(w & 0x03ff_ffff, 26) * 4)
}

pub fn control_flow(ins: u32) -> bool {
    (ins & 0x7c00_0000) == 0x1400_0000
        || (ins & 0xff00_0010) == 0x5400_0000
        || matches!(ins & 0x7e00_0000, 0x3400_0000 | 0x3600_0000)
        || (ins & 0xfe1f_0000) == 0xd61f_0000
}

// Does the instruction read / write register x2 (or w2)?
pub fn r2_effect(ins: u32) -> (bool, bool) {
    if ins == 0xd503_201f {
        return (false, false);
    }
    if (ins & 0x1f00_0000) == 0x1000_0000 {
        // adr / adrp
        return (false, (ins & 31) == 2);
    }
    if (ins & 0x1f80_0000) == 0x1280_0000 {
        // movn/movz/movk
        let is_movk = (ins & 0x6000_0000) == 0x6000_0000;
        return (is_movk && (ins & 31) == 2, (ins & 31) == 2);
    }
    if (ins & 0x1f00_0000) == 0x1100_0000 || (ins & 0x1f80_0000) == 0x1200_0000 {
        // add/sub (imm), logical (imm)
        return (((ins >> 5) & 31) == 2, (ins & 31) == 2);
    }
    if matches!(ins & 0x3b00_0000, 0x3800_0000 | 0x3900_0000) {
        // ldr/str (unsigned imm)
        let is_store = (ins & 0x00c0_0000) == 0;
        let wb = (ins & 0x0100_0000) == 0 && matches!((ins >> 10) & 3, 1 | 3);
        let rt = ins & 31;
        let rn = (ins >> 5) & 31;
        if is_store {
            return (rt == 2 || rn == 2, wb && rn == 2);
        }
        return (rn == 2, rt == 2 || (wb && rn == 2));
    }
    if (ins & 0x3a00_0000) == 0x2800_0000 {
        // ldp/stp
        let is_load = (ins & 0x0040_0000) != 0;
        let wb = matches!((ins >> 23) & 3, 1 | 3);
        let rt = ins & 31;
        let rt2 = (ins >> 10) & 31;
        let rn = (ins >> 5) & 31;
        if is_load {
            return (rn == 2, rt == 2 || rt2 == 2 || (wb && rn == 2));
        }
        return (rt == 2 || rt2 == 2 || rn == 2, wb && rn == 2);
    }
    (((ins >> 5) & 31) == 2 || ((ins >> 16) & 31) == 2, (ins & 31) == 2)
}
