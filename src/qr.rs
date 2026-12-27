//! Pure-Rust ISO/IEC 18004 QR Code encoder (Versions 1–9, ECC Level L, Byte mode).
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

struct VersionSpec {
    version: usize,
    size: usize,
    max_bytes: usize,
    data_per_block: usize,
    blocks: usize,
    ec_per_block: usize,
    aligns: &'static [usize],
}

const VERSIONS: [VersionSpec; 9] = [
    VersionSpec {
        version: 1,
        size: 21,
        max_bytes: 17,
        data_per_block: 19,
        blocks: 1,
        ec_per_block: 7,
        aligns: &[],
    },
    VersionSpec {
        version: 2,
        size: 25,
        max_bytes: 32,
        data_per_block: 34,
        blocks: 1,
        ec_per_block: 10,
        aligns: &[6, 18],
    },
    VersionSpec {
        version: 3,
        size: 29,
        max_bytes: 53,
        data_per_block: 55,
        blocks: 1,
        ec_per_block: 15,
        aligns: &[6, 22],
    },
    VersionSpec {
        version: 4,
        size: 33,
        max_bytes: 78,
        data_per_block: 80,
        blocks: 1,
        ec_per_block: 20,
        aligns: &[6, 26],
    },
    VersionSpec {
        version: 5,
        size: 37,
        max_bytes: 106,
        data_per_block: 108,
        blocks: 1,
        ec_per_block: 26,
        aligns: &[6, 30],
    },
    VersionSpec {
        version: 6,
        size: 41,
        max_bytes: 134,
        data_per_block: 68,
        blocks: 2,
        ec_per_block: 18,
        aligns: &[6, 34],
    },
    VersionSpec {
        version: 7,
        size: 45,
        max_bytes: 154,
        data_per_block: 78,
        blocks: 2,
        ec_per_block: 20,
        aligns: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        size: 49,
        max_bytes: 192,
        data_per_block: 97,
        blocks: 2,
        ec_per_block: 24,
        aligns: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        size: 53,
        max_bytes: 230,
        data_per_block: 116,
        blocks: 2,
        ec_per_block: 30,
        aligns: &[6, 26, 46],
    },
];

pub fn escape_wifi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub fn wifi_payload(ssid: &str, password: &str) -> String {
    if password.is_empty() {
        format!("WIFI:T:nopass;S:{};;", escape_wifi(ssid))
    } else {
        format!(
            "WIFI:T:WPA;S:{};P:{};;",
            escape_wifi(ssid),
            escape_wifi(password)
        )
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80 != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

const MAX_EC_DEGREE: usize = 30;

fn rs_generator(degree: usize) -> [u8; MAX_EC_DEGREE] {
    let mut g = [0u8; MAX_EC_DEGREE];
    g[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            g[j] = gf_mul(g[j], root);
            if j + 1 < degree {
                g[j] ^= g[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    g
}

fn rs_remainder(data: &[u8], poly: &[u8]) -> [u8; MAX_EC_DEGREE] {
    let degree = poly.len();
    let mut rem = [0u8; MAX_EC_DEGREE];
    let rem_slice = &mut rem[..degree];
    for &b in data {
        let factor = b ^ rem_slice[0];
        rem_slice.rotate_left(1);
        rem_slice[degree - 1] = 0;
        for (r, &g) in rem_slice.iter_mut().zip(poly.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn format_bits(mask: u8) -> u16 {
    // ECC Level L = 0b01
    let data = ((0b01u16) << 3) | (mask as u16 & 0b111);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    ((data << 10) | rem) ^ 0x5412
}

fn version_bits(version: usize) -> u32 {
    let data = version as u32;
    let mut rem = data;
    for _ in 0..12 {
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
    }
    (data << 12) | rem
}

#[derive(Clone)]
pub struct Matrix {
    pub size: usize,
    modules: Vec<bool>,
    reserved: Vec<bool>,
}

impl Matrix {
    fn new(size: usize) -> Self {
        Self {
            size,
            modules: vec![false; size * size],
            reserved: vec![false; size * size],
        }
    }

    pub fn get(&self, r: usize, c: usize) -> bool {
        self.modules[r * self.size + c]
    }

    fn set_func(&mut self, r: usize, c: usize, dark: bool) {
        let i = r * self.size + c;
        self.modules[i] = dark;
        self.reserved[i] = true;
    }

    fn draw_finder(&mut self, top: usize, left: usize) {
        let n = self.size as isize;
        for dy in -1..=7 {
            for dx in -1..=7 {
                let y = top as isize + dy;
                let x = left as isize + dx;
                if y < 0 || x < 0 || y >= n || x >= n {
                    continue;
                }
                let in_outer = (0..=6).contains(&dy) && (0..=6).contains(&dx);
                let dark = in_outer
                    && (dy == 0
                        || dy == 6
                        || dx == 0
                        || dx == 6
                        || ((2..=4).contains(&dy) && (2..=4).contains(&dx)));
                self.set_func(y as usize, x as usize, dark);
            }
        }
    }

    fn draw_alignment(&mut self, cy: usize, cx: usize) {
        for dy in -2i32..=2 {
            for dx in -2i32..=2 {
                let d = dy.abs().max(dx.abs());
                self.set_func((cy as i32 + dy) as usize, (cx as i32 + dx) as usize, d != 1);
            }
        }
    }

    fn draw_timing(&mut self) {
        for i in 8..self.size - 8 {
            let dark = i % 2 == 0;
            self.set_func(6, i, dark);
            self.set_func(i, 6, dark);
        }
    }

    fn draw_format(&mut self, mask: u8) {
        let bits = format_bits(mask);
        let n = self.size;
        let bit = |i: usize| ((bits >> i) & 1) != 0;
        // Copy 1 around top-left finder: MSB (14) at (8,0) .. LSB (0) at (0,8).
        for i in 0..=5 {
            self.set_func(8, i, bit(14 - i));
        }
        self.set_func(8, 7, bit(8));
        self.set_func(8, 8, bit(7));
        self.set_func(7, 8, bit(6));
        for i in 0..=5 {
            self.set_func(5 - i, 8, bit(5 - i));
        }
        // Copy 2: bottom-left vertical & top-right horizontal.
        for i in 0..=6 {
            self.set_func(n - 1 - i, 8, bit(14 - i));
        }
        for i in 0..=7 {
            self.set_func(8, n - 8 + i, bit(7 - i));
        }
        // Always-dark module.
        self.set_func(n - 8, 8, true);
    }

    fn draw_version(&mut self, version: usize) {
        if version < 7 {
            return;
        }
        let bits = version_bits(version);
        let n = self.size;
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = n - 11 + (i % 3);
            let b = i / 3;
            self.set_func(a, b, dark);
            self.set_func(b, a, dark);
        }
    }

    fn place_data(&mut self, codewords: &[u8]) {
        let n = self.size;
        let total_bits = codewords.len() * 8;
        let mut bit_idx = 0usize;
        let mut col = n as isize - 1;
        let mut upward = true;
        while col >= 1 {
            if col == 6 {
                col -= 1;
            }
            for step in 0..n {
                let row = if upward { n - 1 - step } else { step };
                for dc in 0..2 {
                    let c = (col - dc) as usize;
                    let idx = row * n + c;
                    if self.reserved[idx] {
                        continue;
                    }
                    let dark = if bit_idx < total_bits {
                        ((codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                    } else {
                        false
                    };
                    self.modules[idx] = dark;
                    bit_idx += 1;
                }
            }
            upward = !upward;
            col -= 2;
        }
    }

    fn apply_mask_into(&self, mask: u8, out: &mut [bool]) {
        let n = self.size;
        out.copy_from_slice(&self.modules);
        for r in 0..n {
            for c in 0..n {
                let idx = r * n + c;
                if self.reserved[idx] {
                    continue;
                }
                let flip = match mask {
                    0 => (r + c) % 2 == 0,
                    1 => r % 2 == 0,
                    2 => c % 3 == 0,
                    3 => (r + c) % 3 == 0,
                    4 => ((r / 2) + (c / 3)) % 2 == 0,
                    5 => ((r * c) % 2) + ((r * c) % 3) == 0,
                    6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
                    _ => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
                };
                if flip {
                    out[idx] = !out[idx];
                }
            }
        }
        Self::write_format_bits(n, mask, out);
    }

    fn write_format_bits(n: usize, mask: u8, modules: &mut [bool]) {
        let bits = format_bits(mask);
        let bit = |i: usize| ((bits >> i) & 1) != 0;
        // Copy 1 around top-left finder: MSB (14) at (8,0) .. LSB (0) at (0,8).
        for i in 0..=5 {
            modules[8 * n + i] = bit(14 - i);
        }
        modules[8 * n + 7] = bit(8);
        modules[8 * n + 8] = bit(7);
        modules[7 * n + 8] = bit(6);
        for i in 0..=5 {
            modules[(5 - i) * n + 8] = bit(5 - i);
        }
        // Copy 2: bottom-left vertical & top-right horizontal.
        for i in 0..=6 {
            modules[(n - 1 - i) * n + 8] = bit(14 - i);
        }
        for i in 0..=7 {
            modules[8 * n + (n - 8 + i)] = bit(7 - i);
        }
        // Always-dark module.
        modules[(n - 8) * n + 8] = true;
    }

    fn penalty_of(n: usize, modules: &[bool]) -> u32 {
        let get = |r: usize, c: usize| modules[r * n + c];
        let mut score = 0u32;
        let mut dark_count = 0u32;
        // Rule 1: adjacent runs >= 5 in rows and columns.
        for r in 0..n {
            let mut run = 1u32;
            let mut prev = get(r, 0);
            if prev {
                dark_count += 1;
            }
            for c in 1..n {
                let cur = get(r, c);
                if cur {
                    dark_count += 1;
                }
                if cur == prev {
                    run += 1;
                } else {
                    if run >= 5 {
                        score += 3 + (run - 5);
                    }
                    run = 1;
                    prev = cur;
                }
            }
            if run >= 5 {
                score += 3 + (run - 5);
            }
        }
        for c in 0..n {
            let mut run = 1u32;
            let mut prev = get(0, c);
            for r in 1..n {
                let cur = get(r, c);
                if cur == prev {
                    run += 1;
                } else {
                    if run >= 5 {
                        score += 3 + (run - 5);
                    }
                    run = 1;
                    prev = cur;
                }
            }
            if run >= 5 {
                score += 3 + (run - 5);
            }
        }
        // Rule 2: 2×2 blocks of the same color.
        for r in 0..n - 1 {
            for c in 0..n - 1 {
                let v = get(r, c);
                if v == get(r, c + 1) && v == get(r + 1, c) && v == get(r + 1, c + 1) {
                    score += 3;
                }
            }
        }
        // Rule 3: Finder-like 1:1:3:1:1 patterns bordered by 4 light modules.
        const PAT_A: [bool; 11] = [
            false, false, false, false, true, false, true, true, true, false, true,
        ];
        const PAT_B: [bool; 11] = [
            true, false, true, true, true, false, true, false, false, false, false,
        ];
        if n >= 11 {
            for r in 0..n {
                for c in 0..=n - 11 {
                    let mut ma = true;
                    let mut mb = true;
                    for k in 0..11 {
                        let v = get(r, c + k);
                        ma &= v == PAT_A[k];
                        mb &= v == PAT_B[k];
                        if !ma && !mb {
                            break;
                        }
                    }
                    if ma || mb {
                        score += 40;
                    }
                }
            }
            for c in 0..n {
                for r in 0..=n - 11 {
                    let mut ma = true;
                    let mut mb = true;
                    for k in 0..11 {
                        let v = get(r + k, c);
                        ma &= v == PAT_A[k];
                        mb &= v == PAT_B[k];
                        if !ma && !mb {
                            break;
                        }
                    }
                    if ma || mb {
                        score += 40;
                    }
                }
            }
        }
        // Rule 4: balance of dark vs light modules (exact integer math for ISO/IEC 18004).
        let total = (n * n) as u32;
        score += (dark_count * 200).abs_diff(total * 100) / (total * 10) * 10;
        score
    }
}

pub fn encode(data: &[u8]) -> Option<Matrix> {
    let spec = VERSIONS.iter().find(|v| data.len() <= v.max_bytes)?;
    let total_data = spec.data_per_block * spec.blocks;
    // Byte mode indicator (0100) + 8-bit character count (V1–V9) + payload bytes.
    // Use u32 because 12 buffered header bits + 8 payload bits = 20 bits before flushing.
    let mut codewords = Vec::with_capacity(total_data);
    let mut acc: u32 = (0b0100u32 << 8) | data.len() as u32;
    let mut acc_bits: usize = 12;
    for &b in data {
        acc = (acc << 8) | b as u32;
        acc_bits += 8;
        while acc_bits >= 8 {
            acc_bits -= 8;
            codewords.push((acc >> acc_bits) as u8);
            acc &= (1u32 << acc_bits) - 1;
        }
    }
    while acc_bits >= 8 {
        acc_bits -= 8;
        codewords.push((acc >> acc_bits) as u8);
        acc &= (1u32 << acc_bits) - 1;
    }
    // Terminator (up to 4 zero bits) flushes any remaining nibble into a full byte.
    if acc_bits > 0 {
        codewords.push((acc << (8 - acc_bits)) as u8);
    }
    let mut pad_toggle = false;
    while codewords.len() < total_data {
        codewords.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }

    let poly_buf = rs_generator(spec.ec_per_block);
    let poly = &poly_buf[..spec.ec_per_block];
    let mut data_blocks = Vec::with_capacity(spec.blocks);
    let mut ec_blocks = Vec::with_capacity(spec.blocks);
    for i in 0..spec.blocks {
        let start = i * spec.data_per_block;
        let block = &codewords[start..start + spec.data_per_block];
        data_blocks.push(block);
        ec_blocks.push(rs_remainder(block, poly));
    }
    let mut interleaved = Vec::with_capacity(total_data + spec.ec_per_block * spec.blocks);
    for j in 0..spec.data_per_block {
        for b in &data_blocks {
            interleaved.push(b[j]);
        }
    }
    for j in 0..spec.ec_per_block {
        for e in &ec_blocks {
            interleaved.push(e[j]);
        }
    }

    let mut base = Matrix::new(spec.size);
    base.draw_finder(0, 0);
    base.draw_finder(0, spec.size - 7);
    base.draw_finder(spec.size - 7, 0);
    base.draw_timing();
    let max_idx = spec.aligns.len().saturating_sub(1);
    for (i, &r) in spec.aligns.iter().enumerate() {
        for (j, &c) in spec.aligns.iter().enumerate() {
            if (i == 0 && j == 0) || (i == 0 && j == max_idx) || (i == max_idx && j == 0) {
                continue;
            }
            base.draw_alignment(r, c);
        }
    }
    base.draw_version(spec.version);
    // Reserve format areas before placing data.
    base.draw_format(0);
    base.place_data(&interleaved);

    let len = base.modules.len();
    let mut candidate = vec![false; len];
    let mut best_modules = vec![false; len];
    let mut best_penalty = u32::MAX;
    for mask in 0..8u8 {
        base.apply_mask_into(mask, &mut candidate);
        let penalty = Matrix::penalty_of(spec.size, &candidate);
        if penalty < best_penalty {
            best_penalty = penalty;
            std::mem::swap(&mut best_modules, &mut candidate);
        }
    }
    base.modules = best_modules;
    Some(base)
}

pub fn wifi_qr_image(ssid: &str, password: &str, target_px: u32) -> Image {
    let payload = wifi_payload(ssid, password);
    let Some(matrix) = encode(payload.as_bytes()) else {
        return Image::default();
    };
    let quiet = 4usize;
    let total_modules = matrix.size + quiet * 2;
    let scale = ((target_px as usize) / total_modules).max(2);
    let px_size = (total_modules * scale) as u32;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(px_size, px_size);
    let bytes = buf.make_mut_bytes();
    bytes.fill(255);
    let w = px_size as usize;
    // Deep slate-black for crisp scan contrast on white.
    const DARK: [u8; 4] = [18, 22, 28, 255];
    for r in 0..matrix.size {
        for c in 0..matrix.size {
            if !matrix.get(r, c) {
                continue;
            }
            let y0 = (r + quiet) * scale;
            let x0 = (c + quiet) * scale;
            for dy in 0..scale {
                let start = ((y0 + dy) * w + x0) * 4;
                for px in bytes[start..start + scale * 4].as_chunks_mut::<4>().0 {
                    *px = DARK;
                }
            }
        }
    }
    Image::from_rgba8(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_escaping_and_format_bits() {
        assert_eq!(
            wifi_payload("My;Net:1", "p\\a,s;s"),
            r"WIFI:T:WPA;S:My\;Net\:1;P:p\\a\,s\;s;;"
        );
        assert_eq!(format_bits(0), 0x77C4);
        assert_eq!(format_bits(7), 0x6976);
        assert_eq!(version_bits(7), 0x07C94);
    }

    #[test]
    fn empty_and_oversized_payloads() {
        assert_eq!(encode(b"").unwrap().size, 21);
        assert!(encode(&[b'x'; 231]).is_none());
    }

    #[test]
    fn encodes_versions_1_through_6_with_finders() {
        let short = encode(b"WIFI:T:nopass;S:A;;").unwrap();
        assert_eq!(short.size, 25);
        // Top-left 7×7 finder corners & center must be dark.
        assert!(short.get(0, 0) && short.get(0, 6) && short.get(6, 0) && short.get(3, 3));
        assert!(!short.get(1, 1) && !short.get(5, 5));
        // Top-right and bottom-left finder centers must be dark.
        assert!(short.get(3, short.size - 4));
        assert!(short.get(short.size - 4, 3));
        // Always-dark module.
        assert!(short.get(short.size - 8, 8));

        // Max-length WPA payload (32-byte SSID + 63-byte password).
        let ssid = "A".repeat(32);
        let pass = "B".repeat(63);
        let payload = wifi_payload(&ssid, &pass);
        let full = encode(payload.as_bytes()).unwrap();
        assert_eq!(full.size, 41);
    }

    #[test]
    fn image_renders_quiet_zone() {
        let img = wifi_qr_image("HotSoul", "password123", 180);
        assert!(img.size().width >= 100);
        assert_eq!(img.size().width, img.size().height);
    }

    #[test]
    fn encodes_worst_case_escaped_wifi_payload_v9() {
        let ssid = ";".repeat(32);
        let pass = r"\".repeat(63);
        let payload = wifi_payload(&ssid, &pass);
        assert!(payload.len() > 200 && payload.len() <= 230);
        let matrix = encode(payload.as_bytes()).expect("must encode worst-case V9 payload");
        assert_eq!(matrix.size, 53);
        let img = wifi_qr_image(&ssid, &pass, 180);
        assert!(img.size().width >= 100);
    }
}
