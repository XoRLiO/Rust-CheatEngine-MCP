//! Pure-Rust generator for crisp 4x supersampled RGBA PNG icons embedded inside
//! Cheat Engine's status indicator dot and Plugins menu (zero disk files, zero extra crates).

/// Encodes an RGBA pixel buffer (`width * height * 4` bytes) into a 32-bit BGRA BMP
/// with a `BITMAPV4HEADER` (alpha masks preserved) for universal Lazarus/Win32 `TBitmap`
/// and `TImageList` menu icon loading without relying on PNG codecs.
pub fn encode_bgra_bmp32(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    assert_eq!(rgba.len(), (width * height * 4) as usize);
    const FILE_HDR: u32 = 14;
    const INFO_HDR: u32 = 108; // BITMAPV4HEADER
    let pixel_bytes = width * height * 4;
    let file_size = FILE_HDR + INFO_HDR + pixel_bytes;

    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(FILE_HDR + INFO_HDR).to_le_bytes());

    out.extend_from_slice(&INFO_HDR.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(height as i32).to_le_bytes()); // bottom-up
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes()); // BI_BITFIELDS
    out.extend_from_slice(&pixel_bytes.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x00FF_0000u32.to_le_bytes());
    out.extend_from_slice(&0x0000_FF00u32.to_le_bytes());
    out.extend_from_slice(&0x0000_00FFu32.to_le_bytes());
    out.extend_from_slice(&0xFF00_0000u32.to_le_bytes());
    out.extend_from_slice(&0x7352_4742u32.to_le_bytes()); // LCS_sRGB
    out.extend_from_slice(&[0u8; 48]);

    let stride = (width * 4) as usize;
    for y in (0..height as usize).rev() {
        let row = &rgba[y * stride..(y + 1) * stride];
        for px in row.chunks_exact(4) {
            out.push(px[2]); // B
            out.push(px[1]); // G
            out.push(px[0]); // R
            out.push(px[3]); // A
        }
    }
    out
}

/// Encodes an RGBA pixel buffer (`width * height * 4` bytes) into a valid PNG byte vector
/// using uncompressed DEFLATE (stored blocks) with standard CRC-32 and Adler-32 checksums.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    assert_eq!(rgba.len(), (width * height * 4) as usize);

    let mut raw = Vec::with_capacity(((width * 4) + 1) as usize * height as usize);
    let stride = (width * 4) as usize;
    for y in 0..height as usize {
        raw.push(0); // filter byte: None
        let start = y * stride;
        raw.extend_from_slice(&rgba[start..start + stride]);
    }

    let zlib = zlib_store(&raw);

    let mut out = Vec::with_capacity(64 + zlib.len());
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // color type: RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_png_chunk(&mut out, *b"IHDR", &ihdr);
    write_png_chunk(&mut out, *b"IDAT", &zlib);
    write_png_chunk(&mut out, *b"IEND", &[]);
    out
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let mut crc = crc32_update(0xFFFF_FFFF, &chunk_type);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

fn zlib_store(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    out.push(0x78); // CMF: DEFLATE, 32K window
    out.push(0x01); // FLG: no preset dict, fastest (0x7801 % 31 == 0)

    let chunks: Vec<&[u8]> = if raw.is_empty() {
        vec![&[][..]]
    } else {
        raw.chunks(65535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        out.push(if is_last { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[inline]
fn clamp01(v: f32) -> f32 {
    v.clamp(0.0, 1.0)
}

fn render_supersampled_rgba<F>(size: u32, shader: F) -> Vec<u8>
where
    F: Fn(f32, f32) -> [f32; 4],
{
    const SS: usize = 4;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0f32; 4];
            let mut a_sum = 0.0f32;
            for sy in 0..SS {
                for sx in 0..SS {
                    let fx = (x as f32 + (sx as f32 + 0.5) / SS as f32) / size as f32;
                    let fy = (y as f32 + (sy as f32 + 0.5) / size as f32) / size as f32;
                    let c = shader(fx, fy);
                    let a = clamp01(c[3]);
                    acc[0] += clamp01(c[0]) * a;
                    acc[1] += clamp01(c[1]) * a;
                    acc[2] += clamp01(c[2]) * a;
                    a_sum += a;
                }
            }
            let samples = (SS * SS) as f32;
            let idx = ((y * size + x) * 4) as usize;
            let out_a = a_sum / samples;
            if a_sum > 0.0001 {
                rgba[idx] = (clamp01(acc[0] / a_sum) * 255.0).round() as u8;
                rgba[idx + 1] = (clamp01(acc[1] / a_sum) * 255.0).round() as u8;
                rgba[idx + 2] = (clamp01(acc[2] / a_sum) * 255.0).round() as u8;
                rgba[idx + 3] = (clamp01(out_a) * 255.0).round() as u8;
            }
        }
    }
    rgba
}

fn render_supersampled<F>(size: u32, shader: F) -> Vec<u8>
where
    F: Fn(f32, f32) -> [f32; 4],
{
    let rgba = render_supersampled_rgba(size, shader);
    encode_rgba_png(size, size, &rgba)
}

fn hex_rgb(hex: u32) -> [f32; 3] {
    [
        ((hex >> 16) & 0xFF) as f32 / 255.0,
        ((hex >> 8) & 0xFF) as f32 / 255.0,
        (hex & 0xFF) as f32 / 255.0,
    ]
}

fn sd_rounded_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let dx = px.abs() - bx + r;
    let dy = py.abs() - by + r;
    let ox = dx.max(0.0);
    let oy = dy.max(0.0);
    (ox * ox + oy * oy).sqrt() + dx.max(dy).min(0.0) - r
}

fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let h = clamp01((pax * bax + pay * bay) / (bax * bax + bay * bay).max(1e-6));
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

fn sd_triangle(px: f32, py: f32, p0: (f32, f32), p1: (f32, f32), p2: (f32, f32)) -> f32 {
    let e0 = (p1.0 - p0.0, p1.1 - p0.1);
    let e1 = (p2.0 - p1.0, p2.1 - p1.1);
    let e2 = (p0.0 - p2.0, p0.1 - p2.1);
    let v0 = (px - p0.0, py - p0.1);
    let v1 = (px - p1.0, py - p1.1);
    let v2 = (px - p2.0, py - p2.1);
    let s0 = e0.0 * v0.1 - e0.1 * v0.0;
    let s1 = e1.0 * v1.1 - e1.1 * v1.0;
    let s2 = e2.0 * v2.1 - e2.1 * v2.0;
    if (s0 >= 0.0 && s1 >= 0.0 && s2 >= 0.0) || (s0 <= 0.0 && s1 <= 0.0 && s2 <= 0.0) {
        let d0 = sd_segment(px, py, p0.0, p0.1, p1.0, p1.1);
        let d1 = sd_segment(px, py, p1.0, p1.1, p2.0, p2.1);
        let d2 = sd_segment(px, py, p2.0, p2.1, p0.0, p0.1);
        -d0.min(d1).min(d2)
    } else {
        let d0 = sd_segment(px, py, p0.0, p0.1, p1.0, p1.1);
        let d1 = sd_segment(px, py, p1.0, p1.1, p2.0, p2.1);
        let d2 = sd_segment(px, py, p2.0, p2.1, p0.0, p0.1);
        d0.min(d1).min(d2)
    }
}

/// Renders a glowing anti-aliased status dot (with subtle specular highlight and outer ring).
pub fn status_dot_png(size: u32, core_hex: u32, hi_hex: u32, rim_hex: u32) -> Vec<u8> {
    let core = hex_rgb(core_hex);
    let hi = hex_rgb(hi_hex);
    let rim = hex_rgb(rim_hex);
    render_supersampled(size, |u, v| {
        let dx = u - 0.5;
        let dy = v - 0.5;
        let dist = (dx * dx + dy * dy).sqrt();
        // Soft outer glow halo
        let glow_alpha = if dist <= 0.48 && dist > 0.34 {
            ((0.48 - dist) / 0.14) * 0.35
        } else {
            0.0
        };
        if dist <= 0.35 {
            // Subtle dark rim on outer edge
            if dist >= 0.30 {
                let t = clamp01((dist - 0.30) / 0.05);
                return [
                    core[0] * (1.0 - t * 0.45) + rim[0] * (t * 0.45),
                    core[1] * (1.0 - t * 0.45) + rim[1] * (t * 0.45),
                    core[2] * (1.0 - t * 0.45) + rim[2] * (t * 0.45),
                    1.0,
                ];
            }
            // Radial highlight positioned toward top-left
            let hx = u - 0.40;
            let hy = v - 0.36;
            let hd = (hx * hx + hy * hy).sqrt();
            let h = clamp01(1.0 - hd / 0.28).powf(2.0) * 0.65;
            [
                core[0] * (1.0 - h) + hi[0] * h,
                core[1] * (1.0 - h) + hi[1] * h,
                core[2] * (1.0 - h) + hi[2] * h,
                1.0,
            ]
        } else if glow_alpha > 0.0 {
            [core[0], core[1], core[2], glow_alpha]
        } else {
            [0.0, 0.0, 0.0, 0.0]
        }
    })
}

pub fn play_icon_png(size: u32) -> Vec<u8> {
    let fg = hex_rgb(0x22C55E);
    let hi = hex_rgb(0x86EFAC);
    render_supersampled(size, |u, v| {
        let d = sd_triangle(u, v, (0.28, 0.17), (0.80, 0.50), (0.28, 0.83));
        if d <= 0.025 {
            let t = clamp01(1.0 - v);
            [
                fg[0] * (0.88 + 0.12 * t) + hi[0] * (0.18 * t),
                fg[1] * (0.88 + 0.12 * t) + hi[1] * (0.18 * t),
                fg[2] * (0.88 + 0.12 * t) + hi[2] * (0.18 * t),
                1.0,
            ]
        } else {
            [0.0, 0.0, 0.0, 0.0]
        }
    })
}

pub fn stop_icon_png(size: u32) -> Vec<u8> {
    let fg = hex_rgb(0xEF4444);
    let hi = hex_rgb(0xFCA5A5);
    render_supersampled(size, |u, v| {
        let d = sd_rounded_box(u - 0.5, v - 0.5, 0.27, 0.27, 0.08);
        if d <= 0.0 {
            let t = clamp01(1.0 - v) * 0.22;
            [
                fg[0] * (1.0 - t) + hi[0] * t,
                fg[1] * (1.0 - t) + hi[1] * t,
                fg[2] * (1.0 - t) + hi[2] * t,
                1.0,
            ]
        } else {
            [0.0, 0.0, 0.0, 0.0]
        }
    })
}

pub fn restart_icon_png(size: u32) -> Vec<u8> {
    let fg = hex_rgb(0x38BDF8);
    render_supersampled(size, |u, v| {
        let dx = u - 0.5;
        let dy = v - 0.5;
        let dist = (dx * dx + dy * dy).sqrt();
        let angle = dy.atan2(dx); // -pi..pi
        let in_gap = angle > -0.85 && angle < -0.15;
        let on_ring = !in_gap && (dist - 0.28).abs() <= 0.068;
        let on_arrow = sd_triangle(u, v, (0.58, 0.09), (0.81, 0.30), (0.56, 0.34)) <= 0.01;
        if on_ring || on_arrow {
            [fg[0], fg[1], fg[2], 1.0]
        } else {
            [0.0, 0.0, 0.0, 0.0]
        }
    })
}

pub fn dashboard_icon_png(size: u32) -> Vec<u8> {
    let c1 = hex_rgb(0x818CF8);
    let c2 = hex_rgb(0x38BDF8);
    render_supersampled(size, |u, v| {
        let tl = sd_rounded_box(u - 0.30, v - 0.30, 0.16, 0.16, 0.05) <= 0.0;
        let tr = sd_rounded_box(u - 0.70, v - 0.30, 0.16, 0.16, 0.05) <= 0.0;
        let bl = sd_rounded_box(u - 0.30, v - 0.70, 0.16, 0.16, 0.05) <= 0.0;
        let br = sd_rounded_box(u - 0.70, v - 0.70, 0.16, 0.16, 0.05) <= 0.0;
        if tl || br {
            [c1[0], c1[1], c1[2], 1.0]
        } else if tr || bl {
            [c2[0], c2[1], c2[2], 1.0]
        } else {
            [0.0, 0.0, 0.0, 0.0]
        }
    })
}

pub fn copy_icon_png(size: u32) -> Vec<u8> {
    let back = hex_rgb(0x94A3B8);
    let front = hex_rgb(0xE2E8F0);
    render_supersampled(size, |u, v| {
        let front_fill = sd_rounded_box(u - 0.59, v - 0.59, 0.21, 0.24, 0.05);
        let front_border = (front_fill).abs() <= 0.055 && front_fill <= 0.055;
        let back_border = (sd_rounded_box(u - 0.41, v - 0.41, 0.21, 0.24, 0.05)).abs() <= 0.052;
        if front_border {
            [front[0], front[1], front[2], 1.0]
        } else if front_fill < -0.055 {
            // Two subtle lines inside front document
            let l1 = sd_segment(u, v, 0.49, 0.52, 0.69, 0.52) <= 0.032;
            let l2 = sd_segment(u, v, 0.49, 0.66, 0.64, 0.66) <= 0.032;
            if l1 || l2 {
                [front[0], front[1], front[2], 0.9]
            } else {
                [0.0, 0.0, 0.0, 0.0]
            }
        } else if back_border {
            [back[0], back[1], back[2], 0.95]
        } else {
            [0.0, 0.0, 0.0, 0.0]
        }
    })
}

pub fn folder_icon_png(size: u32) -> Vec<u8> {
    let body = hex_rgb(0xF59E0B);
    let tab = hex_rgb(0xFBBF24);
    render_supersampled(size, |u, v| {
        let tab_box = sd_rounded_box(u - 0.31, v - 0.30, 0.16, 0.10, 0.04) <= 0.0;
        let main_box = sd_rounded_box(u - 0.50, v - 0.57, 0.36, 0.24, 0.06) <= 0.0;
        if main_box {
            let t = clamp01(1.0 - v) * 0.20;
            [
                body[0] * (1.0 - t) + tab[0] * t,
                body[1] * (1.0 - t) + tab[1] * t,
                body[2] * (1.0 - t) + tab[2] * t,
                1.0,
            ]
        } else if tab_box {
            [tab[0], tab[1], tab[2], 1.0]
        } else {
            [0.0, 0.0, 0.0, 0.0]
        }
    })
}

pub fn info_icon_png(size: u32) -> Vec<u8> {
    let ring = hex_rgb(0x60A5FA);
    let fg = hex_rgb(0xDBEAFE);
    render_supersampled(size, |u, v| {
        let dx = u - 0.5;
        let dy = v - 0.5;
        let dist = (dx * dx + dy * dy).sqrt();
        let dot = ((u - 0.5).powi(2) + (v - 0.33).powi(2)).sqrt() <= 0.065;
        let stem = sd_segment(u, v, 0.5, 0.47, 0.5, 0.69) <= 0.055;
        if dot || stem {
            [fg[0], fg[1], fg[2], 1.0]
        } else if (dist - 0.36).abs() <= 0.06 {
            [ring[0], ring[1], ring[2], 1.0]
        } else {
            [0.0, 0.0, 0.0, 0.0]
        }
    })
}

/// Returns a JSON bundle of hex-encoded RGBA PNG icons sent once to CE Lua during UI install.
pub fn build_icon_bundle_json() -> serde_json::Value {
    serde_json::json!({
        "dot_green": bytes_to_hex(&status_dot_png(16, 0x22C55E, 0xBBF7D0, 0x14532D)),
        "dot_amber": bytes_to_hex(&status_dot_png(16, 0xF59E0B, 0xFEF08A, 0x78350F)),
        "dot_red": bytes_to_hex(&status_dot_png(16, 0xEF4444, 0xFECACA, 0x7F1D1D)),
        "play": bytes_to_hex(&play_icon_png(16)),
        "stop": bytes_to_hex(&stop_icon_png(16)),
        "restart": bytes_to_hex(&restart_icon_png(16)),
        "dashboard": bytes_to_hex(&dashboard_icon_png(16)),
        "copy": bytes_to_hex(&copy_icon_png(16)),
        "folder": bytes_to_hex(&folder_icon_png(16)),
        "info": bytes_to_hex(&info_icon_png(16)),
    })
}

/// Returns a JSON bundle of hex-encoded 16x16 32-bit BGRA BMP icons for Lazarus `TImageList` / `TMenuItem.Bitmap`.
pub fn build_menu_bmp_bundle_json() -> serde_json::Value {
    let dot_bmp = |core_hex: u32, hi_hex: u32, rim_hex: u32| {
        let core = hex_rgb(core_hex);
        let hi = hex_rgb(hi_hex);
        let rim = hex_rgb(rim_hex);
        bytes_to_hex(&encode_bgra_bmp32(
            16,
            16,
            &render_supersampled_rgba(16, |u, v| {
                let dx = u - 0.5;
                let dy = v - 0.5;
                let dist = (dx * dx + dy * dy).sqrt();
                let glow_alpha = if dist <= 0.48 && dist > 0.34 {
                    ((0.48 - dist) / 0.14) * 0.35
                } else {
                    0.0
                };
                if dist <= 0.35 {
                    if dist >= 0.30 {
                        let t = clamp01((dist - 0.30) / 0.05);
                        return [
                            core[0] * (1.0 - t * 0.45) + rim[0] * (t * 0.45),
                            core[1] * (1.0 - t * 0.45) + rim[1] * (t * 0.45),
                            core[2] * (1.0 - t * 0.45) + rim[2] * (t * 0.45),
                            1.0,
                        ];
                    }
                    let hx = u - 0.40;
                    let hy = v - 0.36;
                    let h = clamp01(1.0 - (hx * hx + hy * hy).sqrt() / 0.28).powf(2.0) * 0.65;
                    [
                        core[0] * (1.0 - h) + hi[0] * h,
                        core[1] * (1.0 - h) + hi[1] * h,
                        core[2] * (1.0 - h) + hi[2] * h,
                        1.0,
                    ]
                } else if glow_alpha > 0.0 {
                    [core[0], core[1], core[2], glow_alpha]
                } else {
                    [0.0, 0.0, 0.0, 0.0]
                }
            }),
        ))
    };

    let make = |shader: &dyn Fn(f32, f32) -> [f32; 4]| {
        bytes_to_hex(&encode_bgra_bmp32(16, 16, &render_supersampled_rgba(16, shader)))
    };

    serde_json::json!({
        "dot_green": dot_bmp(0x22C55E, 0xBBF7D0, 0x14532D),
        "dot_amber": dot_bmp(0xF59E0B, 0xFEF08A, 0x78350F),
        "dot_red": dot_bmp(0xEF4444, 0xFECACA, 0x7F1D1D),
        "play": make(&|u, v| {
            let fg = hex_rgb(0x22C55E);
            let hi = hex_rgb(0x86EFAC);
            if sd_triangle(u, v, (0.28, 0.17), (0.80, 0.50), (0.28, 0.83)) <= 0.025 {
                let t = clamp01(1.0 - v);
                [fg[0]*(0.88+0.12*t)+hi[0]*(0.18*t), fg[1]*(0.88+0.12*t)+hi[1]*(0.18*t), fg[2]*(0.88+0.12*t)+hi[2]*(0.18*t), 1.0]
            } else { [0.0; 4] }
        }),
        "stop": make(&|u, v| {
            let fg = hex_rgb(0xEF4444);
            let hi = hex_rgb(0xFCA5A5);
            if sd_rounded_box(u - 0.5, v - 0.5, 0.27, 0.27, 0.08) <= 0.0 {
                let t = clamp01(1.0 - v) * 0.22;
                [fg[0]*(1.0-t)+hi[0]*t, fg[1]*(1.0-t)+hi[1]*t, fg[2]*(1.0-t)+hi[2]*t, 1.0]
            } else { [0.0; 4] }
        }),
        "restart": make(&|u, v| {
            let fg = hex_rgb(0x38BDF8);
            let dx = u - 0.5;
            let dy = v - 0.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let angle = dy.atan2(dx);
            let in_gap = angle > -0.85 && angle < -0.15;
            if (!in_gap && (dist - 0.28).abs() <= 0.068)
                || sd_triangle(u, v, (0.58, 0.09), (0.81, 0.30), (0.56, 0.34)) <= 0.01
            { [fg[0], fg[1], fg[2], 1.0] } else { [0.0; 4] }
        }),
        "dashboard": make(&|u, v| {
            let c1 = hex_rgb(0x818CF8);
            let c2 = hex_rgb(0x38BDF8);
            let tl = sd_rounded_box(u - 0.30, v - 0.30, 0.16, 0.16, 0.05) <= 0.0;
            let tr = sd_rounded_box(u - 0.70, v - 0.30, 0.16, 0.16, 0.05) <= 0.0;
            let bl = sd_rounded_box(u - 0.30, v - 0.70, 0.16, 0.16, 0.05) <= 0.0;
            let br = sd_rounded_box(u - 0.70, v - 0.70, 0.16, 0.16, 0.05) <= 0.0;
            if tl || br { [c1[0], c1[1], c1[2], 1.0] }
            else if tr || bl { [c2[0], c2[1], c2[2], 1.0] }
            else { [0.0; 4] }
        }),
        "copy": make(&|u, v| {
            let back = hex_rgb(0x94A3B8);
            let front = hex_rgb(0xE2E8F0);
            let front_fill = sd_rounded_box(u - 0.59, v - 0.59, 0.21, 0.24, 0.05);
            let front_border = front_fill.abs() <= 0.055;
            let back_border = sd_rounded_box(u - 0.41, v - 0.41, 0.21, 0.24, 0.05).abs() <= 0.052;
            if front_border { [front[0], front[1], front[2], 1.0] }
            else if front_fill < -0.055 {
                let l1 = sd_segment(u, v, 0.49, 0.52, 0.69, 0.52) <= 0.032;
                let l2 = sd_segment(u, v, 0.49, 0.66, 0.64, 0.66) <= 0.032;
                if l1 || l2 { [front[0], front[1], front[2], 0.9] } else { [0.0; 4] }
            } else if back_border { [back[0], back[1], back[2], 0.95] }
            else { [0.0; 4] }
        }),
        "folder": make(&|u, v| {
            let body = hex_rgb(0xF59E0B);
            let tab = hex_rgb(0xFBBF24);
            if sd_rounded_box(u - 0.50, v - 0.57, 0.36, 0.24, 0.06) <= 0.0 {
                let t = clamp01(1.0 - v) * 0.20;
                [body[0]*(1.0-t)+tab[0]*t, body[1]*(1.0-t)+tab[1]*t, body[2]*(1.0-t)+tab[2]*t, 1.0]
            } else if sd_rounded_box(u - 0.31, v - 0.30, 0.16, 0.10, 0.04) <= 0.0 {
                [tab[0], tab[1], tab[2], 1.0]
            } else { [0.0; 4] }
        }),
        "info": make(&|u, v| {
            let ring = hex_rgb(0x60A5FA);
            let fg = hex_rgb(0xDBEAFE);
            let dist = ((u - 0.5).powi(2) + (v - 0.5).powi(2)).sqrt();
            let dot = ((u - 0.5).powi(2) + (v - 0.33).powi(2)).sqrt() <= 0.065;
            let stem = sd_segment(u, v, 0.5, 0.47, 0.5, 0.69) <= 0.055;
            if dot || stem { [fg[0], fg[1], fg[2], 1.0] }
            else if (dist - 0.36).abs() <= 0.06 { [ring[0], ring[1], ring[2], 1.0] }
            else { [0.0; 4] }
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_png(bytes: &[u8], expected_w: u32, expected_h: u32) {
        assert!(bytes.len() > 33, "PNG too small");
        assert_eq!(&bytes[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        let mut pos = 8usize;
        let mut saw_ihdr = false;
        let mut saw_idat = false;
        let mut saw_iend = false;
        while pos + 12 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let ctype = &bytes[pos + 4..pos + 8];
            let data = &bytes[pos + 8..pos + 8 + len];
            let stored_crc =
                u32::from_be_bytes(bytes[pos + 8 + len..pos + 12 + len].try_into().unwrap());
            let mut crc = crc32_update(0xFFFF_FFFF, ctype);
            crc = crc32_update(crc, data);
            assert_eq!(!crc, stored_crc, "CRC mismatch on chunk {:?}", ctype);
            match ctype {
                b"IHDR" => {
                    saw_ihdr = true;
                    assert_eq!(u32::from_be_bytes(data[0..4].try_into().unwrap()), expected_w);
                    assert_eq!(u32::from_be_bytes(data[4..8].try_into().unwrap()), expected_h);
                    assert_eq!(data[8], 8);
                    assert_eq!(data[9], 6); // RGBA
                }
                b"IDAT" => saw_idat = true,
                b"IEND" => saw_iend = true,
                _ => {}
            }
            pos += 12 + len;
        }
        assert!(saw_ihdr && saw_idat && saw_iend);
        assert_eq!(pos, bytes.len());
    }

    #[test]
    fn test_all_embedded_icons_are_valid_rgba_pngs() {
        verify_png(&status_dot_png(16, 0x22C55E, 0xBBF7D0, 0x14532D), 16, 16);
        verify_png(&status_dot_png(16, 0xF59E0B, 0xFEF08A, 0x78350F), 16, 16);
        verify_png(&status_dot_png(16, 0xEF4444, 0xFECACA, 0x7F1D1D), 16, 16);
        verify_png(&play_icon_png(16), 16, 16);
        verify_png(&stop_icon_png(16), 16, 16);
        verify_png(&restart_icon_png(16), 16, 16);
        verify_png(&dashboard_icon_png(16), 16, 16);
        verify_png(&copy_icon_png(16), 16, 16);
        verify_png(&folder_icon_png(16), 16, 16);
        verify_png(&info_icon_png(16), 16, 16);

        let bmp = encode_bgra_bmp32(16, 16, &render_supersampled_rgba(16, |_, _| [0.1, 0.8, 0.4, 1.0]));
        assert_eq!(&bmp[0..2], b"BM");
        assert_eq!(bmp.len(), 14 + 108 + 16 * 16 * 4);
        assert_eq!(u32::from_le_bytes(bmp[14..18].try_into().unwrap()), 108);
        assert_eq!(u16::from_le_bytes(bmp[28..30].try_into().unwrap()), 32);
    }
}
