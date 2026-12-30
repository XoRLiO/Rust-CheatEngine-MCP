use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Increments `(major, minor, patch)` by `+0.0.1` with base-100 rollover:
/// `1.0.0 -> 1.0.1 -> ... -> 1.0.99 -> 1.1.0 -> ... -> 1.99.99 -> 2.0.0`.
fn bump_version(major: u16, minor: u16, patch: u16) -> (u16, u16, u16) {
    if patch < 99 {
        (major, minor, patch + 1)
    } else if minor < 99 {
        (major, minor + 1, 0)
    } else {
        (major.saturating_add(1), 0, 0)
    }
}

fn parse_version(raw: &str) -> Option<(u16, u16, u16)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    let major: u16 = parts.next()?.parse().ok()?;
    let minor: u16 = parts.next()?.parse().ok()?;
    let patch: u16 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn read_or_default_version(version_path: &Path) -> (u16, u16, u16) {
    fs::read_to_string(version_path)
        .ok()
        .and_then(|s| parse_version(&s))
        .unwrap_or((1, 0, 0))
}

fn encode_utf16_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

/// Builds a `String` node (`wType = 1`, `wValueLength` in UTF-16 code units incl. NUL).
fn build_string_entry(key: &str, value: &str) -> Vec<u8> {
    let key_bytes = encode_utf16_nul(key);
    let val_bytes = encode_utf16_nul(value);
    let val_wchars = (val_bytes.len() / 2) as u16;

    let mut node = Vec::new();
    node.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    node.extend_from_slice(&val_wchars.to_le_bytes()); // wValueLength (in WCHARs)
    node.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    node.extend_from_slice(&key_bytes);
    pad4(&mut node);
    node.extend_from_slice(&val_bytes);

    let len = node.len() as u16;
    node[0..2].copy_from_slice(&len.to_le_bytes());
    node
}

/// Builds a `StringTable` node (`040904b0` = en-US + Unicode).
fn build_string_table(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut node = Vec::new();
    node.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    node.extend_from_slice(&0u16.to_le_bytes()); // wValueLength = 0
    node.extend_from_slice(&1u16.to_le_bytes()); // wType = 1
    node.extend_from_slice(&encode_utf16_nul("040904b0"));
    pad4(&mut node);

    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            pad4(&mut node);
        }
        node.extend_from_slice(&build_string_entry(k, v));
    }

    let len = node.len() as u16;
    node[0..2].copy_from_slice(&len.to_le_bytes());
    node
}

/// Builds a `StringFileInfo` node wrapping the en-US Unicode `StringTable`.
fn build_string_file_info(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut node = Vec::new();
    node.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    node.extend_from_slice(&0u16.to_le_bytes()); // wValueLength = 0
    node.extend_from_slice(&1u16.to_le_bytes()); // wType = 1
    node.extend_from_slice(&encode_utf16_nul("StringFileInfo"));
    pad4(&mut node);
    node.extend_from_slice(&build_string_table(entries));

    let len = node.len() as u16;
    node[0..2].copy_from_slice(&len.to_le_bytes());
    node
}

/// Builds `VarFileInfo` -> `Var("Translation", 0x0409, 0x04B0)`.
fn build_var_file_info() -> Vec<u8> {
    let mut var = Vec::new();
    var.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    var.extend_from_slice(&4u16.to_le_bytes()); // wValueLength = 4 bytes (binary)
    var.extend_from_slice(&0u16.to_le_bytes()); // wType = 0 (binary)
    var.extend_from_slice(&encode_utf16_nul("Translation"));
    pad4(&mut var);
    var.extend_from_slice(&0x0409u16.to_le_bytes()); // LANG_ENGLISH / SUBLANG_ENGLISH_US
    var.extend_from_slice(&0x04B0u16.to_le_bytes()); // Unicode CP 1200
    let var_len = var.len() as u16;
    var[0..2].copy_from_slice(&var_len.to_le_bytes());

    let mut vfi = Vec::new();
    vfi.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    vfi.extend_from_slice(&0u16.to_le_bytes()); // wValueLength = 0
    vfi.extend_from_slice(&1u16.to_le_bytes()); // wType = 1
    vfi.extend_from_slice(&encode_utf16_nul("VarFileInfo"));
    pad4(&mut vfi);
    vfi.extend_from_slice(&var);

    let vfi_len = vfi.len() as u16;
    vfi[0..2].copy_from_slice(&vfi_len.to_le_bytes());
    vfi
}

/// Builds the complete `VS_VERSIONINFO` binary payload.
fn build_vs_version_info(major: u16, minor: u16, patch: u16) -> Vec<u8> {
    let file_ver_str = format!("{major}.{minor}.{patch}.0");
    let prod_ver_str = format!("{major}.{minor}.{patch}");

    let ver_ms: u32 = ((major as u32) << 16) | (minor as u32);
    let ver_ls: u32 = (patch as u32) << 16;

    // VS_FIXEDFILEINFO (52 bytes)
    let mut fixed = Vec::with_capacity(52);
    fixed.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
    fixed.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
    fixed.extend_from_slice(&ver_ms.to_le_bytes()); // dwFileVersionMS
    fixed.extend_from_slice(&ver_ls.to_le_bytes()); // dwFileVersionLS
    fixed.extend_from_slice(&ver_ms.to_le_bytes()); // dwProductVersionMS
    fixed.extend_from_slice(&ver_ls.to_le_bytes()); // dwProductVersionLS
    fixed.extend_from_slice(&0x0000_003Fu32.to_le_bytes()); // dwFileFlagsMask (VS_FFI_FILEFLAGSMASK)
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileFlags
    fixed.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // dwFileOS (VOS_NT_WINDOWS32)
    fixed.extend_from_slice(&0x0000_0002u32.to_le_bytes()); // dwFileType (VFT_DLL)
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileSubtype
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateMS
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateLS
    debug_assert_eq!(fixed.len(), 52);

    let strings: &[(&str, &str)] = &[
        (
            "Comments",
            "Zero-dependency native Rust x64 MCP Server, Web UI, Mono/Unity & Unreal Engine 4/5 Reflection Plugin for Cheat Engine 7.5/7.6",
        ),
        ("CompanyName", "XoRLiO"),
        ("FileDescription", "Rust Cheat Engine MCP Bridge (x64)"),
        ("FileVersion", &file_ver_str),
        ("InternalName", "RCE_MCP_Bridge"),
        ("LegalCopyright", "Copyright \u{00A9} 2026 XoRLiO (https://xorlio.net)"),
        ("LegalTrademarks", "MIT License \u{2014} https://xorlio.net"),
        ("OriginalFilename", "RCE_MCP_Bridge_x64.dll"),
        ("ProductName", "Rust-CheatEngine-MCP"),
        ("ProductVersion", &prod_ver_str),
    ];

    let mut root = Vec::new();
    root.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    root.extend_from_slice(&(fixed.len() as u16).to_le_bytes()); // wValueLength = 52
    root.extend_from_slice(&0u16.to_le_bytes()); // wType = 0 (binary)
    root.extend_from_slice(&encode_utf16_nul("VS_VERSION_INFO"));
    pad4(&mut root);
    root.extend_from_slice(&fixed);
    pad4(&mut root);
    root.extend_from_slice(&build_string_file_info(strings));
    pad4(&mut root);
    root.extend_from_slice(&build_var_file_info());

    let total_len = root.len() as u16;
    root[0..2].copy_from_slice(&total_len.to_le_bytes());
    root
}

/// Wraps a `VS_VERSIONINFO` payload into a standard 32-bit Windows `.res` binary file.
fn build_res_file(version_info: &[u8]) -> Vec<u8> {
    let mut res = Vec::with_capacity(64 + version_info.len() + 4);

    // 1. Mandatory 32-byte empty resource header (RES magic)
    res.extend_from_slice(&0u32.to_le_bytes()); // DataSize
    res.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    res.extend_from_slice(&0xFFFFu16.to_le_bytes()); // Type ordinal marker
    res.extend_from_slice(&0u16.to_le_bytes()); // Type = 0
    res.extend_from_slice(&0xFFFFu16.to_le_bytes()); // Name ordinal marker
    res.extend_from_slice(&0u16.to_le_bytes()); // Name = 0
    res.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    res.extend_from_slice(&0u16.to_le_bytes()); // MemoryFlags
    res.extend_from_slice(&0u16.to_le_bytes()); // LanguageId
    res.extend_from_slice(&0u32.to_le_bytes()); // Version
    res.extend_from_slice(&0u32.to_le_bytes()); // Characteristics

    // 2. RT_VERSION (16), ID 1 (VS_VERSION_INFO), Language en-US (0x0409)
    res.extend_from_slice(&(version_info.len() as u32).to_le_bytes()); // DataSize
    res.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    res.extend_from_slice(&0xFFFFu16.to_le_bytes()); // Type ordinal marker
    res.extend_from_slice(&16u16.to_le_bytes()); // RT_VERSION = 16
    res.extend_from_slice(&0xFFFFu16.to_le_bytes()); // Name ordinal marker
    res.extend_from_slice(&1u16.to_le_bytes()); // VS_VERSION_INFO = 1
    res.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    res.extend_from_slice(&0x0030u16.to_le_bytes()); // MOVEABLE | PURE
    res.extend_from_slice(&0x0409u16.to_le_bytes()); // en-US
    res.extend_from_slice(&0u32.to_le_bytes()); // Version
    res.extend_from_slice(&0u32.to_le_bytes()); // Characteristics

    res.extend_from_slice(version_info);
    pad4(&mut res);
    res
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let version_path = manifest_dir.join("VERSION");
    let profile = env::var("PROFILE").unwrap_or_default();
    let no_bump = matches!(
        env::var("RCE_NO_BUMP").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes")
    );

    let (mut major, mut minor, mut patch) = read_or_default_version(&version_path);

    if profile == "release" && !no_bump {
        (major, minor, patch) = bump_version(major, minor, patch);
        let new_ver = format!("{major}.{minor}.{patch}\n");
        if let Err(err) = fs::write(&version_path, &new_ver) {
            println!("cargo:warning=Failed to update VERSION file: {err}");
        }
        // Non-existent sentinel guarantees every subsequent release compilation re-runs build.rs
        // and increments the version by +0.0.1 even when no .rs files were modified.
        println!("cargo:rerun-if-changed=.rce_always_bump_release");
    } else {
        println!("cargo:rerun-if-changed=VERSION");
    }

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RCE_NO_BUMP");

    let app_version = format!("{major}.{minor}.{patch}");
    println!("cargo:rustc-env=APP_VERSION={app_version}");
    println!("cargo:rustc-env=APP_VERSION_MAJOR={major}");
    println!("cargo:rustc-env=APP_VERSION_MINOR={minor}");
    println!("cargo:rustc-env=APP_VERSION_PATCH={patch}");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
        let res_path = out_dir.join("rce_mcp_version.res");
        let version_info = build_vs_version_info(major, minor, patch);
        let res_bytes = build_res_file(&version_info);
        fs::write(&res_path, res_bytes).expect("write rce_mcp_version.res");
        // Attach the PE VS_VERSION_INFO resource specifically to the cdylib (DLL) output.
        println!("cargo:rustc-link-arg-cdylib={}", res_path.display());
    }
}
