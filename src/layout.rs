// SPDX-License-Identifier: GPL-2.0-or-later
//! Fixed-layout 64 KiB Factory binary format for Broadcom BCM685xx platforms.
//!
//! Byte-for-byte compatible with:
//! - U-Boot `board/broadcom/bcmbca/bcm685xx_factory.h` & `tewa_factory_validate()`
//! - OpenWrt `ubi-volume-factory` (`nvmem-layout`, `compatible = "fixed-layout"`)
//! - Linux `bcm6856-pon` optical calibration NVMEM cells

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crc::crc32_ieee;

/// On-flash binary magic (kept exact for U-Boot/OpenWrt compatibility).
pub const FACTORY_MAGIC: &[u8; 16] = b"TEWA1108VFAC\0\0\0\0";
pub const FACTORY_VERSION: u32 = 1;
pub const FACTORY_IMAGE_SIZE: usize = 65536;
pub const FACTORY_HEADER_SIZE: usize = 256;
pub const FACTORY_PAYLOAD_OFF: usize = 0x1000;

// Header field offsets (little-endian)
pub const HDR_OFF_VERSION: usize = 0x0010;
pub const HDR_OFF_IMAGE_SIZE: usize = 0x0014;
pub const HDR_OFF_PAYLOAD_CRC: usize = 0x0018;
pub const HDR_OFF_HEADER_CRC: usize = 0x001C;
pub const HDR_OFF_FLAGS: usize = 0x0020;
pub const HDR_OFF_BOSA_CAL_LEN: usize = 0x0024;
pub const HDR_OFF_BOSA_BAK_LEN: usize = 0x0028;
pub const HDR_OFF_SCRATCHPAD_LEN: usize = 0x002C;
pub const HDR_OFF_LIC_A_LEN: usize = 0x0030;
pub const HDR_OFF_LIC_B_LEN: usize = 0x0034;
pub const HDR_OFF_CREATED_TS: usize = 0x0038;
pub const HDR_OFF_GENERATOR: usize = 0x0040;
pub const HDR_GENERATOR_LEN: usize = 64;

// Payload nvmem fixed-layout offsets
pub const OFF_BASE_MAC: usize = 0x1000; // 6 B raw MAC (mac-base)
pub const OFF_MAC_COUNT: usize = 0x1008; // 4 B LE u32
pub const OFF_EPON_MAC: usize = 0x1010; // 6 B raw EPON MAC
pub const OFF_GPON_SN: usize = 0x1020; // 16 B ASCII
pub const OFF_DEVICE_SN: usize = 0x1030; // 32 B ASCII (tyNASN)
pub const OFF_DEVICE_SN_EXT: usize = 0x1050; // 32 B ASCII (tyNASNE)
pub const OFF_BOARD_ID: usize = 0x1070; // 32 B ASCII (boardid)
pub const OFF_DEVICE_MODEL: usize = 0x1090; // 16 B ASCII (tyDeviceType)
pub const OFF_TY_BOARD: usize = 0x10A0; // 16 B ASCII (tyBoard)
pub const OFF_OUI: usize = 0x10B0; // 16 B ASCII (tymanufacturerOUI)
pub const OFF_SERIAL_HEAD: usize = 0x10C0; // 16 B ASCII (tySerialNumHead)
pub const OFF_PON_TYPE: usize = 0x10D0; // 16 B ASCII (tyPONType)
pub const OFF_BOB_TYPE: usize = 0x10E0; // 16 B ASCII (tyBobType)
pub const OFF_VOICE_BOARD: usize = 0x10F0; // 32 B ASCII (voiceboardid)
pub const OFF_MCB: usize = 0x1110; // 16 B ASCII (MCB)
pub const OFF_MFG_DATE: usize = 0x1120; // 16 B ASCII (data/manufacture_data)
pub const OFF_BOB_CHIPTYPE: usize = 0x1130; // 16 B ASCII (bob/chiptype)
pub const OFF_BOB_BOSATYPE: usize = 0x1140; // 16 B ASCII (bob/bosatype)
pub const OFF_BOB_FCSN: usize = 0x1150; // 32 B ASCII (bob/fcsn)
pub const OFF_TY_LOCATION: usize = 0x1170; // 16 B ASCII (tyLocation)
pub const OFF_PLL_PPM_ADJ: usize = 0x1180; // 32 B ASCII (Sony G3000T protect/pll_ppm_adj)
pub const SIZE_PLL_PPM_ADJ: usize = 32;

pub const OFF_BOSA_CAL: usize = 0x2000;
pub const SIZE_BOSA_CAL: usize = 0x2000; // 8 KiB
pub const OFF_BOSA_CAL_BAK: usize = 0x4000;
pub const SIZE_BOSA_CAL_BAK: usize = 0x2000; // 8 KiB
pub const OFF_SCRATCHPAD: usize = 0x6000;
pub const SIZE_SCRATCHPAD: usize = 0x2000; // 8 KiB
pub const OFF_LICENSE_A: usize = 0x8000;
pub const SIZE_LICENSE_A: usize = 0x1000; // 4 KiB
pub const OFF_LICENSE_B: usize = 0x9000;
pub const SIZE_LICENSE_B: usize = 0x1000; // 4 KiB

pub const FLAG_LOADER_ENV: u32 = 1 << 0;
pub const FLAG_BOB: u32 = 1 << 1;
pub const FLAG_DATA: u32 = 1 << 2;
pub const FLAG_BOSA_CAL: u32 = 1 << 3;
pub const FLAG_BOSA_CAL_BAK: u32 = 1 << 4;
pub const FLAG_SCRATCHPAD: u32 = 1 << 5;
pub const FLAG_LICENSE_A: u32 = 1 << 6;
pub const FLAG_LICENSE_B: u32 = 1 << 7;
pub const FLAG_PLL_PPM_ADJ: u32 = 1 << 8;

const GENERATOR_TAG: &[u8] = b"bcm685xx-factory v0.1.0 (BCM685xx)";

#[derive(Debug, Clone)]
pub struct FactorySummary {
    pub valid: bool,
    pub version: u32,
    pub image_size: u32,
    pub header_crc: u32,
    pub calc_header_crc: u32,
    pub payload_crc: u32,
    pub calc_payload_crc: u32,
    pub flags: u32,
    pub created_ts: u64,
    pub generator: String,
    pub base_mac: Option<[u8; 6]>,
    pub mac_count: u32,
    pub gpon_sn: String,
    pub device_sn: String,
    pub device_sn_ext: String,
    pub board_id: String,
    pub device_model: String,
    pub ty_board: String,
    pub oui: String,
    pub serial_head: String,
    pub pon_type: String,
    pub bob_type: String,
    pub voice_board: String,
    pub mcb: String,
    pub mfg_date: String,
    pub bob_chiptype: String,
    pub bob_bosatype: String,
    pub bob_fcsn: String,
    pub ty_location: String,
    pub pll_ppm_adj: String,
    pub bosa_cal_len: u32,
    pub bosa_cal_bak_len: u32,
    pub scratchpad_len: u32,
    pub license_a_len: u32,
    pub license_b_len: u32,
}

impl FactorySummary {
    pub fn mac_string(&self) -> String {
        match self.base_mac {
            Some(m) => format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            ),
            None => "(unset)".to_string(),
        }
    }

    pub fn format_report(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "Factory image status : {}\n",
            if self.valid { "VALID" } else { "INVALID" }
        ));
        s.push_str(&format!(
            "Version / Size       : v{} / {} bytes\n",
            self.version, self.image_size
        ));
        s.push_str(&format!(
            "Header CRC32         : 0x{:08x} (calc 0x{:08x})\n",
            self.header_crc, self.calc_header_crc
        ));
        s.push_str(&format!(
            "Payload CRC32        : 0x{:08x} (calc 0x{:08x})\n",
            self.payload_crc, self.calc_payload_crc
        ));
        s.push_str(&format!("Flags                : 0x{:02x}\n", self.flags));
        s.push_str(&format!("Generator            : {}\n", self.generator));
        s.push_str(&format!(
            "Base MAC / Count     : {} (count={})\n",
            self.mac_string(),
            self.mac_count
        ));
        s.push_str(&format!("GPON SN              : {}\n", self.gpon_sn));
        s.push_str(&format!("Device SN (tyNASN)   : {}\n", self.device_sn));
        s.push_str(&format!("Device SN Ext        : {}\n", self.device_sn_ext));
        s.push_str(&format!(
            "Board ID / Model     : {} / {}\n",
            self.board_id, self.device_model
        ));
        s.push_str(&format!(
            "tyBoard / OUI / Loc  : {} / {} / {}\n",
            self.ty_board, self.oui, self.ty_location
        ));
        s.push_str(&format!(
            "PON / BOB / Voice    : {} / {} / {}\n",
            self.pon_type, self.bob_type, self.voice_board
        ));
        s.push_str(&format!(
            "MCB / Mfg Date       : {} / {}\n",
            self.mcb, self.mfg_date
        ));
        s.push_str(&format!(
            "BOB Chip / Type / SN : {} / {} / {}\n",
            self.bob_chiptype, self.bob_bosatype, self.bob_fcsn
        ));
        if !self.pll_ppm_adj.is_empty() {
            s.push_str(&format!("PLL PPM Adj          : {}\n", self.pll_ppm_adj));
        }
        s.push_str(&format!(
            "Blobs                : bosa_cal={}B, backup={}B, scratchpad={}B, licA={}B, licB={}B\n",
            self.bosa_cal_len,
            self.bosa_cal_bak_len,
            self.scratchpad_len,
            self.license_a_len,
            self.license_b_len
        ));
        s
    }
}

pub fn parse_mac(mac_str: &str) -> Result<[u8; 6], String> {
    let trimmed = mac_str.trim();
    if trimmed.len() == 12 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 6];
        for i in 0..6 {
            out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|_| format!("Invalid bare hex MAC address: {mac_str:?}"))?;
        }
        return Ok(out);
    }
    let cleaned = trimmed.replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("Invalid MAC address: {mac_str:?}"));
    }
    let mut out = [0u8; 6];
    for (dst, p) in out.iter_mut().zip(parts) {
        *dst = u8::from_str_radix(p, 16)
            .map_err(|_| format!("Invalid MAC octet {p:?} in {mac_str:?}"))?;
    }
    Ok(out)
}

fn parse_int_auto(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn get_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn put_ascii_max(buf: &mut [u8], off: usize, size: usize, value: Option<&str>, max_chars: usize) {
    let Some(raw) = value else {
        return;
    };
    if raw.is_empty() {
        return;
    }
    let trimmed = raw.trim();
    let enc: Vec<u8> = trimmed
        .bytes()
        .filter(|b| b.is_ascii())
        .take(max_chars.min(size))
        .collect();
    buf[off..off + size].fill(0);
    buf[off..off + enc.len()].copy_from_slice(&enc);
}

fn put_ascii(buf: &mut [u8], off: usize, size: usize, value: Option<&str>) {
    put_ascii_max(buf, off, size, value, size.saturating_sub(1));
}

fn get_ascii(buf: &[u8], off: usize, size: usize) -> String {
    let slice = &buf[off..off + size];
    if slice.iter().all(|&b| b == 0xFF) {
        return String::new();
    }
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    slice[..end]
        .iter()
        .copied()
        .filter(|b| b.is_ascii())
        .map(|b| b as char)
        .collect()
}

fn put_blob(
    buf: &mut [u8],
    off: usize,
    max_size: usize,
    data: Option<&[u8]>,
    label: &str,
) -> Result<u32, String> {
    let Some(d) = data else {
        return Ok(0);
    };
    if d.is_empty() {
        return Ok(0);
    }
    if d.len() > max_size {
        return Err(format!(
            "{label} ({} B) exceeds slot size ({max_size} B)",
            d.len()
        ));
    }
    buf[off..off + d.len()].copy_from_slice(d);
    Ok(d.len() as u32)
}

fn find_file<'a>(
    files: &'a BTreeMap<String, Vec<u8>>,
    exact: &[&str],
    prefix: Option<&str>,
) -> Option<&'a [u8]> {
    for &c in exact {
        if let Some(v) = files.get(c) {
            return Some(v.as_slice());
        }
    }
    if let Some(pref) = prefix {
        for (k, v) in files {
            if k.starts_with(pref) {
                return Some(v.as_slice());
            }
        }
    }
    None
}

const FH_BOB_MAGIC: &[u8; 16] = b"fiberhomebdbob\0\0";

/// Decode the real BOSA chip name from a FiberHome `fiberhomebdbob` calibration blob (`blob[0x30]`).
/// Returns `None` if `blob` is not a FiberHome binary BOSA calibration container.
pub fn fh_bob_chip_name(blob: &[u8]) -> Option<&'static str> {
    if blob.len() < 0x80 || !blob.starts_with(FH_BOB_MAGIC) {
        return None;
    }
    let name = match blob[0x30] {
        0x00 | 0x28 => "GN28L95",
        0x2e => "UX3361",
        0x86 => "GN28L96",
        0x96 => "GN25L96",
        0x98 => "GN28L98",
        0x99 => "GN25L99",
        0x25 => "GN25L95",
        0x20 => "UX3320",
        0x2c => "UX3320C",
        _ => "FH_BOSA",
    };
    Some(name)
}

/// Canonical filename when unpacking a FiberHome `fiberhomebdbob` calibration blob.
pub fn fh_bob_filename(blob: &[u8], backup: bool) -> String {
    let base = match fh_bob_chip_name(blob) {
        Some("GN28L95") => "table.28l95",
        Some("UX3361") => "table.ux3361",
        Some("GN28L96") => "table.28l96",
        Some("GN25L96") => "table.25l96",
        Some("GN28L98") => "table.28l98",
        Some("GN25L99") => "table.25l99",
        Some("GN25L95") => "table.25l95",
        Some("UX3320") => "table.ux3320",
        Some("UX3320C") => "table.ux3320c",
        _ => "table.fh_bob",
    };
    if backup {
        format!("{base}.bak")
    } else {
        base.to_string()
    }
}

fn find_fh_bob_blob<'a>(
    bob_files: &'a BTreeMap<String, Vec<u8>>,
    backup: bool,
) -> Option<&'a [u8]> {
    let exact: &[&str] = if backup {
        &[
            "table.ux3361.bak",
            "table.28l95.bak",
            "table.25l96.bak",
            "table.28l96.bak",
            "table.28l98.bak",
            "table.fh_bob.bak",
            "table.bak",
            "UX3361.ini.bak",
            "UX3361_bak.ini",
            "ux3361_bak.ini",
        ]
    } else {
        &[
            "table",
            "table.ux3361",
            "table.28l95",
            "table.28L95",
            "table.25l96",
            "table.25L96",
            "table.28l96",
            "table.28L96",
            "table.28l98",
            "table.fh_bob",
            "UX3361.ini",
            "UX3361",
            "ux3361.ini",
            "table.ux",
        ]
    };
    if let Some(b) = find_file(bob_files, exact, None) {
        return Some(b);
    }
    for (k, v) in bob_files {
        let is_bak = k.ends_with(".bak") || k.contains("_bak");
        if is_bak == backup && v.starts_with(FH_BOB_MAGIC) {
            return Some(v.as_slice());
        }
    }
    None
}

fn bytes_to_ascii_lossy(data: &[u8]) -> String {
    data.iter()
        .copied()
        .filter(|b| b.is_ascii())
        .map(|b| b as char)
        .collect()
}

/// Build a 64 KiB fixed-layout BCM685xx Factory binary image.
///
/// Only board-level hardware identity and factory calibration blobs are packed.
/// User credentials (Web passwords, Wi-Fi PSK/SSID, PPPoE/LOID in `psi`, TLS
/// private keys) are intentionally excluded.
pub fn build_factory_image(
    env: &BTreeMap<String, String>,
    bob_files: &BTreeMap<String, Vec<u8>>,
    data_files: &BTreeMap<String, Vec<u8>>,
    mac_override: Option<&str>,
    timestamp_override: Option<u64>,
) -> Result<Vec<u8>, String> {
    let mut img = vec![0xFFu8; FACTORY_IMAGE_SIZE];
    img[..FACTORY_HEADER_SIZE].fill(0);

    let mut flags = 0u32;
    if !env.is_empty() {
        flags |= FLAG_LOADER_ENV;
    }
    if !bob_files.is_empty() {
        flags |= FLAG_BOB;
    }
    if !data_files.is_empty() {
        flags |= FLAG_DATA;
    }

    // Base MAC + EPON MAC
    let mac_src = mac_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env.get("ethaddr").map(String::as_str).filter(|s| !s.is_empty()));
    if let Some(ms) = mac_src {
        let mac = parse_mac(ms)?;
        img[OFF_BASE_MAC..OFF_BASE_MAC + 6].copy_from_slice(&mac);
        img[OFF_EPON_MAC..OFF_EPON_MAC + 6].copy_from_slice(&mac);
    }

    let mac_cnt = env
        .get("nummacaddrs")
        .and_then(|s| parse_int_auto(s))
        .unwrap_or(10);
    put_u32(&mut img, OFF_MAC_COUNT, mac_cnt);

    // Hardware identity strings from loader uEnv / G3000T protect
    let env_get = |k: &str| env.get(k).map(String::as_str);
    // GPON SN can be up to full 16 ASCII hex chars (e.g., Sony NSD-G3000T `gpon_sn`);
    // shorter 12-char TEWA-1108V GPON SNs remain NUL-padded identically.
    put_ascii_max(&mut img, OFF_GPON_SN, 16, env_get("gponsn"), 16);
    put_ascii(&mut img, OFF_DEVICE_SN, 32, env_get("tyNASN"));
    put_ascii(&mut img, OFF_DEVICE_SN_EXT, 32, env_get("tyNASNE"));
    put_ascii(&mut img, OFF_BOARD_ID, 32, env_get("boardid"));
    let model = env_get("tyDeviceType")
        .filter(|s| !s.is_empty())
        .or_else(|| env_get("boardid").filter(|s| !s.is_empty()))
        .unwrap_or("BCM685XX");
    put_ascii(&mut img, OFF_DEVICE_MODEL, 16, Some(model));
    put_ascii(&mut img, OFF_TY_BOARD, 16, env_get("tyBoard"));
    put_ascii(&mut img, OFF_OUI, 16, env_get("tymanufacturerOUI"));
    put_ascii(&mut img, OFF_SERIAL_HEAD, 16, env_get("tySerialNumHead"));
    put_ascii(&mut img, OFF_PON_TYPE, 16, env_get("tyPONType"));
    put_ascii(&mut img, OFF_BOB_TYPE, 16, env_get("tyBobType"));
    put_ascii(&mut img, OFF_VOICE_BOARD, 32, env_get("voiceboardid"));
    put_ascii(&mut img, OFF_MCB, 16, env_get("MCB"));
    put_ascii(&mut img, OFF_TY_LOCATION, 16, env_get("tyLocation"));
    if let Some(ppm) = env_get("pll_ppm_adj").filter(|s| !s.trim().is_empty()) {
        put_ascii(&mut img, OFF_PLL_PPM_ADJ, SIZE_PLL_PPM_ADJ, Some(ppm));
        flags |= FLAG_PLL_PPM_ADJ;
    }

    // BOB strings & optical transceiver calibration LUTs
    let fh_cal = find_fh_bob_blob(bob_files, false);
    let inferred_fh_chip = fh_cal.map(|b| fh_bob_chip_name(b).unwrap_or("UX3361"));
    if let Some(v) = find_file(bob_files, &["chiptype"], None) {
        let s = bytes_to_ascii_lossy(v);
        put_ascii(&mut img, OFF_BOB_CHIPTYPE, 16, Some(&s));
    } else if let Some(chip) = inferred_fh_chip {
        put_ascii(&mut img, OFF_BOB_CHIPTYPE, 16, Some(chip));
    }
    if let Some(v) = find_file(bob_files, &["bosatype"], None) {
        let s = bytes_to_ascii_lossy(v);
        put_ascii(&mut img, OFF_BOB_BOSATYPE, 16, Some(&s));
    } else if let Some(chip) = inferred_fh_chip {
        put_ascii(&mut img, OFF_BOB_BOSATYPE, 16, Some(chip));
    }
    if let Some(v) = find_file(bob_files, &["fcsn"], None) {
        let s = bytes_to_ascii_lossy(v);
        put_ascii(&mut img, OFF_BOB_FCSN, 32, Some(&s));
    } else if let Some(s) = env_get("bob_fcsn") {
        put_ascii(&mut img, OFF_BOB_FCSN, 32, Some(s));
    }

    let gn_cal = find_file(bob_files, &["GN2XL95_datas"], None);
    let bosa_cal_len = if let Some(v) = fh_cal {
        put_blob(&mut img, OFF_BOSA_CAL, SIZE_BOSA_CAL, Some(v), "bob/fiberhome_bosa")?
    } else {
        put_blob(
            &mut img,
            OFF_BOSA_CAL,
            SIZE_BOSA_CAL,
            gn_cal,
            "bob/GN2XL95_datas",
        )?
    };
    let fh_cal_bak = find_fh_bob_blob(bob_files, true);
    let gn_cal_bak = find_file(bob_files, &["GN2XL95_datas_backup"], None);
    let bosa_cal_bak_len = if let Some(v) = fh_cal_bak {
        put_blob(
            &mut img,
            OFF_BOSA_CAL_BAK,
            SIZE_BOSA_CAL_BAK,
            Some(v),
            "bob/fiberhome_bosa.bak",
        )?
    } else {
        put_blob(
            &mut img,
            OFF_BOSA_CAL_BAK,
            SIZE_BOSA_CAL_BAK,
            gn_cal_bak,
            "bob/GN2XL95_datas_backup",
        )?
    };
    if bosa_cal_len > 0 {
        flags |= FLAG_BOSA_CAL;
    }
    if bosa_cal_bak_len > 0 {
        flags |= FLAG_BOSA_CAL_BAK;
    }

    // Data volume hardware items (manufacture_data, scratchpad, Broadcom licenses)
    if let Some(v) = find_file(data_files, &["manufacture_data"], None) {
        let s = bytes_to_ascii_lossy(v);
        put_ascii(&mut img, OFF_MFG_DATE, 16, Some(&s));
    } else if let Some(s) = env_get("manufacture_data") {
        put_ascii(&mut img, OFF_MFG_DATE, 16, Some(s));
    }

    let scratchpad_len = put_blob(
        &mut img,
        OFF_SCRATCHPAD,
        SIZE_SCRATCHPAD,
        find_file(data_files, &["scratchpad", "data/scratchpad"], None),
        "data/scratchpad",
    )?;
    let lic_a_len = put_blob(
        &mut img,
        OFF_LICENSE_A,
        SIZE_LICENSE_A,
        find_file(data_files, &[], Some("licenses/licenseA")),
        "data/licenses/licenseA",
    )?;
    let lic_b_len = put_blob(
        &mut img,
        OFF_LICENSE_B,
        SIZE_LICENSE_B,
        find_file(data_files, &[], Some("licenses/licenseB")),
        "data/licenses/licenseB",
    )?;
    if scratchpad_len > 0 {
        flags |= FLAG_SCRATCHPAD;
    }
    if lic_a_len > 0 {
        flags |= FLAG_LICENSE_A;
    }
    if lic_b_len > 0 {
        flags |= FLAG_LICENSE_B;
    }

    // Populate 256-byte header
    let payload_crc = crc32_ieee(&img[FACTORY_PAYLOAD_OFF..]);
    let created_ts = timestamp_override.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });

    img[..16].copy_from_slice(FACTORY_MAGIC);
    put_u32(&mut img, HDR_OFF_VERSION, FACTORY_VERSION);
    put_u32(&mut img, HDR_OFF_IMAGE_SIZE, FACTORY_IMAGE_SIZE as u32);
    put_u32(&mut img, HDR_OFF_PAYLOAD_CRC, payload_crc);
    put_u32(&mut img, HDR_OFF_HEADER_CRC, 0);
    put_u32(&mut img, HDR_OFF_FLAGS, flags);
    put_u32(&mut img, HDR_OFF_BOSA_CAL_LEN, bosa_cal_len);
    put_u32(&mut img, HDR_OFF_BOSA_BAK_LEN, bosa_cal_bak_len);
    put_u32(&mut img, HDR_OFF_SCRATCHPAD_LEN, scratchpad_len);
    put_u32(&mut img, HDR_OFF_LIC_A_LEN, lic_a_len);
    put_u32(&mut img, HDR_OFF_LIC_B_LEN, lic_b_len);
    put_u64(&mut img, HDR_OFF_CREATED_TS, created_ts);

    let copy_len = GENERATOR_TAG.len().min(HDR_GENERATOR_LEN - 1);
    img[HDR_OFF_GENERATOR..HDR_OFF_GENERATOR + copy_len]
        .copy_from_slice(&GENERATOR_TAG[..copy_len]);

    let header_crc = crc32_ieee(&img[..FACTORY_HEADER_SIZE]);
    put_u32(&mut img, HDR_OFF_HEADER_CRC, header_crc);

    Ok(img)
}

/// Inspect and CRC-verify an existing 64 KiB BCM685xx Factory image.
pub fn inspect_factory_image(img: &[u8]) -> Result<FactorySummary, String> {
    if img.len() != FACTORY_IMAGE_SIZE {
        return Err(format!(
            "Invalid factory image size: {} bytes (expected {FACTORY_IMAGE_SIZE})",
            img.len()
        ));
    }
    if &img[..16] != FACTORY_MAGIC {
        return Err(format!(
            "Invalid factory magic: {:?}",
            String::from_utf8_lossy(&img[..16])
        ));
    }

    let version = get_u32(img, HDR_OFF_VERSION);
    let image_size = get_u32(img, HDR_OFF_IMAGE_SIZE);
    let payload_crc = get_u32(img, HDR_OFF_PAYLOAD_CRC);
    let header_crc = get_u32(img, HDR_OFF_HEADER_CRC);
    let flags = get_u32(img, HDR_OFF_FLAGS);
    let bosa_cal_len = get_u32(img, HDR_OFF_BOSA_CAL_LEN);
    let bosa_cal_bak_len = get_u32(img, HDR_OFF_BOSA_BAK_LEN);
    let scratchpad_len = get_u32(img, HDR_OFF_SCRATCHPAD_LEN);
    let license_a_len = get_u32(img, HDR_OFF_LIC_A_LEN);
    let license_b_len = get_u32(img, HDR_OFF_LIC_B_LEN);
    let created_ts = get_u64(img, HDR_OFF_CREATED_TS);

    let mut hdr_check = [0u8; FACTORY_HEADER_SIZE];
    hdr_check.copy_from_slice(&img[..FACTORY_HEADER_SIZE]);
    hdr_check[HDR_OFF_HEADER_CRC..HDR_OFF_HEADER_CRC + 4].fill(0);
    let calc_header_crc = crc32_ieee(&hdr_check);
    let calc_payload_crc = crc32_ieee(&img[FACTORY_PAYLOAD_OFF..]);

    let valid = version == FACTORY_VERSION
        && image_size == FACTORY_IMAGE_SIZE as u32
        && calc_header_crc == header_crc
        && calc_payload_crc == payload_crc
        && (bosa_cal_len as usize) <= SIZE_BOSA_CAL
        && (bosa_cal_bak_len as usize) <= SIZE_BOSA_CAL_BAK
        && (scratchpad_len as usize) <= SIZE_SCRATCHPAD
        && (license_a_len as usize) <= SIZE_LICENSE_A
        && (license_b_len as usize) <= SIZE_LICENSE_B;

    let mac_slice = &img[OFF_BASE_MAC..OFF_BASE_MAC + 6];
    let base_mac = if mac_slice.iter().any(|&b| b != 0xFF) {
        let mut m = [0u8; 6];
        m.copy_from_slice(mac_slice);
        Some(m)
    } else {
        None
    };

    Ok(FactorySummary {
        valid,
        version,
        image_size,
        header_crc,
        calc_header_crc,
        payload_crc,
        calc_payload_crc,
        flags,
        created_ts,
        generator: get_ascii(img, HDR_OFF_GENERATOR, HDR_GENERATOR_LEN),
        base_mac,
        mac_count: get_u32(img, OFF_MAC_COUNT),
        gpon_sn: get_ascii(img, OFF_GPON_SN, 16),
        device_sn: get_ascii(img, OFF_DEVICE_SN, 32),
        device_sn_ext: get_ascii(img, OFF_DEVICE_SN_EXT, 32),
        board_id: get_ascii(img, OFF_BOARD_ID, 32),
        device_model: get_ascii(img, OFF_DEVICE_MODEL, 16),
        ty_board: get_ascii(img, OFF_TY_BOARD, 16),
        oui: get_ascii(img, OFF_OUI, 16),
        serial_head: get_ascii(img, OFF_SERIAL_HEAD, 16),
        pon_type: get_ascii(img, OFF_PON_TYPE, 16),
        bob_type: get_ascii(img, OFF_BOB_TYPE, 16),
        voice_board: get_ascii(img, OFF_VOICE_BOARD, 32),
        mcb: get_ascii(img, OFF_MCB, 16),
        mfg_date: get_ascii(img, OFF_MFG_DATE, 16),
        bob_chiptype: get_ascii(img, OFF_BOB_CHIPTYPE, 16),
        bob_bosatype: get_ascii(img, OFF_BOB_BOSATYPE, 16),
        bob_fcsn: get_ascii(img, OFF_BOB_FCSN, 32),
        ty_location: get_ascii(img, OFF_TY_LOCATION, 16),
        pll_ppm_adj: get_ascii(img, OFF_PLL_PPM_ADJ, SIZE_PLL_PPM_ADJ),
        bosa_cal_len,
        bosa_cal_bak_len,
        scratchpad_len,
        license_a_len,
        license_b_len,
    })
}

/// Validate a 64 KiB Factory image and unpack `bob/` and `data/` calibration/license
/// artifacts into `out_dir`.
pub fn extract_factory_blobs(img: &[u8], out_dir: &Path) -> Result<FactorySummary, String> {
    let summary = inspect_factory_image(img)?;
    if !summary.valid {
        return Err("Refusing to extract from invalid/corrupted factory image".to_string());
    }

    let bob_dir = out_dir.join("bob");
    let lic_dir = out_dir.join("data").join("licenses");
    fs::create_dir_all(&bob_dir)
        .map_err(|e| format!("Failed creating {}: {e}", bob_dir.display()))?;
    fs::create_dir_all(&lic_dir)
        .map_err(|e| format!("Failed creating {}: {e}", lic_dir.display()))?;

    let write = |p: &Path, data: &[u8]| -> Result<(), String> {
        fs::write(p, data).map_err(|e| format!("Failed writing {}: {e}", p.display()))
    };

    if summary.bosa_cal_len > 0 {
        let len = summary.bosa_cal_len as usize;
        let blob = &img[OFF_BOSA_CAL..OFF_BOSA_CAL + len];
        let name = if fh_bob_chip_name(blob).is_some() {
            fh_bob_filename(blob, false)
        } else if summary.bob_chiptype.to_ascii_uppercase().contains("UX33") {
            "UX3361".to_string()
        } else {
            "GN2XL95_datas".to_string()
        };
        write(&bob_dir.join(name), blob)?;
    }
    if summary.bosa_cal_bak_len > 0 {
        let len = summary.bosa_cal_bak_len as usize;
        let blob = &img[OFF_BOSA_CAL_BAK..OFF_BOSA_CAL_BAK + len];
        let name = if fh_bob_chip_name(blob).is_some() {
            fh_bob_filename(blob, true)
        } else if summary.bob_chiptype.to_ascii_uppercase().contains("UX33") {
            "UX3361.bak".to_string()
        } else {
            "GN2XL95_datas_backup".to_string()
        };
        write(&bob_dir.join(name), blob)?;
    }
    if !summary.bob_chiptype.is_empty() {
        write(
            &bob_dir.join("chiptype"),
            format!("{}\n", summary.bob_chiptype).as_bytes(),
        )?;
    }
    if !summary.bob_bosatype.is_empty() {
        write(
            &bob_dir.join("bosatype"),
            format!("{}\n", summary.bob_bosatype).as_bytes(),
        )?;
    }
    if !summary.bob_fcsn.is_empty() {
        write(
            &bob_dir.join("fcsn"),
            format!("{}\n", summary.bob_fcsn).as_bytes(),
        )?;
    }

    let data_dir = out_dir.join("data");
    if summary.scratchpad_len > 0 {
        let len = summary.scratchpad_len as usize;
        write(
            &data_dir.join("scratchpad"),
            &img[OFF_SCRATCHPAD..OFF_SCRATCHPAD + len],
        )?;
    }
    if summary.license_a_len > 0 {
        let len = summary.license_a_len as usize;
        write(
            &lic_dir.join("licenseA.txt"),
            &img[OFF_LICENSE_A..OFF_LICENSE_A + len],
        )?;
    }
    if summary.license_b_len > 0 {
        let len = summary.license_b_len as usize;
        write(
            &lic_dir.join("licenseB.txt"),
            &img[OFF_LICENSE_B..OFF_LICENSE_B + len],
        )?;
    }
    if !summary.mfg_date.is_empty() {
        write(
            &data_dir.join("manufacture_data"),
            format!("{}\n", summary.mfg_date).as_bytes(),
        )?;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fh_blob(chip_id: u8) -> Vec<u8> {
        let mut b = vec![0u8; 2048];
        b[..16].copy_from_slice(FH_BOB_MAGIC);
        b[0x30] = chip_id;
        b
    }

    #[test]
    fn decodes_fiberhome_bosa_chip_ids() {
        assert_eq!(fh_bob_chip_name(&make_fh_blob(0x00)), Some("GN28L95"));
        assert_eq!(fh_bob_chip_name(&make_fh_blob(0x28)), Some("GN28L95"));
        assert_eq!(fh_bob_chip_name(&make_fh_blob(0x2e)), Some("UX3361"));
        assert_eq!(fh_bob_chip_name(&make_fh_blob(0x86)), Some("GN28L96"));
        assert_eq!(fh_bob_chip_name(&make_fh_blob(0x96)), Some("GN25L96"));
        assert_eq!(fh_bob_chip_name(&make_fh_blob(0x98)), Some("GN28L98"));
        assert_eq!(fh_bob_chip_name(b"<crc=0x12345678>"), None);

        let mut env = BTreeMap::new();
        env.insert("ethaddr".into(), "aa:bb:cc:dd:ee:ff".into());
        let mut bob_gn28 = BTreeMap::new();
        bob_gn28.insert("table".into(), make_fh_blob(0x00));
        let img1 = build_factory_image(&env, &bob_gn28, &BTreeMap::new(), None, Some(1)).unwrap();
        let sum1 = inspect_factory_image(&img1).unwrap();
        assert!(sum1.valid);
        assert_eq!(sum1.bob_chiptype, "GN28L95");
        assert_eq!(sum1.bosa_cal_len, 2048);

        let mut bob_ux = BTreeMap::new();
        bob_ux.insert("table".into(), make_fh_blob(0x2e));
        let img2 = build_factory_image(&env, &bob_ux, &BTreeMap::new(), None, Some(1)).unwrap();
        let sum2 = inspect_factory_image(&img2).unwrap();
        assert!(sum2.valid);
        assert_eq!(sum2.bob_chiptype, "UX3361");
        assert_eq!(sum2.bosa_cal_len, 2048);
    }
}
