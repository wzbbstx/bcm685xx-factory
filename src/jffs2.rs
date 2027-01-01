// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust CRC-verified JFFS2 filesystem extractor and FiberHome `factory_conf`
//! UCI parser (for OEM FiberHome HG5382A3 `factory` MTD partition).
//!
//! Properly handles:
//! - JFFS2 CRC32 (`0xEDB88320`, `init = 0`, `xorout = 0`) verification on `hdr_crc`,
//!   dirent `node_crc`/`name_crc`, and inode `node_crc`/`data_crc`
//! - Directory hierarchy `(pino, name)` tracking, atomic `uci commit` renames
//!   (selecting the highest-version dirent per `(pino, name)`), and deletion
//!   tombstones (`ino == 0`)
//! - Exact final `isize` taken from the highest-`version` inode node
//! - `NONE` (0x00), `ZERO` (0x01), `RTIME` (0x02), and `ZLIB` (0x06) payloads

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use crate::layout::{fh_bob_chip_name, fh_bob_filename};
use flate2::read::ZlibDecoder;

pub const JFFS2_MAGIC: u16 = 0x1985;
pub const JFFS2_NODETYPE_DIRENT: u16 = 0xe001;
pub const JFFS2_NODETYPE_INODE: u16 = 0xe002;

pub const JFFS2_COMPR_NONE: u8 = 0x00;
pub const JFFS2_COMPR_ZERO: u8 = 0x01;
pub const JFFS2_COMPR_RTIME: u8 = 0x02;
pub const JFFS2_COMPR_ZLIB: u8 = 0x06;

const DT_DIR: u8 = 4;

/// FiberHome HG5382A3 256 MiB NAND dump partition offsets (2 MiB loader, 2 MiB factory).
pub const HG5382A3_LOADER_OFFSET: usize = 0x0000_0000;
pub const HG5382A3_LOADER_SIZE: usize = 0x0020_0000;
pub const HG5382A3_FACTORY_OFFSET: usize = 0x0fd0_0000;
pub const HG5382A3_FACTORY_SIZE: usize = 0x0020_0000;

/// Linux JFFS2 CRC32 (standard reflected IEEE polynomial `0xEDB88320`, `init = 0`, `xorout = 0`).
pub fn jffs2_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

struct InodeChunk {
    version: u32,
    isize: u32,
    offset: u32,
    compr: u8,
    dsize: u32,
    data: Vec<u8>,
}

struct DirentRecord {
    version: u32,
    ino: u32,
    ftype: u8,
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

/// JFFS2 RTIME decompression (matches Linux `fs/jffs2/compr_rtime.c`).
fn decompress_rtime(src: &[u8], dsize: usize) -> Result<Vec<u8>, String> {
    let mut dst = Vec::with_capacity(dsize);
    let mut positions = [0usize; 256];
    let mut pos = 0usize;

    while dst.len() < dsize {
        if pos + 2 > src.len() {
            return Err("truncated JFFS2 RTIME stream".to_string());
        }
        let value = src[pos];
        pos += 1;
        let mut repeat = src[pos] as usize;
        pos += 1;

        dst.push(value);
        let mut backoffs = positions[value as usize];
        positions[value as usize] = dst.len();

        if repeat > 0 {
            if backoffs + repeat >= dst.len() {
                while repeat > 0 && dst.len() < dsize {
                    let b = dst[backoffs];
                    dst.push(b);
                    backoffs += 1;
                    repeat -= 1;
                }
            } else {
                let copy_len = repeat.min(dsize - dst.len());
                for idx in 0..copy_len {
                    let b = dst[backoffs + idx];
                    dst.push(b);
                }
            }
        }
    }
    Ok(dst)
}

fn decompress(compr: u8, data: &[u8], dsize: usize) -> Result<Vec<u8>, String> {
    match compr {
        JFFS2_COMPR_NONE => {
            if data.len() < dsize {
                return Err(format!(
                    "truncated JFFS2 NONE payload ({} < {dsize})",
                    data.len()
                ));
            }
            Ok(data[..dsize].to_vec())
        }
        JFFS2_COMPR_ZERO => Ok(vec![0u8; dsize]),
        JFFS2_COMPR_RTIME => decompress_rtime(data, dsize),
        JFFS2_COMPR_ZLIB => {
            let mut out = Vec::with_capacity(dsize);
            let mut dec = ZlibDecoder::new(data);
            dec.read_to_end(&mut out)
                .map_err(|e| format!("JFFS2 zlib inflate failed: {e}"))?;
            Ok(out)
        }
        other => Err(format!("unsupported JFFS2 compression {other:#x}")),
    }
}

fn resolve_dir_path(
    ino: u32,
    dir_parents: &BTreeMap<u32, (u32, String)>,
    depth: usize,
) -> Option<String> {
    if ino == 1 {
        return Some(String::new());
    }
    if depth > 32 {
        return None;
    }
    let (pino, name) = dir_parents.get(&ino)?;
    let prefix = resolve_dir_path(*pino, dir_parents, depth + 1)?;
    if prefix.is_empty() {
        Some(name.clone())
    } else {
        Some(format!("{prefix}/{name}"))
    }
}

/// Parse a CRC-verified JFFS2 log and return every live regular file as `rel_path -> bytes`.
pub fn parse_jffs2(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    // Track latest dirent per (parent_ino, entry_name) so renames & deletions (ino == 0) work properly.
    let mut dirents: BTreeMap<(u32, String), DirentRecord> = BTreeMap::new();
    let mut chunks: BTreeMap<u32, Vec<InodeChunk>> = BTreeMap::new();

    let needle = JFFS2_MAGIC.to_le_bytes();
    let mut saw_valid_node = false;
    let mut i = 0usize;

    while i + 12 <= raw.len() {
        if raw[i] != needle[0] || raw[i + 1] != needle[1] {
            i += 2;
            continue;
        }
        let nodetype = le16(raw, i + 2);
        let totlen = le32(raw, i + 4) as usize;
        let hdr_crc = le32(raw, i + 8);
        if totlen < 12
            || totlen > 0x80_0000
            || i + totlen > raw.len()
            || jffs2_crc32(&raw[i..i + 8]) != hdr_crc
        {
            i += 2;
            continue;
        }
        saw_valid_node = true;

        match nodetype {
            JFFS2_NODETYPE_DIRENT if totlen >= 40 => {
                let node_crc = le32(raw, i + 32);
                let name_crc = le32(raw, i + 36);
                let nsize = raw[i + 28] as usize;
                if 40 + nsize <= totlen
                    && jffs2_crc32(&raw[i..i + 32]) == node_crc
                    && jffs2_crc32(&raw[i + 40..i + 40 + nsize]) == name_crc
                {
                    let pino = le32(raw, i + 12);
                    let version = le32(raw, i + 16);
                    let ino = le32(raw, i + 20);
                    let ftype = raw[i + 29];
                    let name = String::from_utf8_lossy(&raw[i + 40..i + 40 + nsize]).to_string();
                    if !name.is_empty() && name != "." && name != ".." {
                        let key = (pino, name);
                        let replace = match dirents.get(&key) {
                            Some(prev) => version >= prev.version,
                            None => true,
                        };
                        if replace {
                            dirents.insert(key, DirentRecord { version, ino, ftype });
                        }
                    }
                }
            }
            JFFS2_NODETYPE_INODE if totlen >= 68 => {
                // struct jffs2_raw_inode: data_crc @ 60, node_crc @ 64 (CRC over bytes 0..60)
                let data_crc = le32(raw, i + 60);
                let node_crc = le32(raw, i + 64);
                let csize = le32(raw, i + 48) as usize;
                if 68 + csize <= totlen
                    && jffs2_crc32(&raw[i..i + 60]) == node_crc
                    && (csize == 0 || jffs2_crc32(&raw[i + 68..i + 68 + csize]) == data_crc)
                {
                    let ino = le32(raw, i + 12);
                    let version = le32(raw, i + 16);
                    let isize = le32(raw, i + 28);
                    let offset = le32(raw, i + 44);
                    let dsize = le32(raw, i + 52);
                    let compr = raw[i + 56];
                    chunks.entry(ino).or_default().push(InodeChunk {
                        version,
                        isize,
                        offset,
                        compr,
                        dsize,
                        data: raw[i + 68..i + 68 + csize].to_vec(),
                    });
                }
            }
            _ => {}
        }

        i += totlen;
        i = (i + 3) & !3;
    }

    if !saw_valid_node {
        return Err("Not a valid JFFS2 image (no CRC-valid 0x1985 nodes found)".to_string());
    }

    // Build live directory parent map (skipping tombstones where ino == 0).
    let mut dir_parents: BTreeMap<u32, (u32, String)> = BTreeMap::new();
    for ((pino, name), rec) in &dirents {
        if rec.ino != 0 && rec.ftype == DT_DIR {
            dir_parents.insert(rec.ino, (*pino, name.clone()));
        }
    }

    // Reconstruct every live non-directory file.
    let mut files = BTreeMap::new();
    for ((pino, name), rec) in &dirents {
        if rec.ino == 0 || rec.ftype == DT_DIR {
            continue;
        }
        let Some(dir_prefix) = resolve_dir_path(*pino, &dir_parents, 0) else {
            continue;
        };
        let rel_path = if dir_prefix.is_empty() {
            name.clone()
        } else {
            format!("{dir_prefix}/{name}")
        };

        let Some(list) = chunks.get(&rec.ino) else {
            // Regular file inode with no data fragments yet (0-byte file)
            files.insert(rel_path, Vec::new());
            continue;
        };

        // Final file size comes from the highest-version inode node (handles truncations cleanly).
        let final_isize = list
            .iter()
            .max_by_key(|c| c.version)
            .map(|c| c.isize as usize)
            .unwrap_or(0);
        if final_isize == 0 {
            files.insert(rel_path, Vec::new());
            continue;
        }

        // Apply fragments in ascending version order so newer overwrites cleanly supersede older data.
        let mut ordered: Vec<&InodeChunk> = list.iter().collect();
        ordered.sort_by_key(|c| c.version);

        let mut out = vec![0u8; final_isize];
        for c in ordered {
            if c.dsize == 0 {
                continue;
            }
            let start = c.offset as usize;
            if start >= final_isize {
                continue;
            }
            let buf = decompress(c.compr, &c.data, c.dsize as usize)
                .map_err(|e| format!("JFFS2 file {rel_path} (ino {}, ver {}): {e}", rec.ino, c.version))?;
            let n = buf.len().min(final_isize - start);
            out[start..start + n].copy_from_slice(&buf[..n]);
        }
        files.insert(rel_path, out);
    }

    if files.is_empty() {
        return Err("JFFS2 image contains no live regular files".to_string());
    }
    Ok(files)
}

/// Extract all live regular files from a JFFS2 image into `out_dir`, preserving subdirectories.
pub fn extract_jffs2_to_dir(path: &Path, out_dir: &Path) -> Result<usize, String> {
    let raw = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let files = parse_jffs2(&raw)?;
    for (rel, data) in &files {
        let mut dest = out_dir.to_path_buf();
        for comp in rel.split('/') {
            if comp.is_empty() || comp == "." || comp == ".." {
                continue;
            }
            dest.push(comp);
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
        fs::write(&dest, data)
            .map_err(|e| format!("Failed writing {}: {e}", dest.display()))?;
    }
    Ok(files.len())
}

/// Parse a FiberHome `factory_conf` UCI file (`config key 'Name'` / `option value 'Value'`).
pub fn parse_factory_conf(raw: &[u8]) -> BTreeMap<String, String> {
    let text = String::from_utf8_lossy(raw);
    let mut out = BTreeMap::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("config key ") {
            cur = Some(rest.trim().trim_matches('\'').to_string());
        } else if let Some(rest) = line.strip_prefix("option value ") {
            if let Some(k) = cur.take() {
                let v = rest.trim().trim_matches('\'').trim().to_string();
                if !v.is_empty() && v != "UCI_NULL" {
                    out.insert(k, v);
                }
            }
        }
    }
    out
}

/// Map FiberHome `factory_conf` keys into the unified `uEnv`-style key map used by `build_factory_image`.
pub fn apply_factory_conf_to_env(conf_raw: &[u8], env: &mut BTreeMap<String, String>) {
    for (k, v) in parse_factory_conf(conf_raw) {
        let target = match k.as_str() {
            "brmac" => Some("ethaddr"),
            "GponSN" => Some("gponsn"),
            "SerialNumber" => Some("tyNASN"),
            "macnum" => Some("nummacaddrs"),
            "ManufacturerOUI" => Some("tymanufacturerOUI"),
            "ProductClass" => Some("tyDeviceType"),
            "pon_flag" => Some("tyPONType"),
            "transceiver_type" => Some("tyBobType"),
            "transceiver_serial" => Some("bob_fcsn"),
            "factory_date" => Some("manufacture_data"),
            _ => None,
        };
        if let Some(t) = target {
            env.insert(t.to_string(), v);
        }
    }
}

/// Extract FiberHome OEM JFFS2 `factory` partition contents into `(env, bob_files, data_files)`.
pub fn import_oem_factory_jffs2(
    raw: &[u8],
    env: &mut BTreeMap<String, String>,
    bob_files: &mut BTreeMap<String, Vec<u8>>,
    data_files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<usize, String> {
    let files = parse_jffs2(raw)?;
    let count = files.len();
    for (path, bytes) in &files {
        let base = path.rsplit('/').next().unwrap_or(path.as_str());
        match base {
            "table" | "table.ux3361" | "table.28l95" | "table.28L95" | "table.25l96"
            | "table.25L96" | "table.28l96" | "table.28L96" | "UX3361.ini" | "GN2XL95_datas" => {
                let target = if fh_bob_chip_name(bytes).is_some() {
                    fh_bob_filename(bytes, false)
                } else {
                    base.to_string()
                };
                bob_files.insert(target, bytes.clone());
            }
            "factory_conf" => {
                apply_factory_conf_to_env(bytes, env);
            }
            "scratchpad" => {
                data_files.insert("scratchpad".to_string(), bytes.clone());
            }
            _ => {}
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    fn make_dirent(pino: u32, ver: u32, ino: u32, ftype: u8, name: &[u8]) -> Vec<u8> {
        let totlen = 40 + name.len();
        let mut b = vec![0u8; (totlen + 3) & !3];
        b[0..2].copy_from_slice(&JFFS2_MAGIC.to_le_bytes());
        b[2..4].copy_from_slice(&JFFS2_NODETYPE_DIRENT.to_le_bytes());
        b[4..8].copy_from_slice(&(totlen as u32).to_le_bytes());
        let hcrc = jffs2_crc32(&b[0..8]);
        b[8..12].copy_from_slice(&hcrc.to_le_bytes());
        b[12..16].copy_from_slice(&pino.to_le_bytes());
        b[16..20].copy_from_slice(&ver.to_le_bytes());
        b[20..24].copy_from_slice(&ino.to_le_bytes());
        b[28] = name.len() as u8;
        b[29] = ftype;
        let ncrc = jffs2_crc32(&b[0..32]);
        let namecrc = jffs2_crc32(name);
        b[32..36].copy_from_slice(&ncrc.to_le_bytes());
        b[36..40].copy_from_slice(&namecrc.to_le_bytes());
        b[40..40 + name.len()].copy_from_slice(name);
        b
    }

    fn make_inode(
        ino: u32,
        ver: u32,
        isize: u32,
        offset: u32,
        dsize: u32,
        compr: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let totlen = 68 + payload.len();
        let mut b = vec![0u8; (totlen + 3) & !3];
        b[0..2].copy_from_slice(&JFFS2_MAGIC.to_le_bytes());
        b[2..4].copy_from_slice(&JFFS2_NODETYPE_INODE.to_le_bytes());
        b[4..8].copy_from_slice(&(totlen as u32).to_le_bytes());
        let hcrc = jffs2_crc32(&b[0..8]);
        b[8..12].copy_from_slice(&hcrc.to_le_bytes());
        b[12..16].copy_from_slice(&ino.to_le_bytes());
        b[16..20].copy_from_slice(&ver.to_le_bytes());
        b[28..32].copy_from_slice(&isize.to_le_bytes());
        b[44..48].copy_from_slice(&offset.to_le_bytes());
        b[48..52].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        b[52..56].copy_from_slice(&dsize.to_le_bytes());
        b[56] = compr;
        let ncrc = jffs2_crc32(&b[0..60]);
        let dcrc = jffs2_crc32(payload);
        b[60..64].copy_from_slice(&dcrc.to_le_bytes());
        b[64..68].copy_from_slice(&ncrc.to_le_bytes());
        b[68..68 + payload.len()].copy_from_slice(payload);
        b
    }

    #[test]
    fn rejects_non_jffs2_and_bad_hdr_crc() {
        assert!(parse_jffs2(&vec![0xFFu8; 4096]).is_err());
        let mut bad = make_dirent(1, 1, 2, 8, b"hello");
        bad[8] ^= 0xFF; // corrupt hdr_crc
        assert!(parse_jffs2(&bad).is_err());
    }

    #[test]
    fn handles_renames_tombstones_truncation_subdirs_and_zlib() {
        let mut log = vec![0xFFu8; 0x100];
        // Old factory_conf (ino=10) then replaced by new ino=15 via rename
        log.extend_from_slice(&make_dirent(1, 1, 10, 8, b"factory_conf"));
        log.extend_from_slice(&make_inode(10, 1, 9, 0, 9, JFFS2_COMPR_NONE, b"old-stale"));
        log.extend_from_slice(&make_dirent(1, 2, 15, 8, b".tmp.uci"));
        log.extend_from_slice(&make_inode(15, 1, 10, 0, 10, JFFS2_COMPR_NONE, b"0123456789"));
        // Truncate ino=15 down to 5 bytes with ZLIB payload
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"fresh").unwrap();
        let z = enc.finish().unwrap();
        log.extend_from_slice(&make_inode(15, 2, 5, 0, 5, JFFS2_COMPR_ZLIB, &z));
        log.extend_from_slice(&make_dirent(1, 3, 15, 8, b"factory_conf"));
        // Delete .tmp.uci tombstone (ino=0)
        log.extend_from_slice(&make_dirent(1, 4, 0, 0, b".tmp.uci"));
        // Subdirectory "sub" with file "cfg"
        log.extend_from_slice(&make_dirent(1, 5, 20, DT_DIR, b"sub"));
        log.extend_from_slice(&make_dirent(20, 6, 21, 8, b"cfg"));
        log.extend_from_slice(&make_inode(21, 1, 3, 0, 3, JFFS2_COMPR_NONE, b"abc"));

        let files = parse_jffs2(&log).unwrap();
        assert_eq!(files.get("factory_conf").map(Vec::as_slice), Some(&b"fresh"[..]));
        assert!(!files.contains_key(".tmp.uci"));
        assert_eq!(files.get("sub/cfg").map(Vec::as_slice), Some(&b"abc"[..]));
    }
}
