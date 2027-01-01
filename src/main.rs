// SPDX-License-Identifier: GPL-2.0-or-later
//! CLI entrypoint for `bcm685xx-factory`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bcm685xx_factory::g3000t::{
    build_g3000t_factory_image, extract_phy_firmware_to_dir, extract_wifi_firmware_to_dir,
    load_protect_files, parse_protect_bytes, scan_cferom_nvram, slice_nand_partition, PART_CFEROM,
    PART_PCBASN, PART_PROTECT,
};
use bcm685xx_factory::jffs2::{
    apply_factory_conf_to_env, extract_jffs2_to_dir, import_oem_factory_jffs2,
    HG5382A3_FACTORY_OFFSET, HG5382A3_FACTORY_SIZE, HG5382A3_LOADER_OFFSET, HG5382A3_LOADER_SIZE,
};
use bcm685xx_factory::layout::{
    build_factory_image, extract_factory_blobs, inspect_factory_image,
};
use bcm685xx_factory::ubi::parse_ubi_image;
use bcm685xx_factory::ubifs::{load_volume_path, parse_ubifs};
use bcm685xx_factory::uenv::parse_loader_env;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() -> String {
    format!(
        "bcm685xx-factory v{VERSION} — Broadcom BCM685xx 64 KiB Factory Backup & Extraction Tool\n\
\n\
USAGE:\n\
  TEWA-1108V / FiberHome HG5382A3 (BCM68560_B1):\n\
    bcm685xx-factory build [--board <tewa-1108v|fiberhome-hg5382a3>] [--loader <file>]\n\
                           [--oem-factory <mtd4.bin>] [--factory-conf <file>]\n\
                           [--bob <ubifs|dir>] [--data <ubifs|dir>] [--ubi-image <mtd-image.bin>]\n\
                           [--nand-dump <256MiB.bin>] [--mac <MAC>] -o <factory.bin>\n\
    (HG5382A3 --nand-dump also slices the stock UBI1 `ipg` partition and packs its\n\
     `data` volume, so `scratchpad` is included automatically while UBI1 is intact.)\n\
    bcm685xx-factory dump  [--board <tewa-1108v|fiberhome-hg5382a3>] [--loader <file>]\n\
                           [--oem-factory <mtd4.bin>] [--factory-conf <file>]\n\
                           [--bob <ubifs|dir>] [--data <ubifs|dir>] [--ubi-image <mtd-image.bin>]\n\
                           [--nand-dump <256MiB.bin>] [--mac <MAC>]\n\
\n\
  Sony NSD-G3000T (BCM68580_B0):\n\
    bcm685xx-factory build --board sony-g3000t [--cferom <mtd0.bin>] [--protect <mtd14.bin|ubifs|dir>]\n\
                           [--pcbasn <mtd13.bin>] [--nand-dump <256MiB.data.bin>] [--mac <MAC>] -o <factory.bin>\n\
    bcm685xx-factory dump  --board sony-g3000t [--cferom <mtd0.bin>] [--protect <mtd14.bin|ubifs|dir>]\n\
                           [--pcbasn <mtd13.bin>] [--nand-dump <256MiB.data.bin>] [--mac <MAC>]\n\
    bcm685xx-factory extract-phy-fw --input <vmlinux.elf|vmlinux.bin|filestruct_full.bin|kfs2.ubi|nand-data.bin> -o <out_dir>\n\
    bcm685xx-factory extract-wifi-fw --nvram <.kernel_nvram.setting|protect|nand-data.bin> [--rtecdc <rtecdc.bin>]\n\
                                     [--ccode <CC>] [--mac-5g <MAC>] [--mac-2g <MAC>] -o <out_dir>\n\
\n\
  Common:\n\
    bcm685xx-factory inspect <factory.bin>\n\
    bcm685xx-factory extract <factory.bin> -o <out_dir>\n\
    bcm685xx-factory unpack-ubifs <volume.bin> -o <out_dir>\n\
    bcm685xx-factory unpack-jffs2 <oem-factory-mtd4.bin> -o <out_dir>\n\
    bcm685xx-factory backup -o <factory.bin> [--board <tewa-1108v|fiberhome-hg5382a3|sony-g3000t>]\n\
                            [--raw-dir <dir>] [--extract-dir <dir>] [--mac <MAC>]\n\
\n\
SUBCOMMANDS:\n\
  build           Build a 64 KiB fixed-layout factory image from offline backups\n\
  dump            Dry-run parse & print all extracted hardware identity and blob sizes\n\
  inspect         Verify Magic + Header/Payload CRC32 and print metadata of a factory image\n\
  extract         Verify and unpack bob/ & data/ calibration/license blobs from a factory image\n\
  unpack-ubifs    Extract all files from a raw UBIFS volume dump (NONE / LZO1X / ZLIB)\n\
  unpack-jffs2    Extract all live files from an OEM FiberHome JFFS2 `factory` MTD dump\n\
  backup          On-router live backup (auto-detects TEWA-1108V, HG5382A3, Sony NSD-G3000T, or OpenWrt factory UBI)\n\
  extract-phy-fw  Extract user-local bcm84891l_b0.bin (294,720 B) & bcm6858_merlin.bin (25,504 B)\n\
                  directly from your own stock G3000T vmlinux / kfs_2 / NAND dump\n\
  extract-wifi-fw Extract & convert user-local BCM43684B0 Wi-Fi 6 NVRAM (brcmfmac43684-pcie.txt)\n\
                  and optional rtecdc.bin (brcmfmac43684-pcie.bin) for Linux brcmfmac\n"
    )
}

fn opt_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        let val = args
            .get(pos + 1)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        Ok(Some(val.clone()))
    } else {
        Ok(None)
    }
}

fn req_value(args: &[String], flag: &str) -> Result<String, String> {
    opt_value(args, flag)?.ok_or_else(|| format!("missing required option {flag} <path>"))
}

fn is_g3000t_mode(args: &[String]) -> Result<bool, String> {
    if let Some(board) = opt_value(args, "--board")? {
        return match board.trim().to_ascii_lowercase().as_str() {
            "sony-g3000t" | "g3000t" | "nsd-g3000t" | "bcm6858" | "bcm96858" => Ok(true),
            "tewa-1108v" | "tewa" | "fiberhome-hg5382a3" | "hg5382a3" | "hg5382" | "968560ref"
            | "bcm6856" | "bcm96856" => Ok(false),
            other => Err(format!(
                "Unknown --board value {other:?}; expected \"tewa-1108v\", \"fiberhome-hg5382a3\", or \"sony-g3000t\""
            )),
        };
    }
    Ok(args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--cferom" | "--protect" | "--pcbasn" | "--nand-dump"
        )
    }))
}

/// Parse a `mtdparts` partition size/count token (`2048`, `0x800`, `2M`, `512K`...).
fn parse_mtd_size(tok: &str) -> Option<usize> {
    let s = tok.trim();
    if s.is_empty() {
        return None;
    }
    let (num, mult) = match s.chars().last()? {
        'k' | 'K' => (&s[..s.len() - 1], 1024usize),
        'm' | 'M' => (&s[..s.len() - 1], 1024 * 1024),
        'g' | 'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    let v = match num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
        Some(hex) => usize::from_str_radix(hex, 16).ok()?,
        None => num.parse::<usize>().ok()?,
    };
    v.checked_mul(mult)
}

/// Look up a partition by name in a `mtdparts` value such as
/// `brcmnand.0:2097152(loader),171966464@2097152(image),91226112@174063616(ipg),...`.
/// Returns `(offset, size)`.
fn mtdparts_lookup(mtdparts: &str, want: &str) -> Option<(usize, usize)> {
    let body = match mtdparts.split_once(':') {
        Some((prefix, rest)) if !prefix.contains('(') => rest,
        _ => mtdparts,
    };
    let mut cursor = 0usize;
    for part in body.split(',') {
        let open = part.find('(')?;
        let close = part.find(')')?;
        let name = &part[open + 1..close];
        let spec = &part[..open];
        let (size_s, off_s) = match spec.split_once('@') {
            Some((sz, off)) => (sz, Some(off)),
            None => (spec, None),
        };
        let size = parse_mtd_size(size_s)?;
        let off = match off_s {
            Some(o) => parse_mtd_size(o)?,
            None => cursor,
        };
        cursor = off.checked_add(size)?;
        if name == want {
            return Some((off, size));
        }
    }
    None
}

/// Extract all files of the UBI `data` volume from a raw `ipg`/UBI partition slice and merge
/// them into `data_files` (never overwriting already-collected entries). Silently ignores
/// slices that are not (or no longer) a valid UBI image, e.g. erased stock UBI1.
fn import_ubi_data_volume(slice: &[u8], data_files: &mut BTreeMap<String, Vec<u8>>) -> bool {
    if !slice.starts_with(b"UBI#") {
        return false;
    }
    let ubi = match parse_ubi_image(slice) {
        Ok(u) => u,
        Err(_) => return false,
    };
    let data = match ubi.volume_bytes("data") {
        Some(d) => d,
        None => return false,
    };
    let files = match parse_ubifs(data) {
        Ok(f) => f,
        Err(_) => return false,
    };
    for (k, v) in files {
        data_files.entry(k).or_insert(v);
    }
    true
}

struct OfflineInputs {
    env: BTreeMap<String, String>,
    bob_files: BTreeMap<String, Vec<u8>>,
    data_files: BTreeMap<String, Vec<u8>>,
    mac_override: Option<String>,
}

fn load_bcm6856_offline_inputs(args: &[String]) -> Result<OfflineInputs, String> {
    let loader_path = opt_value(args, "--loader")?;
    let bob_path = opt_value(args, "--bob")?;
    let data_path = opt_value(args, "--data")?;
    let ubi_path = opt_value(args, "--ubi-image")?;
    let oem_factory_path = opt_value(args, "--oem-factory")?;
    let factory_conf_path = opt_value(args, "--factory-conf")?;
    let nand_dump_path = opt_value(args, "--nand-dump")?;
    let mac_override = opt_value(args, "--mac")?;

    if loader_path.is_none()
        && bob_path.is_none()
        && data_path.is_none()
        && ubi_path.is_none()
        && oem_factory_path.is_none()
        && factory_conf_path.is_none()
        && nand_dump_path.is_none()
    {
        return Err(
            "Provide at least one of --loader, --oem-factory, --factory-conf, --bob, --data, --ubi-image, or --nand-dump".to_string(),
        );
    }

    let mut env = BTreeMap::new();
    let mut bob_files = BTreeMap::new();
    let mut data_files = BTreeMap::new();

    // 1. Optional full 256 MiB FiberHome HG5382A3 NAND dump (slices loader @ 0 + JFFS2 factory @ 0xfd00000
    //    + UBI `ipg` -> `data` volume when the stock UBI1 partition is still present)
    if let Some(np) = nand_dump_path {
        let raw = fs::read(&np).map_err(|e| format!("Failed reading {np}: {e}"))?;
        if raw.len() < HG5382A3_FACTORY_OFFSET + HG5382A3_FACTORY_SIZE {
            return Err(format!(
                "{np} is too small ({} B) for a 256 MiB HG5382A3 NAND dump",
                raw.len()
            ));
        }
        let loader_slice = &raw[HG5382A3_LOADER_OFFSET..HG5382A3_LOADER_OFFSET + HG5382A3_LOADER_SIZE];
        env = parse_loader_env(loader_slice).map_err(|e| format!("{np} (loader): {e}"))?;
        let fac_slice = &raw[HG5382A3_FACTORY_OFFSET..HG5382A3_FACTORY_OFFSET + HG5382A3_FACTORY_SIZE];
        import_oem_factory_jffs2(fac_slice, &mut env, &mut bob_files, &mut data_files)
            .map_err(|e| format!("{np} (factory JFFS2): {e}"))?;
        // 1b. Stock UBI1 `ipg` partition (holds the `data` volume with `scratchpad` and other
        //     hardware blobs) is still inside the dump as long as it was not erased yet.
        if let Some((off, size)) = env
            .get("mtdparts")
            .and_then(|m| mtdparts_lookup(m, "ipg"))
            .filter(|(off, size)| off.checked_add(*size).map_or(false, |end| end <= raw.len()))
        {
            import_ubi_data_volume(&raw[off..off + size], &mut data_files);
        }
    }

    // 2. Explicit loader uEnv (base hardware strings)
    if let Some(p) = loader_path {
        let raw = fs::read(&p).map_err(|e| format!("Failed reading {p}: {e}"))?;
        let parsed = parse_loader_env(&raw).map_err(|e| format!("{p}: {e}"))?;
        for (k, v) in parsed {
            env.entry(k).or_insert(v);
        }
    }

    // 3. Full UBI `image` container (TEWA-1108V `bob` + `data`)
    if let Some(up) = ubi_path {
        let raw = fs::read(&up).map_err(|e| format!("Failed reading {up}: {e}"))?;
        let ubi = parse_ubi_image(&raw).map_err(|e| format!("{up}: {e}"))?;
        if let Some(b) = ubi.volume_bytes("bob") {
            bob_files = parse_ubifs(b).map_err(|e| format!("{up} (bob): {e}"))?;
        }
        if let Some(d) = ubi.volume_bytes("data") {
            data_files = parse_ubifs(d).map_err(|e| format!("{up} (data): {e}"))?;
        }
    }

    // 4. OEM FiberHome JFFS2 `factory` MTD (applied BEFORE explicit --bob/--data/--factory-conf overrides)
    if let Some(op) = oem_factory_path {
        let raw = fs::read(&op).map_err(|e| format!("Failed reading {op}: {e}"))?;
        import_oem_factory_jffs2(&raw, &mut env, &mut bob_files, &mut data_files)
            .map_err(|e| format!("{op}: {e}"))?;
    }

    // 5. Explicit individual overrides always take highest precedence
    if let Some(bp) = bob_path {
        bob_files = load_volume_path(Path::new(&bp)).map_err(|e| format!("{bp}: {e}"))?;
    }
    if let Some(dp) = data_path {
        data_files = load_volume_path(Path::new(&dp)).map_err(|e| format!("{dp}: {e}"))?;
    }
    if let Some(fp) = factory_conf_path {
        let raw = fs::read(&fp).map_err(|e| format!("Failed reading {fp}: {e}"))?;
        apply_factory_conf_to_env(&raw, &mut env);
    }

    Ok(OfflineInputs {
        env,
        bob_files,
        data_files,
        mac_override,
    })
}

fn build_g3000t_from_args(args: &[String], timestamp_override: Option<u64>) -> Result<Vec<u8>, String> {
    let cferom_path = opt_value(args, "--cferom")?;
    let protect_path = opt_value(args, "--protect")?;
    let pcbasn_path = opt_value(args, "--pcbasn")?;
    let nand_path = opt_value(args, "--nand-dump")?;
    let mac_override = opt_value(args, "--mac")?;

    if cferom_path.is_none()
        && protect_path.is_none()
        && pcbasn_path.is_none()
        && nand_path.is_none()
    {
        return Err(
            "Sony NSD-G3000T mode requires at least one of --cferom, --protect, --pcbasn, or --nand-dump"
                .to_string(),
        );
    }

    let mut nvram = None;
    let mut protect_files = BTreeMap::new();
    let mut pcbasn_raw: Option<Vec<u8>> = None;

    if let Some(np) = nand_path {
        let nand = fs::read(&np).map_err(|e| format!("Failed reading {np}: {e}"))?;
        if let Ok(cferom) = slice_nand_partition(&nand, 0, PART_CFEROM) {
            nvram = Some(scan_cferom_nvram(cferom).map_err(|e| format!("{np} (mtd0): {e}"))?.best);
        }
        if let Ok(pcba) = slice_nand_partition(&nand, 13, PART_PCBASN) {
            pcbasn_raw = Some(pcba.to_vec());
        }
        if let Ok(prot) = slice_nand_partition(&nand, 14, PART_PROTECT) {
            protect_files =
                parse_protect_bytes(prot).map_err(|e| format!("{np} (mtd14 protect): {e}"))?;
        }
    }

    if let Some(cp) = cferom_path {
        let raw = fs::read(&cp).map_err(|e| format!("Failed reading {cp}: {e}"))?;
        nvram = Some(scan_cferom_nvram(&raw).map_err(|e| format!("{cp}: {e}"))?.best);
    }
    if let Some(pp) = protect_path {
        protect_files = load_protect_files(Path::new(&pp)).map_err(|e| format!("{pp}: {e}"))?;
    }
    if let Some(sp) = pcbasn_path {
        let raw = fs::read(&sp).map_err(|e| format!("Failed reading {sp}: {e}"))?;
        pcbasn_raw = Some(raw);
    }

    build_g3000t_factory_image(
        nvram.as_ref(),
        &protect_files,
        pcbasn_raw.as_deref(),
        mac_override.as_deref(),
        timestamp_override,
    )
}

fn cmd_build(args: &[String]) -> Result<String, String> {
    let out_path = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let img = if is_g3000t_mode(args)? {
        build_g3000t_from_args(args, None)?
    } else {
        let inputs = load_bcm6856_offline_inputs(args)?;
        build_factory_image(
            &inputs.env,
            &inputs.bob_files,
            &inputs.data_files,
            inputs.mac_override.as_deref(),
            None,
        )?
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
    }
    fs::write(&out_path, &img)
        .map_err(|e| format!("Failed writing {}: {e}", out_path.display()))?;
    let summary = inspect_factory_image(&img)?;
    if !summary.valid {
        return Err("Generated factory image failed self-verification".to_string());
    }
    Ok(format!(
        "Wrote {} bytes to {}\n\n{}",
        img.len(),
        out_path.display(),
        summary.format_report()
    ))
}

fn cmd_dump(args: &[String]) -> Result<String, String> {
    let img = if is_g3000t_mode(args)? {
        build_g3000t_from_args(args, Some(0))?
    } else {
        let inputs = load_bcm6856_offline_inputs(args)?;
        build_factory_image(
            &inputs.env,
            &inputs.bob_files,
            &inputs.data_files,
            inputs.mac_override.as_deref(),
            Some(0),
        )?
    };
    let summary = inspect_factory_image(&img)?;
    Ok(summary.format_report())
}

fn cmd_inspect(args: &[String]) -> Result<String, String> {
    let path = args
        .first()
        .ok_or_else(|| "usage: bcm685xx-factory inspect <factory.bin>".to_string())?;
    let img = fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
    let summary = inspect_factory_image(&img)?;
    let report = summary.format_report();
    if !summary.valid {
        return Err(format!("{report}\nFactory image verification FAILED"));
    }
    Ok(report)
}

fn cmd_extract(args: &[String]) -> Result<String, String> {
    let path = args
        .first()
        .ok_or_else(|| "usage: bcm685xx-factory extract <factory.bin> -o <out_dir>".to_string())?;
    let out_dir = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let img = fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
    let summary = extract_factory_blobs(&img, &out_dir)?;
    Ok(format!(
        "{}\nExtracted bob/ and data/ factory artifacts into {}\n",
        summary.format_report(),
        out_dir.display()
    ))
}

fn cmd_unpack_jffs2(args: &[String]) -> Result<String, String> {
    let path = args.first().ok_or_else(|| {
        "usage: bcm685xx-factory unpack-jffs2 <oem-factory-mtd4.bin> -o <out_dir>".to_string()
    })?;
    let out_dir = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let n = extract_jffs2_to_dir(Path::new(path), &out_dir)?;
    Ok(format!(
        "Unpacked {n} live files from JFFS2 {path} into {}\n",
        out_dir.display()
    ))
}

fn cmd_unpack_ubifs(args: &[String]) -> Result<String, String> {
    let path = args.first().ok_or_else(|| {
        "usage: bcm685xx-factory unpack-ubifs <volume.bin> -o <out_dir>".to_string()
    })?;
    let out_dir = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let raw = fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
    let files = parse_ubifs(&raw)?;
    for (rel, data) in &files {
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
        fs::write(&dest, data)
            .map_err(|e| format!("Failed writing {}: {e}", dest.display()))?;
    }
    Ok(format!(
        "Unpacked {} files from {} into {}\n",
        files.len(),
        path,
        out_dir.display()
    ))
}

fn cmd_extract_phy_fw(args: &[String]) -> Result<String, String> {
    let input_path = match opt_value(args, "--input")?
        .or(opt_value(args, "-i")?)
        .or_else(|| {
            args.first()
                .filter(|a| !a.starts_with('-'))
                .cloned()
        }) {
        Some(p) => p,
        None => {
            return Err(
                "usage: bcm685xx-factory extract-phy-fw --input <vmlinux.elf|vmlinux.bin|filestruct_full.bin|kfs2.ubi|nand-data.bin> -o <out_dir>"
                    .to_string(),
            );
        }
    };
    let out_dir = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let raw = fs::read(&input_path).map_err(|e| format!("Failed reading {input_path}: {e}"))?;
    let fw = extract_phy_firmware_to_dir(&raw, &out_dir)?;
    Ok(fw.format_report(&out_dir))
}

fn cmd_extract_wifi_fw(args: &[String]) -> Result<String, String> {
    let nvram_path = opt_value(args, "--nvram")?
        .or(opt_value(args, "--protect")?)
        .or(opt_value(args, "--nand-dump")?)
        .or(opt_value(args, "-i")?)
        .ok_or_else(|| {
            "usage: bcm685xx-factory extract-wifi-fw --nvram <.kernel_nvram.setting|protect|nand-data.bin> [--rtecdc <rtecdc.bin>] [--ccode <CC>] -o <out_dir>"
                .to_string()
        })?;
    let rtecdc_path = opt_value(args, "--rtecdc")?.map(PathBuf::from);
    let ccode = opt_value(args, "--ccode")?;
    let mac_5g = opt_value(args, "--mac-5g")?;
    let mac_2g = opt_value(args, "--mac-2g")?;
    let out_dir = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);

    let res = extract_wifi_firmware_to_dir(
        Path::new(&nvram_path),
        rtecdc_path.as_deref(),
        ccode.as_deref(),
        mac_5g.as_deref(),
        mac_2g.as_deref(),
        &out_dir,
    )?;
    Ok(res.format_report(&out_dir))
}

#[cfg(target_os = "linux")]
fn cmd_backup(args: &[String]) -> Result<String, String> {
    let out_path = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let board_override = opt_value(args, "--board")?;
    let raw_dir = opt_value(args, "--raw-dir")?.map(PathBuf::from);
    let extract_dir = opt_value(args, "--extract-dir")?.map(PathBuf::from);
    let mac_override = opt_value(args, "--mac")?;

    let res = bcm685xx_factory::live::backup_from_live_system_for_board(
        board_override.as_deref(),
        raw_dir.as_deref(),
        mac_override.as_deref(),
    )?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
    }
    fs::write(&out_path, &res.image)
        .map_err(|e| format!("Failed writing {}: {e}", out_path.display()))?;

    let summary = if let Some(edir) = extract_dir {
        extract_factory_blobs(&res.image, &edir)?
    } else {
        inspect_factory_image(&res.image)?
    };

    let mut report = format!("Backup mode          : {}\n", res.mode);
    for src in &res.sources {
        report.push_str(&format!("Source               : {src}\n"));
    }
    report.push_str(&format!(
        "Output               : {} ({} bytes)\n\n",
        out_path.display(),
        res.image.len()
    ));
    report.push_str(&summary.format_report());
    Ok(report)
}

#[cfg(not(target_os = "linux"))]
fn cmd_backup(_args: &[String]) -> Result<String, String> {
    Err("`backup` requires running on a Linux BCM685xx router; use `build` offline on non-Linux hosts".to_string())
}

fn run(args: &[String]) -> Result<String, String> {
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => Ok(usage()),
        Some("-V") | Some("--version") => Ok(format!("bcm685xx-factory {VERSION}\n")),
        Some("build") => cmd_build(&args[1..]),
        Some("dump") => cmd_dump(&args[1..]),
        Some("inspect") => cmd_inspect(&args[1..]),
        Some("extract") => cmd_extract(&args[1..]),
        Some("unpack-ubifs") => cmd_unpack_ubifs(&args[1..]),
        Some("unpack-jffs2") => cmd_unpack_jffs2(&args[1..]),
        Some("extract-phy-fw") => cmd_extract_phy_fw(&args[1..]),
        Some("extract-wifi-fw") => cmd_extract_wifi_fw(&args[1..]),
        Some("backup") => cmd_backup(&args[1..]),
        Some(other) => Err(format!("unknown subcommand {other:?}\n\n{}", usage())),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
