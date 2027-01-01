<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
> 🌐 Language: **English** | [简体中文](README.zh-CN.md)

# bcm685xx-factory

Pure-source Rust factory partition backup, extractor, generator, and validator for **Broadcom BCM685xx** optical gateways running OpenWrt / ImmortalWrt:

- **Tianyi TEWA-1108V (`BCM68560_B1`)** — Broadcom U-Boot `loader` `uEnv` + `bob` / `data` UBIFS
- **FiberHome HG5382A3 (`BCM68560_B1`, `968560REF`)** — Broadcom U-Boot `loader` `uEnv` (`0x0B5000`) + OEM JFFS2 `factory` MTD (`table` UX3361 BOSA calibration + `factory_conf` UCI identity)
- **Sony NSD-G3000T / MARINER (`BCM68580_B0`, `968580XREF`)** — Broadcom CFE `mtd0` `NVRAM_DATA` (`0x010580` + `"nVrAmDaT"` mirrors) + `mtd13` `pcbasn` + `mtd14` `protect` (`sc_ft_data` UBI/UBIFS) + zero-blob `extract-phy-fw` extractor

Zero external runtime dependencies: includes built-in pure-Rust parsers for Broadcom BCA `uEnv`, Broadcom `NVRAM_DATA`, `SCFLMAPOK` flash map, full NAND **UBI** containers, **UBIFS** volumes (`NONE` / `LZO1X` / `ZLIB`), CRC-verified **JFFS2** partitions (`NONE` / `ZERO` / `RTIME` / `ZLIB`), `filestruct`, and **LZMA-alone**. Compiles to a single static **ARMv8.0-A (`cortex-a53`, no LSE)** `aarch64-unknown-linux-musl` binary that runs on stock Linux 4.1.52 / 4.19 as well as OpenWrt / ImmortalWrt.

> **Privacy by design**: Only board-level hardware identity (MAC, GPON SN, PCBA/Device SN, Board ID, PON/BOB type) and hardware calibration blobs (`GN2XL95_datas`, `scratchpad`, `pll_ppm_adj`, Broadcom `licenseA`/`licenseB`) are packed. User secrets and credentials (Web passwords, Wi-Fi PSKs, WPS PINs, `customer_sn`, `uuid`, TLS `newkey`, `zwave/*`, PPPoE/LOID in `psi`) are strictly excluded.

---

## 1. 64 KiB Fixed-Layout Binary Format (`factory.bin`)

Designed for a 64 KiB static UBI volume (`factory`, 1 PEB) and standard Linux `nvmem-layout` (`compatible = "fixed-layout"` — see [`dts/bcm685xx-factory-nvmem.dtsi`](dts/bcm685xx-factory-nvmem.dtsi)). Unused bytes are filled with `0xFF`.

| Offset | Size | Field | TEWA-1108V Source | FiberHome HG5382A3 Source | Sony NSD-G3000T Source |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x0000` | 256 B | Header (`magic`, `version=1`, `size=65536`, `payload_crc32`, `header_crc32`, `flags`, blob lengths, Unix timestamp, generator tag) | Auto-generated | Auto-generated | Auto-generated |
| `0x1000` | 6 B | `BASE_MAC` (raw 6 B `mac-base`) | `loader` uEnv `ethaddr` | JFFS2 `factory_conf` (placeholder MAC ignored) | `protect/mac_addr` / `mtd0` NVRAM |
| `0x1008` | 4 B | `MAC_COUNT` (LE `u32`) | `loader` uEnv `nummacaddrs` (default 10) | `factory_conf` `macnum` | `mtd0` NVRAM `ulNumMacAddrs` (default 11) |
| `0x1010` | 6 B | `EPON_MAC` (raw 6 B `mac-base`) | `loader` uEnv `ethaddr` | JFFS2 `factory_conf` | `protect/mac_addr` / `mtd0` NVRAM |
| `0x1020` | 16 B | `GPON_SN` (ASCII) | `loader` uEnv `gponsn` | `factory_conf` / `loader` | `protect/gpon_sn` |
| `0x1030` | 32 B | `DEVICE_SN` (ASCII) | `loader` uEnv `tyNASN` | `factory_conf` device SN | `protect/pcba_sn` / `mtd13` `pcbasn` |
| `0x1050` | 32 B | `DEVICE_SN_EXT` (ASCII) | `loader` uEnv `tyNASNE` | — | — |
| `0x1070` | 32 B | `BOARD_ID` (ASCII) | `loader` uEnv `boardid` | `loader` uEnv `boardid` (`968560REF`) | `mtd0` NVRAM `szBoardId` (`968580XREF`) |
| `0x1090` | 16 B | `DEVICE_MODEL` (ASCII) | `loader` uEnv `tyDeviceType` | `factory_conf` `ProductClass` (`HG5382A3`) | `NSD-G3000T` |
| `0x10A0` | 16 B | `TY_BOARD` (ASCII) | `loader` uEnv `tyBoard` | — | — |
| `0x10B0` | 16 B | `OUI` (ASCII) | `loader` uEnv `tymanufacturerOUI` | `factory_conf` `ManufacturerOUI` | — |
| `0x10C0` | 16 B | `SERIAL_HEAD` (ASCII) | `loader` uEnv `tySerialNumHead` | — | — |
| `0x10D0` | 16 B | `PON_TYPE` (ASCII) | `loader` uEnv `tyPONType` | `factory_conf` `pon_flag` | `scratchpad` `RdpaWanType` (`XGS`) |
| `0x10E0` | 16 B | `BOB_TYPE` (ASCII) | `loader` uEnv `tyBobType` | `factory_conf` `transceiver_type` | — |
| `0x10F0` | 32 B | `VOICE_BOARD` (ASCII) | `loader` uEnv `voiceboardid` | — | — |
| `0x1110` | 16 B | `MCB` (ASCII) | `loader` uEnv `MCB` | `loader` uEnv `MCB` | — |
| `0x1120` | 16 B | `MFG_DATE` (ASCII) | `data/manufacture_data` | `factory_conf` `factory_date` | — |
| `0x1130` | 16 B | `BOB_CHIPTYPE` (ASCII) | `bob/chiptype` | `table` `blob[0x30]` decoded ID (e.g. UX3361) | — |
| `0x1140` | 16 B | `BOB_BOSATYPE` (ASCII) | `bob/bosatype` | — | — |
| `0x1150` | 32 B | `BOB_FCSN` (ASCII) | `bob/fcsn` | `factory_conf` `transceiver_serial` | — |
| `0x1170` | 16 B | `TY_LOCATION` (ASCII) | `loader` uEnv `tyLocation` | — | — |
| `0x1180` | 32 B | `PLL_PPM_ADJ` (ASCII, `FLAG_PLL_PPM_ADJ = 1 << 8`) | — (`0xFF`) | — (`0xFF`) | `protect/pll_ppm_adj` |
| `0x2000` | 8 KiB | `BOSA_CAL` (optical calibration LUT) | `bob/GN2XL95_datas` | JFFS2 `table` (`fiberhomebdbob` cal blob) | — |
| `0x4000` | 8 KiB | `BOSA_CAL_BAK` (backup LUT) | `bob/GN2XL95_datas_backup` | — | — |
| `0x6000` | 8 KiB | `SCRATCHPAD` | `data/scratchpad` | — | `protect/scratchpad` |
| `0x8000` | 4 KiB | `LICENSE_A` | `data/licenses/licenseA*` | — | — |
| `0x9000` | 4 KiB | `LICENSE_B` | `data/licenses/licenseB*` | — | — |

---

## 2. Usage

### A. On-Router Live One-Shot Backup (`aarch64` static binary)

Auto-detects **Sony NSD-G3000T** (`mtd0 cferom` + `mtd13 pcbasn` + `mtd14 protect`/`sc_ft_data`), **TEWA-1108V stock** (`loader` + `bob`/`data`), or **OpenWrt** (`factory` static UBI volume):

```sh
# 1. Back up 64 KiB factory.bin directly on the router
./bcm685xx-factory backup -o /tmp/factory.bin

# 2. Also archive raw partition dumps AND unpack artifacts
./bcm685xx-factory backup -o /tmp/factory.bin \
    --raw-dir /tmp/stock-raw \
    --extract-dir /tmp/factory-unpacked
```

### B. Offline Build — Tianyi TEWA-1108V (`BCM68560_B1`)

```sh
# From separate dumps (or unpacked directories)
bcm685xx-factory build \
    --loader loader.bin \
    --bob bob.bin \
    --data data.bin \
    -o factory.bin

# From full NAND `image` MTD dump
bcm685xx-factory build --loader loader.bin --ubi-image mtd-image.bin -o factory.bin
```

### B2. Offline Build — FiberHome HG5382A3 (`BCM68560_B1`)

```sh
# From a single 256 MiB whole-NAND dump (auto-slices loader + OEM JFFS2 factory)
bcm685xx-factory build --board fiberhome-hg5382a3 \
    --nand-dump mtd0-brcmnand-full.bin \
    -o factory.bin

# Or from separate loader + OEM JFFS2 factory MTD dumps
bcm685xx-factory build \
    --loader mtd1_loader.bin \
    --oem-factory mtd4_factory.bin \
    -o factory.bin

# Inspect / unpack raw OEM JFFS2 `factory` partition
bcm685xx-factory unpack-jffs2 mtd4_factory.bin -o ./oem-factory-files/
```

### C. Offline Build — Sony NSD-G3000T (`BCM68580_B0`)

```sh
# From individual MTD / UBIFS dumps (or unpacked sc_ft_data directory)
bcm685xx-factory build --board sony-g3000t \
    --cferom mtd0-cferom.bin \
    --protect mtd14-protect.bin \
    --pcbasn mtd13-pcbasn.bin \
    -o factory.bin

# Or directly from a full 256 MiB NAND dump
bcm685xx-factory build --board sony-g3000t \
    --nand-dump sony-g3000t.data.bin \
    -o factory.bin
```

### D. Extract User-Local 10G PHY & SerDes Firmware (`extract-phy-fw`)

Zero proprietary firmware blobs are stored in git. Extract `bcm84891l_b0.bin` (294,720 B, BCM84891L B0 Blackfin B0) and `bcm6858_merlin.bin` (25,504 B, Merlin 10G Dual SerDes ucode) directly from your own stock Sony NSD-G3000T `vmlinux`, `filestruct_full.bin`, `mtd10 kfs_2`, or 256 MiB NAND dump:

```sh
bcm685xx-factory extract-phy-fw --input kfs_2.ubi -o ./phy-fw/
# Also accepts: vmlinux-2024.elf, vmlinux Image, vmlinux.lz, filestruct_full.bin, or 256 MiB NAND dump

# Copy to router /lib/firmware/brcm/ for standard Linux request_firmware()
cp ./phy-fw/bcm84891l_b0.bin ./phy-fw/bcm6858_merlin.bin /lib/firmware/brcm/
```

### E. Dry-Run Dump, Verify, Extract, and Unpack Raw UBIFS

```sh
bcm685xx-factory dump --board sony-g3000t --nand-dump sony-g3000t.data.bin
bcm685xx-factory inspect factory.bin
bcm685xx-factory extract factory.bin -o ./extracted/
bcm685xx-factory unpack-ubifs sc_ft_data.ubifs -o ./sc_ft_data/
```

---

## 3. Building

```sh
# Host build & tests
cargo test --offline
cargo build --release --offline

# Static ARMv8.0-A (cortex-a53, zero LSE) router binary
cargo build --release --offline --target aarch64-unknown-linux-musl
```

## License

Licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See [LICENSE](LICENSE).
