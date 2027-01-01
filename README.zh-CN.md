<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
> 🌐 语言切换：**简体中文** | [English](README.md)

# bcm685xx-factory — Broadcom BCM685xx 原厂板级数据备份、提取与构建工具

100% 纯 Rust 源码实现的 `factory.bin`（64 KiB 统一板级硬件身份与光校准分区）备份、解析、生成与校验工具，面向运行 OpenWrt / ImmortalWrt 的 **Broadcom BCM685xx** 光网关设备：

- **天翼 TEWA-1108V（`BCM68560_B1`）** — 解析 Broadcom U-Boot `loader` `uEnv` + `bob` / `data` UBIFS 卷
- **烽火 HG5382A3（`BCM68560_B1`, `968560REF`）** — 解析 Broadcom U-Boot `loader` `uEnv`（`0x0B5000`）+ 原厂 JFFS2 `factory` MTD（`table` UX3361 / `fiberhomebdbob` 光校准表 + `factory_conf` UCI 身份信息）
- **索尼 NSD-G3000T / MARINER（`BCM68580_B0`, `968580XREF`）** — 解析 Broadcom CFE `mtd0` `NVRAM_DATA`（`0x010580` + `"nVrAmDaT"` 镜像）+ `mtd13` `pcbasn` + `mtd14` `protect`（`sc_ft_data` UBI/UBIFS），并内置零闭源 `extract-phy-fw` 10G PHY/SerDes 固件提取器

**零外部运行依赖**：内建纯 Rust 解析器，直接支持 Broadcom BCA `uEnv`、`NVRAM_DATA`、`SCFLMAPOK` 闪存映射、完整 NAND **UBI** 容器、**UBIFS** 卷（`NONE`/`LZO1X`/`ZLIB`）、CRC 校验的 **JFFS2** 分区（`NONE`/`ZERO`/`RTIME`/`ZLIB`）、`filestruct` 与 **LZMA-alone**。可编译为单文件静态 **ARMv8.0-A（`cortex-a53`，零 LSE）** `aarch64-unknown-linux-musl` 二进制，同时兼容原厂 Linux 4.1.52 / 4.19 与 OpenWrt / ImmortalWrt。

> 🔒 **隐私安全设计**：仅打包板级硬件身份（MAC、GPON SN、设备/PCBA SN、Board ID、PON/BOSA 型号）与硬件校准参数（`GN2XL95_datas` / `fiberhomebdbob`、`scratchpad`、`pll_ppm_adj`、Broadcom `licenseA`/`licenseB`）。所有用户隐私与敏感凭据（管理密码、Wi-Fi 密码、WPS PIN、`customer_sn`、`uuid`、TLS 私钥 `newkey`、`zwave/*`、以及 `psi` 中的 PPPoE/LOID 账号密码）均**严格排除**，绝不写入 `factory.bin`。

---

## 一、64 KiB 固定偏移二进制布局（`factory.bin`）

专为 64 KiB 静态 UBI 卷（`factory`，仅占 1 个 PEB）与标准 Linux `nvmem-layout`（`compatible = "fixed-layout"`，参见 [`dts/bcm685xx-factory-nvmem.dtsi`](dts/bcm685xx-factory-nvmem.dtsi)）设计；未使用字节统一填充 `0xFF`。

| 偏移 | 长度 | 字段名 | 天翼 TEWA-1108V 来源 | 烽火 HG5382A3 来源 | 索尼 NSD-G3000T 来源 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x0000` | 256 B | 文件头（`magic`, `version=1`, `size=65536`, `payload_crc32`, `header_crc32`, `flags`, 各段长度、时间戳与生成器标识） | 自动生成 | 自动生成 | 自动生成 |
| `0x1000` | 6 B | `BASE_MAC`（原始 6 字节基准 MAC） | `loader` uEnv `ethaddr` | JFFS2 `factory_conf`（排除原厂占位 MAC） | `protect/mac_addr` / `mtd0` NVRAM |
| `0x1008` | 4 B | `MAC_COUNT`（小端 `u32`） | `loader` uEnv `nummacaddrs`（默认 10） | `factory_conf` `macnum` | `mtd0` NVRAM `ulNumMacAddrs`（默认 11） |
| `0x1010` | 6 B | `EPON_MAC`（原始 6 字节 MAC） | `loader` uEnv `ethaddr` | JFFS2 `factory_conf` | `protect/mac_addr` / `mtd0` NVRAM |
| `0x1020` | 16 B | `GPON_SN`（ASCII） | `loader` uEnv `gponsn` | `factory_conf` / `loader` | `protect/gpon_sn` |
| `0x1030` | 32 B | `DEVICE_SN`（ASCII） | `loader` uEnv `tyNASN` | `factory_conf` 设备 SN | `protect/pcba_sn` / `mtd13` `pcbasn` |
| `0x1050` | 32 B | `DEVICE_SN_EXT`（ASCII） | `loader` uEnv `tyNASNE` | — | — |
| `0x1070` | 32 B | `BOARD_ID`（ASCII） | `loader` uEnv `boardid` | `loader` uEnv `boardid`（`968560REF`） | `mtd0` NVRAM `szBoardId`（`968580XREF`） |
| `0x1090` | 16 B | `DEVICE_MODEL`（ASCII） | `loader` uEnv `tyDeviceType` | `factory_conf` `ProductClass`（`HG5382A3`） | `NSD-G3000T` |
| `0x10A0` | 16 B | `TY_BOARD`（ASCII） | `loader` uEnv `tyBoard` | — | — |
| `0x10B0` | 16 B | `OUI`（ASCII） | `loader` uEnv `tymanufacturerOUI` | `factory_conf` `ManufacturerOUI` | — |
| `0x10C0` | 16 B | `SERIAL_HEAD`（ASCII） | `loader` uEnv `tySerialNumHead` | — | — |
| `0x10D0` | 16 B | `PON_TYPE`（ASCII） | `loader` uEnv `tyPONType` | `factory_conf` `pon_flag` | `scratchpad` `RdpaWanType`（`XGS`） |
| `0x10E0` | 16 B | `BOB_TYPE`（ASCII） | `loader` uEnv `tyBobType` | `factory_conf` `transceiver_type` | — |
| `0x10F0` | 32 B | `VOICE_BOARD`（ASCII） | `loader` uEnv `voiceboardid` | — | — |
| `0x1110` | 16 B | `MCB`（ASCII） | `loader` uEnv `MCB` | `loader` uEnv `MCB` | — |
| `0x1120` | 16 B | `MFG_DATE`（ASCII） | `data/manufacture_data` | `factory_conf` `factory_date` | — |
| `0x1130` | 16 B | `BOB_CHIPTYPE`（ASCII） | `bob/chiptype` | `table` `blob[0x30]` 解码芯片 ID（如 UX3361） | — |
| `0x1140` | 16 B | `BOB_BOSATYPE`（ASCII） | `bob/bosatype` | — | — |
| `0x1150` | 32 B | `BOB_FCSN`（ASCII） | `bob/fcsn` | `factory_conf` `transceiver_serial` | — |
| `0x1170` | 16 B | `TY_LOCATION`（ASCII） | `loader` uEnv `tyLocation` | — | — |
| `0x1180` | 32 B | `PLL_PPM_ADJ`（ASCII，`FLAG_PLL_PPM_ADJ = 1 << 8`） | —（`0xFF`） | —（`0xFF`） | `protect/pll_ppm_adj` |
| `0x2000` | 8 KiB | `BOSA_CAL`（主光校准查找表） | `bob/GN2XL95_datas` | JFFS2 `table`（`fiberhomebdbob` 校准块） | — |
| `0x4000` | 8 KiB | `BOSA_CAL_BAK`（备用光校准表） | `bob/GN2XL95_datas_backup` | — | — |
| `0x6000` | 8 KiB | `SCRATCHPAD` | `data/scratchpad` | — | `protect/scratchpad` |
| `0x8000` | 4 KiB | `LICENSE_A` | `data/licenses/licenseA*` | — | — |
| `0x9000` | 4 KiB | `LICENSE_B` | `data/licenses/licenseB*` | — | — |

---

## 二、使用指南

### A. 路由器本机一键在线备份（`aarch64` 静态二进制）

自动识别 **索尼 NSD-G3000T**、**天翼 TEWA-1108V 原厂**、**烽火 HG5382A3** 或已刷入的 **OpenWrt**（直接读取静态 `factory` UBI 卷）：

```sh
# 1. 直接在路由器上生成 64 KiB factory.bin
./bcm685xx-factory backup -o /tmp/factory.bin

# 2. 同时归档原始分区镜像并解包各校准文件
./bcm685xx-factory backup -o /tmp/factory.bin \
    --raw-dir /tmp/stock-raw \
    --extract-dir /tmp/factory-unpacked
```

### B. 电脑端离线生成 — 天翼 TEWA-1108V（`BCM68560_B1`）

```sh
# 方式 1：使用单独导出的分区（或已解包的文件夹）
bcm685xx-factory build \
    --loader loader.bin \
    --bob bob.bin \
    --data data.bin \
    -o factory.bin

# 方式 2：直接从完整的 `image` UBI MTD 备份中自动提取
bcm685xx-factory build --loader loader.bin --ubi-image mtd-image.bin -o factory.bin
```

### C. 电脑端离线生成 — 烽火 HG5382A3（`BCM68560_B1`）

```sh
# 方式 1：直接从 256 MiB 整片 NAND 备份自动切分并生成（最省心）
bcm685xx-factory build --board fiberhome-hg5382a3 \
    --nand-dump mtd0-brcmnand-full.bin \
    -o factory.bin

# 方式 2：使用单独备份的 loader + 原厂 JFFS2 factory 分区
bcm685xx-factory build --board fiberhome-hg5382a3 \
    --loader mtd1-loader.bin \
    --oem-factory mtd4-factory.bin \
    -o factory.bin

# 查看 / 解包原厂 JFFS2 `factory` 分区内的原始文件
bcm685xx-factory unpack-jffs2 mtd4-factory.bin -o ./oem-factory-files/
```

### D. 电脑端离线生成 — 索尼 NSD-G3000T（`BCM68580_B0`）

```sh
# 方式 1：使用单独备份的 MTD / UBIFS 文件（或已解包的 sc_ft_data 目录）
bcm685xx-factory build --board sony-g3000t \
    --cferom mtd0-cferom.bin \
    --protect mtd14-protect.bin \
    --pcbasn mtd13-pcbasn.bin \
    -o factory.bin

# 方式 2：直接从 256 MiB 整片 NAND 备份生成
bcm685xx-factory build --board sony-g3000t \
    --nand-dump sony-g3000t.data.bin \
    -o factory.bin
```

### E. 提取索尼 NSD-G3000T 10G PHY 与 SerDes 固件（`extract-phy-fw`）

本开源项目仓库不存放任何专有固件。使用以下命令即可直接从你自己的原厂 `vmlinux`、`filestruct_full.bin`、`mtd10 kfs_2` 或 256 MiB 整片备份中提取 `bcm84891l_b0.bin`（294,720 字节，BCM84891L B0 万兆电口 PHY）与 `bcm6858_merlin.bin`（25,504 字节，Merlin 10G 双 SerDes 微码）：

```sh
bcm685xx-factory extract-phy-fw --input kfs_2.ubi -o ./phy-fw/
# 也直接支持输入：vmlinux-2024.elf、vmlinux Image、vmlinux.lz、filestruct_full.bin 或 256 MiB 整片 NAND 备份

# 将提取出的固件复制到路由器的 /lib/firmware/brcm/，内核将通过标准 request_firmware() 自动加载
scp ./phy-fw/bcm84891l_b0.bin ./phy-fw/bcm6858_merlin.bin root@192.168.1.1:/lib/firmware/brcm/
```

### F. 预演检查、校验与底层解包工具

```sh
# 只读预演解析（不生成文件，适合先确认识别结果）
bcm685xx-factory dump --board sony-g3000t --nand-dump sony-g3000t.data.bin

# 校验已生成的 factory.bin 的双 CRC32 并打印所有可读硬件字段
bcm685xx-factory inspect factory.bin

# 将 factory.bin 内的各校准块解包导出到目录
bcm685xx-factory extract factory.bin -o ./extracted/

# 解包原始 UBIFS 镜像
bcm685xx-factory unpack-ubifs sc_ft_data.ubifs -o ./sc_ft_data/
```

---

## 三、自行编译与测试

```sh
# 宿主机编译与单元测试
cargo test --offline
cargo build --release --offline

# 编译路由器端静态 ARMv8.0-A（cortex-a53，无 LSE）二进制
cargo build --release --offline --target aarch64-unknown-linux-musl
```

## 开源协议

遵循 **GNU General Public License v2.0 or later**（`GPL-2.0-or-later`）。详见 [LICENSE](LICENSE)。
