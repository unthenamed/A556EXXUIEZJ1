# A556EXXUIEZJ1 — workspace build kernel Galaxy A55 5G

Repo tunggal berisi workspace yang **sudah diekstrak dan diintegrasikan**
sehingga bisa langsung di-build. Tidak ada file arsip (`.zip`, `.tar.gz`,
`.tgz`) dan tidak ada hasil build (`out/`).

- Perangkat : Samsung Galaxy A55 5G (`SM-A556E` / `a55x` / `S5E8845`)
- Kernel    : `6.1.162-android14-11`
- Firmware  : `A556EXXUIEZJ1`
- Target    : `//projects/s5e8845:s5e8845_user_dist`

## Isi repo

| Path | Keterangan |
|------|------------|
| `workspace/kernel/` | Source kernel OSS yang sudah diintegrasikan |
| `workspace/prebuilts/` | Prebuilts Kleaf (clang, JDK, NDK r23, build-tools) |
| `workspace/build/`, `workspace/external/`, `workspace/tools/` | Komponen Kleaf |
| `workspace/projects/`, `workspace/WORKSPACE` | Konfigurasi target build |
| `toolchains/ndk/android-ndk-r27c/` | NDK r27c untuk membangun `ksud` |
| `toolchains/extracted/` | Symlink ke komponen toolchain di workspace |
| `sources/` | Source vendor hasil ekstrak (platform + DTS) |
| `third_party/KernelSU-Next-Samsung/` | Integrasi KernelSU (kernel + userspace) |
| `samtimer/` | Tool exploit/`ksud` untuk KernelSU |
| `scripts/` | Skrip build |

## Clone

```bash
git clone git@github.com:unthenamed/A556EXXUIEZJ1.git
cd A556EXXUIEZJ1
./setup.sh
```

## File besar

GitHub menolak file ≥ 100 MiB. File seperti `clang`, `libLLVM`, `liblldb`,
`libclang-cpp`, dan `jdk/.../modules` disimpan sebagai potongan 90 MiB
(`<path>.part-NNNN`) beserta:

- `large-files.manifest` — sha256, ukuran, dan mode setiap file asli
- `hydrate.sh` — menyatukan kembali dan memverifikasi file
- `.gitignore` — mengabaikan file hasil hydrate agar `git status` bersih

`setup.sh` menjalankan `hydrate.sh` otomatis. Manual:

```bash
./hydrate.sh
```

## Build

```bash
./setup.sh
./scripts/build_a556e.sh
```

Hasil build ditulis ke `out/dist/a556e-user/` (tidak masuk repo).

### KernelSU (LKM)

`third_party/KernelSU-Next-Samsung` berisi integrasi KernelSU. Modul
`kernelsu.ko` dibangun terpisah sebagai LKM:

```bash
./scripts/build_kernelsu_lkm.sh
```

`ksud` dibangun dengan NDK r27c di `toolchains/ndk/android-ndk-r27c`.

## Catatan

- Semua arsip OSS (kernel, platform, toolchain, NDK) sudah diekstrak;
  yang disimpan hanya isi hasil ekstrak, tanpa duplikat arsip.
- Hasil build (`out/`, `workspace/out/`, `dist/`) diabaikan oleh git.
