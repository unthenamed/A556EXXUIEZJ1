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
| `third_party/KernelSU-Next-Samsung/` | Submodule: `unthenamed/KernelSU-Next-Samsung` — integrasi KernelSU |
| `samtimer/` | Submodule: `unthenamed/samtimer-a556e` — tool exploit/`ksud` |
| `scripts/` | Skrip build |

## Clone

```bash
git clone --recurse-submodules git@github.com:unthenamed/A556EXXUIEZJ1.git
cd A556EXXUIEZJ1
./setup.sh
```

Jika repo sudah terlanjur di-clone tanpa submodule:

```bash
git submodule update --init --recursive
```

## Submodule

Dua bagian adalah repo terpisah dan di-pin ke commit tertentu:

| Submodule | Repo | Branch |
|-----------|------|--------|
| `samtimer/` | `unthenamed/samtimer-a556e` | `main` |
| `third_party/KernelSU-Next-Samsung/` | `unthenamed/KernelSU-Next-Samsung` | `a556e` |

Alur update:

```bash
# ubah + push di repo submodule
cd samtimer
git add -A && git commit -m "..." && git push
cd ..

# perbarui pin di repo utama lalu push
git add samtimer
git commit -m "Update samtimer"
git push
```

Atau tarik versi terbaru dari branch yang terpasang:

```bash
git submodule update --remote --merge
git add samtimer third_party/KernelSU-Next-Samsung
git commit -m "Update submodules"
git push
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

### KernelSU + SUSFS + manager

`third_party/KernelSU-Next-Samsung` berisi integrasi KernelSU
(submodule, branch `a556e`). Semua modul dibangun dari source/objtree
OSS ini sendiri (tidak memakai prebuilt pihak lain), memakai `.config`
dan `Module.symvers` hasil build Kleaf:

```bash
./scripts/build_kernelsu_lkm.sh   # kernelsu.ko (cert + package manager)
./scripts/build_susfs_lkm.sh      # android14-6.1_susfs_guard_lkm.ko
./scripts/build_ksud.sh           # ksud + kedua LKM ter-embed
./scripts/build_manager.sh        # manager APK (rename + sign)
```

`build_ksud.sh` men-stage kedua LKM dari `out/dist/a556e-user/` saat
compile lalu menghapusnya lagi, jadi repo KernelSU tidak menyimpan `.ko`
hasil build. Yang tetap ada di sana hanya binary runtime upstream
(`busybox`, `waitsys`, `bootctl`) dan `gradle-wrapper.jar`.

Identitas manager (paket acak + label netral) tetap, lihat
`scripts/a556e-spoof.env`. Semua material signing manager bersifat
**publik** dan ada di `scripts/certs/`: `manager-cert.der`,
`manager-cert.env` (SHA-256 `fb0cd35d…`, 376 byte),
`a556e-manager.jks`, dan `credentials.env`. `kernelsu.ko` dikompilasi
dengan `KSU_NEXT_MANAGER_SIZE`/`KSU_NEXT_MANAGER_HASH` dari cert
tersebut, jadi APK manager harus ditandatangani dengan key yang sama.
Karena private key ikut publik, siapa pun bisa membuat APK manager yang
dikenali kernel; jangan pakai key ini untuk hal lain.
`build_manager.sh` memverifikasi hash cert APK terhadap nilai itu.

`scripts/build_manager.sh` membutuhkan SDK Android di
`/root/android-sdk` (platform 36, build-tools 36.1.0, NDK 29, CMake
3.22.1) dan JDK 21. `ksud` dibangun dengan NDK r27c di
`toolchains/ndk/android-ndk-r27c`.

`ksud late-load` memuat `kernelsu.ko` lalu mencoba
`susfs_guard_lkm.ko`. Di Samsung (RKP/KDP pada EL2) guard tersebut
**tidak dimuat**: `patch_memory.c`-nya menulis `.rodata` lewat fixmap
(`security_hook_heads`/`selinux_hooks`) yang ditolak EL2 dan me-reset
device. `susfsd::load()` melewati guard di perangkat Samsung, dan
`susfs_guard_lkm.ko` sendiri sekarang mengembalikan `-EOPNOTSUPP` sebelum
menyentuh fixmap sehingga gagal dengan bersih bila dipanggil langsung.
KernelSU tetap berjalan (memakai kprobe/tanpa patch teks); fitur kernel
SUSFS (hiding path/mount) tidak aktif sampai guard punya fallback non-fixmap.
`samtimer/stage.sh` memasang APK manager sebelum menjalankan rantai.

## Catatan

- Semua arsip OSS (kernel, platform, toolchain, NDK) sudah diekstrak;
  yang disimpan hanya isi hasil ekstrak, tanpa duplikat arsip.
- Hasil build (`out/`, `workspace/out/`, `dist/`) diabaikan oleh git.
