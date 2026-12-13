Samsung Galaxy A55 5G (SM-A556E / A556EXXUIEZJ1) - Kernel Build Workspace
========================================================================

Status build: BERHASIL
  Kernel     : Linux 6.1.162-android14-11
  Target     : //projects/s5e8845:s5e8845_user_dist (Bazel/Kleaf, Exynos s5e8845)
  Toolchain  : Samsung OSS clang-r487747c (Android clang 17.0.2, LLD 17.0.2)
  Hasil      : out/dist/a556e-user/
               Image, boot.img, vendor_boot.img, dtbo.img, dtb.img,
               s5e8845.dtb, 270 modul .ko, System.map, vmlinux, dll.

Struktur:
  sources/kernel/     Arsip OSS asli: Kernel.tar.gz, Platform.tar.gz
  sources/device/     Arsip OSS per model + overlay A556EXXUIEZJ1_kernel.tar.gz
  toolchains/
    archives/         Arsip toolchain OSS (toolchain.tar.gz, update Galaxy-A55)
    extracted/        Symlink ke toolchain yang sudah diekstrak di workspace/
  workspace/          Build workspace Kleaf (kernel + build/external/prebuilts/tools)
  scripts/            Script build & helper
  out/
    logs/             Log build (build_a556e.log)
    dist/a556e-user/  Hasil build
  dist -> out/dist/a556e-user

Penempatan toolchain:
  Kleaf mewajibkan toolchain berada di root workspace, jadi isi
  toolchains/archives/toolchain.tar.gz diekstrak ke:
    workspace/build, workspace/external, workspace/prebuilts, workspace/tools
  Arsip aslinya tetap disimpan di toolchains/archives/.
  Ekstrak ulang bila perlu:
    bash scripts/extract_toolchain.sh
  Cek cepat: toolchains/extracted/* -> ../../workspace/*

Build:
  bash scripts/build_a556e.sh          # foreground
  bash scripts/build_a556e_bg.sh       # background + log, aman dari disconnect

Target manual:
  cd workspace
  tools/bazel run --nocheck_bzl_visibility --config=stamp --sandbox_debug \
    --verbose_failures //projects/s5e8845:s5e8845_user_dist \
    -- --dist_dir "$PWD/../out/dist/a556e-user"

Catatan:
  - Overlay A556EXXUIEZJ1 (dts a55x, defconfig, firmware) sudah diterapkan ke
    workspace/kernel dan workspace/prebuilts.
  - workspace/out/bazel berisi cache Bazel; jangan dihapus jika ingin build
    incremental.
  - Host ini aarch64 sedangkan toolchain OSS Samsung berupa binary x86_64,
    sehingga dijalankan lewat qemu-x86_64 (binfmt). Build penuh butuh waktu lama.
