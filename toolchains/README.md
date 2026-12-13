# Toolchains

Isi repo ini hanya **toolchain yang sudah diekstrak** — tidak ada file
`.zip`, `.tar.gz`, atau `.tgz`.

- `ndk/android-ndk-r27c/` — Android NDK r27c (dipakai untuk `ksud`).
- `extracted/` — symlink ke komponen toolchain di dalam workspace hasil
  `setup.sh`:
  - `build`      -> `../../workspace/build`
  - `external`   -> `../../workspace/external`
  - `prebuilts`  -> `../../workspace/prebuilts`
  - `tools`      -> `../../workspace/tools`

`build/`, `external/` dan `tools/` berasal dari `extras/workspace/`,
sedangkan `prebuilts/` berasal dari repo `a55x-prebuilts`.  Symlink di
atas hanya untuk memudahkan inspeksi; tidak ada duplikasi isi.

Arsip sumber (`toolchain.tar.gz`, `ndk.zip`) **tidak** disimpan di repo.
Kalau perlu membuat ulang `workspace/`, unduh arsip resmi Samsung lalu
jalankan:

```sh
./scripts/extract_toolchain.sh /path/to/toolchain.tar.gz
```
