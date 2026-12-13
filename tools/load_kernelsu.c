// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal userspace loader for kernelsu.ko on kernels that do not export
 * every symbol the module imports.
 *
 * The official KernelSU-Next LKM flow (userspace/ksuinit) rewrites each
 * SHN_UNDEF symbol in the relocatable module to SHN_ABS with the address
 * found in /proc/kallsyms, then calls init_module(2).  The kernel module
 * loader then treats those symbols as absolute addresses and never consults
 * __ksymtab, so unexported symbols such as path_umount, task_work_add,
 * init_mm or __tracepoint_sys_enter can be used.
 *
 * This is a small, dependency-free implementation of that flow.  Build a
 * static aarch64 binary and run it from a temproot shell:
 *
 *   aarch64-linux-gnu-gcc -O2 -static -s -o load_kernelsu load_kernelsu.c
 *   ./load_kernelsu --params 'allow_shell=1' kernelsu.ko
 *
 * Use --dry-run --kallsyms System.map to validate the patching on a host.
 */

#define _GNU_SOURCE

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef SYS_init_module
#define SYS_init_module 105
#endif
#ifndef SYS_finit_module
#define SYS_finit_module 273
#endif

#define DEFAULT_OUT "/data/local/tmp/kernelsu.patched.ko"

struct pending {
	const char *name;
	Elf64_Sym *sym;
	uint64_t addr;
	int found;
};

static void die(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static void warn(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static void *xmalloc(size_t size)
{
	void *p = malloc(size ? size : 1);

	if (!p)
		die("out of memory allocating %zu bytes", size);
	return p;
}

static uint8_t *read_file(const char *path, size_t *out_len)
{
	int fd;
	struct stat st;
	uint8_t *buf;
	size_t done = 0;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		die("open %s: %s", path, strerror(errno));

	if (fstat(fd, &st) < 0)
		die("fstat %s: %s", path, strerror(errno));

	if (st.st_size <= 0)
		die("%s: empty file", path);

	buf = xmalloc((size_t)st.st_size + 1);

	while (done < (size_t)st.st_size) {
		ssize_t n = read(fd, buf + done, (size_t)st.st_size - done);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			die("read %s: %s", path, strerror(errno));
		}
		if (n == 0)
			die("%s: short read", path);
		done += (size_t)n;
	}

	close(fd);
	buf[done] = 0;
	*out_len = done;
	return buf;
}

static void write_all(int fd, const uint8_t *buf, size_t len)
{
	size_t done = 0;

	while (done < len) {
		ssize_t n = write(fd, buf + done, len - done);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			die("write: %s", strerror(errno));
		}
		done += (size_t)n;
	}
}

static void print_vermagic(const uint8_t *buf, const Elf64_Shdr *sh,
			   unsigned int shnum, const char *shstr)
{
	unsigned int i;

	for (i = 0; i < shnum; i++) {
		const char *name = shstr + sh[i].sh_name;
		const uint8_t *p, *end;
		size_t left;

		if (strcmp(name, ".modinfo") != 0)
			continue;

		p = buf + sh[i].sh_offset;
		end = p + sh[i].sh_size;
		for (left = (size_t)(end - p); left > 0;) {
			size_t n = strnlen((const char *)p, left);
			const char *s = (const char *)p;

			if (n >= 9 && !strncmp(s, "vermagic=", 9)) {
				printf("module vermagic: %s\n", s);
				return;
			}
			if (n == left)
				break;
			p += n + 1;
			left -= n + 1;
		}
	}
}

static void print_uname(void)
{
	struct utsname u;

	if (uname(&u) == 0)
		printf("running kernel:  %s\n", u.release);
}

static int resolve_symbols(const char *path, struct pending *p, int n)
{
	FILE *f;
	char line[2048];
	int found = 0;

	f = fopen(path, "r");
	if (!f)
		die("open %s: %s", path, strerror(errno));

	while (found < n && fgets(line, sizeof(line), f)) {
		unsigned long long addr;
		char type;
		char name[256];
		int i;

		if (sscanf(line, "%llx %c %255s", &addr, &type, name) != 3)
			continue;

		/* kptr_restrict=2 hides every address as zero. */
		if (addr == 0)
			continue;

		for (i = 0; i < n; i++) {
			if (p[i].found || strcmp(p[i].name, name) != 0)
				continue;
			p[i].addr = (uint64_t)addr;
			p[i].found = 1;
			found++;
		}
	}

	if (ferror(f))
		die("read %s: %s", path, strerror(errno));

	fclose(f);
	return found;
}

static int run_shell(void)
{
	execl("/system/bin/sh", "sh", "-i", NULL);
	execl("/bin/sh", "sh", "-i", NULL);
	warn("exec shell failed: %s", strerror(errno));
	return 1;
}

static int call_init_module(uint8_t *buf, size_t len, const char *params)
{
	long ret;

	errno = 0;
	ret = syscall(SYS_init_module, buf, len, params);
	if (ret == 0)
		return 0;

	warn("init_module failed: %s (%d)", strerror(errno), errno);
	return -1;
}

static int call_finit_module(uint8_t *buf, size_t len, const char *params,
			     const char *outpath)
{
	int fd;
	long ret;

	fd = open(outpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0) {
		warn("open %s: %s", outpath, strerror(errno));
		return -1;
	}

	write_all(fd, buf, len);
	close(fd);

	fd = open(outpath, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		warn("open %s: %s", outpath, strerror(errno));
		return -1;
	}

	errno = 0;
	ret = syscall(SYS_finit_module, fd, params, 0);
	if (ret < 0)
		warn("finit_module failed: %s (%d)", strerror(errno), errno);

	close(fd);
	return ret == 0 ? 0 : -1;
}

int main(int argc, char **argv)
{
	const char *ko_path = NULL;
	const char *kallsyms = "/proc/kallsyms";
	const char *params = "";
	const char *outpath = DEFAULT_OUT;
	int dry_run = 0;
	int shell = 0;

	int i;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--dry-run")) {
			dry_run = 1;
		} else if (!strcmp(argv[i], "--shell")) {
			shell = 1;
		} else if (!strcmp(argv[i], "--kallsyms") && i + 1 < argc) {
			kallsyms = argv[++i];
		} else if (!strcmp(argv[i], "--params") && i + 1 < argc) {
			params = argv[++i];
		} else if (!strcmp(argv[i], "--out") && i + 1 < argc) {
			outpath = argv[++i];
		} else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			printf("usage: %s [--dry-run] [--shell] [--kallsyms FILE] "
			       "[--params STR] [--out FILE] kernelsu.ko\n",
			       argv[0]);
			return 0;
		} else if (argv[i][0] == '-') {
			die("unknown option: %s", argv[i]);
		} else if (!ko_path) {
			ko_path = argv[i];
		} else {
			die("unexpected argument: %s", argv[i]);
		}
	}

	if (!ko_path)
		die("usage: %s [--dry-run] [--shell] [--kallsyms FILE] "
		    "[--params STR] [--out FILE] kernelsu.ko", argv[0]);

	size_t len;
	uint8_t *buf = read_file(ko_path, &len);
	Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
	Elf64_Shdr *sh;
	Elf64_Shdr *symsh = NULL;
	Elf64_Shdr *strsh;
	const char *shstr;
	const char *strtab;
	Elf64_Sym *syms;
	size_t symcount;
	struct pending *p;
	int n = 0;
	int found;
	int patched = 0;
	int unresolved = 0;

	if (len < sizeof(*eh) || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0)
		die("%s: not an ELF file", ko_path);
	if (eh->e_ident[EI_CLASS] != ELFCLASS64)
		die("%s: not ELF64", ko_path);
	if (eh->e_type != ET_REL)
		die("%s: not a relocatable object (e_type=%u)", ko_path,
		    eh->e_type);
	if (eh->e_machine != EM_AARCH64)
		warn("warning: e_machine=%u, expected EM_AARCH64", eh->e_machine);
	if (!eh->e_shoff || eh->e_shentsize != sizeof(Elf64_Shdr))
		die("%s: unsupported section header layout", ko_path);
	if (eh->e_shoff + (uint64_t)eh->e_shnum * eh->e_shentsize > len)
		die("%s: section headers past end of file", ko_path);

	sh = (Elf64_Shdr *)(buf + eh->e_shoff);
	unsigned int shnum = eh->e_shnum ? eh->e_shnum : (unsigned int)sh[0].sh_size;

	if (eh->e_shstrndx >= shnum)
		die("%s: bad shstrndx", ko_path);
	if (sh[eh->e_shstrndx].sh_offset + sh[eh->e_shstrndx].sh_size > len)
		die("%s: shstrtab past end of file", ko_path);
	shstr = (const char *)(buf + sh[eh->e_shstrndx].sh_offset);

	for (i = 0; i < (int)shnum; i++) {
		if (sh[i].sh_type == SHT_SYMTAB) {
			symsh = &sh[i];
			break;
		}
	}
	if (!symsh)
		die("%s: no .symtab", ko_path);
	if (symsh->sh_link >= shnum)
		die("%s: bad .symtab sh_link", ko_path);
	if (symsh->sh_entsize != sizeof(Elf64_Sym))
		die("%s: unexpected symbol entry size", ko_path);
	if (symsh->sh_offset + symsh->sh_size > len)
		die("%s: .symtab past end of file", ko_path);

	strsh = &sh[symsh->sh_link];
	if (strsh->sh_offset + strsh->sh_size > len)
		die("%s: .strtab past end of file", ko_path);
	strtab = (const char *)(buf + strsh->sh_offset);
	syms = (Elf64_Sym *)(buf + symsh->sh_offset);
	symcount = symsh->sh_size / sizeof(Elf64_Sym);

	p = xmalloc(symcount * sizeof(*p));

	for (i = 1; i < (int)symcount; i++) {
		const char *name;

		if (syms[i].st_shndx != SHN_UNDEF)
			continue;
		if (syms[i].st_name == 0 || syms[i].st_name >= strsh->sh_size)
			continue;
		name = strtab + syms[i].st_name;
		if (!name[0] || name[0] == '\0')
			continue;
		if (!strnlen(name, strsh->sh_size - syms[i].st_name))
			continue;
		p[n].name = name;
		p[n].sym = &syms[i];
		n++;
	}

	printf("module:           %s\n", ko_path);
	print_vermagic(buf, sh, shnum, shstr);
	print_uname();
	printf("undefined syms:   %d\n", n);
	printf("kallsyms source:  %s\n", kallsyms);

	found = resolve_symbols(kallsyms, p, n);

	for (i = 0; i < n; i++) {
		if (p[i].found) {
			p[i].sym->st_shndx = SHN_ABS;
			p[i].sym->st_value = p[i].addr;
			patched++;
		} else {
			warn("unresolved: %s", p[i].name);
			unresolved++;
		}
	}

	printf("resolved:         %d/%d\n", found, n);
	printf("patched SHN_ABS:  %d\n", patched);

	if (unresolved)
		warn("%d symbol(s) left undefined for the kernel to resolve; "
		     "if they are not exported, the load will fail",
		     unresolved);

	if (dry_run) {
		printf("dry run, not loading\n");
		return unresolved ? 2 : 0;
	}

	if (found == 0 && n > 0) {
		warn("no symbol addresses were readable from %s", kallsyms);
		warn("try: echo 0 > /proc/sys/kernel/kptr_restrict");
		return 1;
	}

	if (call_init_module(buf, len, params) == 0) {
		printf("kernelsu.ko loaded via init_module\n");
		return shell ? run_shell() : 0;
	}

	warn("retrying via finit_module with patched copy at %s", outpath);
	if (call_finit_module(buf, len, params, outpath) == 0) {
		printf("kernelsu.ko loaded via finit_module\n");
		return shell ? run_shell() : 0;
	}

	warn("load failed; check dmesg for the kernel's reason");
	return 1;
}
