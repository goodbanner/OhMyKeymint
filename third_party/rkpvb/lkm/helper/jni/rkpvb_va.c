// rkpvb_va - resolve the runtime VA of i2d_ASN1_OCTET_STRING in the zygote's
// conscrypt libcrypto.so, so the kernel module can set a hardware breakpoint
// there. The VA is identical in every app forked from zygote64 (APEX libs are
// loaded once in zygote and inherited copy-on-write), so reading zygote64's own
// maps gives the address Duck Detector will use too.
//
// Usage:
//   rkpvb_va                 -> find zygote64, print the symbol VA as hex
//   rkpvb_va <pid>           -> use this pid's maps instead of zygote64
//   rkpvb_va --sym <name>    -> resolve a different symbol (default below)
//   rkpvb_va --ko <file>     -> describe a kernel object: KO_ARCH, KO_NAME and
//                               KO_VERMAGIC lines, for the loader's install check
//                               of an object built in a fork (docs/custom-lkm.md)
//   rkpvb_va --kimg / --kver / --ko-vermagic
//                            -> the kernel in a boot image, its release and
//                               module vermagic, and an object copy with that
//                               vermagic (rkpvb_kimg.c; rkpvb_lkm.sh make)
//
// Output: a single hex line on stdout (e.g. 0x7b3a4c1200). Diagnostics go to
// stderr. Exit non-zero if the library or symbol is not found.
//
// Deliberately tiny and dependency-free (only libc). The dynsym is located via
// PT_DYNAMIC (works on section-stripped APEX libs) and its length is taken as
// the gap to DT_STRTAB, the layout every standard linker emits.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <elf.h>

static const char *DEFAULT_SYM = "i2d_ASN1_OCTET_STRING";
// Where i2d_ASN1_OCTET_STRING lives: usually exported from the conscrypt APEX
// libcrypto.so; on builds that statically link BoringSSL it is inside
// libjavacrypto.so instead. Try libcrypto.so first, then libjavacrypto.so.
static const char *LIB_NAMES[] = { "libcrypto.so", "libjavacrypto.so" };

static int read_at(int fd, void *buf, size_t n, off_t off)
{
	ssize_t r = pread(fd, buf, n, off);
	return (r == (ssize_t)n) ? 0 : -1;
}

// find zygote64's pid by argv[0]. NB: /proc/<pid>/comm for the zygote reads
// "main" (its main thread's name), not "zygote64", so match cmdline, not comm.
// Normally the loader passes the pid (from pidof) and this is only a fallback.
static int find_zygote64(void)
{
	DIR *d = opendir("/proc");
	struct dirent *e;
	int pid = -1;
	if (!d) return -1;
	while ((e = readdir(d))) {
		char path[280], cmd[64];
		int fd, n;
		if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
		snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
		fd = open(path, O_RDONLY);
		if (fd < 0) continue;
		n = read(fd, cmd, sizeof(cmd) - 1);   // argv[0] is nul-terminated within
		close(fd);
		if (n <= 0) continue;
		cmd[n] = '\0';
		if (!strcmp(cmd, "zygote64")) { pid = atoi(e->d_name); break; }
	}
	closedir(d);
	return pid;
}

// Does path end with "/name"?
static int ends_with_lib(const char *path, const char *name)
{
	size_t lp = strlen(path), ln = strlen(name);
	if (ln + 1 > lp) return 0;
	return path[lp - ln - 1] == '/' && !strcmp(path + lp - ln, name);
}

// In pid's maps, find the library whose basename is `name` and its load base
// (the mapping with file offset 0). A path containing "conscrypt" is preferred
// over any other copy. Fills libpath and returns the base, or 0.
static unsigned long find_lib(int pid, const char *name, char *libpath, size_t plen)
{
	char mp[280];
	FILE *f;
	char line[512];
	unsigned long base = 0;
	int have_apex = 0;
	snprintf(mp, sizeof(mp), "/proc/%d/maps", pid);
	f = fopen(mp, "r");
	if (!f) return 0;
	while (fgets(line, sizeof(line), f)) {
		unsigned long start, end, off;
		char perms[8], path[384];
		path[0] = '\0';
		// format: start-end perms offset dev inode path
		if (sscanf(line, "%lx-%lx %7s %lx %*x:%*x %*u %383[^\n]",
			   &start, &end, perms, &off, path) < 5)
			continue;
		if (off != 0) continue;              // want the ELF-header mapping
		if (!ends_with_lib(path, name)) continue;
		if (base && have_apex) continue;     // already got the preferred copy
		if (!base || (!have_apex && strstr(path, "conscrypt"))) {
			base = start;
			have_apex = strstr(path, "conscrypt") ? 1 : 0;
			snprintf(libpath, plen, "%s", path);
		}
	}
	fclose(f);
	return base;
}

// Parse the ELF at path via program headers; return st_value of sym and the
// minimum PT_LOAD p_vaddr (the link-time bias). Returns 0 on success.
static int elf_symval(const char *path, const char *sym,
		      unsigned long *out_val, unsigned long *out_minvaddr)
{
	int fd = open(path, O_RDONLY), rc = -1;
	Elf64_Ehdr eh;
	Elf64_Phdr *ph = NULL;
	Elf64_Dyn dyn;
	unsigned long dyn_off = 0, dyn_filesz = 0;
	unsigned long symtab_va = 0, strtab_va = 0, syment = sizeof(Elf64_Sym);
	unsigned long minvaddr = ~0UL;
	unsigned long symtab_off, strtab_off, nsyms, i;
	// LOAD segments, to turn a link-time vaddr into a file offset
	struct { unsigned long va, off, sz; } loads[8];
	int nload = 0, j;

	if (fd < 0) return -1;
	if (read_at(fd, &eh, sizeof(eh), 0)) goto done;
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64)
		goto done;

	ph = calloc(eh.e_phnum, sizeof(Elf64_Phdr));
	if (!ph) goto done;
	if (read_at(fd, ph, (size_t)eh.e_phnum * sizeof(Elf64_Phdr), eh.e_phoff))
		goto done;

	for (i = 0; i < eh.e_phnum; i++) {
		if (ph[i].p_type == PT_LOAD) {
			if (ph[i].p_vaddr < minvaddr) minvaddr = ph[i].p_vaddr;
			if (nload < 8) {
				loads[nload].va = ph[i].p_vaddr;
				loads[nload].off = ph[i].p_offset;
				loads[nload].sz = ph[i].p_filesz;
				nload++;
			}
		} else if (ph[i].p_type == PT_DYNAMIC) {
			dyn_off = ph[i].p_offset;
			dyn_filesz = ph[i].p_filesz;
		}
	}
	if (!dyn_off) goto done;

	// walk the dynamic section for SYMTAB / STRTAB / SYMENT (d_ptr are vaddrs)
	for (i = 0; i + sizeof(dyn) <= dyn_filesz; i += sizeof(dyn)) {
		if (read_at(fd, &dyn, sizeof(dyn), dyn_off + i)) goto done;
		if (dyn.d_tag == DT_NULL) break;
		if (dyn.d_tag == DT_SYMTAB) symtab_va = dyn.d_un.d_ptr;
		else if (dyn.d_tag == DT_STRTAB) strtab_va = dyn.d_un.d_ptr;
		else if (dyn.d_tag == DT_SYMENT) syment = dyn.d_un.d_val;
	}
	if (!symtab_va || !strtab_va || strtab_va <= symtab_va) goto done;

	// vaddr -> file offset for symtab and strtab
	symtab_off = strtab_off = 0;
	for (j = 0; j < nload; j++) {
		if (symtab_va >= loads[j].va && symtab_va < loads[j].va + loads[j].sz)
			symtab_off = loads[j].off + (symtab_va - loads[j].va);
		if (strtab_va >= loads[j].va && strtab_va < loads[j].va + loads[j].sz)
			strtab_off = loads[j].off + (strtab_va - loads[j].va);
	}
	if (!symtab_off || !strtab_off) goto done;

	// dynsym runs up to dynstr (standard linker layout)
	nsyms = (strtab_va - symtab_va) / syment;
	if (nsyms == 0 || nsyms > 200000) goto done;

	for (i = 0; i < nsyms; i++) {
		Elf64_Sym s;
		char name[128];
		ssize_t nr;
		if (read_at(fd, &s, sizeof(s), symtab_off + i * syment)) continue;
		if (!s.st_name || !s.st_value) continue;
		nr = pread(fd, name, sizeof(name) - 1, strtab_off + s.st_name);
		if (nr <= 0) continue;
		name[nr] = '\0';
		if (!strcmp(name, sym)) {
			*out_val = s.st_value;
			*out_minvaddr = (minvaddr == ~0UL) ? 0 : minvaddr;
			rc = 0;
			break;
		}
	}
done:
	free(ph);
	if (fd >= 0) close(fd);
	return rc;
}

// --ko: what the loader checks before it accepts an object built elsewhere.
// Reads only the ELF header, the section table, .modinfo and the module
// struct's name; never loads anything. Exit 0 with KO_* lines, 5 if not a
// 64-bit little-endian relocatable ELF.
static int ko_info(const char *path)
{
	Elf64_Ehdr eh;
	Elf64_Shdr *sh = NULL;
	char *shstr = NULL, *info = NULL, name[64] = "", vermagic[256] = "";
	int fd = open(path, O_RDONLY), i, rc = 5;
	if (fd < 0) { fprintf(stderr, "rkpvb_va: cannot open %s\n", path); return 5; }
	if (read_at(fd, &eh, sizeof(eh), 0) || memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
	    eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_ident[EI_DATA] != ELFDATA2LSB ||
	    eh.e_type != ET_REL || eh.e_shentsize != sizeof(Elf64_Shdr) ||
	    !eh.e_shnum || eh.e_shnum > 4096 || eh.e_shstrndx >= eh.e_shnum)
		goto out;
	sh = calloc(eh.e_shnum, sizeof(*sh));
	if (!sh || read_at(fd, sh, eh.e_shnum * sizeof(*sh), eh.e_shoff))
		goto out;
	if (sh[eh.e_shstrndx].sh_size > (1 << 20))
		goto out;
	shstr = calloc(1, sh[eh.e_shstrndx].sh_size + 1);
	if (!shstr || read_at(fd, shstr, sh[eh.e_shstrndx].sh_size, sh[eh.e_shstrndx].sh_offset))
		goto out;
	for (i = 0; i < eh.e_shnum; i++) {
		const char *sn;
		if (sh[i].sh_name >= sh[eh.e_shstrndx].sh_size) continue;
		sn = shstr + sh[i].sh_name;
		if (!strcmp(sn, ".modinfo") && sh[i].sh_size && sh[i].sh_size < (1 << 16)) {
			size_t off = 0;
			info = calloc(1, sh[i].sh_size + 1);
			if (!info || read_at(fd, info, sh[i].sh_size, sh[i].sh_offset)) { free(info); info = NULL; continue; }
			while (off < sh[i].sh_size) {          // NUL-separated key=value strings
				const char *e = info + off;
				size_t l = strlen(e);
				if (!strncmp(e, "vermagic=", 9) && !vermagic[0])
					snprintf(vermagic, sizeof(vermagic), "%s", e + 9);
				else if (!strncmp(e, "name=", 5) && !name[0])
					snprintf(name, sizeof(name), "%s", e + 5);
				off += l + 1;
			}
		} else if (!strcmp(sn, ".gnu.linkonce.this_module") && !name[0] && sh[i].sh_size > 24 + 56) {
			// struct module { enum module_state state; struct list_head list; char name[56]; ... }:
			// the name sits at offset 24 on every 64-bit kernel; 4.9 has no name= in .modinfo
			char n[57] = "";
			if (!read_at(fd, n, 56, sh[i].sh_offset + 24))
				snprintf(name, sizeof(name), "%s", n);
		}
	}
	printf("KO_ARCH=%s\n", eh.e_machine == EM_AARCH64 ? "aarch64" : "other");
	printf("KO_NAME=%s\n", name);
	printf("KO_VERMAGIC=%s\n", vermagic);
	rc = 0;
out:
	if (rc) fprintf(stderr, "rkpvb_va: %s is not a 64-bit kernel object\n", path);
	free(info); free(shstr); free(sh);
	close(fd);
	return rc;
}

int kimg_main(int argc, char **argv);   // rkpvb_kimg.c

int main(int argc, char **argv)
{
	int pid = -1;
	const char *sym = DEFAULT_SYM;
	char libpath[384];
	unsigned long base, stval, minva, va;
	size_t h;
	int i;

	const char *elf_only = NULL;
	if ((i = kimg_main(argc, argv)) >= 0) return i;
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--sym") && i + 1 < argc) sym = argv[++i];
		else if (!strcmp(argv[i], "--elf") && i + 1 < argc) elf_only = argv[++i];
		else if (!strcmp(argv[i], "--ko") && i + 1 < argc) return ko_info(argv[++i]);
		else pid = atoi(argv[i]);
	}
	// self-test: resolve a symbol's st_value straight from an ELF file, no /proc
	if (elf_only) {
		unsigned long v, mv;
		if (elf_symval(elf_only, sym, &v, &mv)) {
			fprintf(stderr, "rkpvb_va: %s not found in %s\n", sym, elf_only);
			return 4;
		}
		printf("st_value=0x%lx minvaddr=0x%lx\n", v, mv);
		return 0;
	}
	if (pid <= 0) pid = find_zygote64();
	if (pid <= 0) { fprintf(stderr, "rkpvb_va: zygote64 not found\n"); return 2; }

	// Try each candidate library; accept the first that actually has the symbol.
	base = 0;
	stval = 0;
	for (h = 0; h < sizeof(LIB_NAMES) / sizeof(LIB_NAMES[0]); h++) {
		unsigned long b = find_lib(pid, LIB_NAMES[h], libpath, sizeof(libpath));
		if (!b) continue;
		if (!elf_symval(libpath, sym, &stval, &minva)) { base = b; break; }
	}
	if (!base) {
		fprintf(stderr, "rkpvb_va: %s not found in libcrypto.so/libjavacrypto.so of pid %d\n",
			sym, pid);
		return 3;
	}

	va = base + (stval - minva);
	fprintf(stderr, "rkpvb_va: %s @ %s base=0x%lx st_value=0x%lx -> 0x%lx\n",
		sym, libpath, base, stval, va);
	printf("0x%lx\n", va);
	return 0;
}
