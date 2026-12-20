// rkpvb_kimg.c - the kernel in a boot image, for "make the object from the boot image" (rkpvb_lkm.sh make).
// Part of the rkpvb_va helper:
//
//   rkpvb_va --kimg <image or block device> <out>
//       Writes the kernel of an Android boot image (header v0 to v4) to <out>. LZ4 (legacy, as the kernel's
//       Image.lz4, or frame) is unpacked here; gzip is left packed for the phone's own zcat. A file without the
//       boot image header is taken as a kernel by itself (Image, Image.gz, Image.lz4).
//       KIMG=ok|nokernel|notboot|readfail|toobig|badlz4, KIMG_FMT=boot-v<n>|raw, KIMG_COMP=none|gzip|unknown,
//       KIMG_SIZE=<bytes written>. init_boot and vendor_boot carry no kernel: KIMG=nokernel / notboot.
//   rkpvb_va --kver <kernel>
//       KVER_RELEASE=<the uname -r of that kernel>, from its "Linux version" banner, and KVER_VERMAGIC=<the vermagic
//       it asks of modules> ("<release> SMP preempt mod_unload modversions aarch64"), empty when not found.
//   rkpvb_va --ko-vermagic <in.ko> <out.ko> <vermagic>
//       A copy of the object whose .modinfo says that vermagic (the new .modinfo goes to the end of the file and its
//       section header points there, as maxsteeel/lkmloader does at load time). KOV=ok|bad.
//
// Reads and writes plain files only (a block device is read like one); nothing is loaded or flashed.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <elf.h>

#define KIMG_MAX (192u << 20)   // a kernel, packed or not, is far below this

static uint32_t le32(const unsigned char *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

static int read_full(int fd, void *buf, size_t n, off_t off)
{
	size_t got = 0;
	while (got < n) {
		ssize_t r = pread(fd, (char *)buf + got, n - got, off + (off_t)got);
		if (r <= 0) return -1;
		got += (size_t)r;
	}
	return 0;
}

static int write_file(const char *path, const void *buf, size_t n)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	size_t done = 0;
	if (fd < 0) return -1;
	while (done < n) {
		ssize_t w = write(fd, (const char *)buf + done, n - done);
		if (w <= 0) { close(fd); return -1; }
		done += (size_t)w;
	}
	return close(fd);
}

// ---- LZ4 ----
struct obuf { unsigned char *p; size_t len, cap; };
static int ob_room(struct obuf *o, size_t more)
{
	if (o->len + more <= o->cap) return 0;
	size_t c = o->cap ? o->cap : (8u << 20);
	while (c < o->len + more) c *= 2;
	if (c > KIMG_MAX) return -1;
	unsigned char *n = realloc(o->p, c);
	if (!n) return -1;
	o->p = n; o->cap = c;
	return 0;
}
// one LZ4 block onto the end of o; earlier output is the window for matches (linked frame blocks, legacy blocks)
static int lz4_block(const unsigned char *ip, size_t n, struct obuf *o)
{
	const unsigned char *end = ip + n;
	while (ip < end) {
		unsigned tok = *ip++;
		size_t lit = tok >> 4, ml;
		if (lit == 15) { unsigned b; do { if (ip >= end) return -1; b = *ip++; lit += b; } while (b == 255); }
		if ((size_t)(end - ip) < lit || ob_room(o, lit)) return -1;
		memcpy(o->p + o->len, ip, lit); o->len += lit; ip += lit;
		if (ip >= end) break;                        // the last sequence has literals only
		if (end - ip < 2) return -1;
		size_t off = ip[0] | ip[1] << 8; ip += 2;
		if (!off || off > o->len) return -1;
		ml = tok & 15;
		if (ml == 15) { unsigned b; do { if (ip >= end) return -1; b = *ip++; ml += b; } while (b == 255); }
		ml += 4;
		if (ob_room(o, ml)) return -1;
		for (size_t i = 0; i < ml; i++, o->len++) o->p[o->len] = o->p[o->len - off];   // may overlap: byte by byte
	}
	return 0;
}
// legacy: 02 21 4C 18, then <u32 size><block>... (the kernel build's "lz4 -l")
static int lz4_legacy(const unsigned char *in, size_t n, struct obuf *o)
{
	size_t p = 4;
	while (p + 4 <= n) {
		uint32_t bs = le32(in + p);
		if (bs == 0x184C2102) { p += 4; continue; }   // a second stream appended
		if (!bs) break;
		p += 4;
		if (bs > n - p) return -1;
		if (lz4_block(in + p, bs, o)) return -1;
		p += bs;
	}
	return o->len ? 0 : -1;
}
// frame: 04 22 4D 18, FLG, BD, [content size], [dict id], HC, then <u32 size (top bit: stored)><data>[checksum]...
static int lz4_frame(const unsigned char *in, size_t n, struct obuf *o)
{
	if (n < 7) return -1;
	unsigned flg = in[4];
	size_t p = 6 + ((flg & 8) ? 8 : 0) + ((flg & 1) ? 4 : 0) + 1;
	while (p + 4 <= n) {
		uint32_t bs = le32(in + p); p += 4;
		if (!bs) break;                                 // end mark
		size_t len = bs & 0x7fffffffu;
		if (len > n - p) return -1;
		if (bs & 0x80000000u) {                         // stored as is
			if (ob_room(o, len)) return -1;
			memcpy(o->p + o->len, in + p, len); o->len += len;
		} else if (lz4_block(in + p, len, o)) return -1;
		p += len + ((flg & 0x10) ? 4 : 0);
	}
	return o->len ? 0 : -1;
}

static const char *comp_of(const unsigned char *k, size_t n)
{
	if (n >= 3 && k[0] == 0x1f && k[1] == 0x8b) return "gzip";
	if (n >= 4 && le32(k) == 0x184C2102) return "lz4l";
	if (n >= 4 && le32(k) == 0x184D2204) return "lz4f";
	if (n >= 0x40 && !memcmp(k + 0x38, "ARM\x64", 4)) return "none";   // arm64 Image header
	return "unknown";
}

static int kimg(const char *src, const char *out)
{
	unsigned char hdr[4096];
	int fd = open(src, O_RDONLY | O_CLOEXEC);
	off_t koff = 0;
	size_t ksize;
	char fmt[16] = "raw";
	ssize_t hn = fd < 0 ? -1 : pread(fd, hdr, 64, 0);
	if (hn < 8) { puts("KIMG=readfail"); if (fd >= 0) close(fd); return 1; }
	if (!memcmp(hdr, "VNDRBOOT", 8)) { puts("KIMG=notboot"); close(fd); return 1; }
	if (!memcmp(hdr, "ANDROID!", 8)) {
		if (hn < 44) { puts("KIMG=readfail"); close(fd); return 1; }
		uint32_t ver = le32(hdr + 40);
		ksize = le32(hdr + 8);
		if (ver <= 2) {                                // v0-v2: the header fills one page of page_size
			uint32_t page = le32(hdr + 36);
			if (page < 2048 || page > 65536 || (page & (page - 1))) { puts("KIMG=notboot"); close(fd); return 1; }
			koff = page;
		} else if (ver <= 4) koff = 4096;              // v3, v4: fixed 4 KiB pages
		else { puts("KIMG=notboot"); close(fd); return 1; }
		snprintf(fmt, sizeof(fmt), "boot-v%u", (unsigned)ver);
		if (!ksize) { printf("KIMG_FMT=%s\nKIMG=nokernel\n", fmt); close(fd); return 1; }
	} else {
		off_t end = lseek(fd, 0, SEEK_END);            // a kernel by itself
		if (end <= 0) { puts("KIMG=readfail"); close(fd); return 1; }
		ksize = (size_t)end;
	}
	if (ksize > KIMG_MAX) { puts("KIMG=toobig"); close(fd); return 1; }
	unsigned char *k = malloc(ksize);
	if (!k || read_full(fd, k, ksize, koff)) { puts("KIMG=readfail"); free(k); close(fd); return 1; }
	close(fd);
	const char *c = comp_of(k, ksize);
	printf("KIMG_FMT=%s\n", fmt);
	if (!strcmp(c, "lz4l") || !strcmp(c, "lz4f")) {
		struct obuf o = { 0 };
		int bad = !strcmp(c, "lz4l") ? lz4_legacy(k, ksize, &o) : lz4_frame(k, ksize, &o);
		free(k);
		if (bad) { free(o.p); puts("KIMG=badlz4"); return 1; }
		if (write_file(out, o.p, o.len)) { free(o.p); puts("KIMG=readfail"); return 1; }
		printf("KIMG_COMP=none\nKIMG_SIZE=%zu\nKIMG=ok\n", o.len);
		free(o.p);
		return 0;
	}
	if (write_file(out, k, ksize)) { free(k); puts("KIMG=readfail"); return 1; }
	free(k);
	printf("KIMG_COMP=%s\nKIMG_SIZE=%zu\nKIMG=ok\n", c, ksize);
	return 0;
}

// ---- the kernel's release and module vermagic ----
static int vm_char(unsigned char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == ' '; }

static int kver(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	off_t end = fd < 0 ? -1 : lseek(fd, 0, SEEK_END);
	if (end <= 0 || (size_t)end > KIMG_MAX) { puts("KVER_RELEASE=\nKVER_VERMAGIC="); if (fd >= 0) close(fd); return 1; }
	size_t n = (size_t)end;
	unsigned char *k = malloc(n + 1);
	if (!k || read_full(fd, k, n, 0)) { puts("KVER_RELEASE=\nKVER_VERMAGIC="); free(k); close(fd); return 1; }
	close(fd);
	k[n] = 0;
	char rel[128] = "", vm[256] = "";
	// the banner: "Linux version <release> (<user>@<host>) (<compiler>) #1 SMP ..."
	for (unsigned char *p = k; (p = memmem(p, n - (size_t)(p - k), "Linux version ", 14)); p++) {
		const unsigned char *r = p + 14;
		size_t l = 0;
		while (r + l < k + n && l < sizeof(rel) - 1 && r[l] > ' ' && r[l] < 0x7f) l++;
		if (l < 3 || r[l] != ' ' || r[0] < '0' || r[0] > '9' || !memchr(r, '.', l)) continue;
		memcpy(rel, r, l); rel[l] = 0;
		break;
	}
	if (rel[0]) {
		// VERMAGIC_STRING: the release, a space, then words such as "SMP preempt mod_unload modversions aarch64",
		// as a string of its own (a NUL before and after)
		size_t rl = strlen(rel);
		for (unsigned char *p = k + 1; (p = memmem(p, n - (size_t)(p - k), rel, rl)); p++) {
			if (p[-1] != 0 || p[rl] != ' ') continue;
			const unsigned char *w = p + rl + 1;
			size_t l = 0;
			while (w + l < k + n && w[l] && vm_char(w[l])) l++;
			if (w[l] != 0 || l < 3 || rl + 1 + l >= sizeof(vm)) continue;
			if (!memmem(w, l, "aarch64", 7) && !memmem(w, l, "mod_unload", 10)) continue;
			memcpy(vm, p, rl + 1 + l); vm[rl + 1 + l] = 0;
			break;
		}
	}
	free(k);
	printf("KVER_RELEASE=%s\nKVER_VERMAGIC=%s\n", rel, vm);
	return rel[0] ? 0 : 1;
}

// ---- an object copy with another vermagic ----
static int ko_vermagic(const char *in, const char *out, const char *vm)
{
	int fd = open(in, O_RDONLY | O_CLOEXEC);
	off_t end = fd < 0 ? -1 : lseek(fd, 0, SEEK_END);
	size_t vl = strlen(vm);
	if (end <= (off_t)sizeof(Elf64_Ehdr) || end > (16 << 20) || !vl || vl > 200) { puts("KOV=bad"); if (fd >= 0) close(fd); return 1; }
	for (size_t i = 0; i < vl; i++) if (!vm_char((unsigned char)vm[i]) && vm[i] != '.' && vm[i] != '-' && vm[i] != '+') { puts("KOV=bad"); close(fd); return 1; }
	size_t n = (size_t)end;
	unsigned char *b = malloc(n + 4096 + vl);
	if (!b || read_full(fd, b, n, 0)) { puts("KOV=bad"); free(b); close(fd); return 1; }
	close(fd);
	Elf64_Ehdr *eh = (Elf64_Ehdr *)b;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) || eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_type != ET_REL ||
	    eh->e_shentsize != sizeof(Elf64_Shdr) || !eh->e_shnum || eh->e_shstrndx >= eh->e_shnum ||
	    eh->e_shoff > n || eh->e_shnum * sizeof(Elf64_Shdr) > n - eh->e_shoff) { puts("KOV=bad"); free(b); return 1; }
	Elf64_Shdr *sh = (Elf64_Shdr *)(b + eh->e_shoff), *mi = NULL, *ss = &sh[eh->e_shstrndx];
	if (ss->sh_offset > n || ss->sh_size > n - ss->sh_offset) { puts("KOV=bad"); free(b); return 1; }
	for (int i = 0; i < eh->e_shnum; i++)
		if (sh[i].sh_name < ss->sh_size && !strcmp((char *)b + ss->sh_offset + sh[i].sh_name, ".modinfo")) { mi = &sh[i]; break; }
	if (!mi || mi->sh_offset > n || mi->sh_size > n - mi->sh_offset || mi->sh_size > 4096) { puts("KOV=bad"); free(b); return 1; }
	// the new .modinfo: every entry as it was, vermagic= replaced (or added)
	size_t al = mi->sh_addralign > 1 && mi->sh_addralign <= 64 ? mi->sh_addralign : 1;
	size_t noff = (n + al - 1) & ~(al - 1), len = 0, pos = 0;
	unsigned char *old = b + mi->sh_offset, *nw = calloc(1, mi->sh_size + vl + 16);
	int done = 0;
	if (!nw) { puts("KOV=bad"); free(b); return 1; }
	while (pos < mi->sh_size) {
		const char *e = (const char *)old + pos;
		size_t el = strnlen(e, mi->sh_size - pos);
		if (!el) { pos++; continue; }
		if (!strncmp(e, "vermagic=", 9)) {
			if (!done) { memcpy(nw + len, "vermagic=", 9); memcpy(nw + len + 9, vm, vl + 1); len += 9 + vl + 1; done = 1; }
		} else { memcpy(nw + len, e, el); nw[len + el] = 0; len += el + 1; }
		pos += el + 1;
	}
	if (!done) { memcpy(nw + len, "vermagic=", 9); memcpy(nw + len + 9, vm, vl + 1); len += 9 + vl + 1; }
	memset(b + n, 0, noff - n);
	memcpy(b + noff, nw, len);
	free(nw);
	mi->sh_offset = noff;
	mi->sh_size = len;
	if (write_file(out, b, noff + len)) { puts("KOV=bad"); free(b); return 1; }
	free(b);
	puts("KOV=ok");
	return 0;
}

int kimg_main(int argc, char **argv)
{
	if (argc >= 4 && !strcmp(argv[1], "--kimg")) return kimg(argv[2], argv[3]);
	if (argc >= 3 && !strcmp(argv[1], "--kver")) return kver(argv[2]);
	if (argc >= 5 && !strcmp(argv[1], "--ko-vermagic")) return ko_vermagic(argv[2], argv[3], argv[4]);
	return -1;
}
