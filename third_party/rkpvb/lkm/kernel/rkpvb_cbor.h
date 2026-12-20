// SPDX-License-Identifier: GPL-2.0
//
// rkpvb_cbor.h - the CBOR edit behind rkpvb.c, as pure byte logic.
//
// Included by rkpvb.c (kernel, atomic context: no allocation, no sleeping,
// bounded recursion) and by tests/rkpvb_cbor.test.sh, which builds it on the
// host with stand-ins for u64 and dlog(). Keep it free of kernel-only calls.
//
// The includer provides: u64, bool/true/false, memcmp/memcpy/memmove, dlog().

#ifndef RKPVB_CBOR_H
#define RKPVB_CBOR_H

#define CBOR_MAX_DEPTH 16

static bool is_vb_word(const unsigned char *p, int n)
{
	if (n == 5 && !memcmp(p, "green", 5)) return true;
	if (n == 6 && !memcmp(p, "orange", 6)) return true;
	if (n == 6 && !memcmp(p, "yellow", 6)) return true;
	if (n == 3 && !memcmp(p, "red", 3)) return true;
	return false;
}

// One CBOR head at p: returns the major type (0-7), its argument in *arg and
// the head's own size in *hdr; -1 if it does not fit or is not definite-length
// (additional info 28-30 is reserved, 31 means indefinite length).
static int cbor_head(const unsigned char *p, int avail, u64 *arg, int *hdr)
{
	int ai, n, i;
	u64 v = 0;
	if (avail < 1)
		return -1;
	ai = p[0] & 0x1f;
	if (ai < 24) {
		*arg = ai;
		*hdr = 1;
		return p[0] >> 5;
	}
	if (ai > 27)
		return -1;
	n = 1 << (ai - 24);                  // 1, 2, 4 or 8 argument bytes
	if (avail < 1 + n)
		return -1;
	for (i = 1; i <= n; i++)
		v = (v << 8) | p[i];
	*arg = v;
	*hdr = 1 + n;
	return p[0] >> 5;
}

// Byte length of the whole CBOR item at p; 0 if it cannot be measured safely.
static int cbor_item_len(const unsigned char *p, int avail, int depth)
{
	u64 arg, i, count;
	int hdr, mt, n, each;

	if (depth > CBOR_MAX_DEPTH)
		return 0;
	mt = cbor_head(p, avail, &arg, &hdr);
	if (mt < 0)
		return 0;
	switch (mt) {
	case 0: case 1:                      // unsigned / negative integer
	case 7:                              // simple value / float: all in the head
		return hdr;
	case 2: case 3:                      // byte / text string
		return arg <= (u64)(avail - hdr) ? hdr + (int)arg : 0;
	case 4: case 5:                      // array of arg items / map of arg pairs
		if (arg > (u64)avail)            // every item takes at least one byte
			return 0;
		count = mt == 5 ? arg * 2 : arg;
		n = hdr;
		for (i = 0; i < count; i++) {
			each = cbor_item_len(p + n, avail - n, depth + 1);
			if (!each)
				return 0;
			n += each;
		}
		return n;
	case 6:                              // tag: its head, then one tagged item
		each = cbor_item_len(p + hdr, avail - hdr, depth + 1);
		return each ? hdr + each : 0;
	}
	return 0;
}

// Edit buf in place if it is the provisioning map with a vb_state at key 8.
// Returns the (possibly smaller) length. did_edit is set if any byte changed.
static int patch_vb(unsigned char *buf, int len, bool *did_edit)
{
	u64 pairs, kval, vval, i;
	int hdr, khdr, vhdr, kmt, vmt, klen, vlen, off, keypos;

	*did_edit = false;
	if (cbor_head(buf, len, &pairs, &hdr) != 5 || pairs > (u64)len)
		return len;                          // top level must be the provisioning map
	off = hdr;
	for (i = 0; i < pairs; i++) {
		keypos = off;
		klen = cbor_item_len(buf + off, len - off, 1);
		if (!klen)
			return len;
		kmt = cbor_head(buf + off, len - off, &kval, &khdr);
		off += klen;

		vlen = cbor_item_len(buf + off, len - off, 1);
		if (!vlen)
			return len;
		vmt = cbor_head(buf + off, len - off, &vval, &vhdr);

		if (kmt == 0 && kval == 8 && vmt == 3 &&
		    is_vb_word(buf + off + vhdr, (int)vval)) {
			if (vval == 5)
				return len;                      // already "green"
			if (vval > 5) {                      // "orange"/"yellow" -> "green"
				int tail = off + vlen, shrink = vlen - 6;
				buf[off] = 0x60 | 5;             // text string, length 5
				memcpy(buf + off + 1, "green", 5);
				if (shrink)
					memmove(buf + off + 6, buf + tail, len - tail);
				*did_edit = true;
				dlog("vb_state -> green (was %d bytes)\n", (int)vval);
				return len - shrink;
			}
			buf[keypos + khdr - 1] = 0x09;       // "red": hide key 8 -> 9
			*did_edit = true;
			dlog("vb_state key 8->9 hidden (value was %d bytes)\n", (int)vval);
			return len;
		}
		off += vlen;
	}
	return len;
}

#endif // RKPVB_CBOR_H
