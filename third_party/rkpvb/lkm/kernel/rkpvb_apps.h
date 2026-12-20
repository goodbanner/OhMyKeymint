/* SPDX-License-Identifier: GPL-2.0 */
// rkpvb_apps.h - the apps the boot-state patch covers besides Duck Detector.
//
// The loader passes them in the "apps" module parameter as
//     uid:package,uid:package,...
// built from the apps picked in the WebUI (Boot state switch under each app)
// and the uids in /data/system/packages.list. Duck is never in it: the object always covers
// Duck through its hardcoded package and duck_uid.
//
// Pure C with no kernel API, so tests/rkpvb_apps.test.sh runs the very same
// parser on the build host. A value is taken whole or not at all: one bad entry
// (not uid:package, a uid outside the app range, a package name with anything
// but letters, digits, '.' and '_', or more than RKPVB_MAX_APPS entries) rejects
// it, and the table in use stays as it was.

#ifndef RKPVB_APPS_H
#define RKPVB_APPS_H

#define RKPVB_MAX_APPS 32
#define RKPVB_PKG_MAX 128               // package name, NUL included
#define RKPVB_AID_APP_START 10000       // android app uids: appid = uid % 100000
#define RKPVB_AID_APP_END 19999
#define RKPVB_AID_USER_OFFSET 100000

struct vb_app {
	int appid;
	char pkg[RKPVB_PKG_MAX];
};

static inline int rkpvb_pkg_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '.' || c == '_';
}

static inline int rkpvb_space(char c)
{
	return c == ' ' || c == '\t' || c == '\n';
}

// Fills tab[0..n) and returns n (0 for an empty value), or -1 to reject.
static inline int rkpvb_parse_apps(const char *val, struct vb_app *tab, int max)
{
	const char *p = val;
	int n = 0;

	while (rkpvb_space(*p))
		p++;
	if (!*p)
		return 0;                       // "" or a bare newline: no apps
	for (;;) {
		unsigned long uid = 0;
		int digits = 0, len = 0, appid;

		while (*p >= '0' && *p <= '9') {
			if (++digits > 9)
				return -1;
			uid = uid * 10 + (unsigned long)(*p - '0');
			p++;
		}
		if (!digits || *p != ':')
			return -1;
		p++;
		appid = (int)(uid % RKPVB_AID_USER_OFFSET);
		if (appid < RKPVB_AID_APP_START || appid > RKPVB_AID_APP_END)
			return -1;
		if (n >= max)
			return -1;
		while (rkpvb_pkg_char(*p)) {
			if (len >= RKPVB_PKG_MAX - 1)
				return -1;
			tab[n].pkg[len++] = *p++;
		}
		if (!len)
			return -1;
		tab[n].pkg[len] = '\0';
		tab[n].appid = appid;
		n++;
		if (*p == ',') {
			p++;
			continue;
		}
		while (rkpvb_space(*p))
			p++;
		return *p ? -1 : n;
	}
}

#endif
