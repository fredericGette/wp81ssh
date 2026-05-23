// wp81ssh.cpp : Defines the entry point for the console application.
//

#include "stdafx.h"

/*
* main.c  -  SSH-2 client entry point.  C89 compliant.
*
* Usage:  ssh_client.exe [-p port] [user@]host
*         ssh_client.exe [-p port] -u user host
*/

#ifndef _WIN32_WINNT
#  define _WIN32_WINNT 0x0603
#endif
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ssh_client.h"
#include "ssh_transport.h"
#include "ssh_kex.h"
#include "ssh_auth.h"
#include "ssh_channel.h"
#include "Win32Api.h"

static int read_password(const char *prompt, char *buf, size_t buf_size)
{
	HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
	DWORD  mode = 0;
	size_t len;

	GetConsoleMode(hStdin, &mode);
	SetConsoleMode(hStdin, mode & ~ENABLE_ECHO_INPUT);
	fprintf(stderr, "%s", prompt);
	fflush(stderr);

	if (!fgets(buf, (int)buf_size, stdin)) {
		SetConsoleMode(hStdin, mode);
		return -1;
	}
	SetConsoleMode(hStdin, mode);
	fprintf(stderr, "\n");

	len = strlen(buf);
	while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-p port] [user@]host\n"
		"       %s [-p port] -u user host\n",
		prog, prog);
}

int main(int argc, char *argv[])
{
	const char *opt_user = NULL;
	const char *opt_host = NULL; //192.168.1.17
	uint16_t    opt_port = 22;
	char        password[256];
	char        prompt[128];
	SshSession  s;
	int         i;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);
			if (p < 1 || p > 65535) { fprintf(stderr, "Invalid port\n"); return 1; }
			opt_port = (uint16_t)p;
		}
		else if (strcmp(argv[i], "-u") == 0 && i + 1 < argc) {
			opt_user = argv[++i];
		}
		else if (argv[i][0] != '-') {
			char *at = strchr(argv[i], '@');
			if (at) { *at = '\0'; opt_user = argv[i]; opt_host = at + 1; }
			else { opt_host = argv[i]; }
		}
		else {
			fprintf(stderr, "Unknown option: %s\n", argv[i]);
			usage(argv[0]); return 1;
		}
	}

	if (!opt_host) { usage(argv[0]); return 1; }

	memset(password, 0, sizeof(password));
	_snprintf_s(prompt, sizeof(prompt), _TRUNCATE, "%s@%s's password: ", opt_user, opt_host);
	if (read_password(prompt, password, sizeof(password)) != 0) {
		fprintf(stderr, "[main] failed to read password\n");
		return 1;
	}

	memset(&s, 0, sizeof(s));

	s.fd = ssh_tcp_connect(opt_host, opt_port);
	if (s.fd < 0) { fprintf(stderr, "[main] TCP connect failed\n"); return 1; }

	if (ssh_banner_exchange(&s) != 0) { fprintf(stderr, "[main] banner failed\n"); goto fail; }
	if (ssh_kex(&s) != 0) { fprintf(stderr, "[main] kex failed\n");    goto fail; }
	if (ssh_userauth_password(&s, opt_user, password) != 0) {
		fprintf(stderr, "[main] auth failed\n"); goto fail;
	}

	SecureZeroMemory(password, sizeof(password));

	if (ssh_open_channel(&s) != 0) { fprintf(stderr, "[main] channel failed\n"); goto fail; }
	if (ssh_request_pty(&s) != 0) fprintf(stderr, "[main] pty failed (non-fatal)\n");
	if (ssh_request_shell(&s) != 0) { fprintf(stderr, "[main] shell failed\n");   goto fail; }

	ssh_interactive_loop(&s);

	if (s.fd >= 0) ssh_disconnect(&s, "session ended");
	return 0;

fail:
	SecureZeroMemory(password, sizeof(password));
	if (s.fd >= 0) ssh_disconnect(&s, "fatal error");
	return 1;
}