/*
* ssh_channel.c  -  SSH-2 connection protocol (RFC 4254)
* Session channel: open -> pty-req -> shell -> interactive I/O.
* Windows 8.1 / Winsock2.  C89 compliant.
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
#include <string.h>

#include "ssh_client.h"
#include "ssh_channel.h"
#include "ssh_transport.h"
#include "Win32Api.h"

static Win32Api api_ssh_channel;

#define LOCAL_WINDOW_SIZE  (1 << 20)
#define LOCAL_MAX_PACKET   32768
#define STDIN_BUF_SIZE     4096

struct StdinCtx {
	HANDLE    produced;          // auto-reset: thread signals when buf is ready
	HANDLE    consumed;          // auto-reset: main signals when buf is consumed
	uint8_t   buf[STDIN_BUF_SIZE];
	DWORD     count;
	BOOL      eof;
};

/* Send CHANNEL_DATA, respecting remote window */
static int channel_send_data(SshSession *s, const uint8_t *data, size_t len)
{
	uint8_t pkt[STDIN_BUF_SIZE + 64];
	size_t  off = 0;

	if (s->remote_window == 0) return 0;
	if (len > s->remote_window) len = s->remote_window;

	pkt[off++] = SSH_MSG_CHANNEL_DATA;
	buf_put_u32(pkt + off, s->remote_channel); off += 4;
	if (buf_put_string(pkt, sizeof(pkt), &off, data, len) != 0) return -1;

	if (ssh_send_packet(s, pkt, off) != 0) return -1;
	s->remote_window -= (uint32_t)len;
	return (int)len;
}

static int channel_window_adjust(SshSession *s, uint32_t add)
{
	uint8_t pkt[9];
	size_t  off = 0;
	pkt[off++] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
	buf_put_u32(pkt + off, s->remote_channel); off += 4;
	buf_put_u32(pkt + off, add);               off += 4;
	return ssh_send_packet(s, pkt, off);
}

static int ssh_recv_skip_global_requests(SshSession *s,
	uint8_t *buf, size_t buf_size,
	size_t *out_len)
{
	for (;;) {
		if (ssh_recv_packet(s, buf, buf_size, out_len) != 0) return -1;
		if (*out_len < 1) return -1;

		if (buf[0] != SSH_MSG_GLOBAL_REQUEST) {
			return 0;   /* caller's message — hand it up */
		}

		/* Parse want_reply flag:
		byte      SSH_MSG_GLOBAL_REQUEST (80)
		string    name  (4-byte length + data)
		boolean   want_reply  */
		if (*out_len >= 6) {
			size_t   boff = 1;
			uint32_t name_len = buf_get_u32(buf + boff); boff += 4;
			boff += name_len;   /* skip name */
			if (boff < *out_len) {
				uint8_t want_reply = buf[boff];
				if (want_reply) {
					/* Send SSH_MSG_REQUEST_FAILURE (82) */
					uint8_t reply = SSH_MSG_REQUEST_FAILURE;
					if (ssh_send_packet(s, &reply, 1) != 0) return -1;
				}
			}
		}
		/* Loop: read the next packet */
	}
}

static int ssh_recv_expect_channel(SshSession *s,
	uint8_t *buf, size_t buf_size,
	size_t *out_len,
	uint8_t expected)
{
	for (;;) {
		if (ssh_recv_skip_global_requests(s, buf, buf_size, out_len) != 0)
			return -1;
		if (*out_len < 1) return -1;

		uint8_t msg = buf[0];

		if (msg == expected) {
			return 0;   /* caller's message */
		}

		if (msg == SSH_MSG_CHANNEL_WINDOW_ADJUST) {
			/* byte     type  (93)
			uint32   recipient channel
			uint32   bytes to add        */
			if (*out_len >= 9) {
				uint32_t add = buf_get_u32(buf + 5);
				s->remote_window += add;
			}
			continue;
		}

		if (msg == SSH_MSG_CHANNEL_DATA) {
			/* Buffer or print it — do not discard silently in a real client,
			but for bootstrapping just consume and continue */
			fprintf(stderr, "[channel] received SSH_MSG_CHANNEL_DATA\n");
			continue;
		}

		if (msg == SSH_MSG_CHANNEL_EXTENDED_DATA) {
			/* stderr data from the server — consume */
			continue;
		}

		if (msg == SSH_MSG_CHANNEL_EOF || msg == SSH_MSG_CHANNEL_CLOSE) {
			fprintf(stderr, "[channel] received %s while waiting for type %u\n",
				msg == SSH_MSG_CHANNEL_EOF ? "EOF" : "CLOSE", expected);
			return -1;
		}

		/* Unknown — log and skip */
		fprintf(stderr, "[channel] skipping unexpected msg type %u\n", msg);
	}
}

static int channel_request(SshSession *s, const char *req_type,
	int want_reply,
	const uint8_t *extra, size_t extra_len)
{
	uint8_t pkt[512];
	uint8_t rbuf[256];
	size_t  off = 0;
	size_t  rlen = 0;

	pkt[off++] = SSH_MSG_CHANNEL_REQUEST;
	buf_put_u32(pkt + off, s->remote_channel); off += 4;
	buf_put_string(pkt, sizeof(pkt), &off,
		(const uint8_t *)req_type, strlen(req_type));
	pkt[off++] = (uint8_t)(want_reply ? 1 : 0);
	if (extra && extra_len > 0) {
		if (off + extra_len > sizeof(pkt)) return -1;
		memcpy(pkt + off, extra, extra_len); off += extra_len;
	}
	if (ssh_send_packet(s, pkt, off) != 0) return -1;
	if (!want_reply) return 0;

	if (ssh_recv_expect_channel(s, rbuf, sizeof(rbuf), &rlen, SSH_MSG_CHANNEL_SUCCESS) != 0)
		return -1;

	if (rbuf[0] == SSH_MSG_CHANNEL_FAILURE) {
		fprintf(stderr, "[channel] shell request denied\n");
		return -1;
	}
	if (rlen < 1) return -1;
	if (rbuf[0] == SSH_MSG_CHANNEL_SUCCESS) return 0;
	fprintf(stderr, "[channel] request '%s' rejected (type=%u)\n", req_type, rbuf[0]);
	return -1;
}

int ssh_open_channel(SshSession *s)
{
	uint8_t  pkt[128];
	uint8_t  buf[4096];
	size_t   off = 0;
	size_t   len = 0;

	s->local_channel = 0;

	pkt[off++] = SSH_MSG_CHANNEL_OPEN;
	buf_put_string(pkt, sizeof(pkt), &off, (const uint8_t *)"session", 7);
	buf_put_u32(pkt + off, s->local_channel);  off += 4;
	buf_put_u32(pkt + off, LOCAL_WINDOW_SIZE); off += 4;
	buf_put_u32(pkt + off, LOCAL_MAX_PACKET);  off += 4;
	if (ssh_send_packet(s, pkt, off) != 0) return -1;

	if (ssh_recv_skip_global_requests(s, buf, sizeof(buf), &len) != 0) return -1;
	if (len < 1) return -1;

	if (buf[0] == SSH_MSG_CHANNEL_OPEN_FAILURE) {
		size_t         boff = 1;
		uint32_t       reason = 0;
		const uint8_t *desc;
		size_t         desc_len;
		if (boff + 4 <= len) { reason = buf_get_u32(buf + boff); boff += 4; }
		buf_get_string(buf, len, &boff, &desc, &desc_len);
		fprintf(stderr, "[channel] OPEN_FAILURE reason=%u: %.*s\n",
			(unsigned)reason, (int)desc_len, desc ? desc : (const uint8_t *)"");
		return -1;
	}
	if (buf[0] != SSH_MSG_CHANNEL_OPEN_CONFIRM) {
		fprintf(stderr, "[channel] expected OPEN_CONFIRM, got %u\n", buf[0]);
		return -1;
	}
	if (len < 17) return -1;

	{
		size_t   boff = 1;
		uint32_t recipient;
		recipient = buf_get_u32(buf + boff); boff += 4;
		s->remote_channel = buf_get_u32(buf + boff); boff += 4;
		s->remote_window = buf_get_u32(buf + boff); boff += 4;
		(void)recipient;
	}

	s->channel_open = 1;
	return 0;
}

int ssh_request_pty(SshSession *s)
{
	uint8_t extra[128];
	size_t  eoff = 0;
	const char *term = "xterm-256color";

	buf_put_string(extra, sizeof(extra), &eoff, (const uint8_t *)term, strlen(term));
	buf_put_u32(extra + eoff, 80);  eoff += 4;
	buf_put_u32(extra + eoff, 24);  eoff += 4;
	buf_put_u32(extra + eoff, 0);   eoff += 4;
	buf_put_u32(extra + eoff, 0);   eoff += 4;
	buf_put_string(extra, sizeof(extra), &eoff, (const uint8_t *)"\x00", 1);

	return channel_request(s, "pty-req", 1, extra, eoff);
}

int ssh_request_shell(SshSession *s)
{
	return channel_request(s, "shell", 1, NULL, 0);
}

static DWORD WINAPI stdin_thread_proc(LPVOID param)
{
	StdinCtx *ctx = (StdinCtx *)param;
	for (;;) {
		// Wait until main loop has consumed the previous buffer
		WaitForSingleObject(ctx->consumed, INFINITE);

		DWORD n = 0;
		BOOL ok = ReadFile(GetStdHandle(STD_INPUT_HANDLE),
			ctx->buf, sizeof(ctx->buf), &n, NULL);
		ctx->count = (ok && n > 0) ? n : 0;
		ctx->eof = (!ok || n == 0);
		SetEvent(ctx->produced);
		if (ctx->eof) break;
	}
	return 0;
}

int ssh_interactive_loop(SshSession *s)
{
	SOCKET   sock = (SOCKET)(intptr_t)s->fd;
	HANDLE   hStdin = GetStdHandle(STD_INPUT_HANDLE);
	HANDLE   hStdout = GetStdHandle(STD_OUTPUT_HANDLE);
	DWORD    orig_mode = 0;
	BOOL     is_console = GetConsoleMode(hStdin, &orig_mode);
	WSAEVENT sock_event;
	HANDLE   wait_handles[2];
	uint8_t  recv_buf[SSH_MAX_PACKET];
	int      remote_eof = 0;
	int      local_eof = 0;
	uint32_t consumed = 0;

	if (is_console)
		SetConsoleMode(hStdin, 0);  // strip everything: no echo, no line buffer, no signals


	sock_event = WSACreateEvent();
	if (sock_event == WSA_INVALID_EVENT) {
		fprintf(stderr, "[channel] WSACreateEvent failed: %d\n", WSAGetLastError());
		return -1;
	}
	if (WSAEventSelect(sock, sock_event, FD_READ | FD_CLOSE) == SOCKET_ERROR) {
		fprintf(stderr, "[channel] WSAEventSelect failed: %d\n", WSAGetLastError());
		WSACloseEvent(sock_event);
		return -1;
	}

	/* Set non-blocking */
	u_long nb = 1;
	ioctlsocket(sock, FIONBIO, &nb);

	StdinCtx sctx = {};
	sctx.produced = CreateEventW(NULL, FALSE, FALSE, NULL); // auto-reset
	sctx.consumed = CreateEventW(NULL, FALSE, TRUE, NULL); // auto-reset, starts signaled
	sctx.eof = FALSE;

	HANDLE hStdinThread = CreateThread(NULL, 0, stdin_thread_proc, &sctx, 0, NULL);

	wait_handles[0] = sock_event;
	wait_handles[1] = sctx.produced;

	for (;;) {
		DWORD wait_count = local_eof ? 1 : 2;
		DWORD ret = api_ssh_channel.WaitForMultipleObjects(wait_count, wait_handles, FALSE, INFINITE);
		if (ret == WAIT_OBJECT_0) {
			/* Network data */
			size_t pkt_len = 0;
			WSAResetEvent(sock_event);

			for (;;) {
				size_t pkt_len = 0;
				int rc = ssh_recv_packet(s, recv_buf, sizeof(recv_buf), &pkt_len);
				if (rc != 0) {
					if (WSAGetLastError() == WSAEWOULDBLOCK)
						break;   /* no more complete packets right now */
					fprintf(stderr, "[channel] recv error\n");
					goto done;
				}

				switch (recv_buf[0]) {
				case SSH_MSG_CHANNEL_DATA: {
					const uint8_t *data;
					size_t         data_len;
					size_t         boff = 5;
					DWORD          written = 0;
					if (buf_get_string(recv_buf, pkt_len, &boff, &data, &data_len) != 0) break;
					WriteFile(hStdout, data, (DWORD)data_len, &written, NULL);
					consumed += (uint32_t)data_len;
					if (consumed >= LOCAL_WINDOW_SIZE / 2) {
						channel_window_adjust(s, consumed);
						consumed = 0;
					}
					break;
				}
				case SSH_MSG_CHANNEL_WINDOW_ADJUST:
					if (pkt_len >= 9) s->remote_window += buf_get_u32(recv_buf + 5);
					break;

				case SSH_MSG_CHANNEL_EOF:
					remote_eof = 1;
					break;

				case SSH_MSG_CHANNEL_CLOSE: {
					uint8_t close_pkt[5];
					size_t  coff = 0;
					close_pkt[coff++] = SSH_MSG_CHANNEL_CLOSE;
					buf_put_u32(close_pkt + coff, s->remote_channel);
					ssh_send_packet(s, close_pkt, 5);
					s->channel_open = 0;
					goto done;
				}

				case SSH_MSG_CHANNEL_REQUEST: {
					/* exit-status etc. — reply failure if want_reply */
					if (pkt_len >= 6) {
						size_t         boff = 5;
						const uint8_t *rtype;
						size_t         rtype_len;
						buf_get_string(recv_buf, pkt_len, &boff, &rtype, &rtype_len);
						if (boff < pkt_len && recv_buf[boff]) {
							uint8_t fp[5];
							size_t  fo = 0;
							fp[fo++] = SSH_MSG_CHANNEL_FAILURE;
							buf_put_u32(fp + fo, s->remote_channel);
							ssh_send_packet(s, fp, 5);
						}
					}
					break;
				}

				default:
					break;
				}

			}

			if (remote_eof && !s->channel_open) break;
		}
		else if (ret == WAIT_OBJECT_0 + 1) {
			if (sctx.eof || sctx.count == 0) {
				if (!local_eof) {
					uint8_t ep[5];
					size_t  eo = 0;
					ep[eo++] = SSH_MSG_CHANNEL_EOF;
					buf_put_u32(ep + eo, s->remote_channel);
					ssh_send_packet(s, ep, 5);
					local_eof = 1;
				}
				// don't re-signal consumed — thread is done
				continue;
			}

			{
				size_t remaining = (size_t)sctx.count;
				size_t sent_off = 0;
				while (remaining > 0) {
					int n = channel_send_data(s, sctx.buf + sent_off, remaining);
					if (n < 0) goto done;
					if (n == 0) { Sleep(10); continue; }
					sent_off += (size_t)n;
					remaining -= (size_t)n;
				}
			}

			// Unblock thread for next ReadFile
			SetEvent(sctx.consumed);
		}
		else {
			fprintf(stderr, "[channel] wait failed: %lu\n", GetLastError());
			break;
		}
	}

done:
	// Unblock the thread if it's waiting on consumed, so it can exit
	SetEvent(sctx.consumed);
	WaitForSingleObject(hStdinThread, 2000);
	CloseHandle(hStdinThread);
	CloseHandle(sctx.produced);
	CloseHandle(sctx.consumed);

	WSAEventSelect(sock, sock_event, 0);
	WSACloseEvent(sock_event);
	if (is_console) SetConsoleMode(hStdin, orig_mode);
	return 0;
}