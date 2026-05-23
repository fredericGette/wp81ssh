#pragma once

/*
 * ssh_channel.h  -  SSH-2 connection protocol (RFC 4254)
 *
 * Implements:
 *   - Channel open ("session")
 *   - PTY request  (optional, for interactive shells)
 *   - Shell request
 *   - Interactive read/write loop using WaitForMultipleObjects on
 *     the socket (via WSAEventSelect) and stdin (HANDLE)
 *   - Window size adjustment (channel flow control)
 *   - Clean EOF and close handshake
 */

#include "ssh_client.h"

/*
 * Open a new "session" channel.
 * Populates s->local_channel, s->remote_channel, s->remote_window.
 * Returns 0 on success, -1 on error.
 */
int ssh_open_channel(SshSession *s);

/*
 * Request a pseudo-terminal on the open channel.
 * Sends "pty-req" with a sane default (80×24, xterm-256color).
 * Optional — call before ssh_request_shell if you want a real terminal.
 * Returns 0 on success, -1 on error.
 */
int ssh_request_pty(SshSession *s);

/*
 * Request a shell on the open channel.
 * Sends "shell" channel request and waits for CHANNEL_SUCCESS.
 * Returns 0 on success, -1 on error.
 */
int ssh_request_shell(SshSession *s);

/*
 * Run the interactive I/O loop until the remote side closes the channel.
 * Reads stdin → SSH CHANNEL_DATA to server.
 * Reads SSH CHANNEL_DATA from server → stdout.
 * Handles CHANNEL_WINDOW_ADJUST, CHANNEL_EOF, CHANNEL_CLOSE.
 * Returns 0 when the session ends cleanly.
 */
int ssh_interactive_loop(SshSession *s);
