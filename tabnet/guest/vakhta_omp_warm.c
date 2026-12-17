#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

/*
 * In-guest warm standby PTY daemon/client for omp inside unkernel.
 *
 * Usage:
 *   vakhta-omp-warm serve <socket-path> <cols> <rows> -- <cmd> [args...]
 *   vakhta-omp-warm attach <socket-path>
 *
 * Wire protocol (client -> server):
 *   1-byte type:
 *     0x00: 2-byte BE length + raw stdin bytes
 *     0x01: 2-byte BE rows + 2-byte BE cols (TIOCSWINSZ + SIGWINCH)
 * Server -> client:
 *   Raw PTY output stream; EOF when the child exits.
 */

#define RING_SIZE (128 * 1024)
#define MSG_DATA 0x00
#define MSG_WINSIZE 0x01

static volatile sig_atomic_t g_got_winch = 0;
static volatile sig_atomic_t g_stop = 0;

static void on_winch(int sig) {
    (void)sig;
    g_got_winch = 1;
}

static void on_term(int sig) {
    (void)sig;
    g_stop = 1;
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int read_exact(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static void ring_append(uint8_t *ring, size_t *ring_len, const uint8_t *data, size_t n) {
    if (n >= RING_SIZE) {
        memcpy(ring, data + (n - RING_SIZE), RING_SIZE);
        *ring_len = RING_SIZE;
        return;
    }
    if (*ring_len + n > RING_SIZE) {
        size_t drop = (*ring_len + n) - RING_SIZE;
        memmove(ring, ring + drop, *ring_len - drop);
        *ring_len -= drop;
    }
    memcpy(ring + *ring_len, data, n);
    *ring_len += n;
}

/*
 * While detached, answer basic ANSI cursor/device probes so omp's TUI finishes
 * initializing instead of waiting on a terminal timeout.
 */
static void answer_detached_probes(int master_fd, const uint8_t *buf, size_t n) {
    for (size_t i = 0; i + 2 < n; i++) {
        if (buf[i] == 0x1b && buf[i + 1] == '[') {
            if (i + 3 < n && buf[i + 2] == '6' && buf[i + 3] == 'n') {
                const char *reply = "\x1b[1;1R";
                (void)write_all(master_fd, (const uint8_t *)reply, strlen(reply));
            } else if (buf[i + 2] == 'c' || (i + 3 < n && buf[i + 2] == '0' && buf[i + 3] == 'c')) {
                const char *reply = "\x1b[?62;22c";
                (void)write_all(master_fd, (const uint8_t *)reply, strlen(reply));
            } else if (i + 4 < n && buf[i + 2] == '?' && buf[i + 3] == 'u') {
                const char *reply = "\x1b[?0u";
                (void)write_all(master_fd, (const uint8_t *)reply, strlen(reply));
            }
        }
    }
}

static pid_t spawn_child(int *master_fd_out, int cols, int rows, char **cmd_argv) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);

    int master_fd = -1;
    pid_t pid = forkpty(&master_fd, NULL, NULL, &ws);
    if (pid < 0) return -1;
    if (pid == 0) {
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        signal(SIGWINCH, SIG_DFL);
        execvp(cmd_argv[0], cmd_argv);
        _exit(127);
    }
    int flags = fcntl(master_fd, F_GETFL, 0);
    if (flags >= 0) fcntl(master_fd, F_SETFL, flags | O_NONBLOCK);
    *master_fd_out = master_fd;
    return pid;
}

static int run_server(const char *sock_path, int cols, int rows, char **cmd_argv) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);

    unlink(sock_path);
    int srv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv_fd < 0) return 1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(srv_fd);
        return 1;
    }
    strcpy(addr.sun_path, sock_path);
    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(srv_fd);
        return 1;
    }
    if (listen(srv_fd, 4) < 0) {
        close(srv_fd);
        unlink(sock_path);
        return 1;
    }

    uint8_t *ring = malloc(RING_SIZE);
    if (!ring) {
        close(srv_fd);
        unlink(sock_path);
        return 1;
    }

    while (!g_stop) {
        int master_fd = -1;
        pid_t child_pid = spawn_child(&master_fd, cols, rows, cmd_argv);
        if (child_pid < 0) {
            usleep(200000);
            continue;
        }

        size_t ring_len = 0;
        int client_fd = -1;
        uint8_t buf[8192];

        while (!g_stop) {
            struct pollfd pfds[3];
            int nfds = 0;
            pfds[nfds].fd = master_fd;
            pfds[nfds].events = POLLIN;
            int idx_master = nfds++;

            int idx_srv = -1;
            int idx_cli = -1;
            if (client_fd < 0) {
                pfds[nfds].fd = srv_fd;
                pfds[nfds].events = POLLIN;
                idx_srv = nfds++;
            } else {
                pfds[nfds].fd = client_fd;
                pfds[nfds].events = POLLIN;
                idx_cli = nfds++;
            }

            int pr = poll(pfds, (nfds_t)nfds, 250);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }

            if (idx_srv >= 0 && (pfds[idx_srv].revents & POLLIN)) {
                int cfd = accept(srv_fd, NULL, NULL);
                if (cfd >= 0) {
                    client_fd = cfd;
                    /* Replay buffered output so the user immediately sees the ready TUI. */
                    if (ring_len > 0) {
                        if (write_all(client_fd, ring, ring_len) < 0) {
                            close(client_fd);
                            client_fd = -1;
                        }
                    }
                }
            }

            if (pfds[idx_master].revents & (POLLIN | POLLHUP)) {
                ssize_t n = read(master_fd, buf, sizeof(buf));
                if (n > 0) {
                    if (client_fd >= 0) {
                        if (write_all(client_fd, buf, (size_t)n) < 0) {
                            close(client_fd);
                            client_fd = -1;
                        }
                    } else {
                        ring_append(ring, &ring_len, buf, (size_t)n);
                        answer_detached_probes(master_fd, buf, (size_t)n);
                    }
                } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    break;
                }
            }

            if (idx_cli >= 0 && (pfds[idx_cli].revents & (POLLIN | POLLHUP | POLLERR))) {
                uint8_t tag = 0;
                if (read_exact(client_fd, &tag, 1) < 0) {
                    close(client_fd);
                    client_fd = -1;
                    /* Client disconnected cleanly; terminate this child and warm a fresh one. */
                    kill(-child_pid, SIGHUP);
                    break;
                }
                if (tag == MSG_DATA) {
                    uint8_t hdr[2];
                    if (read_exact(client_fd, hdr, 2) < 0) {
                        close(client_fd);
                        client_fd = -1;
                        kill(-child_pid, SIGHUP);
                        break;
                    }
                    size_t len = ((size_t)hdr[0] << 8) | hdr[1];
                    if (len > sizeof(buf)) len = sizeof(buf);
                    if (len > 0) {
                        if (read_exact(client_fd, buf, len) < 0) {
                            close(client_fd);
                            client_fd = -1;
                            kill(-child_pid, SIGHUP);
                            break;
                        }
                        (void)write_all(master_fd, buf, len);
                    }
                } else if (tag == MSG_WINSIZE) {
                    uint8_t hdr[4];
                    if (read_exact(client_fd, hdr, 4) < 0) {
                        close(client_fd);
                        client_fd = -1;
                        kill(-child_pid, SIGHUP);
                        break;
                    }
                    struct winsize ws;
                    memset(&ws, 0, sizeof(ws));
                    ws.ws_row = (unsigned short)(((unsigned short)hdr[0] << 8) | hdr[1]);
                    ws.ws_col = (unsigned short)(((unsigned short)hdr[2] << 8) | hdr[3]);
                    if (ws.ws_row > 0 && ws.ws_col > 0) {
                        cols = ws.ws_col;
                        rows = ws.ws_row;
                        ioctl(master_fd, TIOCSWINSZ, &ws);
                        kill(-child_pid, SIGWINCH);
                    }
                }
            }

            int status = 0;
            if (waitpid(child_pid, &status, WNOHANG) == child_pid) {
                /* Drain remaining PTY bytes before closing client. */
                for (;;) {
                    ssize_t n = read(master_fd, buf, sizeof(buf));
                    if (n <= 0) break;
                    if (client_fd >= 0) (void)write_all(client_fd, buf, (size_t)n);
                }
                child_pid = -1;
                break;
            }
        }

        if (client_fd >= 0) {
            close(client_fd);
            client_fd = -1;
        }
        close(master_fd);
        if (child_pid > 0) {
            kill(-child_pid, SIGTERM);
            for (int i = 0; i < 10; i++) {
                if (waitpid(child_pid, NULL, WNOHANG) == child_pid) {
                    child_pid = -1;
                    break;
                }
                usleep(20000);
            }
            if (child_pid > 0) {
                kill(-child_pid, SIGKILL);
                waitpid(child_pid, NULL, 0);
            }
        }
    }

    free(ring);
    close(srv_fd);
    unlink(sock_path);
    return 0;
}

static int send_winsize(int sock_fd) {
    struct winsize ws;
    if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) < 0 || ws.ws_col == 0 || ws.ws_row == 0) {
        ws.ws_col = 80;
        ws.ws_row = 24;
    }
    uint8_t msg[5];
    msg[0] = MSG_WINSIZE;
    msg[1] = (uint8_t)((ws.ws_row >> 8) & 0xff);
    msg[2] = (uint8_t)(ws.ws_row & 0xff);
    msg[3] = (uint8_t)((ws.ws_col >> 8) & 0xff);
    msg[4] = (uint8_t)(ws.ws_col & 0xff);
    return write_all(sock_fd, msg, sizeof(msg));
}

static int run_attach(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 2;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return 2;
    }
    strcpy(addr.sun_path, sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return 2;
    }

    struct termios orig_tio;
    int have_tty = (tcgetattr(STDIN_FILENO, &orig_tio) == 0);
    if (have_tty) {
        struct termios raw = orig_tio;
        cfmakeraw(&raw);
        tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    }

    signal(SIGWINCH, on_winch);
    signal(SIGPIPE, SIG_IGN);
    (void)send_winsize(fd);

    uint8_t buf[4096];
    uint8_t frame[3 + sizeof(buf)];
    for (;;) {
        if (g_got_winch) {
            g_got_winch = 0;
            if (send_winsize(fd) < 0) break;
        }
        struct pollfd pfds[2];
        pfds[0].fd = STDIN_FILENO;
        pfds[0].events = POLLIN;
        pfds[1].fd = fd;
        pfds[1].events = POLLIN;

        int pr = poll(pfds, 2, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[0].revents & POLLIN) {
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n <= 0) break;
            frame[0] = MSG_DATA;
            frame[1] = (uint8_t)(((size_t)n >> 8) & 0xff);
            frame[2] = (uint8_t)((size_t)n & 0xff);
            memcpy(frame + 3, buf, (size_t)n);
            if (write_all(fd, frame, 3 + (size_t)n) < 0) break;
        }
        if (pfds[1].revents & (POLLIN | POLLHUP)) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n <= 0) break;
            if (write_all(STDOUT_FILENO, buf, (size_t)n) < 0) break;
        }
    }

    if (have_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &orig_tio);
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "attach") == 0) {
        return run_attach(argv[2]);
    }
    if (argc >= 7 && strcmp(argv[1], "serve") == 0 && strcmp(argv[5], "--") == 0) {
        int cols = atoi(argv[3]);
        int rows = atoi(argv[4]);
        return run_server(argv[2], cols, rows, &argv[6]);
    }
    fprintf(stderr, "usage: vakhta-omp-warm serve <sock> <cols> <rows> -- <cmd...>\n");
    fprintf(stderr, "       vakhta-omp-warm attach <sock>\n");
    return 2;
}
