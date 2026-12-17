#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <termios.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

/* Classic Linux termios ioctls allowed by Android's untrusted_app SELinux policy. */
#define K_TCGETS  0x5401UL
#define K_TCSETS  0x5402UL
#define K_TCSETSW 0x5403UL
#define K_TCSETSF 0x5404UL

/* Kernel termios2 ioctl low 16 bits denied by Android 15/16 SELinux on devpts. */
#define K_TCGETS2_LO  0x542aUL
#define K_TCSETS2_LO  0x542bUL
#define K_TCSETSW2_LO 0x542cUL
#define K_TCSETSF2_LO 0x542dUL

#define K_NCCS 19

struct kernel_termios {
    unsigned int c_iflag;
    unsigned int c_oflag;
    unsigned int c_cflag;
    unsigned int c_lflag;
    unsigned char c_line;
    unsigned char c_cc[K_NCCS];
};

struct kernel_termios2 {
    unsigned int c_iflag;
    unsigned int c_oflag;
    unsigned int c_cflag;
    unsigned int c_lflag;
    unsigned char c_line;
    unsigned char c_cc[K_NCCS];
    unsigned int c_ispeed;
    unsigned int c_ospeed;
};

/*
 * Android's Zygote seccomp-bpf filter rejects unlisted Linux syscalls (such as
 * set_robust_list, clone3, io_uring_setup, close_range, and openat2) with
 * SECCOMP_RET_TRAP (SIGSYS) instead of returning -ENOSYS. Convert those traps
 * into -ENOSYS so glibc, Bun, and Rust fall back to supported syscalls.
 */
static void vakhta_sigsys_handler(int signo, siginfo_t *info, void *ucontext) {
    (void)signo;
    if (info != NULL && info->si_code == SYS_SECCOMP && ucontext != NULL) {
        ucontext_t *uc = (ucontext_t *)ucontext;
#if defined(__aarch64__)
        uc->uc_mcontext.regs[0] = (uint64_t)(-(long)ENOSYS);
#endif
        return;
    }

    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigaction(SIGSYS, &dfl, NULL);
    raise(SIGSYS);
}

__attribute__((constructor))
static void vakhta_install_seccomp_enosys(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = vakhta_sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSYS, &sa, NULL);

    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGSYS);
    sigprocmask(SIG_UNBLOCK, &unblock, NULL);
}

/*
 * glibc 2.42+ uses TCGETS2/TCSETS2 (0x542a..0x542d) in tcgetattr/tcsetattr/isatty,
 * which Android 15/16 SELinux denies on untrusted_app_all_devpts (/dev/pts/*).
 * Route termios operations through classic TCGETS/TCSETS/TCSETSW/TCSETSF so
 * isatty() and raw TTY mode work cleanly in the Android terminal.
 */
int tcgetattr(int fd, struct termios *tp) {
    if (tp == NULL) {
        errno = EINVAL;
        return -1;
    }
    struct kernel_termios kt;
    memset(&kt, 0, sizeof(kt));
    if (syscall(SYS_ioctl, fd, K_TCGETS, &kt) < 0) {
        return -1;
    }
    memset(tp, 0, sizeof(*tp));
    tp->c_iflag = kt.c_iflag;
    tp->c_oflag = kt.c_oflag;
    tp->c_cflag = kt.c_cflag;
    tp->c_lflag = kt.c_lflag;
    tp->c_line = kt.c_line;
    memcpy(tp->c_cc, kt.c_cc, K_NCCS);
    tp->c_ispeed = B38400;
    tp->c_ospeed = B38400;
    return 0;
}

int tcsetattr(int fd, int optional_actions, const struct termios *tp) {
    if (tp == NULL) {
        errno = EINVAL;
        return -1;
    }
    unsigned long cmd;
    switch (optional_actions) {
    case TCSANOW:
        cmd = K_TCSETS;
        break;
    case TCSADRAIN:
        cmd = K_TCSETSW;
        break;
    case TCSAFLUSH:
        cmd = K_TCSETSF;
        break;
    default:
        errno = EINVAL;
        return -1;
    }
    struct kernel_termios kt;
    memset(&kt, 0, sizeof(kt));
    kt.c_iflag = tp->c_iflag;
    kt.c_oflag = tp->c_oflag;
    kt.c_cflag = tp->c_cflag;
    kt.c_lflag = tp->c_lflag;
    kt.c_line = tp->c_line;
    memcpy(kt.c_cc, tp->c_cc, K_NCCS);
    return (int)syscall(SYS_ioctl, fd, cmd, &kt);
}

int isatty(int fd) {
    struct kernel_termios kt;
    return syscall(SYS_ioctl, fd, K_TCGETS, &kt) == 0 ? 1 : 0;
}

int ioctl(int fd, unsigned long request, ...) {
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    unsigned long lo = request & 0xffffUL;
    if (lo == K_TCGETS2_LO && arg != NULL) {
        struct kernel_termios kt;
        memset(&kt, 0, sizeof(kt));
        if (syscall(SYS_ioctl, fd, K_TCGETS, &kt) < 0) {
            return -1;
        }
        struct kernel_termios2 *t2 = (struct kernel_termios2 *)arg;
        memset(t2, 0, sizeof(*t2));
        t2->c_iflag = kt.c_iflag;
        t2->c_oflag = kt.c_oflag;
        t2->c_cflag = kt.c_cflag;
        t2->c_lflag = kt.c_lflag;
        t2->c_line = kt.c_line;
        memcpy(t2->c_cc, kt.c_cc, K_NCCS);
        t2->c_ispeed = 38400;
        t2->c_ospeed = 38400;
        return 0;
    }
    if ((lo == K_TCSETS2_LO || lo == K_TCSETSW2_LO || lo == K_TCSETSF2_LO) && arg != NULL) {
        unsigned long cmd =
            (lo == K_TCSETS2_LO) ? K_TCSETS :
            (lo == K_TCSETSW2_LO) ? K_TCSETSW : K_TCSETSF;
        const struct kernel_termios2 *t2 = (const struct kernel_termios2 *)arg;
        struct kernel_termios kt;
        memset(&kt, 0, sizeof(kt));
        kt.c_iflag = t2->c_iflag;
        kt.c_oflag = t2->c_oflag;
        kt.c_cflag = t2->c_cflag;
        kt.c_lflag = t2->c_lflag;
        kt.c_line = t2->c_line;
        memcpy(kt.c_cc, t2->c_cc, K_NCCS);
        return (int)syscall(SYS_ioctl, fd, cmd, &kt);
    }

    return (int)syscall(SYS_ioctl, fd, request, arg);
}
