#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <ucontext.h>

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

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
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSYS, &sa, NULL);
}
