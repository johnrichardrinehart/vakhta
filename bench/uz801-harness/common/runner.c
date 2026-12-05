/*
 * Static micro-harness for W1 cold startup latency and child Peak RSS measurement.
 * Uses CLOCK_MONOTONIC + fork/execv/wait4 so shell startup overhead is excluded.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <runs> <binary> [args...]\n", argv[0]);
        return 2;
    }
    int runs = atoi(argv[1]);
    if (runs <= 0 || runs > 10000) {
        fprintf(stderr, "invalid runs: %d\n", runs);
        return 2;
    }

    uint64_t *samples = calloc((size_t)runs, sizeof(uint64_t));
    if (!samples) {
        perror("calloc");
        return 1;
    }

    int devnull = open("/dev/null", O_WRONLY);
    if (devnull < 0) {
        perror("open /dev/null");
        free(samples);
        return 1;
    }

    long max_rss_kib = 0;
    uint64_t sum_ns = 0;

    for (int i = 0; i < runs; ++i) {
        uint64_t t0 = now_ns();
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            close(devnull);
            free(samples);
            return 1;
        }
        if (pid == 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            execv(argv[2], &argv[2]);
            _exit(127);
        }
        int status = 0;
        struct rusage ru;
        memset(&ru, 0, sizeof(ru));
        while (wait4(pid, &status, 0, &ru) < 0) {
            if (errno != EINTR) {
                perror("wait4");
                close(devnull);
                free(samples);
                return 1;
            }
        }
        uint64_t t1 = now_ns();
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "child failed on run %d (status=0x%x)\n", i, status);
            close(devnull);
            free(samples);
            return 1;
        }
        uint64_t dt = t1 - t0;
        samples[i] = dt;
        sum_ns += dt;
        if (ru.ru_maxrss > max_rss_kib) {
            max_rss_kib = ru.ru_maxrss;
        }
    }

    close(devnull);

    qsort(samples, (size_t)runs, sizeof(uint64_t), cmp_u64);
    uint64_t min_ns = samples[0];
    uint64_t p50_ns = samples[(runs - 1) / 2];
    int p95_idx = (int)((95 * (runs - 1) + 99) / 100);
    if (p95_idx >= runs) p95_idx = runs - 1;
    uint64_t p95_ns = samples[p95_idx];
    uint64_t max_ns = samples[runs - 1];
    double mean_ms = ((double)sum_ns / (double)runs) / 1e6;

    printf("W1 runs=%d min_ms=%.3f p50_ms=%.3f p95_ms=%.3f max_ms=%.3f mean_ms=%.3f max_rss_kib=%ld\n",
           runs,
           (double)min_ns / 1e6,
           (double)p50_ns / 1e6,
           (double)p95_ns / 1e6,
           (double)max_ns / 1e6,
           mean_ms,
           max_rss_kib);

    free(samples);
    return 0;
}
