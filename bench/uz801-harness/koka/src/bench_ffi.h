#ifndef BENCH_FFI_H
#define BENCH_FFI_H

#include <kklib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static inline int64_t bench_now_ns(kk_context_t *ctx) {
    kk_unused(ctx);
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)((uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec);
}

static inline int64_t bench_vm_hwm_kib(kk_context_t *ctx) {
    kk_unused(ctx);
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return -1;
    char line[256];
    int64_t hwm = -1;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "VmHWM:", 6) == 0) {
            hwm = (int64_t)strtol(line + 6, NULL, 10);
            break;
        }
    }
    fclose(fp);
    return hwm;
}

static inline int64_t bench_ru_maxrss_kib(kk_context_t *ctx) {
    kk_unused(ctx);
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    if (getrusage(RUSAGE_SELF, &ru) != 0) return -1;
    return (int64_t)ru.ru_maxrss;
}

static inline kk_string_t bench_read_file(kk_string_t path_str, kk_context_t *ctx) {
    const char *path = kk_string_cbuf_borrow(path_str, NULL, ctx);
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        kk_string_drop(path_str, ctx);
        return kk_string_empty();
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) {
        fclose(fp);
        kk_string_drop(path_str, ctx);
        return kk_string_empty();
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        kk_string_drop(path_str, ctx);
        return kk_string_empty();
    }
    size_t nread = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    kk_string_drop(path_str, ctx);
    if ((long)nread != sz) {
        free(buf);
        return kk_string_empty();
    }
    kk_string_t res = kk_string_alloc_dupn_valid_utf8((kk_ssize_t)sz, buf, ctx);
    free(buf);
    return res;
}

static inline int32_t bench_str_byte_len(kk_string_t s, kk_context_t *ctx) {
    kk_ssize_t len = 0;
    (void)kk_string_buf_borrow(s, &len, ctx);
    return (int32_t)len;
}

static inline int32_t bench_str_byte_at(kk_string_t s, int32_t idx, kk_context_t *ctx) {
    kk_ssize_t len = 0;
    const uint8_t *p = kk_string_buf_borrow(s, &len, ctx);
    if (idx < 0 || (kk_ssize_t)idx >= len) return -1;
    return (int32_t)p[idx];
}

static inline kk_string_t bench_hex64(int64_t v, kk_context_t *ctx) {
    char buf[20];
    snprintf(buf, sizeof(buf), "%016llx", (unsigned long long)(uint64_t)v);
    return kk_string_alloc_from_utf8(buf, ctx);
}

static inline kk_string_t bench_fmt_f64(double v, int32_t prec, kk_context_t *ctx) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%.*f", (int)prec, v);
    return kk_string_alloc_from_utf8(buf, ctx);
}

#endif
