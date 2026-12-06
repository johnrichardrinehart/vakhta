/*
 * Deterministic fixture generator for Track A Zig 0.16 UZ801 hill-climb:
 *   1. sse_10k.txt  : 10,000 LLM SSE events (~1.99 MiB)
 *   2. lines_20k.txt: 20,000 source/log lines (~1.42 MiB) for read_file_slice
 * Produces byte-identical fixtures across hosts regardless of libc/locale.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const kWords[16] = {
    "fn",       "const",    "return",   "struct",
    "match",    "stream",   "delta",    "cortex",
    "buffer",   "render",   "ansi",     "cursor",
    "persist",  "perceus",  "reuse",    "verify",
};

static const char *const kTools[4] = {
    "read_file",
    "edit_file",
    "run_command",
    "grep_search",
};

static uint64_t lcg_next(uint64_t *state) {
    *state = (*state) * 6364136223846793005ULL + 1442695040888963407ULL;
    return *state;
}

static int gen_sse(const char *out_path) {
    FILE *fp = fopen(out_path, "wb");
    if (!fp) {
        perror("fopen sse");
        return 1;
    }

    uint64_t rng = 0x243f6a8885a308d3ULL;
    for (int i = 0; i < 10000; ++i) {
        uint64_t r = lcg_next(&rng);
        if (i % 200 == 199) {
            fprintf(fp, ": keepalive ping seq=%d\n", i);
            fprintf(fp, "data: [DONE]\n\n");
        } else if (i % 11 == 10) {
            int prompt = 1000 + (i % 500);
            int comp = 10 + (int)((r >> 32) % 90);
            int total = prompt + comp;
            fprintf(
                fp,
                "data: {\"id\":\"chatcmpl-%04d\",\"object\":\"chat.completion.chunk\","
                "\"choices\":[],\"usage\":{\"prompt_tokens\":%d,\"completion_tokens\":%d,"
                "\"total_tokens\":%d}}\n\n",
                i, prompt, comp, total);
        } else if (i % 4 == 3) {
            const char *tool = kTools[(r >> 32) & 3];
            int offset = (i * 7) % 1024;
            int limit = 32 + (i % 64);
            fprintf(
                fp,
                "data: {\"id\":\"chatcmpl-%04d\",\"object\":\"chat.completion.chunk\","
                "\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,"
                "\"id\":\"call_%03d\",\"function\":{\"name\":\"%s\","
                "\"arguments\":\"{\\\"path\\\":\\\"src/mod_%02d.zig\\\",\\\"offset\\\":%d,"
                "\\\"limit\\\":%d,\\\"note\\\":\\\"line\\\\n\\\\t\\\\\\\"ok\\\\\\\"\\\"}\"}}]},"
                "\"finish_reason\":null}]}\n\n",
                i, i % 97, tool, i % 19, offset, limit);
        } else {
            const char *w1 = kWords[(r >> 32) & 15];
            const char *w2 = kWords[(r >> 40) & 15];
            const char *w3 = kWords[(r >> 48) & 15];
            unsigned ucode = (i % 3 == 0) ? 0x00e9u : 0x0041u + (unsigned)(i % 26);
            fprintf(
                fp,
                "data: {\"id\":\"chatcmpl-%04d\",\"object\":\"chat.completion.chunk\","
                "\"choices\":[{\"index\":0,\"delta\":{\"content\":\"%s \\\"%s\\\" "
                "\\\\dir\\\\%s\\n\\t\\u%04x_%d \"},\"finish_reason\":null}]}\n\n",
                i, w1, w2, w3, ucode, i % 100);
        }
    }

    if (fclose(fp) != 0) {
        perror("fclose sse");
        return 1;
    }
    return 0;
}

static int gen_lines_20k(const char *out_path) {
    FILE *fp = fopen(out_path, "wb");
    if (!fp) {
        perror("fopen lines_20k");
        return 1;
    }

    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    for (int i = 0; i < 20000; ++i) {
        uint64_t r = lcg_next(&rng);
        const char *w1 = kWords[(r >> 32) & 15];
        const char *w2 = kWords[(r >> 40) & 15];
        const char *w3 = kWords[(r >> 48) & 15];
        fprintf(
            fp,
            "line %05d: [%s.%s] sample payload for read_file_slice token=%s seq=%u len=%u\n",
            i + 1, w1, w2, w3, (unsigned)((r >> 16) & 0xffffu), (unsigned)(48 + (i % 37)));
    }

    if (fclose(fp) != 0) {
        perror("fclose lines_20k");
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <sse_10k.txt> <lines_20k.txt>\n", argv[0]);
        return 2;
    }
    if (gen_sse(argv[1]) != 0) return 1;
    if (gen_lines_20k(argv[2]) != 0) return 1;
    return 0;
}
