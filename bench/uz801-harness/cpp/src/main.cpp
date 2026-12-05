#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <time.h>
#include <vector>

namespace {

constexpr uint64_t kFnvOffset = 0xcbf29ce484222325ULL;
constexpr uint64_t kFnvPrime = 0x100000001b3ULL;

[[gnu::always_inline]] inline uint64_t fnv_byte(uint64_t h, uint8_t b) {
    return (h ^ static_cast<uint64_t>(b)) * kFnvPrime;
}

[[gnu::always_inline]] inline uint64_t fnv_u64(uint64_t h, uint64_t v) {
    return (h ^ v) * kFnvPrime;
}

[[gnu::always_inline]] inline uint32_t rng_u32(uint64_t &state) {
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    return static_cast<uint32_t>(state >> 32);
}

uint64_t now_ns() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

long read_vm_hwm_kib() {
    FILE *fp = std::fopen("/proc/self/status", "r");
    if (!fp) return -1;
    char line[256];
    long hwm = -1;
    while (std::fgets(line, sizeof(line), fp)) {
        if (std::strncmp(line, "VmHWM:", 6) == 0) {
            hwm = std::strtol(line + 6, nullptr, 10);
            break;
        }
    }
    std::fclose(fp);
    return hwm;
}

long read_ru_maxrss_kib() {
    struct rusage ru {};
    if (getrusage(RUSAGE_SELF, &ru) != 0) return -1;
    return ru.ru_maxrss;
}

// ============================================================================
// W2: SSE / JSON Delta Parser
// ============================================================================

struct W2Stats {
    uint64_t checksum = kFnvOffset;
    uint64_t delta_count = 0;
    uint64_t done_count = 0;
    uint64_t content_bytes = 0;
    uint64_t tool_bytes = 0;
    uint64_t prompt_tokens = 0;
    uint64_t completion_tokens = 0;
    uint64_t total_tokens = 0;
};

struct JsonScanner {
    const char *p;
    const char *end;

    void skip_ws() {
        while (p < end) {
            unsigned char c = static_cast<unsigned char>(*p);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++p;
            } else {
                break;
            }
        }
    }

    static int hex_val(unsigned char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    }

    static void emit_utf8(uint32_t cp, uint64_t &hash, uint64_t &count) {
        if (cp <= 0x7Fu) {
            hash = fnv_byte(hash, static_cast<uint8_t>(cp));
            ++count;
        } else if (cp <= 0x7FFu) {
            hash = fnv_byte(hash, static_cast<uint8_t>(0xC0u | (cp >> 6)));
            hash = fnv_byte(hash, static_cast<uint8_t>(0x80u | (cp & 0x3Fu)));
            count += 2;
        } else {
            hash = fnv_byte(hash, static_cast<uint8_t>(0xE0u | (cp >> 12)));
            hash = fnv_byte(hash, static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu)));
            hash = fnv_byte(hash, static_cast<uint8_t>(0x80u | (cp & 0x3Fu)));
            count += 3;
        }
    }

    // Parse a JSON string; if accumulate is true, fold unescaped bytes into hash/count.
    // Returns raw view inside quotes (only used for simple ASCII keys).
    std::string_view parse_string(bool accumulate, uint64_t &hash, uint64_t &count) {
        if (p >= end || *p != '"') return {};
        ++p;
        const char *start = p;
        while (p < end) {
            unsigned char c = static_cast<unsigned char>(*p++);
            if (c == '"') {
                return std::string_view(start, static_cast<size_t>((p - 1) - start));
            }
            if (c == '\\' && p < end) {
                unsigned char e = static_cast<unsigned char>(*p++);
                uint8_t out_b = 0;
                bool single = true;
                switch (e) {
                    case '"': out_b = '"'; break;
                    case '\\': out_b = '\\'; break;
                    case '/': out_b = '/'; break;
                    case 'b': out_b = '\b'; break;
                    case 'f': out_b = '\f'; break;
                    case 'n': out_b = '\n'; break;
                    case 'r': out_b = '\r'; break;
                    case 't': out_b = '\t'; break;
                    case 'u': {
                        single = false;
                        uint32_t cp = 0;
                        for (int k = 0; k < 4 && p < end; ++k) {
                            cp = (cp << 4) | static_cast<uint32_t>(hex_val(static_cast<unsigned char>(*p++)));
                        }
                        if (accumulate) emit_utf8(cp, hash, count);
                        break;
                    }
                    default: out_b = e; break;
                }
                if (single && accumulate) {
                    hash = fnv_byte(hash, out_b);
                    ++count;
                }
            } else {
                if (accumulate) {
                    hash = fnv_byte(hash, c);
                    ++count;
                }
            }
        }
        return {};
    }

    uint64_t parse_number() {
        bool neg = false;
        if (p < end && *p == '-') {
            neg = true;
            ++p;
        }
        uint64_t v = 0;
        while (p < end && *p >= '0' && *p <= '9') {
            v = v * 10 + static_cast<uint64_t>(*p - '0');
            ++p;
        }
        if (p < end && *p == '.') {
            ++p;
            while (p < end && *p >= '0' && *p <= '9') ++p;
        }
        if (p < end && (*p == 'e' || *p == 'E')) {
            ++p;
            if (p < end && (*p == '+' || *p == '-')) ++p;
            while (p < end && *p >= '0' && *p <= '9') ++p;
        }
        return neg ? 0ULL : v;
    }

    void parse_value(std::string_view key, W2Stats &st) {
        skip_ws();
        if (p >= end) return;
        char c = *p;
        if (c == '{') {
            ++p;
            skip_ws();
            if (p < end && *p == '}') {
                ++p;
                return;
            }
            while (p < end) {
                skip_ws();
                uint64_t dummy_h = 0, dummy_c = 0;
                std::string_view k = parse_string(false, dummy_h, dummy_c);
                skip_ws();
                if (p < end && *p == ':') ++p;
                parse_value(k, st);
                skip_ws();
                if (p < end && *p == ',') {
                    ++p;
                } else {
                    if (p < end && *p == '}') ++p;
                    break;
                }
            }
        } else if (c == '[') {
            ++p;
            skip_ws();
            if (p < end && *p == ']') {
                ++p;
                return;
            }
            while (p < end) {
                parse_value({}, st);
                skip_ws();
                if (p < end && *p == ',') {
                    ++p;
                } else {
                    if (p < end && *p == ']') ++p;
                    break;
                }
            }
        } else if (c == '"') {
            if (key == "content") {
                uint64_t cnt = 0;
                parse_string(true, st.checksum, cnt);
                st.content_bytes += cnt;
                st.delta_count += 1;
            } else if (key == "arguments") {
                uint64_t cnt = 0;
                parse_string(true, st.checksum, cnt);
                st.tool_bytes += cnt;
                st.delta_count += 1;
            } else if (key == "name") {
                uint64_t cnt = 0;
                parse_string(true, st.checksum, cnt);
                st.tool_bytes += cnt;
            } else {
                uint64_t dummy_h = 0, dummy_c = 0;
                parse_string(false, dummy_h, dummy_c);
            }
        } else if (c == '-' || (c >= '0' && c <= '9')) {
            uint64_t v = parse_number();
            if (key == "prompt_tokens") {
                st.prompt_tokens += v;
            } else if (key == "completion_tokens") {
                st.completion_tokens += v;
            } else if (key == "total_tokens") {
                st.total_tokens += v;
            }
        } else if (c == 't' && end - p >= 4) {
            p += 4;
        } else if (c == 'f' && end - p >= 5) {
            p += 5;
        } else if (c == 'n' && end - p >= 4) {
            p += 4;
        } else {
            ++p;
        }
    }
};

W2Stats run_w2_once(std::string_view buf) {
    W2Stats st{};
    size_t pos = 0;
    const size_t n = buf.size();
    while (pos < n) {
        size_t nl = pos;
        while (nl < n && buf[nl] != '\n') ++nl;
        size_t line_end = nl;
        if (line_end > pos && buf[line_end - 1] == '\r') --line_end;
        std::string_view line = buf.substr(pos, line_end - pos);
        pos = (nl < n) ? (nl + 1) : n;

        if (line.empty() || line[0] == ':') continue;
        if (line.size() >= 6 && std::memcmp(line.data(), "data: ", 6) == 0) {
            std::string_view payload = line.substr(6);
            if (payload == "[DONE]") {
                st.done_count += 1;
                continue;
            }
            JsonScanner sc{payload.data(), payload.data() + payload.size()};
            sc.parse_value({}, st);
        }
    }
    return st;
}

uint64_t finalize_w2_hash(const W2Stats &st) {
    uint64_t h = st.checksum;
    h = fnv_u64(h, st.delta_count);
    h = fnv_u64(h, st.done_count);
    h = fnv_u64(h, st.content_bytes);
    h = fnv_u64(h, st.tool_bytes);
    h = fnv_u64(h, st.prompt_tokens);
    h = fnv_u64(h, st.completion_tokens);
    h = fnv_u64(h, st.total_tokens);
    return h;
}

int bench_w2(const char *sse_path, int iters) {
    FILE *fp = std::fopen(sse_path, "rb");
    if (!fp) {
        std::fprintf(stderr, "W2 error: cannot open %s\n", sse_path);
        return 1;
    }
    std::fseek(fp, 0, SEEK_END);
    long sz = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    std::string data(static_cast<size_t>(sz), '\0');
    if (sz > 0 && std::fread(data.data(), 1, static_cast<size_t>(sz), fp) != static_cast<size_t>(sz)) {
        std::fclose(fp);
        std::fprintf(stderr, "W2 error: short read\n");
        return 1;
    }
    std::fclose(fp);

    std::vector<uint64_t> iter_ns(static_cast<size_t>(iters));
    uint64_t first_hash = 0;
    W2Stats last_st{};

    uint64_t total_t0 = now_ns();
    for (int i = 0; i < iters; ++i) {
        uint64_t t0 = now_ns();
        W2Stats st = run_w2_once(data);
        uint64_t t1 = now_ns();
        iter_ns[static_cast<size_t>(i)] = t1 - t0;
        uint64_t h = finalize_w2_hash(st);
        if (i == 0) {
            first_hash = h;
        } else if (h != first_hash) {
            std::fprintf(stderr, "W2 mismatch on iter %d\n", i);
            return 1;
        }
        last_st = st;
    }
    uint64_t total_t1 = now_ns();

    uint64_t min_ns = iter_ns[0];
    for (uint64_t d : iter_ns) {
        if (d < min_ns) min_ns = d;
    }
    double total_ms = static_cast<double>(total_t1 - total_t0) / 1e6;
    double avg_ms = total_ms / static_cast<double>(iters);
    double mib_s = (static_cast<double>(data.size()) * static_cast<double>(iters) / (1024.0 * 1024.0)) /
                   (total_ms / 1000.0);

    std::printf(
        "W2 lang=cpp iters=%d bytes=%zu total_ms=%.3f avg_ms=%.3f min_ms=%.3f mib_s=%.2f "
        "deltas=%llu done=%llu content_bytes=%llu tool_bytes=%llu prompt_tok=%llu comp_tok=%llu "
        "total_tok=%llu checksum=%016llx vmhwm_kib=%ld rumaxrss_kib=%ld\n",
        iters,
        data.size(),
        total_ms,
        avg_ms,
        static_cast<double>(min_ns) / 1e6,
        mib_s,
        static_cast<unsigned long long>(last_st.delta_count),
        static_cast<unsigned long long>(last_st.done_count),
        static_cast<unsigned long long>(last_st.content_bytes),
        static_cast<unsigned long long>(last_st.tool_bytes),
        static_cast<unsigned long long>(last_st.prompt_tokens),
        static_cast<unsigned long long>(last_st.completion_tokens),
        static_cast<unsigned long long>(last_st.total_tokens),
        static_cast<unsigned long long>(first_hash),
        read_vm_hwm_kib(),
        read_ru_maxrss_kib());
    return 0;
}

// ============================================================================
// W3: TUI 120x40 Cell-Grid Diff & ANSI Renderer
// ============================================================================

constexpr int kCols = 120;
constexpr int kRows = 40;
constexpr int kCells = kCols * kRows;
constexpr int kFrames = 1000;

constexpr uint32_t kFgPalette[6] = {
    0xe6e6e6u, 0x61afefu, 0x98c379u, 0xe5c07bu, 0xc678ddu, 0x56b6c2u,
};
constexpr uint32_t kBgPalette[2] = {
    0x101014u, 0x1e222au,
};

struct Cell {
    uint32_t lo; // (fg << 8) | ch
    uint32_t hi; // (bg << 8) | attr

    bool operator==(const Cell &o) const = default;
};

[[gnu::always_inline]] inline Cell make_cell(uint32_t ch, uint32_t fg, uint32_t bg, uint32_t attr) {
    return Cell{(fg << 8) | (ch & 0xFFu), (bg << 8) | (attr & 0xFFu)};
}

[[gnu::always_inline]] inline void append_u32_dec(std::vector<uint8_t> &out, uint32_t v) {
    if (v >= 100u) {
        uint32_t q = v / 100u;
        uint32_t r = v % 100u;
        out.push_back(static_cast<uint8_t>('0' + q));
        out.push_back(static_cast<uint8_t>('0' + (r / 10u)));
        out.push_back(static_cast<uint8_t>('0' + (r % 10u)));
    } else if (v >= 10u) {
        out.push_back(static_cast<uint8_t>('0' + (v / 10u)));
        out.push_back(static_cast<uint8_t>('0' + (v % 10u)));
    } else {
        out.push_back(static_cast<uint8_t>('0' + v));
    }
}

[[gnu::always_inline]] inline void append_str(std::vector<uint8_t> &out, const char *s, size_t n) {
    out.insert(out.end(), reinterpret_cast<const uint8_t *>(s), reinterpret_cast<const uint8_t *>(s) + n);
}

int bench_w3() {
    Cell init_cell = make_cell(32u, 0xccccccu, kBgPalette[0], 0u);
    std::vector<Cell> prev(kCells, init_cell);
    std::vector<Cell> curr(kCells, init_cell);
    std::vector<uint8_t> out;
    out.reserve(262144);

    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    uint64_t checksum = kFnvOffset;
    uint64_t total_bytes = 0;
    uint64_t total_dirty = 0;

    static constexpr char kStatusPrefix[16] = {
        'P', 'S', 'I', ' ', 'U', 'Z', '8', '0', '1', ' ', 'F', 'R', 'A', 'M', 'E', ' '
    };
    static constexpr char kTokLabel[5] = {' ', 'T', 'O', 'K', ' '};
    static constexpr char kSpinner[4] = {'-', '\\', '|', '/'};
    static constexpr char kHeaderPrefix[8] = {'S', 'E', 'S', 'S', 'I', 'O', 'N', ' '};

    uint64_t t0 = now_ns();
    for (int f = 0; f < kFrames; ++f) {
        // 1. Update curr grid
        if ((f & 3) == 0) {
            // Scroll rows 2..31 up by 1 within cols 2..117
            for (int r = 2; r <= 30; ++r) {
                Cell *dst = &curr[static_cast<size_t>(r * kCols + 2)];
                const Cell *src = &curr[static_cast<size_t>((r + 1) * kCols + 2)];
                std::memcpy(dst, src, 116 * sizeof(Cell));
            }
            for (int c = 2; c < 118; ++c) {
                uint32_t rv = rng_u32(rng);
                uint32_t ch = ((c % 7) == 0) ? 32u : (33u + (rv % 90u));
                uint32_t span_id = static_cast<uint32_t>(((c + f) / 24) & 3);
                uint32_t fg = kFgPalette[static_cast<size_t>(((c / 19) + f) % 6)];
                uint32_t attr = (span_id == 0u) ? 1u : ((span_id == 2u) ? 4u : 0u);
                curr[static_cast<size_t>(31 * kCols + c)] = make_cell(ch, fg, kBgPalette[0], attr);
            }
        } else {
            int start_c = 2 + ((f * 17) % 90);
            int count = 12 + static_cast<int>(rng_u32(rng) % 25u);
            int end_c = start_c + count;
            if (end_c > 118) end_c = 118;
            for (int c = start_c; c < end_c; ++c) {
                uint32_t ch = 33u + (rng_u32(rng) % 90u);
                uint32_t fg = kFgPalette[static_cast<size_t>((f + c) % 6)];
                uint32_t attr = ((c % 5) == 0) ? 1u : 0u;
                curr[static_cast<size_t>(31 * kCols + c)] = make_cell(ch, fg, kBgPalette[0], attr);
            }
        }

        // Status bar row 39
        int tok = f * 13 + 7;
        for (int c = 0; c < kCols; ++c) {
            uint32_t ch = 32u;
            if (c < 16) {
                ch = static_cast<uint8_t>(kStatusPrefix[c]);
            } else if (c == 16) {
                ch = static_cast<uint32_t>('0' + (f / 1000) % 10);
            } else if (c == 17) {
                ch = static_cast<uint32_t>('0' + (f / 100) % 10);
            } else if (c == 18) {
                ch = static_cast<uint32_t>('0' + (f / 10) % 10);
            } else if (c == 19) {
                ch = static_cast<uint32_t>('0' + (f % 10));
            } else if (c >= 20 && c < 25) {
                ch = static_cast<uint8_t>(kTokLabel[c - 20]);
            } else if (c == 25) {
                ch = static_cast<uint32_t>('0' + (tok / 100000) % 10);
            } else if (c == 26) {
                ch = static_cast<uint32_t>('0' + (tok / 10000) % 10);
            } else if (c == 27) {
                ch = static_cast<uint32_t>('0' + (tok / 1000) % 10);
            } else if (c == 28) {
                ch = static_cast<uint32_t>('0' + (tok / 100) % 10);
            } else if (c == 29) {
                ch = static_cast<uint32_t>('0' + (tok / 10) % 10);
            } else if (c == 30) {
                ch = static_cast<uint32_t>('0' + (tok % 10));
            } else if (c == 32) {
                ch = static_cast<uint8_t>(kSpinner[f & 3]);
            }
            curr[static_cast<size_t>(39 * kCols + c)] = make_cell(ch, kFgPalette[3], kBgPalette[1], 1u);
        }

        // Header row 0 every 10th frame
        if ((f % 10) == 0) {
            int s = f / 10;
            for (int c = 0; c < kCols; ++c) {
                uint32_t ch = static_cast<uint32_t>('-');
                if (c < 8) {
                    ch = static_cast<uint8_t>(kHeaderPrefix[c]);
                } else if (c == 8) {
                    ch = static_cast<uint32_t>('0' + (s / 1000) % 10);
                } else if (c == 9) {
                    ch = static_cast<uint32_t>('0' + (s / 100) % 10);
                } else if (c == 10) {
                    ch = static_cast<uint32_t>('0' + (s / 10) % 10);
                } else if (c == 11) {
                    ch = static_cast<uint32_t>('0' + (s % 10));
                } else if (c == 12) {
                    ch = 32u;
                }
                curr[static_cast<size_t>(c)] = make_cell(ch, kFgPalette[5], kBgPalette[1], 2u);
            }
        }

        // 2. Dirty-cell diff & ANSI emission
        out.clear();
        int cur_r = -1;
        int cur_c = -1;
        uint32_t cur_fg = 0xFFFFFFFFu;
        uint32_t cur_bg = 0xFFFFFFFFu;
        uint32_t cur_attr = 0xFFFFFFFFu;

        for (int r = 0; r < kRows; ++r) {
            const int row_base = r * kCols;
            for (int c = 0; c < kCols; ++c) {
                const size_t idx = static_cast<size_t>(row_base + c);
                Cell nc = curr[idx];
                if (nc == prev[idx]) continue;
                prev[idx] = nc;
                total_dirty += 1;

                if (cur_r != r || cur_c != c) {
                    out.push_back(0x1Bu);
                    out.push_back('[');
                    append_u32_dec(out, static_cast<uint32_t>(r + 1));
                    out.push_back(';');
                    append_u32_dec(out, static_cast<uint32_t>(c + 1));
                    out.push_back('H');
                }

                uint32_t ch = nc.lo & 0xFFu;
                uint32_t fg = nc.lo >> 8;
                uint32_t attr = nc.hi & 0xFFu;
                uint32_t bg = nc.hi >> 8;

                if (fg != cur_fg || bg != cur_bg || attr != cur_attr) {
                    append_str(out, "\x1b[0", 3);
                    if (attr & 1u) append_str(out, ";1", 2);
                    if (attr & 4u) append_str(out, ";3", 2);
                    if (attr & 2u) append_str(out, ";4", 2);
                    append_str(out, ";38;2;", 6);
                    append_u32_dec(out, (fg >> 16) & 0xFFu);
                    out.push_back(';');
                    append_u32_dec(out, (fg >> 8) & 0xFFu);
                    out.push_back(';');
                    append_u32_dec(out, fg & 0xFFu);
                    append_str(out, ";48;2;", 6);
                    append_u32_dec(out, (bg >> 16) & 0xFFu);
                    out.push_back(';');
                    append_u32_dec(out, (bg >> 8) & 0xFFu);
                    out.push_back(';');
                    append_u32_dec(out, bg & 0xFFu);
                    out.push_back('m');
                    cur_fg = fg;
                    cur_bg = bg;
                    cur_attr = attr;
                }

                out.push_back(static_cast<uint8_t>(ch));
                cur_r = r;
                cur_c = c + 1;
            }
        }

        total_bytes += out.size();
        for (uint8_t b : out) {
            checksum = fnv_byte(checksum, b);
        }
    }
    uint64_t t1 = now_ns();

    double total_ms = static_cast<double>(t1 - t0) / 1e6;
    double avg_ms = total_ms / static_cast<double>(kFrames);
    double fps = static_cast<double>(kFrames) / (total_ms / 1000.0);

    std::printf(
        "W3 lang=cpp frames=%d total_ms=%.3f avg_ms=%.4f fps=%.1f "
        "emitted_bytes=%llu dirty_cells=%llu checksum=%016llx vmhwm_kib=%ld rumaxrss_kib=%ld\n",
        kFrames,
        total_ms,
        avg_ms,
        fps,
        static_cast<unsigned long long>(total_bytes),
        static_cast<unsigned long long>(total_dirty),
        static_cast<unsigned long long>(checksum),
        read_vm_hwm_kib(),
        read_ru_maxrss_kib());
    return 0;
}

// ============================================================================
// W4: Persistent CRDT / Turn-Tree AVL Transitions (Intrusive RC + CoW Reuse)
// ============================================================================

struct TurnVal {
    int64_t seq;
    int32_t role;
    int64_t tokens;
    uint64_t hash;
};

struct AvlNode {
    uint32_t rc;
    int32_t height;
    int64_t key;
    TurnVal val;
    AvlNode *left;
    AvlNode *right;
};

int64_t g_live_nodes = 0;

[[gnu::always_inline]] inline int32_t node_height(const AvlNode *n) {
    return n ? n->height : 0;
}

[[gnu::always_inline]] inline AvlNode *retain(AvlNode *n) {
    if (n) ++n->rc;
    return n;
}

void release(AvlNode *n) {
    while (n) {
        if (--n->rc != 0) return;
        AvlNode *l = n->left;
        AvlNode *r = n->right;
        delete n;
        --g_live_nodes;
        if (l) release(l);
        n = r;
    }
}

[[gnu::always_inline]] inline AvlNode *make_node(
    AvlNode *slot, int64_t key, const TurnVal &val, AvlNode *l, AvlNode *r) {
    AvlNode *n = slot;
    if (!n) {
        n = new AvlNode{};
        ++g_live_nodes;
    }
    int32_t hl = node_height(l);
    int32_t hr = node_height(r);
    n->rc = 1;
    n->height = 1 + (hl > hr ? hl : hr);
    n->key = key;
    n->val = val;
    n->left = l;
    n->right = r;
    return n;
}

struct Unpacked {
    int64_t key;
    TurnVal val;
    AvlNode *l;
    AvlNode *r;
    AvlNode *slot;
};

// Consumes an owned reference to n; if unique (rc==1), steals children and returns n as reusable slot.
[[gnu::always_inline]] inline Unpacked unpack_owned(AvlNode *n) {
    Unpacked u{n->key, n->val, n->left, n->right, nullptr};
    if (n->rc == 1) {
        u.slot = n;
    } else {
        retain(u.l);
        retain(u.r);
        --n->rc;
    }
    return u;
}

// Balance consumes owned l and r and optional reusable slot.
AvlNode *avl_balance(AvlNode *slot, int64_t key, const TurnVal &val, AvlNode *l, AvlNode *r) {
    int32_t bf = node_height(l) - node_height(r);
    if (bf > 1) {
        Unpacked lu = unpack_owned(l);
        if (node_height(lu.l) >= node_height(lu.r)) {
            AvlNode *new_r = make_node(slot, key, val, lu.r, r);
            return make_node(lu.slot, lu.key, lu.val, lu.l, new_r);
        } else {
            Unpacked lru = unpack_owned(lu.r);
            AvlNode *new_l = make_node(lu.slot, lu.key, lu.val, lu.l, lru.l);
            AvlNode *new_r = make_node(slot, key, val, lru.r, r);
            return make_node(lru.slot, lru.key, lru.val, new_l, new_r);
        }
    }
    if (bf < -1) {
        Unpacked ru = unpack_owned(r);
        if (node_height(ru.r) >= node_height(ru.l)) {
            AvlNode *new_l = make_node(slot, key, val, l, ru.l);
            return make_node(ru.slot, ru.key, ru.val, new_l, ru.r);
        } else {
            Unpacked rlu = unpack_owned(ru.l);
            AvlNode *new_l = make_node(slot, key, val, l, rlu.l);
            AvlNode *new_r = make_node(ru.slot, ru.key, ru.val, rlu.r, ru.r);
            return make_node(rlu.slot, rlu.key, rlu.val, new_l, new_r);
        }
    }
    return make_node(slot, key, val, l, r);
}

AvlNode *avl_insert(AvlNode *t, int64_t key, const TurnVal &val) {
    if (!t) {
        return make_node(nullptr, key, val, nullptr, nullptr);
    }
    Unpacked u = unpack_owned(t);
    if (key < u.key) {
        AvlNode *nl = avl_insert(u.l, key, val);
        return avl_balance(u.slot, u.key, u.val, nl, u.r);
    }
    if (key > u.key) {
        AvlNode *nr = avl_insert(u.r, key, val);
        return avl_balance(u.slot, u.key, u.val, u.l, nr);
    }
    return make_node(u.slot, key, val, u.l, u.r);
}

struct PopMinRes {
    int64_t key;
    TurnVal val;
    AvlNode *tree;
};

PopMinRes avl_pop_min(AvlNode *t) {
    Unpacked u = unpack_owned(t);
    if (!u.l) {
        if (u.slot) {
            delete u.slot;
            --g_live_nodes;
        }
        return PopMinRes{u.key, u.val, u.r};
    }
    PopMinRes sub = avl_pop_min(u.l);
    AvlNode *nt = avl_balance(u.slot, u.key, u.val, sub.tree, u.r);
    return PopMinRes{sub.key, sub.val, nt};
}

AvlNode *avl_delete(AvlNode *t, int64_t key) {
    if (!t) return nullptr;
    Unpacked u = unpack_owned(t);
    if (key < u.key) {
        AvlNode *nl = avl_delete(u.l, key);
        return avl_balance(u.slot, u.key, u.val, nl, u.r);
    }
    if (key > u.key) {
        AvlNode *nr = avl_delete(u.r, key);
        return avl_balance(u.slot, u.key, u.val, u.l, nr);
    }
    if (!u.l) {
        if (u.slot) {
            delete u.slot;
            --g_live_nodes;
        }
        return u.r;
    }
    if (!u.r) {
        if (u.slot) {
            delete u.slot;
            --g_live_nodes;
        }
        return u.l;
    }
    PopMinRes pm = avl_pop_min(u.r);
    return avl_balance(u.slot, pm.key, pm.val, u.l, pm.tree);
}

uint64_t avl_lookup(const AvlNode *t, int64_t key) {
    while (t) {
        if (key < t->key) {
            t = t->left;
        } else if (key > t->key) {
            t = t->right;
        } else {
            return t->val.hash ^ static_cast<uint64_t>(t->val.tokens * 31) ^ static_cast<uint64_t>(t->val.seq);
        }
    }
    return 0ULL;
}

void avl_fold_inorder(const AvlNode *t, uint64_t &hash, uint64_t &count) {
    if (!t) return;
    avl_fold_inorder(t->left, hash, count);
    ++count;
    hash = fnv_u64(hash, static_cast<uint64_t>(t->key));
    hash = fnv_u64(hash, static_cast<uint64_t>(t->val.seq));
    hash = fnv_u64(hash, static_cast<uint64_t>(t->val.role));
    hash = fnv_u64(hash, static_cast<uint64_t>(t->val.tokens));
    hash = fnv_u64(hash, t->val.hash);
    avl_fold_inorder(t->right, hash, count);
}

int bench_w4() {
    constexpr int kSteps = 10000;
    uint64_t rng = 0xd1b54a32d192ed03ULL;
    AvlNode *root = nullptr;
    std::vector<AvlNode *> snapshots;
    snapshots.reserve(160);

    uint64_t query_acc = kFnvOffset;
    uint64_t verify_acc = kFnvOffset;

    uint64_t t0 = now_ns();
    for (int step = 0; step < kSteps; ++step) {
        uint32_t op = rng_u32(rng) % 100u;
        if (op < 70u) {
            int64_t k = static_cast<int64_t>(rng_u32(rng) % 4096u);
            int64_t tok = 10 + static_cast<int64_t>(rng_u32(rng) % 500u);
            int32_t role = step % 3;
            uint64_t h = fnv_u64(fnv_u64(kFnvOffset, static_cast<uint64_t>(step)),
                                 static_cast<uint64_t>(k * 131 + tok));
            root = avl_insert(root, k, TurnVal{step, role, tok, h});
        } else if (op < 85u) {
            int64_t k = static_cast<int64_t>(rng_u32(rng) % 4096u);
            root = avl_delete(root, k);
        } else {
            int64_t k1 = static_cast<int64_t>(rng_u32(rng) % 4096u);
            uint64_t q = avl_lookup(root, k1);
            query_acc = fnv_u64(query_acc, q);
            int64_t k2 = (k1 + 17) % 4096;
            int64_t tok = 10 + static_cast<int64_t>(rng_u32(rng) % 500u);
            root = avl_insert(root, k2, TurnVal{step, step % 3, tok, query_acc});
        }

        if ((step & 63) == 0) {
            snapshots.push_back(retain(root));
        }
        if ((step % 500) == 0 && !snapshots.empty()) {
            const AvlNode *snap = snapshots[static_cast<size_t>(step / 500) % snapshots.size()];
            if (snap) {
                verify_acc = fnv_u64(verify_acc, static_cast<uint64_t>(snap->key));
                verify_acc = fnv_u64(verify_acc, static_cast<uint64_t>(snap->height));
                verify_acc = fnv_u64(verify_acc, snap->val.hash);
            } else {
                verify_acc = fnv_u64(verify_acc, 0ULL);
            }
        }
    }

    uint64_t final_hash = kFnvOffset;
    uint64_t final_count = 0;
    avl_fold_inorder(root, final_hash, final_count);

    uint64_t history_hash = kFnvOffset;
    uint64_t history_nodes = 0;
    if (!snapshots.empty()) {
        avl_fold_inorder(snapshots[0], history_hash, history_nodes);
        avl_fold_inorder(snapshots[snapshots.size() / 2], history_hash, history_nodes);
        avl_fold_inorder(snapshots.back(), history_hash, history_nodes);
    }

    release(root);
    for (AvlNode *s : snapshots) release(s);
    snapshots.clear();
    uint64_t t1 = now_ns();

    if (g_live_nodes != 0) {
        std::fprintf(stderr, "W4 leak detected: %lld live nodes\n", static_cast<long long>(g_live_nodes));
        return 1;
    }

    double total_ms = static_cast<double>(t1 - t0) / 1e6;
    double ops_s = static_cast<double>(kSteps) / (total_ms / 1000.0);

    std::printf(
        "W4 lang=cpp steps=%d total_ms=%.3f ops_s=%.1f final_nodes=%llu snaps=%d "
        "history_nodes=%llu root_checksum=%016llx history_checksum=%016llx "
        "verify_acc=%016llx query_acc=%016llx vmhwm_kib=%ld rumaxrss_kib=%ld\n",
        kSteps,
        total_ms,
        ops_s,
        static_cast<unsigned long long>(final_count),
        157,
        static_cast<unsigned long long>(history_nodes),
        static_cast<unsigned long long>(final_hash),
        static_cast<unsigned long long>(history_hash),
        static_cast<unsigned long long>(verify_acc),
        static_cast<unsigned long long>(query_acc),
        read_vm_hwm_kib(),
        read_ru_maxrss_kib());
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    const char *mode = "all";
    const char *sse_path = "/tmp/uz801-bench/sse_10k.txt";
    int iters = 10;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--version") == 0) {
            std::puts("cpp-uz801-bench 1.0.0");
            return 0;
        } else if (std::strcmp(argv[i], "--bench") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if (std::strcmp(argv[i], "--sse") == 0 && i + 1 < argc) {
            sse_path = argv[++i];
        } else if (std::strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = std::atoi(argv[++i]);
        }
    }

    if (std::strcmp(mode, "w2") == 0) return bench_w2(sse_path, iters);
    if (std::strcmp(mode, "w3") == 0) return bench_w3();
    if (std::strcmp(mode, "w4") == 0) return bench_w4();
    if (std::strcmp(mode, "all") == 0) {
        if (bench_w2(sse_path, iters) != 0) return 1;
        if (bench_w3() != 0) return 1;
        if (bench_w4() != 0) return 1;
        return 0;
    }
    std::fprintf(stderr, "unknown mode: %s\n", mode);
    return 2;
}
