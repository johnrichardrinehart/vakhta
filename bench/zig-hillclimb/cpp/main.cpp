/*
 * C++23 reference benchmark implementing the headless vakhta/psi edge suite
 * using psi/cpp-rewrite's AArch64 NEON idioms (255-batch vceqq/vsubq/vaddlvq,
 * vshrn_n_u16 first-match, pre-offset block skip, 16 KiB fread, NEON JSON scan).
 */
#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace {

constexpr uint64_t kFnvOffset = 0xcbf29ce484222325ULL;
constexpr uint64_t kFnvPrime = 0x100000001b3ULL;

[[gnu::always_inline]] inline uint64_t fnv_byte(uint64_t h, uint8_t b) noexcept {
    return (h ^ static_cast<uint64_t>(b)) * kFnvPrime;
}

[[gnu::always_inline]] inline uint64_t fnv_u64(uint64_t h, uint64_t v) noexcept {
    return (h ^ v) * kFnvPrime;
}

[[gnu::always_inline]] inline uint64_t fnv_bytes(uint64_t h, const char *p, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) {
        h = fnv_byte(h, static_cast<uint8_t>(p[i]));
    }
    return h;
}

[[gnu::always_inline]] inline uint32_t rng_u32(uint64_t &state) noexcept {
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    return static_cast<uint32_t>(state >> 32);
}

uint64_t now_ns() noexcept {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

long read_vm_hwm_kib() noexcept {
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

long read_ru_maxrss_kib() noexcept {
    struct rusage ru {};
    if (getrusage(RUSAGE_SELF, &ru) != 0) return -1;
    return ru.ru_maxrss;
}

// ============================================================================
// AArch64 NEON Primitives (matching psi/cpp-rewrite/include/psi/simd.hpp)
// ============================================================================

#if defined(__aarch64__)
[[gnu::always_inline]] inline unsigned neon_first_match(uint8x16_t mask) noexcept {
    const uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(mask), 4);
    const uint64_t bits = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
    return static_cast<unsigned>(std::countr_zero(bits) >> 2);
}
#endif

[[gnu::hot]] inline size_t simd_find_byte(const char *p, size_t len, uint8_t needle) noexcept {
    size_t i = 0;
#if defined(__aarch64__)
    const uint8x16_t target = vdupq_n_u8(needle);
    while (i + 16 <= len) {
        const uint8x16_t v = vld1q_u8(reinterpret_cast<const uint8_t *>(p + i));
        const uint8x16_t eq = vceqq_u8(v, target);
        if (vmaxvq_u8(eq) != 0) {
            return i + neon_first_match(eq);
        }
        i += 16;
    }
#endif
    while (i < len) {
        if (static_cast<uint8_t>(p[i]) == needle) return i;
        ++i;
    }
    return len;
}

[[gnu::hot]] inline size_t simd_count_newlines(const char *p, size_t len) noexcept {
    size_t count = 0;
    size_t i = 0;
#if defined(__aarch64__)
    const uint8x16_t nl = vdupq_n_u8(static_cast<uint8_t>('\n'));
    const size_t vec_limit = len & ~size_t{15};
    while (i < vec_limit) {
        uint8x16_t acc = vdupq_n_u8(0);
        const size_t batch_end = std::min(vec_limit, i + size_t{255} * 16u);
        for (; i < batch_end; i += 16) {
            const uint8x16_t v = vld1q_u8(reinterpret_cast<const uint8_t *>(p + i));
            acc = vsubq_u8(acc, vceqq_u8(v, nl));
        }
        count += static_cast<size_t>(vaddlvq_u8(acc));
    }
#endif
    while (i < len) {
        if (p[i] == '\n') ++count;
        ++i;
    }
    return count;
}

[[gnu::hot]] inline size_t simd_scan_json_string(const char *p, size_t len) noexcept {
    size_t i = 0;
#if defined(__aarch64__)
    const uint8x16_t q = vdupq_n_u8(static_cast<uint8_t>('"'));
    const uint8x16_t bs = vdupq_n_u8(static_cast<uint8_t>('\\'));
    const uint8x16_t ctrl = vdupq_n_u8(0x20);
    while (i + 16 <= len) {
        const uint8x16_t v = vld1q_u8(reinterpret_cast<const uint8_t *>(p + i));
        const uint8x16_t special =
            vorrq_u8(vorrq_u8(vceqq_u8(v, q), vceqq_u8(v, bs)), vcltq_u8(v, ctrl));
        if (vmaxvq_u8(special) != 0) {
            return i + neon_first_match(special);
        }
        i += 16;
    }
#endif
    while (i < len) {
        const uint8_t b = static_cast<uint8_t>(p[i]);
        if (b < 0x20u || b == '"' || b == '\\') return i;
        ++i;
    }
    return len;
}

// ============================================================================
// Workload 1: read_file_slice (20k-line file, start + mid/end offsets)
// ============================================================================

struct SliceResult {
    uint64_t checksum = kFnvOffset;
    uint64_t total_lines_sum = 0;
    uint64_t bytes_out = 0;
    double elapsed_ms = 0.0;
};

static bool read_file_slice_one(const char *path,
                                int64_t offset,
                                int64_t limit,
                                int64_t max_bytes,
                                std::string &out_text,
                                int64_t &out_total_lines,
                                bool &out_truncated) {
    FILE *f = std::fopen(path, "rb");
    if (!f) return false;

    out_text.clear();
    if (out_text.capacity() < 4096u) out_text.reserve(4096u);

    char read_buf[16384];
    int64_t line = 0;
    int64_t total_lines = 0;
    bool saw_any = false;
    bool last_was_nl = false;
    bool truncated = false;
    size_t read_count = 0;

    while ((read_count = std::fread(read_buf, 1u, sizeof(read_buf), f)) > 0u) {
        saw_any = true;
        last_was_nl = (read_buf[read_count - 1u] == '\n');

        if (truncated || (line >= offset && line - offset >= limit)) {
            const int64_t nls = static_cast<int64_t>(simd_count_newlines(read_buf, read_count));
            total_lines += nls;
            line += nls;
            if (read_count < sizeof(read_buf)) break;
            continue;
        }

        if (line < offset) {
            const int64_t nls = static_cast<int64_t>(simd_count_newlines(read_buf, read_count));
            if (line + nls < offset) {
                total_lines += nls;
                line += nls;
                if (read_count < sizeof(read_buf)) break;
                continue;
            }
        }

        size_t pos = 0;
        while (pos < read_count) {
            if (truncated || (line >= offset && line - offset >= limit)) {
                const int64_t nls =
                    static_cast<int64_t>(simd_count_newlines(read_buf + pos, read_count - pos));
                total_lines += nls;
                line += nls;
                break;
            }
            const size_t rel_nl = simd_find_byte(read_buf + pos, read_count - pos, '\n');
            const bool has_nl = (rel_nl < read_count - pos);
            const size_t span = has_nl ? (rel_nl + 1u) : (read_count - pos);
            if (line >= offset && line - offset < limit && !truncated) {
                size_t want = span;
                if (static_cast<int64_t>(out_text.size()) >= max_bytes) {
                    truncated = true;
                    want = 0;
                } else if (want > static_cast<size_t>(max_bytes) - out_text.size()) {
                    truncated = true;
                    want = static_cast<size_t>(max_bytes) - out_text.size();
                }
                if (want > 0) {
                    out_text.append(read_buf + pos, want);
                }
            }
            pos += span;
            if (has_nl) {
                total_lines += 1;
                line += 1;
            }
        }
        if (read_count < sizeof(read_buf)) break;
    }

    std::fclose(f);
    if (saw_any && !last_was_nl) total_lines += 1;
    while (!out_text.empty() && out_text.back() == '\n') out_text.pop_back();
    out_total_lines = total_lines;
    out_truncated = truncated;
    return true;
}

static SliceResult run_slice(const char *lines_path) {
    SliceResult res;
    constexpr int64_t kOffsets[4] = {0, 8000, 15000, 19500};
    std::string text;
    text.reserve(20480);

    const uint64_t t0 = now_ns();
    for (int round = 0; round < 25; ++round) {
        for (int oi = 0; oi < 4; ++oi) {
            int64_t total_lines = 0;
            bool truncated = false;
            if (!read_file_slice_one(lines_path, kOffsets[oi], 200, 65536, text, total_lines, truncated)) {
                std::fprintf(stderr, "read_file_slice failed on %s\n", lines_path);
                std::exit(1);
            }
            res.total_lines_sum += static_cast<uint64_t>(total_lines);
            res.bytes_out += text.size();
            res.checksum = fnv_u64(res.checksum, static_cast<uint64_t>(total_lines));
            res.checksum = fnv_u64(res.checksum, truncated ? 1ULL : 0ULL);
            res.checksum = fnv_bytes(res.checksum, text.data(), text.size());
        }
    }
    const uint64_t t1 = now_ns();
    res.elapsed_ms = static_cast<double>(t1 - t0) / 1e6;
    return res;
}

// ============================================================================
// Workload 2: JSON 2k RT (2,000x structured agent message encode + decode)
// ============================================================================

struct JsonPart {
    std::string type;
    std::string text;
};

struct JsonMsg {
    std::string id;
    std::string role;
    std::vector<JsonPart> content;
    bool meta_ok = false;
    int64_t meta_seq = 0;
    int64_t meta_score = 0;
};

static void append_json_escaped(std::string &out, std::string_view s) {
    out.push_back('"');
    size_t start = 0;
    while (start < s.size()) {
        const size_t rel = simd_scan_json_string(s.data() + start, s.size() - start);
        if (rel > 0) out.append(s.data() + start, rel);
        const size_t i = start + rel;
        if (i >= s.size()) break;
        const uint8_t ch = static_cast<uint8_t>(s[i]);
        switch (ch) {
            case '"': out.append("\\\"", 2); break;
            case '\\': out.append("\\\\", 2); break;
            case '\b': out.append("\\b", 2); break;
            case '\f': out.append("\\f", 2); break;
            case '\n': out.append("\\n", 2); break;
            case '\r': out.append("\\r", 2); break;
            case '\t': out.append("\\t", 2); break;
            default: {
                static constexpr char kHex[] = "0123456789abcdef";
                char u[6] = {'\\', 'u', '0', '0', kHex[ch >> 4], kHex[ch & 0xf]};
                out.append(u, 6);
                break;
            }
        }
        start = i + 1;
    }
    out.push_back('"');
}

static void append_i64(std::string &out, int64_t v) {
    char buf[32];
    int n = std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v));
    if (n > 0) out.append(buf, static_cast<size_t>(n));
}

static std::string encode_msg(const JsonMsg &m) {
    std::string out;
    out.reserve(1536);
    out.append("{\"id\":");
    append_json_escaped(out, m.id);
    out.append(",\"role\":");
    append_json_escaped(out, m.role);
    out.append(",\"content\":[");
    for (size_t i = 0; i < m.content.size(); ++i) {
        if (i > 0) out.push_back(',');
        out.append("{\"type\":");
        append_json_escaped(out, m.content[i].type);
        out.append(",\"text\":");
        append_json_escaped(out, m.content[i].text);
        out.push_back('}');
    }
    out.append("],\"meta\":{\"ok\":");
    out.append(m.meta_ok ? "true" : "false");
    out.append(",\"seq\":");
    append_i64(out, m.meta_seq);
    out.append(",\"score\":");
    append_i64(out, m.meta_score);
    out.append("}}");
    return out;
}

struct JsonDecoder {
    const char *p;
    const char *end;

    void skip_ws() noexcept {
        while (p < end) {
            const char c = *p;
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++p;
            } else {
                break;
            }
        }
    }

    static int hex_val(unsigned char c) noexcept {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    }

    std::string parse_string() {
        std::string out;
        if (p >= end || *p != '"') return out;
        ++p;
        while (p < end) {
            const size_t rel = simd_scan_json_string(p, static_cast<size_t>(end - p));
            if (rel > 0) {
                out.append(p, rel);
                p += rel;
            }
            if (p >= end) break;
            const unsigned char c = static_cast<unsigned char>(*p++);
            if (c == '"') return out;
            if (c == '\\' && p < end) {
                const unsigned char e = static_cast<unsigned char>(*p++);
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        for (int k = 0; k < 4 && p < end; ++k) {
                            cp = (cp << 4) | static_cast<uint32_t>(hex_val(static_cast<unsigned char>(*p++)));
                        }
                        if (cp <= 0x7Fu) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp <= 0x7FFu) {
                            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                        } else {
                            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                        }
                        break;
                    }
                    default: out.push_back(static_cast<char>(e)); break;
                }
            }
        }
        return out;
    }

    int64_t parse_i64() noexcept {
        bool neg = false;
        if (p < end && *p == '-') {
            neg = true;
            ++p;
        }
        int64_t v = 0;
        while (p < end && *p >= '0' && *p <= '9') {
            v = v * 10 + (*p - '0');
            ++p;
        }
        return neg ? -v : v;
    }

    bool parse_bool() noexcept {
        if (p + 4 <= end && std::memcmp(p, "true", 4) == 0) {
            p += 4;
            return true;
        }
        if (p + 5 <= end && std::memcmp(p, "false", 5) == 0) {
            p += 5;
            return false;
        }
        return false;
    }

    JsonMsg parse_msg() {
        JsonMsg m;
        skip_ws();
        if (p >= end || *p != '{') return m;
        ++p;
        while (p < end) {
            skip_ws();
            if (p < end && *p == '}') {
                ++p;
                break;
            }
            std::string key = parse_string();
            skip_ws();
            if (p < end && *p == ':') ++p;
            skip_ws();
            if (key == "id") {
                m.id = parse_string();
            } else if (key == "role") {
                m.role = parse_string();
            } else if (key == "content") {
                if (p < end && *p == '[') ++p;
                while (p < end) {
                    skip_ws();
                    if (p < end && *p == ']') {
                        ++p;
                        break;
                    }
                    JsonPart part;
                    if (p < end && *p == '{') ++p;
                    while (p < end) {
                        skip_ws();
                        if (p < end && *p == '}') {
                            ++p;
                            break;
                        }
                        std::string pk = parse_string();
                        skip_ws();
                        if (p < end && *p == ':') ++p;
                        skip_ws();
                        if (pk == "type") part.type = parse_string();
                        else if (pk == "text") part.text = parse_string();
                        skip_ws();
                        if (p < end && *p == ',') ++p;
                    }
                    m.content.push_back(std::move(part));
                    skip_ws();
                    if (p < end && *p == ',') ++p;
                }
            } else if (key == "meta") {
                if (p < end && *p == '{') ++p;
                while (p < end) {
                    skip_ws();
                    if (p < end && *p == '}') {
                        ++p;
                        break;
                    }
                    std::string mk = parse_string();
                    skip_ws();
                    if (p < end && *p == ':') ++p;
                    skip_ws();
                    if (mk == "ok") m.meta_ok = parse_bool();
                    else if (mk == "seq") m.meta_seq = parse_i64();
                    else if (mk == "score") m.meta_score = parse_i64();
                    skip_ws();
                    if (p < end && *p == ',') ++p;
                }
            }
            skip_ws();
            if (p < end && *p == ',') ++p;
        }
        return m;
    }
};

struct JsonRtResult {
    uint64_t checksum = kFnvOffset;
    uint64_t encoded_bytes = 0;
    double elapsed_ms = 0.0;
};

static JsonRtResult run_json_rt() {
    JsonRtResult res;
    JsonMsg tpl;
    tpl.id = "msg_hillclimb_0001";
    tpl.role = "assistant";
    tpl.meta_ok = true;
    tpl.meta_score = 425;
    tpl.content.reserve(20);
    for (int i = 1; i <= 20; ++i) {
        JsonPart p;
        p.type = "text";
        char buf[128];
        std::snprintf(buf, sizeof(buf), "hello world chunk %d payload with\n\t\"quoted\" and \\slash\\ text", i);
        p.text = buf;
        tpl.content.push_back(std::move(p));
    }

    const uint64_t t0 = now_ns();
    for (int iter = 0; iter < 2000; ++iter) {
        tpl.meta_seq = iter;
        std::string enc = encode_msg(tpl);
        res.encoded_bytes += enc.size();
        JsonDecoder dec{enc.data(), enc.data() + enc.size()};
        JsonMsg got = dec.parse_msg();
        res.checksum = fnv_u64(res.checksum, static_cast<uint64_t>(got.content.size()));
        res.checksum = fnv_u64(res.checksum, static_cast<uint64_t>(got.meta_seq));
        res.checksum = fnv_u64(res.checksum, static_cast<uint64_t>(got.meta_score));
        res.checksum = fnv_u64(res.checksum, got.meta_ok ? 1ULL : 0ULL);
        res.checksum = fnv_bytes(res.checksum, got.id.data(), got.id.size());
        res.checksum = fnv_bytes(res.checksum, got.content[iter % 20].text.data(), got.content[iter % 20].text.size());
    }
    const uint64_t t1 = now_ns();
    res.elapsed_ms = static_cast<double>(t1 - t0) / 1e6;
    return res;
}

// ============================================================================
// Workload 3: Session Delta (400 appends + 25 incremental JSONL saves in RAM)
// ============================================================================

struct SessionResult {
    uint64_t checksum = kFnvOffset;
    uint64_t file_bytes = 0;
    uint64_t keep_1500 = 0;
    uint64_t keep_4000 = 0;
    double elapsed_ms = 0.0;
};

static size_t calibrate_tokens(size_t len) noexcept {
    if (len == 0) return 0;
    const size_t pi = (len + 3u) / 4u;
    return (221u * pi + 199u) / 200u;
}

static size_t keep_recent_by_tokens(const std::vector<size_t> &prefix, size_t target) noexcept {
    if (prefix.size() <= 1) return 0;
    const size_t n = prefix.size() - 1;
    const size_t total = prefix[n];
    if (target >= total) return n;
    const size_t threshold = total - target;
    size_t lo = 0, hi = n;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (prefix[mid] < threshold) lo = mid + 1;
        else hi = mid;
    }
    const size_t start = std::min(lo + 1, n);
    return n - start + 1;
}

static SessionResult run_session_delta(const char *session_path) {
    SessionResult res;
    constexpr const char *kRoles[4] = {"user", "assistant", "tool-call", "tool-result"};
    ::unlink(session_path);

    const uint64_t t0 = now_ns();
    std::vector<std::string> roles;
    std::vector<std::string> texts;
    std::vector<size_t> prefix;
    roles.reserve(400);
    texts.reserve(400);
    prefix.reserve(401);
    prefix.push_back(0);

    size_t saved_idx = 0;
    for (int save = 0; save < 25; ++save) {
        for (int j = 0; j < 16; ++j) {
            const int idx = save * 16 + j;
            roles.emplace_back(kRoles[idx & 3]);
            char buf[256];
            int n = std::snprintf(
                buf, sizeof(buf),
                "turn %03d role=%s delta payload \"escaped\"\nline2 seq=%d tok_probe=%d",
                idx, kRoles[idx & 3], idx * 17, (idx * 31) % 997);
            texts.emplace_back(buf, static_cast<size_t>(n));
            const size_t est = calibrate_tokens(texts.back().size());
            prefix.push_back(prefix.back() + est);
        }

        FILE *fp = std::fopen(session_path, save == 0 ? "wb" : "ab");
        if (!fp) {
            std::perror("fopen session");
            std::exit(1);
        }
        std::string chunk;
        chunk.reserve(4096);
        for (; saved_idx < texts.size(); ++saved_idx) {
            chunk.append("{\"seq\":");
            append_i64(chunk, static_cast<int64_t>(saved_idx));
            chunk.append(",\"role\":");
            append_json_escaped(chunk, roles[saved_idx]);
            chunk.append(",\"tokens\":");
            append_i64(chunk, static_cast<int64_t>(prefix[saved_idx + 1] - prefix[saved_idx]));
            chunk.append(",\"text\":");
            append_json_escaped(chunk, texts[saved_idx]);
            chunk.append("}\n");
        }
        std::fwrite(chunk.data(), 1u, chunk.size(), fp);
        std::fclose(fp);
    }

    // Read back persisted session JSONL and verify line count + checksum
    FILE *rfp = std::fopen(session_path, "rb");
    if (!rfp) {
        std::perror("fopen session read");
        std::exit(1);
    }
    char rbuf[16384];
    size_t rn = 0;
    uint64_t lines = 0;
    while ((rn = std::fread(rbuf, 1u, sizeof(rbuf), rfp)) > 0u) {
        res.file_bytes += rn;
        lines += simd_count_newlines(rbuf, rn);
        res.checksum = fnv_bytes(res.checksum, rbuf, rn);
    }
    std::fclose(rfp);

    res.keep_1500 = keep_recent_by_tokens(prefix, 1500);
    res.keep_4000 = keep_recent_by_tokens(prefix, 4000);
    res.checksum = fnv_u64(res.checksum, lines);
    res.checksum = fnv_u64(res.checksum, res.keep_1500);
    res.checksum = fnv_u64(res.checksum, res.keep_4000);
    const uint64_t t1 = now_ns();
    ::unlink(session_path);
    res.elapsed_ms = static_cast<double>(t1 - t0) / 1e6;
    return res;
}

// ============================================================================
// Workload 4: Fragmented SSE + JSON Delta Decode (5 passes, 37..251B chunks)
// ============================================================================

struct SseResult {
    uint64_t checksum = kFnvOffset;
    uint64_t delta_count = 0;
    uint64_t done_count = 0;
    uint64_t content_bytes = 0;
    uint64_t tool_bytes = 0;
    uint64_t total_tokens = 0;
    double elapsed_ms = 0.0;
};

struct SseJsonScanner {
    const char *p;
    const char *end;

    void skip_ws() noexcept {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
    }

    static int hex_val(unsigned char c) noexcept {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    }

    static void emit_utf8(uint32_t cp, uint64_t &hash, uint64_t &count) noexcept {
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

    std::string_view parse_string(bool accumulate, uint64_t &hash, uint64_t &count) noexcept {
        if (p >= end || *p != '"') return {};
        ++p;
        const char *start = p;
        while (p < end) {
            const size_t rel = simd_scan_json_string(p, static_cast<size_t>(end - p));
            if (rel > 0) {
                if (accumulate) {
                    hash = fnv_bytes(hash, p, rel);
                    count += rel;
                }
                p += rel;
            }
            if (p >= end) break;
            const unsigned char c = static_cast<unsigned char>(*p++);
            if (c == '"') return std::string_view(start, static_cast<size_t>((p - 1) - start));
            if (c == '\\' && p < end) {
                const unsigned char e = static_cast<unsigned char>(*p++);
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
            }
        }
        return {};
    }

    uint64_t parse_number() noexcept {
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

    void parse_value(std::string_view key, SseResult &st) noexcept {
        skip_ws();
        if (p >= end) return;
        const char c = *p;
        if (c == '{') {
            ++p;
            skip_ws();
            if (p < end && *p == '}') {
                ++p;
                return;
            }
            while (p < end) {
                skip_ws();
                uint64_t dh = 0, dc = 0;
                const std::string_view k = parse_string(false, dh, dc);
                skip_ws();
                if (p < end && *p == ':') ++p;
                parse_value(k, st);
                skip_ws();
                if (p < end && *p == ',') ++p;
                else {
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
                if (p < end && *p == ',') ++p;
                else {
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
                uint64_t dh = 0, dc = 0;
                parse_string(false, dh, dc);
            }
        } else if (c == '-' || (c >= '0' && c <= '9')) {
            const uint64_t v = parse_number();
            if (key == "total_tokens") st.total_tokens += v;
        } else if (c == 't' && p + 4 <= end) {
            p += 4;
        } else if (c == 'f' && p + 5 <= end) {
            p += 5;
        } else if (c == 'n' && p + 4 <= end) {
            p += 4;
        } else {
            ++p;
        }
    }
};

static void process_sse_line(const char *line, size_t len, SseResult &st) noexcept {
    if (len > 0 && line[len - 1] == '\r') --len;
    if (len >= 5 && std::memcmp(line, "data:", 5) == 0) {
        const char *p = line + 5;
        const char *end = line + len;
        if (p < end && *p == ' ') ++p;
        const size_t plen = static_cast<size_t>(end - p);
        if (plen == 6 && std::memcmp(p, "[DONE]", 6) == 0) {
            st.done_count += 1;
            st.checksum = fnv_u64(st.checksum, 0xD04EULL);
        } else if (plen > 0) {
            SseJsonScanner sc{p, end};
            sc.parse_value({}, st);
        }
    }
}

static SseResult run_sse(const char *sse_path) {
    FILE *fp = std::fopen(sse_path, "rb");
    if (!fp) {
        std::perror("fopen sse");
        std::exit(1);
    }
    std::fseek(fp, 0, SEEK_END);
    const long sz = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    std::vector<char> raw(static_cast<size_t>(sz));
    if (std::fread(raw.data(), 1u, raw.size(), fp) != raw.size()) {
        std::fclose(fp);
        std::exit(1);
    }
    std::fclose(fp);

    SseResult st;
    std::string line_buf;
    line_buf.reserve(512);

    const uint64_t t0 = now_ns();
    for (int pass = 0; pass < 5; ++pass) {
        size_t off = 0;
        size_t chunk_idx = 0;
        line_buf.clear();
        while (off < raw.size()) {
            const size_t step = 37u + ((chunk_idx * 73u) % 215u);
            const size_t n = std::min(step, raw.size() - off);
            const char *chunk = raw.data() + off;
            size_t pos = 0;
            while (pos < n) {
                const size_t rel = simd_find_byte(chunk + pos, n - pos, '\n');
                if (rel < n - pos) {
                    if (line_buf.empty()) {
                        process_sse_line(chunk + pos, rel, st);
                    } else {
                        line_buf.append(chunk + pos, rel);
                        process_sse_line(line_buf.data(), line_buf.size(), st);
                        line_buf.clear();
                    }
                    pos += rel + 1u;
                } else {
                    line_buf.append(chunk + pos, n - pos);
                    pos = n;
                }
            }
            off += n;
            ++chunk_idx;
        }
        if (!line_buf.empty()) {
            process_sse_line(line_buf.data(), line_buf.size(), st);
            line_buf.clear();
        }
    }
    const uint64_t t1 = now_ns();
    st.checksum = fnv_u64(st.checksum, st.delta_count);
    st.checksum = fnv_u64(st.checksum, st.done_count);
    st.checksum = fnv_u64(st.checksum, st.content_bytes);
    st.checksum = fnv_u64(st.checksum, st.tool_bytes);
    st.checksum = fnv_u64(st.checksum, st.total_tokens);
    st.elapsed_ms = static_cast<double>(t1 - t0) / 1e6;
    return st;
}

// ============================================================================
// Workload 5: Persistent CRDT/AVL (10k ops, 157 snapshots, musl mallocng)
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

struct AvlCtx {
    int64_t live_nodes = 0;

    static inline int32_t height(const AvlNode *n) noexcept { return n ? n->height : 0; }
    static inline AvlNode *retain(AvlNode *n) noexcept {
        if (n) n->rc += 1;
        return n;
    }

    void release(AvlNode *cur) noexcept {
        while (cur) {
            cur->rc -= 1;
            if (cur->rc != 0) return;
            AvlNode *l = cur->left;
            AvlNode *r = cur->right;
            delete cur;
            live_nodes -= 1;
            if (l) release(l);
            cur = r;
        }
    }

    AvlNode *make_node(AvlNode *slot, int64_t key, TurnVal val, AvlNode *l, AvlNode *r) {
        AvlNode *n = slot;
        if (!n) {
            n = new AvlNode{};
            live_nodes += 1;
        }
        const int32_t hl = height(l);
        const int32_t hr = height(r);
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

    static inline Unpacked unpack_owned(AvlNode *n) noexcept {
        if (n->rc == 1) return {n->key, n->val, n->left, n->right, n};
        retain(n->left);
        retain(n->right);
        n->rc -= 1;
        return {n->key, n->val, n->left, n->right, nullptr};
    }

    AvlNode *balance(AvlNode *slot, int64_t key, TurnVal val, AvlNode *l, AvlNode *r) {
        const int32_t bf = height(l) - height(r);
        if (bf > 1) {
            const Unpacked lu = unpack_owned(l);
            if (height(lu.l) >= height(lu.r)) {
                AvlNode *nr = make_node(slot, key, val, lu.r, r);
                return make_node(lu.slot, lu.key, lu.val, lu.l, nr);
            }
            const Unpacked lru = unpack_owned(lu.r);
            AvlNode *nl = make_node(lu.slot, lu.key, lu.val, lu.l, lru.l);
            AvlNode *nr = make_node(slot, key, val, lru.r, r);
            return make_node(lru.slot, lru.key, lru.val, nl, nr);
        }
        if (bf < -1) {
            const Unpacked ru = unpack_owned(r);
            if (height(ru.r) >= height(ru.l)) {
                AvlNode *nl = make_node(slot, key, val, l, ru.l);
                return make_node(ru.slot, ru.key, ru.val, nl, ru.r);
            }
            const Unpacked rlu = unpack_owned(ru.l);
            AvlNode *nl = make_node(slot, key, val, l, rlu.l);
            AvlNode *nr = make_node(ru.slot, ru.key, ru.val, rlu.r, ru.r);
            return make_node(rlu.slot, rlu.key, rlu.val, nl, nr);
        }
        return make_node(slot, key, val, l, r);
    }

    AvlNode *insert(AvlNode *t, int64_t key, TurnVal val) {
        if (!t) return make_node(nullptr, key, val, nullptr, nullptr);
        const Unpacked u = unpack_owned(t);
        if (key < u.key) return balance(u.slot, u.key, u.val, insert(u.l, key, val), u.r);
        if (key > u.key) return balance(u.slot, u.key, u.val, u.l, insert(u.r, key, val));
        return make_node(u.slot, key, val, u.l, u.r);
    }

    struct PopMinRes {
        int64_t key;
        TurnVal val;
        AvlNode *tree;
    };

    PopMinRes pop_min(AvlNode *t) {
        const Unpacked u = unpack_owned(t);
        if (!u.l) {
            if (u.slot) {
                delete u.slot;
                live_nodes -= 1;
            }
            return {u.key, u.val, u.r};
        }
        const PopMinRes sub = pop_min(u.l);
        return {sub.key, sub.val, balance(u.slot, u.key, u.val, sub.tree, u.r)};
    }

    AvlNode *erase(AvlNode *t, int64_t key) {
        if (!t) return nullptr;
        const Unpacked u = unpack_owned(t);
        if (key < u.key) return balance(u.slot, u.key, u.val, erase(u.l, key), u.r);
        if (key > u.key) return balance(u.slot, u.key, u.val, u.l, erase(u.r, key));
        if (!u.l) {
            if (u.slot) {
                delete u.slot;
                live_nodes -= 1;
            }
            return u.r;
        }
        if (!u.r) {
            if (u.slot) {
                delete u.slot;
                live_nodes -= 1;
            }
            return u.l;
        }
        const PopMinRes pm = pop_min(u.r);
        return balance(u.slot, pm.key, pm.val, u.l, pm.tree);
    }

    static uint64_t lookup(const AvlNode *t, int64_t key) noexcept {
        while (t) {
            if (key < t->key) t = t->left;
            else if (key > t->key) t = t->right;
            else return t->val.hash ^ static_cast<uint64_t>(t->val.tokens * 31) ^ static_cast<uint64_t>(t->val.seq);
        }
        return 0;
    }

    static void fold_inorder(const AvlNode *t, uint64_t &hash, uint64_t &count) noexcept {
        if (!t) return;
        fold_inorder(t->left, hash, count);
        count += 1;
        hash = fnv_u64(hash, static_cast<uint64_t>(t->key));
        hash = fnv_u64(hash, static_cast<uint64_t>(t->val.seq));
        hash = fnv_u64(hash, static_cast<uint64_t>(static_cast<int64_t>(t->val.role)));
        hash = fnv_u64(hash, static_cast<uint64_t>(t->val.tokens));
        hash = fnv_u64(hash, t->val.hash);
        fold_inorder(t->right, hash, count);
    }
};

struct AvlResult {
    uint64_t root_checksum = kFnvOffset;
    uint64_t history_checksum = kFnvOffset;
    uint64_t verify_acc = kFnvOffset;
    uint64_t query_acc = kFnvOffset;
    uint64_t final_nodes = 0;
    uint64_t history_nodes = 0;
    double elapsed_ms = 0.0;
};

static AvlResult run_avl() {
    AvlResult res;
    constexpr size_t kSteps = 10000;
    AvlCtx ctx;
    uint64_t rng = 0xd1b54a32d192ed03ULL;
    AvlNode *root = nullptr;
    AvlNode *snapshots[160] = {};
    size_t snap_len = 0;

    const uint64_t t0 = now_ns();
    for (size_t step_u = 0; step_u < kSteps; ++step_u) {
        const int64_t step = static_cast<int64_t>(step_u);
        const uint32_t op = rng_u32(rng) % 100u;
        if (op < 70u) {
            const int64_t k = static_cast<int64_t>(rng_u32(rng) % 4096u);
            const int64_t tok = 10 + static_cast<int64_t>(rng_u32(rng) % 500u);
            const int32_t role = static_cast<int32_t>(step % 3);
            const uint64_t h = fnv_u64(fnv_u64(kFnvOffset, static_cast<uint64_t>(step)),
                                       static_cast<uint64_t>(k * 131 + tok));
            root = ctx.insert(root, k, {step, role, tok, h});
        } else if (op < 85u) {
            const int64_t k = static_cast<int64_t>(rng_u32(rng) % 4096u);
            root = ctx.erase(root, k);
        } else {
            const int64_t k1 = static_cast<int64_t>(rng_u32(rng) % 4096u);
            const uint64_t q = AvlCtx::lookup(root, k1);
            res.query_acc = fnv_u64(res.query_acc, q);
            const int64_t k2 = (k1 + 17) % 4096;
            const int64_t tok = 10 + static_cast<int64_t>(rng_u32(rng) % 500u);
            root = ctx.insert(root, k2, {step, static_cast<int32_t>(step % 3), tok, res.query_acc});
        }

        if ((step_u & 63u) == 0u) {
            snapshots[snap_len++] = AvlCtx::retain(root);
        }
        if ((step_u % 500u) == 0u && snap_len > 0) {
            const AvlNode *snap = snapshots[(step_u / 500u) % snap_len];
            if (snap) {
                res.verify_acc = fnv_u64(res.verify_acc, static_cast<uint64_t>(snap->key));
                res.verify_acc = fnv_u64(res.verify_acc, static_cast<uint64_t>(static_cast<int64_t>(snap->height)));
                res.verify_acc = fnv_u64(res.verify_acc, snap->val.hash);
            } else {
                res.verify_acc = fnv_u64(res.verify_acc, 0ULL);
            }
        }
    }

    AvlCtx::fold_inorder(root, res.root_checksum, res.final_nodes);
    if (snap_len > 0) {
        AvlCtx::fold_inorder(snapshots[0], res.history_checksum, res.history_nodes);
        AvlCtx::fold_inorder(snapshots[snap_len / 2], res.history_checksum, res.history_nodes);
        AvlCtx::fold_inorder(snapshots[snap_len - 1], res.history_checksum, res.history_nodes);
    }

    ctx.release(root);
    for (size_t i = 0; i < snap_len; ++i) ctx.release(snapshots[i]);
    const uint64_t t1 = now_ns();
    if (ctx.live_nodes != 0) {
        std::fprintf(stderr, "AVL leak: %lld\n", static_cast<long long>(ctx.live_nodes));
        std::exit(1);
    }
    res.elapsed_ms = static_cast<double>(t1 - t0) / 1e6;
    return res;
}

} // namespace

int main(int argc, char **argv) {
    std::string mode = "suite";
    const char *lines_path = "/tmp/zig-hillclimb/lines_20k.txt";
    const char *sse_path = "/tmp/zig-hillclimb/sse_10k.txt";
    const char *session_path = "/tmp/zig-hillclimb/session_cpp.jsonl";

    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        if (a == "--version") {
            std::puts("cpp-ref 1.0.0 headless");
            return 0;
        } else if (a == "--bench" && i + 1 < argc) {
            mode = argv[++i];
        } else if (a == "--lines" && i + 1 < argc) {
            lines_path = argv[++i];
        } else if (a == "--sse" && i + 1 < argc) {
            sse_path = argv[++i];
        } else if (a == "--session" && i + 1 < argc) {
            session_path = argv[++i];
        }
    }

    if (mode == "slice") {
        const auto r = run_slice(lines_path);
        std::printf("SLICE bin=cpp-ref ms=%.3f lines_sum=%llu bytes=%llu checksum=%016llx vmhwm_kib=%ld\n",
                    r.elapsed_ms, static_cast<unsigned long long>(r.total_lines_sum),
                    static_cast<unsigned long long>(r.bytes_out),
                    static_cast<unsigned long long>(r.checksum), read_vm_hwm_kib());
        return 0;
    }
    if (mode == "json") {
        const auto r = run_json_rt();
        std::printf("JSON bin=cpp-ref ms=%.3f bytes=%llu checksum=%016llx vmhwm_kib=%ld\n",
                    r.elapsed_ms, static_cast<unsigned long long>(r.encoded_bytes),
                    static_cast<unsigned long long>(r.checksum), read_vm_hwm_kib());
        return 0;
    }
    if (mode == "session") {
        const auto r = run_session_delta(session_path);
        std::printf("SESSION bin=cpp-ref ms=%.3f bytes=%llu keep1500=%llu keep4000=%llu checksum=%016llx vmhwm_kib=%ld\n",
                    r.elapsed_ms, static_cast<unsigned long long>(r.file_bytes),
                    static_cast<unsigned long long>(r.keep_1500),
                    static_cast<unsigned long long>(r.keep_4000),
                    static_cast<unsigned long long>(r.checksum), read_vm_hwm_kib());
        return 0;
    }
    if (mode == "sse") {
        const auto r = run_sse(sse_path);
        std::printf("SSE bin=cpp-ref ms=%.3f deltas=%llu done=%llu content=%llu tool=%llu tokens=%llu checksum=%016llx vmhwm_kib=%ld\n",
                    r.elapsed_ms, static_cast<unsigned long long>(r.delta_count),
                    static_cast<unsigned long long>(r.done_count),
                    static_cast<unsigned long long>(r.content_bytes),
                    static_cast<unsigned long long>(r.tool_bytes),
                    static_cast<unsigned long long>(r.total_tokens),
                    static_cast<unsigned long long>(r.checksum), read_vm_hwm_kib());
        return 0;
    }
    if (mode == "avl") {
        const auto r = run_avl();
        const uint64_t comb = fnv_u64(fnv_u64(fnv_u64(r.root_checksum, r.history_checksum), r.verify_acc), r.query_acc);
        std::printf("AVL bin=cpp-ref ms=%.3f nodes=%llu hnodes=%llu checksum=%016llx vmhwm_kib=%ld rumaxrss_kib=%ld\n",
                    r.elapsed_ms, static_cast<unsigned long long>(r.final_nodes),
                    static_cast<unsigned long long>(r.history_nodes),
                    static_cast<unsigned long long>(comb), read_vm_hwm_kib(), read_ru_maxrss_kib());
        return 0;
    }
    if (mode == "suite") {
        const uint64_t s0 = now_ns();
        const auto r1 = run_slice(lines_path);
        const auto r2 = run_json_rt();
        const auto r3 = run_session_delta(session_path);
        const auto r4 = run_sse(sse_path);
        const auto r5 = run_avl();
        const uint64_t s1 = now_ns();
        const uint64_t avl_comb = fnv_u64(fnv_u64(fnv_u64(r5.root_checksum, r5.history_checksum), r5.verify_acc), r5.query_acc);
        const uint64_t all_chk = fnv_u64(fnv_u64(fnv_u64(fnv_u64(fnv_u64(kFnvOffset, r1.checksum), r2.checksum), r3.checksum), r4.checksum), avl_comb);
        std::printf("SUITE bin=cpp-ref wall_ms=%.3f slice_ms=%.3f json_ms=%.3f session_ms=%.3f sse_ms=%.3f avl_ms=%.3f "
                    "chk_slice=%016llx chk_json=%016llx chk_session=%016llx chk_sse=%016llx chk_avl=%016llx chk_all=%016llx "
                    "vmhwm_kib=%ld rumaxrss_kib=%ld\n",
                    static_cast<double>(s1 - s0) / 1e6,
                    r1.elapsed_ms, r2.elapsed_ms, r3.elapsed_ms, r4.elapsed_ms, r5.elapsed_ms,
                    static_cast<unsigned long long>(r1.checksum),
                    static_cast<unsigned long long>(r2.checksum),
                    static_cast<unsigned long long>(r3.checksum),
                    static_cast<unsigned long long>(r4.checksum),
                    static_cast<unsigned long long>(avl_comb),
                    static_cast<unsigned long long>(all_chk),
                    read_vm_hwm_kib(), read_ru_maxrss_kib());
        return 0;
    }

    std::fprintf(stderr, "unknown mode\n");
    return 2;
}
