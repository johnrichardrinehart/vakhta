#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* PulseAudio simple ABI definitions matching <pulse/sample.h>, <pulse/def.h>, <pulse/simple.h>. */
typedef enum pa_sample_format {
    PA_SAMPLE_U8 = 0,
    PA_SAMPLE_ALAW = 1,
    PA_SAMPLE_ULAW = 2,
    PA_SAMPLE_S16LE = 3,
    PA_SAMPLE_S16BE = 4,
    PA_SAMPLE_FLOAT32LE = 5,
    PA_SAMPLE_FLOAT32BE = 6,
    PA_SAMPLE_S32LE = 7,
    PA_SAMPLE_S32BE = 8,
    PA_SAMPLE_S24LE = 9,
    PA_SAMPLE_S24BE = 10,
    PA_SAMPLE_S24_32LE = 11,
    PA_SAMPLE_S24_32BE = 12,
} pa_sample_format_t;

typedef enum pa_stream_direction {
    PA_STREAM_NODIRECTION = 0,
    PA_STREAM_PLAYBACK = 1,
    PA_STREAM_RECORD = 2,
    PA_STREAM_UPLOAD = 3,
} pa_stream_direction_t;

typedef struct pa_sample_spec {
    pa_sample_format_t format;
    uint32_t rate;
    uint8_t channels;
} pa_sample_spec;

typedef struct pa_buffer_attr {
    uint32_t maxlength;
    uint32_t tlength;
    uint32_t prebuf;
    uint32_t minreq;
    uint32_t fragsize;
} pa_buffer_attr;

enum {
    PA_OK = 0,
    PA_ERR_ACCESS = 1,
    PA_ERR_COMMAND = 2,
    PA_ERR_INVALID = 3,
    PA_ERR_EXIST = 4,
    PA_ERR_NOENTITY = 5,
    PA_ERR_CONNECTIONREFUSED = 6,
    PA_ERR_PROTOCOL = 7,
    PA_ERR_TIMEOUT = 8,
    PA_ERR_AUTHKEY = 9,
    PA_ERR_INTERNAL = 10,
    PA_ERR_CONNECTIONTERMINATED = 11,
    PA_ERR_KILLED = 12,
    PA_ERR_INVALIDSERVER = 13,
    PA_ERR_MODINITFAILED = 14,
    PA_ERR_BADSTATE = 15,
    PA_ERR_NODATA = 16,
    PA_ERR_VERSION = 17,
    PA_ERR_TOOLARGE = 18,
    PA_ERR_NOTSUPPORTED = 19,
    PA_ERR_UNKNOWN = 20,
    PA_ERR_NOEXTENSION = 21,
    PA_ERR_OBSOLETE = 22,
    PA_ERR_NOTIMPLEMENTED = 23,
    PA_ERR_FORKED = 24,
    PA_ERR_IO = 25,
    PA_ERR_BUSY = 26,
};

typedef struct pa_simple {
    int fd;
    int dir;
} pa_simple;

static void set_error(int *error, int code) {
    if (error != NULL) {
        *error = code;
    }
}

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xffU);
    dst[1] = (uint8_t)((v >> 8) & 0xffU);
    dst[2] = (uint8_t)((v >> 16) & 0xffU);
    dst[3] = (uint8_t)((v >> 24) & 0xffU);
}

static int send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static const char *resolve_socket_path(const char *server) {
    if (server != NULL && strncmp(server, "unix:", 5) == 0 && server[5] != '\0') {
        return server + 5;
    }
    const char *env_sock = getenv("VAKHTA_AUDIO_SOCK");
    if (env_sock != NULL && env_sock[0] != '\0') {
        return env_sock;
    }
    const char *env_pulse = getenv("PULSE_SERVER");
    if (env_pulse != NULL && strncmp(env_pulse, "unix:", 5) == 0 && env_pulse[5] != '\0') {
        return env_pulse + 5;
    }
    return NULL;
}

static int format_supported(pa_sample_format_t fmt) {
    return fmt == PA_SAMPLE_U8 || fmt == PA_SAMPLE_S16LE || fmt == PA_SAMPLE_FLOAT32LE;
}

__attribute__((visibility("default")))
pa_simple *pa_simple_new(
    const char *server,
    const char *name,
    pa_stream_direction_t dir,
    const char *dev,
    const char *stream_name,
    const pa_sample_spec *ss,
    const void *map,
    const pa_buffer_attr *attr,
    int *error
) {
    (void)name;
    (void)dev;
    (void)stream_name;
    (void)map;

    if (ss == NULL || (dir != PA_STREAM_PLAYBACK && dir != PA_STREAM_RECORD)) {
        set_error(error, PA_ERR_INVALID);
        return NULL;
    }
    if (!format_supported(ss->format)) {
        set_error(error, PA_ERR_NOTSUPPORTED);
        return NULL;
    }
    if (ss->channels < 1 || ss->channels > 2 || ss->rate < 8000 || ss->rate > 192000) {
        set_error(error, PA_ERR_INVALID);
        return NULL;
    }

    const char *sock_path = resolve_socket_path(server);
    if (sock_path == NULL) {
        set_error(error, PA_ERR_CONNECTIONREFUSED);
        return NULL;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t path_len = strlen(sock_path);
    if (path_len == 0 || path_len >= sizeof(addr.sun_path)) {
        set_error(error, PA_ERR_INVALIDSERVER);
        return NULL;
    }
    memcpy(addr.sun_path, sock_path, path_len + 1);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        set_error(error, PA_ERR_INTERNAL);
        return NULL;
    }

    int rc;
    do {
        rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        close(fd);
        set_error(error, PA_ERR_CONNECTIONREFUSED);
        return NULL;
    }

    uint32_t requested_buf = 0;
    if (attr != NULL) {
        uint32_t hint = (dir == PA_STREAM_PLAYBACK) ? attr->tlength : attr->fragsize;
        if (hint != UINT32_MAX) {
            requested_buf = hint;
        }
    }

    uint8_t req[16];
    req[0] = 'V';
    req[1] = 'K';
    req[2] = 'P';
    req[3] = 'A';
    req[4] = 1;
    req[5] = (uint8_t)dir;
    req[6] = (uint8_t)ss->format;
    req[7] = ss->channels;
    put_le32(req + 8, ss->rate);
    put_le32(req + 12, requested_buf);

    if (send_all(fd, req, sizeof(req)) != 0) {
        close(fd);
        set_error(error, PA_ERR_CONNECTIONTERMINATED);
        return NULL;
    }

    uint8_t resp[4];
    if (recv_all(fd, resp, sizeof(resp)) != 0) {
        close(fd);
        set_error(error, PA_ERR_CONNECTIONTERMINATED);
        return NULL;
    }
    if (resp[0] != PA_OK) {
        close(fd);
        set_error(error, (int)resp[0]);
        return NULL;
    }

    pa_simple *s = (pa_simple *)malloc(sizeof(pa_simple));
    if (s == NULL) {
        close(fd);
        set_error(error, PA_ERR_INTERNAL);
        return NULL;
    }
    s->fd = fd;
    s->dir = (int)dir;
    set_error(error, PA_OK);
    return s;
}

__attribute__((visibility("default")))
void pa_simple_free(pa_simple *s) {
    if (s == NULL) return;
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    free(s);
}

__attribute__((visibility("default")))
int pa_simple_write(pa_simple *s, const void *data, size_t bytes, int *error) {
    if (s == NULL || s->fd < 0 || s->dir != PA_STREAM_PLAYBACK || (data == NULL && bytes > 0)) {
        set_error(error, PA_ERR_INVALID);
        return -1;
    }
    if (bytes == 0) {
        set_error(error, PA_OK);
        return 0;
    }
    if (send_all(s->fd, (const uint8_t *)data, bytes) != 0) {
        set_error(error, PA_ERR_CONNECTIONTERMINATED);
        return -1;
    }
    set_error(error, PA_OK);
    return 0;
}

__attribute__((visibility("default")))
int pa_simple_read(pa_simple *s, void *data, size_t bytes, int *error) {
    if (s == NULL || s->fd < 0 || s->dir != PA_STREAM_RECORD || (data == NULL && bytes > 0)) {
        set_error(error, PA_ERR_INVALID);
        return -1;
    }
    if (bytes == 0) {
        set_error(error, PA_OK);
        return 0;
    }
    if (recv_all(s->fd, (uint8_t *)data, bytes) != 0) {
        set_error(error, PA_ERR_CONNECTIONTERMINATED);
        return -1;
    }
    set_error(error, PA_OK);
    return 0;
}

__attribute__((visibility("default")))
int pa_simple_drain(pa_simple *s, int *error) {
    if (s == NULL || s->fd < 0) {
        set_error(error, PA_ERR_INVALID);
        return -1;
    }
    set_error(error, PA_OK);
    return 0;
}

__attribute__((visibility("default")))
int pa_simple_flush(pa_simple *s, int *error) {
    if (s == NULL || s->fd < 0) {
        set_error(error, PA_ERR_INVALID);
        return -1;
    }
    set_error(error, PA_OK);
    return 0;
}

__attribute__((visibility("default")))
const char *pa_strerror(int error) {
    switch (error) {
        case PA_OK:
            return "OK";
        case PA_ERR_ACCESS:
            return "Access denied (grant Android RECORD_AUDIO permission)";
        case PA_ERR_INVALID:
            return "Invalid audio stream parameters";
        case PA_ERR_CONNECTIONREFUSED:
            return "Connection refused (Android audio bridge unavailable)";
        case PA_ERR_PROTOCOL:
            return "Audio bridge protocol error";
        case PA_ERR_TIMEOUT:
            return "Audio bridge timeout";
        case PA_ERR_INTERNAL:
            return "Internal audio bridge error";
        case PA_ERR_CONNECTIONTERMINATED:
            return "Audio bridge connection closed";
        case PA_ERR_INVALIDSERVER:
            return "Invalid audio bridge socket path";
        case PA_ERR_NOTSUPPORTED:
            return "Unsupported audio sample format";
        case PA_ERR_IO:
            return "Audio device I/O error";
        case PA_ERR_BUSY:
            return "Audio device busy";
        default:
            return "Unknown PulseAudio shim error";
    }
}
