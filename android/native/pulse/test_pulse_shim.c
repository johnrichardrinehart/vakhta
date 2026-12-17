#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct pa_sample_spec {
    int32_t format;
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

typedef void *(*fn_pa_simple_new)(
    const char *, const char *, int, const char *, const char *,
    const pa_sample_spec *, const void *, const pa_buffer_attr *, int *
);
typedef void (*fn_pa_simple_free)(void *);
typedef int (*fn_pa_simple_write)(void *, const void *, size_t, int *);
typedef int (*fn_pa_simple_read)(void *, void *, size_t, int *);
typedef const char *(*fn_pa_strerror)(int);

static uint32_t get_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int read_exact(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int write_exact(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

typedef struct {
    int server_fd;
    uint8_t playback_received[16];
    uint32_t playback_rate;
    uint8_t playback_format;
    uint8_t playback_channels;
    uint32_t playback_hint;
    uint32_t capture_rate;
    uint8_t capture_format;
} mock_server_state;

static void *mock_server_thread(void *arg) {
    mock_server_state *st = (mock_server_state *)arg;

    /* 1. Playback stream: accept, verify header, receive 16 PCM bytes. */
    int c1 = accept(st->server_fd, NULL, NULL);
    assert(c1 >= 0);
    uint8_t hdr[16];
    assert(read_exact(c1, hdr, 16) == 0);
    assert(memcmp(hdr, "VKPA", 4) == 0);
    assert(hdr[4] == 1 && hdr[5] == 1);
    st->playback_format = hdr[6];
    st->playback_channels = hdr[7];
    st->playback_rate = get_le32(hdr + 8);
    st->playback_hint = get_le32(hdr + 12);
    uint8_t ok[4] = {0, 0, 0, 0};
    assert(write_exact(c1, ok, 4) == 0);
    assert(read_exact(c1, st->playback_received, 16) == 0);
    close(c1);

    /* 2. Capture stream: accept, verify header, send 16 PCM bytes. */
    int c2 = accept(st->server_fd, NULL, NULL);
    assert(c2 >= 0);
    assert(read_exact(c2, hdr, 16) == 0);
    assert(memcmp(hdr, "VKPA", 4) == 0);
    assert(hdr[4] == 1 && hdr[5] == 2);
    st->capture_format = hdr[6];
    st->capture_rate = get_le32(hdr + 8);
    assert(write_exact(c2, ok, 4) == 0);
    uint8_t mic_pcm[16];
    for (int i = 0; i < 16; i++) mic_pcm[i] = (uint8_t)(0xA0 + i);
    assert(write_exact(c2, mic_pcm, 16) == 0);
    close(c2);

    /* 3. Capture denied (PA_ERR_ACCESS = 1). */
    int c3 = accept(st->server_fd, NULL, NULL);
    assert(c3 >= 0);
    assert(read_exact(c3, hdr, 16) == 0);
    uint8_t denied[4] = {1, 0, 0, 0};
    assert(write_exact(c3, denied, 4) == 0);
    close(c3);

    /* 4. Immediate close to verify MSG_NOSIGNAL prevents SIGPIPE on write. */
    int c4 = accept(st->server_fd, NULL, NULL);
    assert(c4 >= 0);
    assert(read_exact(c4, hdr, 16) == 0);
    assert(write_exact(c4, ok, 4) == 0);
    close(c4);

    return NULL;
}

int main(int argc, char **argv) {
    assert(argc == 3);
    const char *pulse_simple_path = argv[1];
    const char *pulse_path = argv[2];

    /* Mirror omp_voice::device::linux::PulseApi::load (dlopen both symlinks). */
    void *h_simple = dlopen(pulse_simple_path, RTLD_NOW | RTLD_LOCAL);
    assert(h_simple != NULL);
    void *h_pulse = dlopen(pulse_path, RTLD_NOW | RTLD_LOCAL);
    assert(h_pulse != NULL);

    fn_pa_simple_new p_new = (fn_pa_simple_new)dlsym(h_simple, "pa_simple_new");
    fn_pa_simple_free p_free = (fn_pa_simple_free)dlsym(h_simple, "pa_simple_free");
    fn_pa_simple_write p_write = (fn_pa_simple_write)dlsym(h_simple, "pa_simple_write");
    fn_pa_simple_read p_read = (fn_pa_simple_read)dlsym(h_simple, "pa_simple_read");
    fn_pa_strerror p_strerror = (fn_pa_strerror)dlsym(h_pulse, "pa_strerror");
    assert(p_new && p_free && p_write && p_read && p_strerror);

    char sock_path[96];
    snprintf(sock_path, sizeof(sock_path), "/tmp/vakhta-pulse-test-%d.sock", (int)getpid());
    unlink(sock_path);

    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(sfd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, sock_path);
    assert(bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(sfd, 8) == 0);

    setenv("VAKHTA_AUDIO_SOCK", sock_path, 1);

    mock_server_state st;
    memset(&st, 0, sizeof(st));
    st.server_fd = sfd;
    pthread_t th;
    assert(pthread_create(&th, NULL, mock_server_thread, &st) == 0);

    /* 1. Speaker playback (FLOAT32LE, 24 kHz, mono). */
    pa_sample_spec ss_play = {5, 24000, 1};
    pa_buffer_attr attr_play = {UINT32_MAX, 3840, UINT32_MAX, UINT32_MAX, UINT32_MAX};
    int err = -1;
    void *play = p_new(NULL, "omp", 1, NULL, "playback", &ss_play, NULL, &attr_play, &err);
    assert(play != NULL && err == 0);
    uint8_t play_pcm[16];
    for (int i = 0; i < 16; i++) play_pcm[i] = (uint8_t)(0x10 + i);
    assert(p_write(play, play_pcm, sizeof(play_pcm), &err) == 0 && err == 0);
    p_free(play);

    /* 2. Microphone capture (S16LE, 16 kHz, mono). */
    pa_sample_spec ss_rec = {3, 16000, 1};
    void *rec = p_new(NULL, "omp", 2, NULL, "capture", &ss_rec, NULL, NULL, &err);
    assert(rec != NULL && err == 0);
    uint8_t got_pcm[16];
    memset(got_pcm, 0, sizeof(got_pcm));
    assert(p_read(rec, got_pcm, sizeof(got_pcm), &err) == 0 && err == 0);
    for (int i = 0; i < 16; i++) assert(got_pcm[i] == (uint8_t)(0xA0 + i));
    p_free(rec);

    /* 3. Access denied propagation. */
    void *denied = p_new(NULL, "omp", 2, NULL, "capture", &ss_rec, NULL, NULL, &err);
    assert(denied == NULL && err == 1);
    assert(strstr(p_strerror(err), "RECORD_AUDIO") != NULL);

    /* 4. Closed peer write must return -1 without raising SIGPIPE. */
    void *closed = p_new(NULL, "omp", 1, NULL, "playback", &ss_play, NULL, NULL, &err);
    assert(closed != NULL);
    pthread_join(th, NULL);
    /* Write enough chunks to guarantee EPIPE after peer close. */
    uint8_t chunk[4096];
    memset(chunk, 0, sizeof(chunk));
    int failed = 0;
    for (int i = 0; i < 128; i++) {
        if (p_write(closed, chunk, sizeof(chunk), &err) != 0) {
            failed = 1;
            break;
        }
    }
    assert(failed == 1 && err == 11);
    p_free(closed);

    /* 5. Invalid format rejected client-side without touching socket. */
    pa_sample_spec bad_ss = {99, 48000, 1};
    assert(p_new(NULL, "omp", 1, NULL, "playback", &bad_ss, NULL, NULL, &err) == NULL);
    assert(err == 19);

    assert(st.playback_format == 5 && st.playback_channels == 1);
    assert(st.playback_rate == 24000 && st.playback_hint == 3840);
    assert(memcmp(st.playback_received, play_pcm, 16) == 0);
    assert(st.capture_format == 3 && st.capture_rate == 16000);

    close(sfd);
    unlink(sock_path);
    dlclose(h_pulse);
    dlclose(h_simple);
    printf("pulse shim host tests passed\n");
    return 0;
}
