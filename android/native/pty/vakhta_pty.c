#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static char **extract_string_array(JNIEnv *env, jobjectArray arr) {
    if (arr == NULL) return NULL;
    jsize len = (*env)->GetArrayLength(env, arr);
    char **out = calloc((size_t)len + 1, sizeof(char *));
    if (!out) return NULL;
    for (jsize i = 0; i < len; i++) {
        jstring s = (jstring)(*env)->GetObjectArrayElement(env, arr, i);
        if (!s) continue;
        const char *utf = (*env)->GetStringUTFChars(env, s, NULL);
        if (utf) {
            out[i] = strdup(utf);
            (*env)->ReleaseStringUTFChars(env, s, utf);
        }
        (*env)->DeleteLocalRef(env, s);
    }
    return out;
}

static void free_string_array(char **arr) {
    if (!arr) return;
    for (size_t i = 0; arr[i] != NULL; i++) {
        free(arr[i]);
    }
    free(arr);
}

JNIEXPORT jintArray JNICALL Java_dev_johnrinehart_vakhta_NativePty_spawn(
    JNIEnv *env,
    jclass clazz,
    jstring jExe,
    jobjectArray jArgv,
    jobjectArray jEnvp,
    jstring jCwd,
    jint cols,
    jint rows
) {
    (void)clazz;
    const char *exe = (*env)->GetStringUTFChars(env, jExe, NULL);
    const char *cwd = jCwd ? (*env)->GetStringUTFChars(env, jCwd, NULL) : NULL;
    char **argv = extract_string_array(env, jArgv);
    char **envp = extract_string_array(env, jEnvp);

    int master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master_fd < 0) {
        goto fail;
    }
    if (grantpt(master_fd) != 0 || unlockpt(master_fd) != 0) {
        close(master_fd);
        master_fd = -1;
        goto fail;
    }

    char slave_name[128];
    if (ptsname_r(master_fd, slave_name, sizeof(slave_name)) != 0) {
        close(master_fd);
        master_fd = -1;
        goto fail;
    }

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);
    ioctl(master_fd, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        close(master_fd);
        master_fd = -1;
        goto fail;
    }
    if (pid == 0) {
        close(master_fd);
        setsid();
        int slave_fd = open(slave_name, O_RDWR);
        if (slave_fd < 0) _exit(126);
        ioctl(slave_fd, TIOCSCTTY, 0);
        ioctl(slave_fd, TIOCSWINSZ, &ws);
        dup2(slave_fd, STDIN_FILENO);
        dup2(slave_fd, STDOUT_FILENO);
        dup2(slave_fd, STDERR_FILENO);
        if (slave_fd > STDERR_FILENO) close(slave_fd);
        if (cwd && cwd[0] != '\0') {
            (void)chdir(cwd);
        }
        execve(exe, argv, envp);
        _exit(127);
    }

    if (exe) (*env)->ReleaseStringUTFChars(env, jExe, exe);
    if (cwd) (*env)->ReleaseStringUTFChars(env, jCwd, cwd);
    free_string_array(argv);
    free_string_array(envp);

    jintArray res = (*env)->NewIntArray(env, 2);
    if (!res) {
        close(master_fd);
        kill(pid, SIGKILL);
        return NULL;
    }
    jint pair[2] = { (jint)master_fd, (jint)pid };
    (*env)->SetIntArrayRegion(env, res, 0, 2, pair);
    return res;

fail:
    if (exe) (*env)->ReleaseStringUTFChars(env, jExe, exe);
    if (cwd) (*env)->ReleaseStringUTFChars(env, jCwd, cwd);
    free_string_array(argv);
    free_string_array(envp);
    return NULL;
}

JNIEXPORT jint JNICALL Java_dev_johnrinehart_vakhta_NativePty_spawnWithInheritedFd(
    JNIEnv *env,
    jclass clazz,
    jstring jExe,
    jobjectArray jArgv,
    jobjectArray jEnvp,
    jint inheritFd,
    jstring jLogPath
) {
    (void)clazz;
    const char *exe = (*env)->GetStringUTFChars(env, jExe, NULL);
    const char *log_path = jLogPath ? (*env)->GetStringUTFChars(env, jLogPath, NULL) : NULL;
    char **argv = extract_string_array(env, jArgv);
    char **envp = extract_string_array(env, jEnvp);

    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        if (inheritFd >= 0) {
            int flags = fcntl(inheritFd, F_GETFD);
            if (flags >= 0) {
                fcntl(inheritFd, F_SETFD, flags & ~FD_CLOEXEC);
            }
        }
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO && devnull != inheritFd) close(devnull);
        }
        if (log_path && log_path[0] != '\0') {
            int lfd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (lfd >= 0) {
                dup2(lfd, STDOUT_FILENO);
                dup2(lfd, STDERR_FILENO);
                if (lfd > STDERR_FILENO && lfd != inheritFd) close(lfd);
            }
        }
        execve(exe, argv, envp);
        _exit(127);
    }

    if (exe) (*env)->ReleaseStringUTFChars(env, jExe, exe);
    if (log_path) (*env)->ReleaseStringUTFChars(env, jLogPath, log_path);
    free_string_array(argv);
    free_string_array(envp);
    return (jint)pid;
}

JNIEXPORT void JNICALL Java_dev_johnrinehart_vakhta_NativePty_resize(
    JNIEnv *env,
    jclass clazz,
    jint masterFd,
    jint cols,
    jint rows
) {
    (void)env;
    (void)clazz;
    if (masterFd < 0) return;
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);
    ioctl(masterFd, TIOCSWINSZ, &ws);
}

JNIEXPORT void JNICALL Java_dev_johnrinehart_vakhta_NativePty_killChild(
    JNIEnv *env,
    jclass clazz,
    jint pid,
    jint sig
) {
    (void)env;
    (void)clazz;
    if (pid <= 1) return;
    kill(-pid, sig);
    kill(pid, sig);
}

JNIEXPORT jint JNICALL Java_dev_johnrinehart_vakhta_NativePty_waitChild(
    JNIEnv *env,
    jclass clazz,
    jint pid
) {
    (void)env;
    (void)clazz;
    if (pid <= 1) return -1;
    int status = 0;
    pid_t r;
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
    if (r <= 0) return -1;
    if (WIFEXITED(status)) return (jint)WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return (jint)(128 + WTERMSIG(status));
    return 0;
}

JNIEXPORT jint JNICALL Java_dev_johnrinehart_vakhta_NativePty_readFd(
    JNIEnv *env,
    jclass clazz,
    jint fd,
    jbyteArray buf,
    jint offset,
    jint len
) {
    (void)clazz;
    if (fd < 0 || buf == NULL || len <= 0) return -1;
    jbyte *raw = (*env)->GetByteArrayElements(env, buf, NULL);
    if (!raw) return -1;
    ssize_t n;
    do {
        n = read(fd, raw + offset, (size_t)len);
    } while (n < 0 && errno == EINTR);
    (*env)->ReleaseByteArrayElements(env, buf, raw, 0);
    return (jint)n;
}

JNIEXPORT jint JNICALL Java_dev_johnrinehart_vakhta_NativePty_writeFd(
    JNIEnv *env,
    jclass clazz,
    jint fd,
    jbyteArray buf,
    jint offset,
    jint len
) {
    (void)clazz;
    if (fd < 0 || buf == NULL || len <= 0) return -1;
    jbyte *raw = (*env)->GetByteArrayElements(env, buf, NULL);
    if (!raw) return -1;
    ssize_t total = 0;
    while (total < len) {
        ssize_t n = write(fd, raw + offset + total, (size_t)(len - total));
        if (n < 0) {
            if (errno == EINTR) continue;
            total = -1;
            break;
        }
        total += n;
    }
    (*env)->ReleaseByteArrayElements(env, buf, raw, JNI_ABORT);
    return (jint)total;
}

JNIEXPORT void JNICALL Java_dev_johnrinehart_vakhta_NativePty_closeFd(
    JNIEnv *env,
    jclass clazz,
    jint fd
) {
    (void)env;
    (void)clazz;
    if (fd >= 0) close(fd);
}

JNIEXPORT void JNICALL Java_dev_johnrinehart_vakhta_NativePty_shutdownFd(
    JNIEnv *env,
    jclass clazz,
    jint fd
) {
    (void)env;
    (void)clazz;
    if (fd >= 0) {
        (void)shutdown(fd, SHUT_RDWR);
    }
}

JNIEXPORT jint JNICALL Java_dev_johnrinehart_vakhta_NativePty_bindUnixServer(
    JNIEnv *env,
    jclass clazz,
    jstring jPath
) {
    (void)clazz;
    if (jPath == NULL) return -1;
    const char *path = (*env)->GetStringUTFChars(env, jPath, NULL);
    if (path == NULL) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(addr.sun_path)) {
        (*env)->ReleaseStringUTFChars(env, jPath, path);
        return -1;
    }
    memcpy(addr.sun_path, path, len + 1);
    (void)unlink(path);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        (*env)->ReleaseStringUTFChars(env, jPath, path);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        (*env)->ReleaseStringUTFChars(env, jPath, path);
        return -1;
    }
    (void)chmod(path, 0600);
    if (listen(fd, 8) != 0) {
        close(fd);
        (void)unlink(path);
        (*env)->ReleaseStringUTFChars(env, jPath, path);
        return -1;
    }
    (*env)->ReleaseStringUTFChars(env, jPath, path);
    return (jint)fd;
}

JNIEXPORT jint JNICALL Java_dev_johnrinehart_vakhta_NativePty_acceptUnixClient(
    JNIEnv *env,
    jclass clazz,
    jint serverFd
) {
    (void)env;
    (void)clazz;
    if (serverFd < 0) return -1;
    int cfd;
    do {
        cfd = accept4(serverFd, NULL, NULL, SOCK_CLOEXEC);
    } while (cfd < 0 && errno == EINTR);
    return (jint)cfd;
}

JNIEXPORT jint JNICALL Java_dev_johnrinehart_vakhta_NativePty_writeSocketFd(
    JNIEnv *env,
    jclass clazz,
    jint fd,
    jbyteArray buf,
    jint offset,
    jint len
) {
    (void)clazz;
    if (fd < 0 || buf == NULL || len <= 0) return -1;
    jbyte *raw = (*env)->GetByteArrayElements(env, buf, NULL);
    if (!raw) return -1;
    ssize_t total = 0;
    while (total < len) {
        ssize_t n = send(fd, raw + offset + total, (size_t)(len - total), MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            total = -1;
            break;
        }
        if (n == 0) {
            total = -1;
            break;
        }
        total += n;
    }
    (*env)->ReleaseByteArrayElements(env, buf, raw, JNI_ABORT);
    return (jint)total;
}
