package dev.johnrinehart.vakhta

/** JNI bridge to `libvakhta_pty.so` for local Android PTY spawning and inherited-fd helpers. */
object NativePty {
    init {
        System.loadLibrary("vakhta_pty")
    }

    @JvmStatic
    external fun spawn(
        exePath: String,
        argv: Array<String>,
        envp: Array<String>,
        cwd: String,
        cols: Int,
        rows: Int,
    ): IntArray?

    @JvmStatic
    external fun spawnWithInheritedFd(
        exePath: String,
        argv: Array<String>,
        envp: Array<String>,
        inheritFd: Int,
        logPath: String,
    ): Int

    @JvmStatic external fun resize(masterFd: Int, cols: Int, rows: Int)

    @JvmStatic external fun killChild(pid: Int, signal: Int)

    /**
     * Blocks until child [pid] exits and reaps it. Returns its exit status, 128 + signal number for
     * a killed child, or -1 on error.
     */
    @JvmStatic external fun waitChild(pid: Int): Int

    @JvmStatic external fun readFd(fd: Int, buf: ByteArray, offset: Int, len: Int): Int

    @JvmStatic external fun writeFd(fd: Int, buf: ByteArray, offset: Int, len: Int): Int

    @JvmStatic external fun closeFd(fd: Int)

    @JvmStatic external fun shutdownFd(fd: Int)

    @JvmStatic external fun bindUnixServer(path: String): Int

    @JvmStatic external fun acceptUnixClient(serverFd: Int): Int

    @JvmStatic external fun writeSocketFd(fd: Int, buf: ByteArray, offset: Int, len: Int): Int
}
