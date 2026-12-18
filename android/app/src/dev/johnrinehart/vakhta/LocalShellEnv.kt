package dev.johnrinehart.vakhta

import android.content.Context
import android.net.VpnService
import android.system.Os
import dev.johnrinehart.vakhta.core.TabClientCredentials
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * Prepares the local on-device ARM64 Linux userspace inside the Android app sandbox:
 * - Static musl tools (`bash`, `busybox`, `ip`, `jq`, `vakhta`, `clear`, `tput`) symlinked from
 *   `nativeLibraryDir` (`apk_data_file` executable context).
 * - Glibc-shimmed `omp` + `vakhta-omp-extension` using bundled `ld-linux-aarch64.so.1` and
 *   symlinked glibc/runtime `.so` libraries from `nativeLibraryDir`.
 * - Ephemeral SPIFFE mTLS cert/key/CA and `.omp/agent/config.yml`.
 */
object LocalShellEnv {
    private val BUSYBOX_APPLETS =
        listOf(
            "sh",
            "ls",
            "cat",
            "cp",
            "mv",
            "rm",
            "mkdir",
            "rmdir",
            "ln",
            "chmod",
            "chown",
            "head",
            "tail",
            "grep",
            "egrep",
            "fgrep",
            "sed",
            "awk",
            "cut",
            "tr",
            "sort",
            "uniq",
            "wc",
            "tee",
            "xargs",
            "find",
            "which",
            "env",
            "id",
            "uname",
            "ps",
            "kill",
            "pidof",
            "ping",
            "sleep",
            "less",
            "vi",
            "touch",
            "mktemp",
            "readlink",
            "realpath",
            "dirname",
            "basename",
            "printf",
            "echo",
            "date",
            "sha256sum",
            "base64",
            "tar",
            "gzip",
            "gunzip",
        )

    private val GLIBC_SHIM_LIBS =
        mapOf(
            "ld-linux-aarch64.so.1" to "libvakhta_glibc_ld.so",
            "libc.so.6" to "libvakhta_glibc_libc.so",
            "libm.so.6" to "libvakhta_glibc_libm.so",
            "libpthread.so.0" to "libvakhta_glibc_libpthread.so",
            "libdl.so.2" to "libvakhta_glibc_libdl.so",
            "librt.so.1" to "libvakhta_glibc_librt.so",
            "libresolv.so.2" to "libvakhta_glibc_libresolv.so",
            "libzstd.so.1" to "libvakhta_glibc_libzstd.so",
            "libonig.so.5" to "libvakhta_glibc_libonig.so",
            "libgcc_s.so.1" to "libvakhta_glibc_libgcc_s.so",
            "libstdc++.so.6" to "libvakhta_glibc_libstdcxx.so",
            "libz.so.1" to "libvakhta_glibc_libz.so",
            "libpulse-simple.so.0" to "libvakhta_glibc_pulse.so",
            "libpulse.so.0" to "libvakhta_glibc_pulse.so",
        )

    fun audioSocketPath(context: Context): String =
        File(context.filesDir, "vakhta-linux/run/audio.sock").absolutePath

    data class PreparedShell(
        val bashExe: String,
        val argv: Array<String>,
        val envp: Array<String>,
        val homeDir: String,
    )

    fun prepare(
        context: Context,
        requestId: String? = null,
        creds: TabClientCredentials? = null,
        connectivityNote: String? = null,
    ): PreparedShell {
        val nativeDir = File(context.applicationInfo.nativeLibraryDir)
        val rootDir = File(context.filesDir, "vakhta-linux")
        val binDir = File(rootDir, "bin")
        val libDir = File(rootDir, "lib")
        val homeDir = File(rootDir, "home")
        val pkiDir = File(rootDir, "run/pki")
        val tmpDir = File(rootDir, "tmp")
        val ompDir = File(rootDir, "omp")
        val ompBinDir = File(ompDir, "bin")
        val ompLibDir = File(ompDir, "lib")
        val ompExtDir = File(ompDir, "extension")
        val terminfoDir = File(rootDir, "share/terminfo")
        val sslDir = File(rootDir, "etc/ssl/certs")

        listOf(
                binDir,
                libDir,
                homeDir,
                pkiDir,
                tmpDir,
                ompBinDir,
                ompLibDir,
                ompExtDir,
                File(terminfoDir, "x"),
                sslDir,
            )
            .forEach { it.mkdirs() }

        val bashLib = File(nativeDir, "libvakhta_bash.so")
        val busyboxLib = File(nativeDir, "libvakhta_busybox.so")
        val ipLib = File(nativeDir, "libvakhta_ip.so")
        val jqLib = File(nativeDir, "libvakhta_jq.so")
        val cliLib = File(nativeDir, "libvakhta_cli.so")
        val pythonLib = File(nativeDir, "libvakhta_python3.so")
        val tputLib = File(nativeDir, "libvakhta_tput.so")
        val clearLib = File(nativeDir, "libvakhta_clear.so")
        val vimLib = File(nativeDir, "libvakhta_vim.so")
        val ompLib = File(nativeDir, "libvakhta_omp.so")
        val piNativesLib = File(nativeDir, "libvakhta_pi_natives.so")
        val ldLib = File(nativeDir, "libvakhta_glibc_ld.so")
        val seccompLib = File(nativeDir, "libvakhta_glibc_seccomp.so")

        val terminfoFile = File(terminfoDir, "x/xterm-256color")
        val caBundleFile = File(sslDir, "ca-certificates.crt")
        val pythonZipFile = File(libDir, "python3.zip")
        val assetsStampFile = File(rootDir, "run/assets.stamp")
        val desiredStamp =
            "${BuildMetadata.VERSION_CODE}:${BuildMetadata.GIT_SHORT_REV}:${nativeDir.absolutePath}"
        val existingStamp =
            try {
                if (assetsStampFile.exists())
                    assetsStampFile.readText(StandardCharsets.UTF_8).trim()
                else ""
            } catch (_: Throwable) {
                ""
            }
        val coreSymlinksPresent =
            File(binDir, "bash").exists() &&
                File(binDir, "busybox").exists() &&
                File(binDir, "chown").exists() &&
                File(binDir, "ip").exists() &&
                File(binDir, "vakhta").exists() &&
                (!vimLib.exists() || File(binDir, "vim").exists()) &&
                File(ompLibDir, "libpulse-simple.so.0").exists() &&
                File(ompLibDir, "libpulse.so.0").exists()
        val assetsCurrent =
            existingStamp == desiredStamp &&
                coreSymlinksPresent &&
                terminfoFile.exists() &&
                caBundleFile.exists() &&
                pythonZipFile.exists() &&
                (ompExtDir.list()?.isNotEmpty() == true)
        if (!assetsCurrent) {
            symlinkForce(bashLib.absolutePath, File(binDir, "bash"))
            symlinkForce(busyboxLib.absolutePath, File(binDir, "busybox"))
            symlinkForce(ipLib.absolutePath, File(binDir, "ip"))
            symlinkForce(jqLib.absolutePath, File(binDir, "jq"))
            symlinkForce(cliLib.absolutePath, File(binDir, "vakhta"))
            if (pythonLib.exists()) {
                symlinkForce(pythonLib.absolutePath, File(binDir, "python3"))
                symlinkForce(pythonLib.absolutePath, File(binDir, "python"))
            }
            if (tputLib.exists()) symlinkForce(tputLib.absolutePath, File(binDir, "tput"))
            if (clearLib.exists()) symlinkForce(clearLib.absolutePath, File(binDir, "clear"))

            for (applet in BUSYBOX_APPLETS) {
                symlinkForce(busyboxLib.absolutePath, File(binDir, applet))
            }
            if (vimLib.exists()) {
                symlinkForce(vimLib.absolutePath, File(binDir, "vim"))
                symlinkForce(vimLib.absolutePath, File(binDir, "vi"))
            }

            for ((soname, libName) in GLIBC_SHIM_LIBS) {
                val src = File(nativeDir, libName)
                if (src.exists()) {
                    symlinkForce(src.absolutePath, File(ompLibDir, soname))
                }
            }
            if (ompLib.exists()) {
                symlinkForce(ompLib.absolutePath, File(ompBinDir, "omp"))
            }
            if (piNativesLib.exists()) {
                val localBinDir = File(homeDir, ".local/bin")
                localBinDir.mkdirs()
                symlinkForce(
                    piNativesLib.absolutePath,
                    File(ompBinDir, "pi_natives.linux-arm64.node"),
                )
                symlinkForce(
                    piNativesLib.absolutePath,
                    File(ompLibDir, "pi_natives.linux-arm64.node"),
                )
                symlinkForce(
                    piNativesLib.absolutePath,
                    File(localBinDir, "pi_natives.linux-arm64.node"),
                )
            }

            extractAssetDir(context, "vakhta-omp-extension", ompExtDir)
            extractAssetFile(context, "terminfo/x/xterm-256color", terminfoFile)
            extractAssetFile(context, "ca-certificates.crt", caBundleFile)
            extractAssetFile(context, "python3.zip", pythonZipFile)
            try {
                assetsStampFile.parentFile?.mkdirs()
                assetsStampFile.writeText(desiredStamp, StandardCharsets.UTF_8)
            } catch (_: Throwable) {}
        }

        // Android 10+ SELinux (targetSdk 36) forbids execve() on files inside app_data_file
        // (filesDir), so omp is exposed as an exported bash function invoking ld-linux-aarch64
        // directly from nativeLibraryDir (apk_data_file).
        File(binDir, "omp").delete()

        val ompAgentDir = File(homeDir, ".omp/agent")
        ompAgentDir.mkdirs()
        val ompConfig = File(ompAgentDir, "config.yml")
        val desiredConfig =
            "setupVersion: 99\nmodels:\n  offline: true\nstartup:\n  setupWizard: false\n  checkUpdate: false\n  changelogMode: never\n"
        if (!ompConfig.exists()) {
            ompConfig.writeText(desiredConfig, StandardCharsets.UTF_8)
        } else {
            val existing =
                try {
                    ompConfig.readText(StandardCharsets.UTF_8)
                } catch (_: Throwable) {
                    ""
                }
            val migrated =
                existing
                    .replace("eval:\n  py: false\n", "")
                    .replace("enabledModels:\n  - \"vakhta/*\"\n", "")
            if (migrated != existing) {
                ompConfig.writeText(migrated, StandardCharsets.UTF_8)
            }
        }
        val ompModels = File(ompAgentDir, "models.yml")
        if (!ompModels.exists()) {
            ompModels.writeText(
                "providers:\n  vakhta:\n    baseUrl: https://10.78.0.1:8443/v1\n    api: openai-completions\n    apiKey: vakhta-mtls\n    models:\n      - id: default\n",
                StandardCharsets.UTF_8,
            )
        }

        val caFile = File(pkiDir, "ca.pem")
        val certFile = File(pkiDir, "client.pem")
        val keyFile = File(pkiDir, "client.key")
        if (creds == null) {
            wipeSecrets(context)
        } else {
            creds.caCertPem?.let { writeSecret(caFile, it) }
            creds.clientCertPem?.let { writeSecret(certFile, it) }
            creds.clientKeyPem?.let { writeSecret(keyFile, it) }
        }

        val serverUrl =
            creds?.controlPlaneUrl ?: creds?.nebula?.controlPlaneUrl ?: "https://10.78.0.1:8443"
        val vpnCidr = creds?.nebula?.cidr?.takeIf { it.isNotBlank() }
        val authenticated =
            creds != null && (!creds.clientCertPem.isNullOrBlank() || creds.spiffeId.isNotBlank())
        val vpnReady = vpnCidr != null && VpnService.prepare(context) == null
        val vpnStatusLine =
            when {
                vpnCidr != null && vpnReady -> "\\033[32m$vpnCidr (nebula.vakhta)\\033[0m"
                vpnCidr != null -> "\\033[33mawaiting Android VPN permission ($vpnCidr)\\033[0m"
                else ->
                    "\\033[33mdisconnected (offline — tap Connect to join nebula.vakhta)\\033[0m"
            }
        val cpStatusLine =
            if (authenticated) {
                "\\033[32m$serverUrl (SPIFFE mTLS ready)\\033[0m"
            } else {
                "\\033[33mnot connected (vakhta and omp remote commands will fail until connected)\\033[0m"
            }
        val noteLine =
            connectivityNote
                ?.takeIf { it.isNotBlank() }
                ?.let { note ->
                    val escaped = note.replace("'", "'\\''")
                    "printf '\\033[33m  Notice:        %s\\033[0m\\n' '$escaped'\n"
                } ?: ""

        val rcFile = File(rootDir, "run/bashrc")
        val preloadArg =
            if (seccompLib.exists()) {
                "    --preload \"${seccompLib.absolutePath}\" \\\n"
            } else {
                ""
            }
        val ompFnBlock =
            if (ompLib.exists() && ldLib.exists()) {
                """
                omp() {
                  GLIBC_TUNABLES=glibc.pthread.rseq=0 \
                  PI_OFFLINE=1 \
                  PI_SKIP_VERSION_CHECK=1 \
                  "${ldLib.absolutePath}" \
                    --library-path "${ompLibDir.absolutePath}" \
                """
                    .trimIndent() +
                    "\n" +
                    preloadArg +
                    """
                    "${ompBinDir.absolutePath}/omp" \
                    --allow-home \
                    --extension "${ompExtDir.absolutePath}" \
                    "${'$'}@"
                }
                export -f omp
                """
                        .trimIndent() +
                    "\n"
            } else {
                ""
            }
        val kernelBanner =
            try {
                val uts = Os.uname()
                "${uts.release} ${uts.machine}"
            } catch (_: Throwable) {
                "linux aarch64"
            }
        val escapedKernelBanner = kernelBanner.replace("'", "'\\''")
        val rcBody =
            ompFnBlock +
                """
                printf '\033[1;32mvakhta\033[0m local Android Linux (\033[36m%s\033[0m)\n' '$escapedKernelBanner'
                printf '  VPN:           %b\n' '$vpnStatusLine'
                printf '  Control plane: %b\n' '$cpStatusLine'
                """
                    .trimIndent() +
                "\n" +
                noteLine +
                """
                printf '\033[2mTry: ip -br addr | ip route | python3 --version | omp --version | vakhta sessions | vakhta runners\033[0m\n\n'
                export PS1='vakhta[android]$ '
                """
                    .trimIndent() +
                "\n"
        rcFile.writeText(rcBody, StandardCharsets.UTF_8)

        val vimrcFile = File(homeDir, ".vimrc")
        if (!vimrcFile.exists()) {
            vimrcFile.writeText(
                """
                set nocompatible
                set backspace=indent,eol,start
                set encoding=utf-8
                set noswapfile
                set nobackup
                set nowritebackup
                """
                    .trimIndent() + "\n",
                StandardCharsets.UTF_8,
            )
        }
        val envList = mutableListOf<String>()
        envList.add("PATH=${binDir.absolutePath}:/system/bin")
        envList.add("HOME=${homeDir.absolutePath}")
        envList.add("TMPDIR=${tmpDir.absolutePath}")
        envList.add("TERM=xterm-256color")
        envList.add("TERMINFO=${terminfoDir.absolutePath}")
        envList.add("EDITOR=vim")
        envList.add("VISUAL=vim")
        if (pythonZipFile.exists()) {
            envList.add("PYTHONPATH=${pythonZipFile.absolutePath}")
            envList.add("PYTHONDONTWRITEBYTECODE=1")
        }
        envList.add("SSL_CERT_FILE=${caBundleFile.absolutePath}")
        envList.add("CURL_CA_BUNDLE=${caBundleFile.absolutePath}")
        envList.add("VAKHTA_SERVER_URL=$serverUrl")
        if (!requestId.isNullOrBlank()) envList.add("VAKHTA_TAB_GRANT_ID=$requestId")
        envList.add("VAKHTA_AUTO_SESSION=1")
        envList.add("NOSYSBASHRC=1")
        val audioSock = audioSocketPath(context)
        envList.add("VAKHTA_AUDIO_SOCK=$audioSock")
        envList.add("PULSE_SERVER=unix:$audioSock")
        if (creds?.caCertPem != null) envList.add("VAKHTA_TLS_CA=${caFile.absolutePath}")
        if (creds?.clientCertPem != null && creds.clientKeyPem != null) {
            envList.add("VAKHTA_TLS_CERT=${certFile.absolutePath}")
            envList.add("VAKHTA_TLS_KEY=${keyFile.absolutePath}")
        } else if (creds != null && creds.spiffeId.isNotBlank()) {
            envList.add("VAKHTA_SPIFFE_ID=${creds.spiffeId}")
        }

        return PreparedShell(
            bashExe = bashLib.absolutePath,
            argv = arrayOf("bash", "--rcfile", rcFile.absolutePath, "-i"),
            envp = envList.toTypedArray(),
            homeDir = homeDir.absolutePath,
        )
    }

    fun wipeSecrets(context: Context) {
        val pkiDir = File(context.filesDir, "vakhta-linux/run/pki")
        pkiDir.listFiles()?.forEach { it.delete() }
    }

    private fun writeSecret(file: File, content: String) {
        file.parentFile?.mkdirs()
        file.writeText(content, StandardCharsets.UTF_8)
        file.setReadable(false, false)
        file.setWritable(false, false)
        file.setReadable(true, true)
        file.setWritable(true, true)
    }

    private fun symlinkForce(targetPath: String, linkFile: File) {
        try {
            val existing =
                try {
                    Os.readlink(linkFile.absolutePath)
                } catch (_: Throwable) {
                    null
                }
            if (existing == targetPath) return
            if (existing != null || linkFile.exists()) {
                linkFile.delete()
            }
            Os.symlink(targetPath, linkFile.absolutePath)
        } catch (_: Throwable) {}
    }

    private fun extractAssetDir(context: Context, assetDir: String, destDir: File) {
        val entries =
            try {
                context.assets.list(assetDir)
            } catch (_: Throwable) {
                null
            } ?: return
        destDir.mkdirs()
        for (name in entries) {
            val childAsset = "$assetDir/$name"
            val subEntries =
                try {
                    context.assets.list(childAsset)
                } catch (_: Throwable) {
                    null
                }
            if (subEntries != null && subEntries.isNotEmpty()) {
                extractAssetDir(context, childAsset, File(destDir, name))
            } else {
                extractAssetFile(context, childAsset, File(destDir, name))
            }
        }
    }

    private fun extractAssetFile(context: Context, assetPath: String, destFile: File) {
        try {
            destFile.parentFile?.mkdirs()
            context.assets.open(assetPath).use { inp ->
                destFile.outputStream().use { out -> inp.copyTo(out) }
            }
        } catch (_: Throwable) {}
    }
}
