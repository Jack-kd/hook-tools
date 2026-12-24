package com.jackkd.hooktools.engine

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.tukaani.xz.XZInputStream
import java.io.File
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * 引擎获取与准备（不内置二进制，支持本地导入 + 云端镜像加速下载）
 *
 * 镜像选路逻辑参考 gh-accel 插件：
 *  1. 维护 GitHub 加速镜像池 + 直连
 *  2. 对所有候选并行做轻量 Range/HEAD 测速（超时 3.5s）
 *  3. 按实测速度选最快路线下载；失败自动切换下一镜像重试
 *  4. 下载 .xz → XZInputStream 解压 → 自动 patch tcgetattr EINVAL → chmod 755
 *
 * tcgetattr patch：自动识别 "cmp w0,#0x19 (1f640071)" 后跟 "b.ne (540xxxx1)" 的位置并
 * 改为 "cmp x0,x0 (1f0000eb)"，兼容 15.x / 16.x / 17.x 任意版本。
 */
class EngineManager(private val ctx: Context) {

    val engineFile: File get() = File(ctx.filesDir, "frida-inject")
    fun isReady(): Boolean = engineFile.exists() && engineFile.length() > 100_000

    // GitHub 加速镜像池（prefix 型：mirror + 原始 https://github.com/...）
    private val mirrors = listOf(
        "https://gh.jjj.gv.uy/",
        "https://gh.acmsz.top/",
        "https://ghproxy.icu/",
        "https://gh-proxy.com/",
        "https://ghfast.top/",
        "https://hk.gh-proxy.com/",
        "https://cdn.gh-proxy.com/",
        ""
    )

    fun engineVersion(): String = runCatching {
        if (!engineFile.exists() || !engineFile.canExecute()) return "?"
        val p = Runtime.getRuntime().exec(arrayOf(engineFile.absolutePath, "--version"))
        val out = p.inputStream.bufferedReader().use { it.readText() }
        p.errorStream.bufferedReader().use { it.readText() }
        if (!p.waitFor(5, TimeUnit.SECONDS)) p.destroyForcibly() else p.destroy()
        out.trim().lines().lastOrNull() ?: "?"
    }.getOrDefault("?")

    data class Result(val ok: Boolean, val message: String, val detail: List<String> = emptyList())

    data class LineSpeed(val label: String, val kbPerSec: Double, val ok: Boolean)

    data class Progress(
        val phase: String = "",           // probing / downloading / extracting / done
        val text: String = "",
        val lines: List<LineSpeed> = emptyList(),
        val downloadedBytes: Long = 0L,
        val totalBytes: Long = 0L,
        val speedKBps: Double = 0.0,
        val percent: Int = 0
    )

    /** 用 Root 列出 /sdcard 下可能的引擎文件（不依赖任何文件选择器 App） */
    fun listEngineCandidates(): List<String> = runCatching {
        val cmd = "find /sdcard -maxdepth 5 -type f \\( -iname '*frida*' -o -iname '*.xz' \\) 2>/dev/null | head -60"
        val p = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
        val out = p.inputStream.bufferedReader().use { it.readText() }
        p.waitFor(10, TimeUnit.SECONDS); p.destroy()
        out.lines().map { it.trim() }.filter { it.isNotEmpty() }
    }.getOrDefault(emptyList())

    /** 列出某个目录内容（Root），用于手动浏览 */
    fun listDir(path: String): List<String> = runCatching {
        val safe = path.replace("'", "'\\''")
        val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "ls -1 '$safe' 2>/dev/null"))
        val out = p.inputStream.bufferedReader().use { it.readText() }
        p.waitFor(5, TimeUnit.SECONDS); p.destroy()
        out.lines().map { it.trim() }.filter { it.isNotEmpty() }
    }.getOrDefault(emptyList())

    /** 用 Root 复制选中的文件路径到内部临时文件，再走流式解压+patch */
    suspend fun importFromPath(path: String, onProgress: (String) -> Unit = {}): Result = withContext(Dispatchers.IO) {
        val notes = mutableListOf<String>()
        try {
            val safe = path.replace("'", "'\\''")
            val tmp = File(ctx.filesDir, "engine_download.tmp")
            if (tmp.exists()) tmp.delete()
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "cp '$safe' '${tmp.absolutePath}'"))
            val err = p.errorStream.bufferedReader().use { it.readText() }
            val code = if (p.waitFor(30, TimeUnit.SECONDS)) p.exitValue() else -1
            p.destroy()
            if (code != 0 || !tmp.exists() || tmp.length() < 100_000) {
                return@withContext Result(false, "复制失败 (exit=$code): ${err.take(200)}", notes)
            }
            onProgress("已读取 ${tmp.length() / 1024 / 1024}MB，正在处理...")
            val isXz = path.endsWith(".xz", true) || isXzMagic(tmp)
            val bin = if (isXz) {
                onProgress("检测到 XZ 压缩，正在解压...")
                val out = File(ctx.filesDir, "engine_unpacked.tmp")
                if (out.exists()) out.delete()
                XZInputStream(tmp.inputStream().buffered(65536)).use { xz ->
                    out.outputStream().use { o -> xz.copyTo(o, 65536) }
                }
                tmp.delete()
                out
            } else tmp
            if (bin.length() < 100_000) {
                bin.delete()
                return@withContext Result(false, "文件过小，不是有效的 frida-inject 引擎", notes)
            }
            notes.add("来源: $path")
            notes.add("引擎大小: ${bin.length()} bytes")
            notes.add(patchTcgetattr(bin))
            if (engineFile.exists()) engineFile.delete()
            if (!bin.renameTo(engineFile)) { bin.copyTo(engineFile, overwrite = true); bin.delete() }
            engineFile.setExecutable(true)
            notes.add("版本: ${engineVersion()}")
            Result(true, "引擎导入成功 (${engineVersion()})", notes)
        } catch (e: Throwable) {
            Result(false, "导入失败: ${e.javaClass.simpleName}: ${e.message}", notes)
        }
    }

    /** 从用户选择的文件导入引擎（可能是 .xz 或已解压二进制） */
    suspend fun importFromFile(uri: Uri, onProgress: (String) -> Unit = {}): Result = withContext(Dispatchers.IO) {
        val notes = mutableListOf<String>()
        try {
            val suffix = ctx.contentResolver.query(uri, null, null, null, null)?.use { c ->
                val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
            } ?: ""
            val tmp = File(ctx.filesDir, "engine_download.tmp")
            if (tmp.exists()) tmp.delete()
            val out0 = File(ctx.filesDir, "engine_unpacked.tmp")
            if (out0.exists()) out0.delete()
            ctx.contentResolver.openInputStream(uri)?.use { input ->
                tmp.outputStream().use { output -> input.copyTo(output, 65536) }
            } ?: return@withContext Result(false, "无法读取选择的文件")
            onProgress("已读取 ${tmp.length() / 1024 / 1024}MB，正在处理...")

            val isXz = suffix.endsWith(".xz", true) || isXzMagic(tmp)
            val bin = if (isXz) {
                onProgress("检测到 XZ 压缩，正在解压...")
                val out = File(ctx.filesDir, "engine_unpacked.tmp")
                XZInputStream(tmp.inputStream().buffered(65536)).use { xz ->
                    out.outputStream().use { o -> xz.copyTo(o, 65536) }
                }
                tmp.delete()
                out
            } else tmp

            if (bin.length() < 100_000) {
                bin.delete()
                return@withContext Result(false, "文件过小，不是有效的 frida-inject 引擎")
            }
            notes.add("引擎大小: ${bin.length()} bytes")
            notes.add(patchTcgetattr(bin))
            if (engineFile.exists()) engineFile.delete()
            if (!bin.renameTo(engineFile)) {
                bin.copyTo(engineFile, overwrite = true)
                bin.delete()
            }
            engineFile.setExecutable(true)
            notes.add("版本: ${engineVersion()}")
            Result(true, "引擎导入成功 (${engineVersion()})", notes)
        } catch (e: Throwable) {
            Result(false, "导入失败: ${e.javaClass.simpleName}: ${e.message}", notes)
        }
    }

    /** 云端下载：多镜像并行测速选最快，失败自动切换 */
    suspend fun downloadFromCloud(
        version: String,
        onEvent: (Progress) -> Unit = {}
    ): Result = withContext(Dispatchers.IO) {
        fun prog(text: String, phase: String = "", lines: List<LineSpeed> = emptyList(),
                 dl: Long = 0L, total: Long = 0L, speed: Double = 0.0, pct: Int = 0) =
            onEvent(Progress(phase, text, lines, dl, total, speed, pct))

        val notes = mutableListOf<String>()
        val cleanVer = version.trim().ifBlank { "17.23.1" }
        val fileName = "frida-inject-$cleanVer-android-arm64.xz"
        val path = "https://github.com/frida/frida/releases/download/$cleanVer/$fileName"

        val candidates = mirrors.map { it + path }
        prog("正在并行测速 ${candidates.size} 条下载线路...", "probing")

        val lineResults = mutableMapOf<Int, LineSpeed>()
        val pool = Executors.newFixedThreadPool(candidates.size)
        val probes = candidates.mapIndexed { idx, url ->
            pool.submit<Pair<Int, Double>> {
                val t0 = System.nanoTime()
                try {
                    val conn = URL(url).openConnection() as HttpURLConnection
                    conn.connectTimeout = 3500
                    conn.readTimeout = 3500
                    conn.setRequestProperty("Range", "bytes=0-65535")
                    conn.instanceFollowRedirects = true
                    val code = conn.responseCode
                    val got = if (code == 200 || code == 206) {
                        val buf = ByteArray(8192)
                        var total = 0
                        conn.inputStream.use { s ->
                            while (total < 65536) {
                                val n = s.read(buf)
                                if (n <= 0) break
                                total += n
                            }
                        }
                        total
                    } else 0
                    conn.disconnect()
                    val sec = (System.nanoTime() - t0) / 1e9
                    val score = if (got > 0) got / 1024.0 / maxOf(sec, 0.05) else -1.0
                    notes.add(String.format("线路%d %s: %s", idx, label(idx),
                        if (got > 0) String.format("%.0f KB/s", score) else "不可用"))
                    synchronized(lineResults) { lineResults[idx] = LineSpeed(label(idx), score, got > 0) }
                    prog("测速中... ${lineResults.size}/${candidates.size}", "probing", lineResults.toMap().values.toList())
                    idx to score
                } catch (e: Exception) {
                    notes.add("线路$idx ${label(idx)}: 失败(${e.javaClass.simpleName})")
                    synchronized(lineResults) { lineResults[idx] = LineSpeed(label(idx), -1.0, false) }
                    prog("测速中... ${lineResults.size}/${candidates.size}", "probing", lineResults.toMap().values.toList())
                    idx to -1.0
                }
            }
        }
        val ranked = probes.mapNotNull { runCatching { it.get(5, TimeUnit.SECONDS) }.getOrNull() }
            .sortedByDescending { it.second }
        pool.shutdownNow()

        if (ranked.isEmpty() || ranked.first().second < 0) {
            return@withContext Result(false, "所有下载线路均不可用", notes)
        }
        prog("最快线路: ${label(ranked.first().first)} (${String.format("%.0f KB/s", ranked.first().second)})", "downloading", lineResults.toMap().values.toList())

        val xzTmp = File(ctx.filesDir, "engine_download.xz")
        if (xzTmp.exists()) xzTmp.delete()
        val binTmp = File(ctx.filesDir, "engine_unpacked.tmp")
        if (binTmp.exists()) binTmp.delete()
        var downloaded = false
        for ((idx, _) in ranked) {
            if (idx < 0) continue
            val url = candidates[idx]
            try {
                prog("连接线路: ${label(idx)}...", "downloading", lineResults.toMap().values.toList())
                val conn = URL(url).openConnection() as HttpURLConnection
                conn.connectTimeout = 8000
                conn.readTimeout = 15000
                conn.instanceFollowRedirects = true
                if (conn.responseCode !in 200..299) { conn.disconnect(); continue }
                val total = conn.contentLengthLong
                val t0 = System.nanoTime()
                var got = 0L
                var lastReport = 0L
                conn.inputStream.use { input ->
                    xzTmp.outputStream().use { out ->
                        val buf = ByteArray(65536)
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            got += n
                            val now = System.nanoTime()
                            if (now - lastReport > 200_000_000L) {
                                lastReport = now
                                val sec = (now - t0) / 1e9
                                val spd = got / 1024.0 / maxOf(sec, 0.05)
                                val pct = if (total > 0) (got * 100 / total).toInt().coerceAtMost(99) else 0
                                prog("下载中 ${label(idx)} · ${got/1024/1024}MB/${if(total>0) "${total/1024/1024}MB" else "?"} · ${String.format("%.0f KB/s", spd)}",
                                    "downloading", lineResults.toMap().values.toList(), got, total, spd, pct)
                            }
                        }
                    }
                }
                conn.disconnect()
                if (xzTmp.length() < 1_000_000) {
                    notes.add("线路$idx 下载不完整(${xzTmp.length()} bytes)，换下一条")
                    continue
                }
                downloaded = true
                notes.add("下载成功 (${label(idx)}): ${xzTmp.length() / 1024 / 1024}MB")
                break
            } catch (e: Exception) {
                notes.add("线路$idx 下载失败: ${e.message}")
            }
        }
        if (!downloaded) return@withContext Result(false, "下载失败，请换版本或导入本地引擎", notes)

        try {
            prog("下载完成，正在解压并自动 patch...", "extracting", lineResults.toMap().values.toList(), pct = 100)
            val bin = File(ctx.filesDir, "engine_unpacked.tmp")
            XZInputStream(xzTmp.inputStream().buffered(65536)).use { xz ->
                bin.outputStream().use { o -> xz.copyTo(o, 65536) }
            }
            xzTmp.delete()
            notes.add("patch: ${patchTcgetattr(bin)}")
            if (engineFile.exists()) engineFile.delete()
            if (!bin.renameTo(engineFile)) {
                bin.copyTo(engineFile, overwrite = true)
                bin.delete()
            }
            engineFile.setExecutable(true)
            notes.add("版本: ${engineVersion()}")
            Result(true, "云端下载并就绪 (${engineVersion()})", notes)
        } catch (e: Throwable) {
            Result(false, "解压失败: ${e.message}", notes)
        }
    }

    private fun label(idx: Int): String =
        if (idx == mirrors.lastIndex) "直连 GitHub" else mirrors[idx].trimEnd('/').removePrefix("https://")

    private fun isXzMagic(f: File): Boolean = try {
        RandomAccessFile(f, "r").use { (it.readInt().toLong() and 0xffffffffL) == 0xFD377A58L }
    } catch (e: Exception) { false }

    /** 通用二进制 patch：流式扫描 .text 附近，定位 cmp w0,#0x19; b.ne 改为 cmp x0,x0 */
    private fun patchTcgetattr(bin: File): String {
        val textOff = getTextFileOffset(bin) ?: 0x400000
        val win = ByteArray(65536 + 8)
        RandomAccessFile(bin, "rw").use { f ->
            var pos = textOff.toLong()
            val limit = minOf(f.length(), pos + 0x800000L) // 只查 .text 前 8MB，覆盖已知全部版本
            while (pos < limit - 8) {
                val toRead = minOf((win.size - 8).toLong(), limit - pos).toInt()
                f.seek(pos)
                var got = 0
                while (got < toRead) {
                    val n = f.read(win, got, toRead - got)
                    if (n <= 0) break
                    got += n
                }
                for (i in 0 until got - 8 step 4) {
                    if (win[i] == 0x71.toByte() && win[i+1] == 0x00.toByte() &&
                        win[i+2] == 0x64.toByte() && win[i+3] == 0x1f.toByte() &&
                        (win[i+6].toInt() and 0xFE) == 0 && win[i+7] == 0x54.toByte()
                    ) {
                        f.seek(pos + i)
                        f.write(byteArrayOf(0xeb.toByte(), 0x00, 0x00, 0x1f.toByte()))
                        return String.format("tcgetattr patch @0x%x", pos + i)
                    }
                }
                pos += (got - 8).coerceAtLeast(4)
            }
        }
        return "未找到 tcgetattr 检查点（可能已 patch 或版本特殊）"
    }

    /** 从文件头读取 ELF64 .text 的 file offset，只读必要字节 */
    private fun getTextFileOffset(bin: File): Int? = try {
        RandomAccessFile(bin, "r").use { f ->
            val hdr = ByteArray(64); f.seek(0); f.readFully(hdr)
            if (hdr[0] != 0x7f.toByte() || hdr[1] != 'E'.code.toByte()) return null
            val eShentOff = le64(hdr, 40)
            val eShentSize = le16(hdr, 58)
            val eShnum = le16(hdr, 60)
            val eShstrndx = le16(hdr, 62)
            if (eShentOff <= 0 || eShentSize < 64 || eShnum <= 0) return null
            val sh = ByteArray(eShentSize)
            f.seek(eShentOff + eShstrndx.toLong() * eShentSize)
            f.readFully(sh)
            val strTabOff = le64(sh, 24)
            var found: Int? = null
            for (i in 0 until eShnum) {
                f.seek(eShentOff + i.toLong() * eShentSize)
                f.readFully(sh)
                val nameIdx = le32(sh, 0)
                f.seek(strTabOff + nameIdx)
                val nb = ByteArray(32)
                val n = f.read(nb)
                if (n <= 0) continue
                val end = nb.indexOf(0.toByte()).let { if (it < 0) n else it }
                val name = String(nb, 0, end, Charsets.US_ASCII)
                if (name == ".text") { found = le64(sh, 24).toInt(); break }
            }
            found
        }
    } catch (e: Exception) { null }

    private fun le16(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8)

    private fun le32(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8) or
        ((b[o + 2].toInt() and 0xff) shl 16) or ((b[o + 3].toInt() and 0xff) shl 24)

    private fun le64(b: ByteArray, o: Int): Long =
        (le32(b, o).toLong() and 0xffffffffL) or ((le32(b, o + 4).toLong() and 0xffffffffL) shl 32)
}
