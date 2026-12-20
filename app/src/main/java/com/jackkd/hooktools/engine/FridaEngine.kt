package com.jackkd.hooktools.engine

import android.content.Context
import com.jackkd.hooktools.model.HookScript
import com.jackkd.hooktools.model.InjectMode
import com.jackkd.hooktools.model.LogEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.text.SimpleDateFormat
import java.util.Date

/**
 * Frida 注入引擎
 * 通过 root 执行内置 frida-inject，捕获 stdout/stderr 作为日志。
 *
 * 关键修复(2026-12-19)：frida-inject 的 save_terminal_config() 会对 stdin 调 tcgetattr，
 * 只容忍 ENOTTY(25)。Android bionic 下 /dev/null 返回 EINVAL(22) 会直接崩溃(exit=4)。
 * 解决：在构建时 patch frida-inject 二进制，把 save_terminal_config 中
 * "cmp w0,#0x19(ENOTTY)" 改为 "cmp x0,x0"(恒相等)，使任何 errno 都被容忍。
 * 这样 Android bionic 返回 EINVAL(22) 时不再崩溃(exit=4)。
 */
class FridaEngine(private val ctx: Context) {

    private val _logs = MutableSharedFlow<LogEntry>(extraBufferCapacity = 1024)
    val logs: SharedFlow<LogEntry> = _logs

    private val injectBin: File get() = File(ctx.filesDir, "frida-inject")
    private val scriptsDir: File get() = File(ctx.filesDir, "scripts").apply { mkdirs() }
    private val df = SimpleDateFormat("HH:mm:ss.SSS")

    fun isEngineReady(): Boolean = injectBin.exists()

    /** 从 assets 释放 frida-inject 到内部目录 */
    fun prepareEngine(assetName: String = "frida-inject"): Result<String> = runCatching {
        ctx.assets.open(assetName).use { input ->
            injectBin.outputStream().use { output -> input.copyTo(output) }
        }
        injectBin.setExecutable(true)
        "引擎就绪: ${injectBin.absolutePath} (${injectBin.length() / 1024 / 1024}MB)"
    }

    /** 检查 root */
    fun hasRoot(): Boolean = runCatching {
        val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
        val out = p.inputStream.bufferedReader().readText()
        p.waitFor()
        out.contains("uid=0")
    }.getOrDefault(false)

    /** 探针式环境诊断：把关键信息逐条打进日志，避免盲猜 */
    suspend fun diagnose(scriptName: String = "系统诊断"): String = withContext(Dispatchers.IO) {
        val sb = StringBuilder()
        fun sh(cmd: String): String = runCatching {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val o = p.inputStream.bufferedReader().readText().trim()
            val e = p.errorStream.bufferedReader().readText().trim()
            p.waitFor()
            if (o.isNotEmpty()) o else "stderr: $e"
        }.getOrDefault("执行失败")

        emit(scriptName, "—", LogEntry.Level.INFO, "========== 环境诊断开始 ==========")
        val lines = listOf(
            "引擎路径" to injectBin.absolutePath,
            "引擎存在" to injectBin.exists().toString(),
            "引擎大小" to "${injectBin.length()} bytes",
            "引擎可执行" to injectBin.canExecute().toString(),
            "su 路径" to sh("command -v su"),
            "script 命令" to sh("command -v script"),
            "busybox" to sh("command -v busybox"),
            "toybox" to sh("command -v toybox"),
            "whoami" to sh("id"),
            "内核" to sh("uname -a"),
            "ABI" to android.os.Build.CPU_ABI,
            "SDK" to android.os.Build.VERSION.SDK_INT.toString(),
            "frida版本" to sh("${injectBin.absolutePath} --version 2>&1")
        )
        for ((k, v) in lines) {
            val line = "$k: $v"
            sb.appendLine(line)
            emit(scriptName, "—", LogEntry.Level.INFO, line)
        }
        sb.appendLine("========== 环境诊断结束 ==========")
        emit(scriptName, "—", LogEntry.Level.INFO, "========== 环境诊断结束 ==========")
        sb.toString()
    }

    /**
     * 注入脚本。
     * stdin 用 pipe（规避 tcgetattr EINVAL），stdout/stderr 分别用 pipe 捕获。
     */
    suspend fun inject(script: HookScript, packageName: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (!isEngineReady()) throw IllegalStateException("引擎未就绪，请先点【启动引擎】")
            if (!hasRoot()) throw IllegalStateException("未获取 root 权限，请在 Magisk 中授权本 App")

            val scriptFile = File(scriptsDir, "${script.id}.js")
            scriptFile.writeText(script.code)

            // Spawn 模式在本虚拟机会触发 "Unable to perform ptrace cont: I/O error"，
            // 因此默认走 Attach：先用 pidof 拿运行中进程的 PID，再 -p attach。
            val targetArg = when (script.mode) {
                InjectMode.SPAWN -> "-f '$packageName'"
                InjectMode.ATTACH -> {
                    val pid = runCatching {
                        val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "pidof $packageName"))
                        val o = p.inputStream.bufferedReader().readText().trim()
                        p.waitFor()
                        o.split(Regex("\\s+")).firstOrNull()?.takeIf { it.all(Char::isDigit) }
                    }.getOrNull()
                    if (pid == null) {
                        emit(script.name, packageName, LogEntry.Level.ERROR,
                            "未找到运行中的进程！请先手动打开【$packageName】，再点注入。")
                        throw IllegalStateException("目标应用未运行，请先打开应用")
                    }
                    emit(script.name, packageName, LogEntry.Level.INFO, "目标 PID: $pid")
                    "-p $pid"
                }
            }
            // frida-inject 二进制已 patch（tcgetattr 检查恒容忍）。
            val injectCmd = "${injectBin.absolutePath} $targetArg -s '${scriptFile.absolutePath}' -e"
            // ===== 诊断版：setenforce + FRIDA_DEBUG + 注入后 SELinux 回读 =====
            // FRIDA_DEBUG 会打印 agent 注入的完整过程，定位 "refused to load frida-agent" 根因。
            val debugLog = File(ctx.filesDir, "inject_debug.log")
            if (debugLog.exists()) debugLog.delete()
            // 诊断：FRIDA_DEBUG 写入独立文件，注入后由 App 直接读取文件内容打印，
            // 完全避开 su shell 里的变量/管道/重定向兼容问题。
            val cmd = "setenforce 0 2>/dev/null; FRIDA_DEBUG=* $injectCmd > ${debugLog.absolutePath} 2>&1"

            // ===== 探针式诊断日志 =====
            emit(script.name, packageName, LogEntry.Level.INFO, "========== 注入诊断 ==========")
            emit(script.name, packageName, LogEntry.Level.INFO, "目标应用: $packageName")
            emit(script.name, packageName, LogEntry.Level.INFO, "注入模式: ${script.mode}")
            emit(script.name, packageName, LogEntry.Level.INFO, "脚本名称: ${script.name}")
            emit(script.name, packageName, LogEntry.Level.INFO,
                "脚本文件: ${scriptFile.absolutePath} (${scriptFile.length()} bytes, ${script.code.lines().size} 行)")
            val engineVer = runCatching {
                val p = Runtime.getRuntime().exec(arrayOf(injectBin.absolutePath, "--version"))
                p.inputStream.bufferedReader().readText().trim().takeLast(20)
            }.getOrDefault("?")
            emit(script.name, packageName, LogEntry.Level.INFO,
                "引擎: ${injectBin.absolutePath} (存在=${injectBin.exists()}, 可执行=${injectBin.canExecute()})")
            emit(script.name, packageName, LogEntry.Level.INFO, "引擎版本: $engineVer (期望 15.2.2)")
            emit(script.name, packageName, LogEntry.Level.INFO, "执行命令: $cmd")
            emit(script.name, packageName, LogEntry.Level.INFO, "引擎已patch: tcgetattr EINVAL 恒容忍")
            val selinuxBefore = runCatching {
                val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "getenforce"))
                p.inputStream.bufferedReader().readText().trim()
            }.getOrDefault("?")
            emit(script.name, packageName, LogEntry.Level.INFO, "SELinux(注入前): $selinuxBefore")
            val procAlive = runCatching {
                val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "pidof $packageName"))
                val o = p.inputStream.bufferedReader().readText().trim()
                if (o.isEmpty()) "进程已退出!" else "进程存活: $o"
            }.getOrDefault("?")
            emit(script.name, packageName, LogEntry.Level.INFO, "目标进程状态: $procAlive")

            val process = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val output = StringBuilder()
            var line: String?
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            while (reader.readLine().also { line = it } != null) {
                val text = line ?: continue
                output.appendLine(text)
                emit(script.name, packageName, levelOf(text), text)
            }
            val exitCode = process.waitFor()

            emit(script.name, packageName, LogEntry.Level.INFO, "========== 注入结束 ==========")
            emit(script.name, packageName, LogEntry.Level.INFO, "退出码: $exitCode")

            // 直接读 FRIDA_DEBUG 日志文件内容（App 自身权限可读），打印关键行
            if (debugLog.exists()) {
                val dbg = debugLog.readText()
                emit(script.name, packageName, LogEntry.Level.INFO,
                    "===== FRIDA_DEBUG 日志 (${dbg.lines().size} 行) =====")
                dbg.lines()
                    .filter { it.contains("error", true) || it.contains("fail", true) ||
                        it.contains("agent", true) || it.contains("memfd", true) ||
                        it.contains("dlopen", true) || it.contains("inject", true) ||
                        it.contains("ptrace", true) || it.contains("spawn", true) ||
                        it.contains(" seized", true) || it.contains("attach", true) }
                    .takeLast(50)
                    .forEach { emit(script.name, packageName, LogEntry.Level.INFO, "DBG| $it") }
                if (dbg.isBlank()) {
                    emit(script.name, packageName, LogEntry.Level.WARN, "DBG日志为空——frida-inject 未能启动或立即退出")
                }
            } else {
                emit(script.name, packageName, LogEntry.Level.WARN, "DBG日志文件不存在——su 重定向可能失败")
            }

            if (exitCode != 0) {
                val detail = output.toString().ifEmpty { "(无输出)" }
                val msg = "注入失败 (exit=$exitCode)\n$detail"
                emit(script.name, packageName, LogEntry.Level.ERROR, msg)
                throw RuntimeException("注入失败 exit=$exitCode: ${output.toString().take(200)}")
            }
            val ok = "注入成功: $packageName [${script.mode}]"
            emit(script.name, packageName, LogEntry.Level.OK, ok)
            ok
        }
    }

    private fun levelOf(text: String): LogEntry.Level = when {
        text.contains("error", true) || text.contains("failed", true) -> LogEntry.Level.ERROR
        text.contains("warning", true) -> LogEntry.Level.WARN
        else -> LogEntry.Level.INFO
    }

    private suspend fun emit(script: String, pkg: String, level: LogEntry.Level, msg: String) {
        _logs.emit(LogEntry(
            scriptName = script, packageName = pkg, level = level,
            message = msg, time = df.format(Date())
        ))
    }
}
