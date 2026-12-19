package com.jackkd.hooktools.engine

import android.content.Context
import com.jackkd.hooktools.model.HookScript
import com.jackkd.hooktools.model.InjectMode
import com.jackkd.hooktools.model.LogEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Frida 注入引擎
 * 通过 root 执行内置 frida-inject 二进制，捕获其 stdout 作为脚本日志
 */
class FridaEngine(private val ctx: Context) {

    private val _logs = MutableSharedFlow<LogEntry>(extraBufferCapacity = 512)
    val logs: SharedFlow<LogEntry> = _logs

    private val injectBin: File get() = File(ctx.filesDir, "frida-inject")
    private val scriptsDir: File get() = File(ctx.filesDir, "scripts").apply { mkdirs() }

    /** 引擎是否已就绪（frida-inject 已释放） */
    fun isEngineReady(): Boolean = injectBin.exists()

    /** 从 assets 释放 frida-inject 到内部目录并赋可执行权限 */
    fun prepareEngine(assetName: String = "frida-inject"): Result<String> = runCatching {
        ctx.assets.open(assetName).use { input ->
            injectBin.outputStream().use { output -> input.copyTo(output) }
        }
        injectBin.setExecutable(true)
        "引擎就绪: ${injectBin.absolutePath}"
    }

    /** 检查 root 权限 */
    fun hasRoot(): Boolean = runCatching {
        val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
        val out = p.inputStream.bufferedReader().readText()
        p.waitFor()
        out.contains("uid=0")
    }.getOrDefault(false)

    /** 检测系统是否有 script 命令（用于提供伪终端） */
    private fun hasScriptCommand(): Boolean = runCatching {
        val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "command -v script"))
        val out = p.inputStream.bufferedReader().readText().trim()
        p.waitFor()
        out.isNotEmpty() && out.contains("script")
    }.getOrDefault(false)

    /** 注入脚本到目标应用 */
    suspend fun inject(script: HookScript, packageName: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (!isEngineReady()) throw IllegalStateException("引擎未就绪，请先点【启动引擎】")
            if (!hasRoot()) throw IllegalStateException("未获取 root 权限，请在 Magisk 中授权本 App")

            // 写脚本到文件
            val scriptFile = File(scriptsDir, "${script.id}.js")
            scriptFile.writeText(script.code)

            // 构造命令
            val targetArg = when (script.mode) {
                InjectMode.SPAWN -> "-f '$packageName'"
                InjectMode.ATTACH -> "-n '$packageName'"
            }
            // 关键修复：frida-inject 在非 TTY（管道）下会 tcgetattr 失败并 exit=4
            // 用 script 分配伪终端；没有 script 时回退到 </dev/null
            val injectCmd = "${injectBin.absolutePath} $targetArg -s '${scriptFile.absolutePath}' -e"
            val hasScript = hasScriptCommand()
            val cmd = if (hasScript) {
                "chmod 755 ${injectBin.absolutePath} && script -q -c \"$injectCmd\" /dev/null"
            } else {
                "chmod 755 ${injectBin.absolutePath} && $injectCmd </dev/null"
            }

            emitLog(script.name, packageName, LogEntry.Level.INFO, "执行命令: $cmd")
            emitLog(script.name, packageName, LogEntry.Level.INFO, "PTY模式: $hasScript")

            val process = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val output = StringBuilder()
            val reader = process.inputStream.bufferedReader()
            var line: String?
            while (reader.readLine().also { line = it } != null) {
                val text = line ?: continue
                output.appendLine(text)
                val level = when {
                    text.contains("error", true) || text.contains("failed", true) -> LogEntry.Level.ERROR
                    text.contains("warning", true) -> LogEntry.Level.WARN
                    else -> LogEntry.Level.INFO
                }
                emitLog(script.name, packageName, level, text)
            }
            val exitCode = process.waitFor()
            if (exitCode != 0) {
                val msg = "注入失败 (exit=$exitCode): ${output.toString().take(300)}"
                emitLog(script.name, packageName, LogEntry.Level.ERROR, msg)
                throw RuntimeException(msg)
            }
            val ok = "注入成功: $packageName [${script.mode}]"
            emitLog(script.name, packageName, LogEntry.Level.OK, ok)
            ok
        }
    }

    private suspend fun emitLog(script: String, pkg: String, level: LogEntry.Level, msg: String) {
        _logs.emit(LogEntry(
            scriptName = script, packageName = pkg, level = level,
            message = msg, time = java.text.SimpleDateFormat("HH:mm:ss").format(java.util.Date())
        ))
    }
}
