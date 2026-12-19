package com.jackkd.hooktools.engine

import android.content.Context
import android.os.ParcelFileDescriptor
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
 * 解决：用 ParcelFileDescriptor.createPipe() 把子进程 stdin 接成真正的 pipe，
 * pipe 的 tcgetattr 返回 ENOTTY(25)，被 frida-inject 容忍。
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

            val targetArg = when (script.mode) {
                InjectMode.SPAWN -> "-f '$packageName'"
                InjectMode.ATTACH -> "-n '$packageName'"
            }
            val cmd = "chmod 755 ${injectBin.absolutePath} && " +
                      "${injectBin.absolutePath} $targetArg -s '${scriptFile.absolutePath}' -e"

            // ===== 探针式诊断日志 =====
            emit(script.name, packageName, LogEntry.Level.INFO, "========== 注入诊断 ==========")
            emit(script.name, packageName, LogEntry.Level.INFO, "目标应用: $packageName")
            emit(script.name, packageName, LogEntry.Level.INFO, "注入模式: ${script.mode}")
            emit(script.name, packageName, LogEntry.Level.INFO, "脚本名称: ${script.name}")
            emit(script.name, packageName, LogEntry.Level.INFO,
                "脚本文件: ${scriptFile.absolutePath} (${scriptFile.length()} bytes, ${script.code.lines().size} 行)")
            emit(script.name, packageName, LogEntry.Level.INFO,
                "引擎: ${injectBin.absolutePath} (存在=${injectBin.exists()}, 可执行=${injectBin.canExecute()})")
            emit(script.name, packageName, LogEntry.Level.INFO, "执行命令: $cmd")
            emit(script.name, packageName, LogEntry.Level.INFO, "stdin=PTY-PIPE (规避 tcgetattr EINVAL)")

            // ===== 建立 pipe：stdin(pipe读) + stdout(pipe写) + stderr(pipe写) =====
            // 关键：frida-inject 对 stdin 调 tcgetattr，pipe 返回 ENOTTY(25) 被容忍；
            //       /dev/null 在 Android bionic 下返回 EINVAL(22) 会崩溃。
            val stdinPipe = ParcelFileDescriptor.createPipe()   // [0]=读端给子进程, [1]=写端父进程
            val stdoutPipe = ParcelFileDescriptor.createPipe()  // [0]=读端父进程, [1]=写端子进程
            val stderrPipe = ParcelFileDescriptor.createPipe()

            val pb = ProcessBuilder("su", "-c", cmd)
            pb.redirectInput(stdinPipe[0].fileDescriptor)   // child stdin  <- pipe 读端
            pb.redirectOutput(stdoutPipe[1].fileDescriptor) // child stdout -> pipe 写端
            pb.redirectError(stderrPipe[1].fileDescriptor)  // child stderr -> pipe 写端
            val process = pb.start()
            // 父进程关闭不用的端，制造 EOF / 让读端能读到结束
            stdinPipe[1].close()    // 关闭 stdin 写端 -> 子进程读到 EOF
            stdoutPipe[1].close()
            stderrPipe[1].close()

            val output = StringBuilder()
            var line: String?
            // 读取 stdout
            val outReader = BufferedReader(InputStreamReader(java.io.FileInputStream(stdoutPipe[0].fileDescriptor)))
            while (outReader.readLine().also { line = it } != null) {
                val text = line ?: continue
                output.appendLine("[out] $text")
                emit(script.name, packageName, levelOf(text), text)
            }
            // 读取 stderr
            val errReader = BufferedReader(InputStreamReader(java.io.FileInputStream(stderrPipe[0].fileDescriptor)))
            while (errReader.readLine().also { line = it } != null) {
                val text = line ?: continue
                output.appendLine("[err] $text")
                emit(script.name, packageName, levelOf(text), "[stderr] $text")
            }

            val exitCode = process.waitFor()
            stdinPipe[0].close(); stdoutPipe[0].close(); stderrPipe[0].close()

            emit(script.name, packageName, LogEntry.Level.INFO, "========== 注入结束 ==========")
            emit(script.name, packageName, LogEntry.Level.INFO, "退出码: $exitCode")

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
