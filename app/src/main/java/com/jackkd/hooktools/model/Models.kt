package com.jackkd.hooktools.model

import java.util.UUID

/** 注入模式 */
enum class InjectMode { SPAWN, ATTACH }

/** 一个 Hook 脚本 */
data class HookScript(
    val id: String = UUID.randomUUID().toString(),
    var name: String,
    var code: String,
    var packageTargets: MutableList<String> = mutableListOf(),
    var enabled: Boolean = true,
    var mode: InjectMode = InjectMode.ATTACH,
    var builtin: Boolean = false
)

/** 日志来源分类：软件=HookTools自身；脚本=Frida脚本输出；目标=目标App运行时事件 */
enum class LogSource { SOFTWARE, SCRIPT, TARGET }

/** 一条日志 */
data class LogEntry(
    val id: Long = System.currentTimeMillis(),
    val scriptName: String,
    val packageName: String,
    val level: Level,
    val message: String,
    val time: String,
    val source: LogSource = LogSource.SOFTWARE
) {
    enum class Level { INFO, OK, ERROR, WARN }

    val sourceTag: String get() = when (source) {
        LogSource.SOFTWARE -> "软件"
        LogSource.SCRIPT -> "脚本"
        LogSource.TARGET -> "目标"
    }

    fun toExportLine(): String = "[$time] [$sourceTag][$level] $scriptName -> $packageName | $message"
}

/** 目标应用 */
data class TargetApp(
    val label: String,
    val packageName: String
)
