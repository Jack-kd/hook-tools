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

/** 一条日志 */
data class LogEntry(
    val id: Long = System.currentTimeMillis(),
    val scriptName: String,
    val packageName: String,
    val level: Level,
    val message: String,
    val time: String
) {
    enum class Level { INFO, OK, ERROR, WARN }

    fun toExportLine(): String = "[$time] [$level] $scriptName -> $packageName | $message"
}

/** 目标应用 */
data class TargetApp(
    val label: String,
    val packageName: String
)
