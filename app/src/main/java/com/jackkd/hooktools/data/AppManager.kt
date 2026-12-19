package com.jackkd.hooktools.data

import android.content.Context
import android.content.pm.PackageManager
import com.jackkd.hooktools.model.TargetApp

class AppManager(private val ctx: Context) {
    /** 获取所有已安装的用户应用（排除系统应用） */
    fun listInstalledApps(): List<TargetApp> {
        val pm = ctx.packageManager
        return pm.getInstalledApplications(PackageManager.GET_META_DATA)
            .filter { (it.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) == 0 }
            .map { TargetApp(it.loadLabel(pm).toString(), it.packageName) }
            .sortedBy { it.label }
    }
}
