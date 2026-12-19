# HookTools

图形化 Frida Hook 脚本管理器（Android / Magisk root 环境）。

## 功能

- 添加/删除/编辑 Hook 脚本
- 脚本绑定到指定应用（从已安装应用列表勾选）
- Spawn / Attach 两种注入模式
- 注入成功 Toast 提示，失败详细日志
- 实时日志中心（捕获脚本输出）
- 内置脚本模板：Java Hook / Flutter Dart 探测 / SSL Pinning 绕过
- 引擎管理：一键释放 frida-inject、Root 检测
- **快速探测目标应用**：静态分析 APK，显示架构/是否 Flutter/是否加固/so 数量，自动判断能否 hook

## 技术架构

- Kotlin + Jetpack Compose
- 引擎：Frida 官方 `frida-inject` 二进制（随 APK 打包，root 执行）
- 不依赖 frida-java-bridge AAR，编译简单可靠

## 编译

GitHub Actions 自动编译：
1. 进入 Actions 页面
2. 点 "Run workflow"
3. 跑完在 Artifacts 下载 `hooktools-release-apk`

本地编译：
```bash
./gradlew assembleRelease
```
（需提前把 `frida-inject` 放到 `app/src/main/assets/`）

## 使用

1. 安装 APK，在 Magisk 中给本 App root 授权
2. 打开 App → 【引擎】页 → 点"启动引擎"
3. 【脚本】页 → 编辑脚本、绑定目标应用 → 点"注入"
4. 【日志】页查看注入结果与脚本输出

## 能 Hook 的目标

基于 Frida 引擎，支持 Java/Kotlin 层、Native C/C++ 层、Flutter/Dart AOT 层、
系统应用、Unity/IL2CPP 游戏等 Android 上层所有类型（内核层除外）。

<!-- build trigger 2 -->
