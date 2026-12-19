#!/usr/bin/env sh
#
# Gradle start up script for POSIX
#
PRG="$0"
APP_HOME="$(cd -P "$(dirname "$PRG")" && pwd)"
CLASSPATH="$APP_HOME/gradle/wrapper/gradle-wrapper.jar"
exec java -classpath "$CLASSPATH" org.gradle.wrapper.GradleWrapperMain "$@"
