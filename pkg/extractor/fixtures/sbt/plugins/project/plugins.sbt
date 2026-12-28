val assemblyVersion = "2.3.0"

addSbtPlugin(("com.eed3si9n" % "sbt-assembly" % assemblyVersion).exclude("commons-logging", "commons-logging"))
addSbtPlugin("com.github.sbt" % "sbt-ci-release" % PluginVersions.ciRelease)
addSbtPlugin("com.github.sbt" % "sbt-native-packager" % PluginVersions.nativePackager)

libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
