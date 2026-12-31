name := "single-module-app"
scalaVersion := "2.13.14"

addCompilerPlugin("org.typelevel" %% "kind-projector" % "0.13.3" cross CrossVersion.full)

libraryDependencies ++= Seq(
  "com.google.guava" % "guava" % "33.0.0-jre",
  "org.typelevel" %% "cats-core" % "2.12.0",
  "org.scalatest" %% "scalatest" % "3.2.19" % Test,
  "ch.qos.logback" % "logback-classic" % "1.5.6" % Runtime,
  "jakarta.servlet" % "jakarta.servlet-api" % "6.0.0" % Provided,
  ("org.apache.httpcomponents" % "httpclient" % "4.5.14")
    .exclude("commons-logging", "commons-logging")
    .excludeAll(ExclusionRule(organization = "log4j"))
)

dependencyOverrides += "com.fasterxml.jackson.core" % "jackson-databind" % "2.17.2"
