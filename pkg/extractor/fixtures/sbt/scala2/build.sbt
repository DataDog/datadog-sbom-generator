name := "scala2-sample"
scalaVersion := "2.13.14"

libraryDependencies ++= Seq(
  "com.google.guava" % "guava" % "33.0.0-jre",
  "org.typelevel" %% "cats-core" % "2.12.0",
  ("org.scalameta" % "semanticdb-scalac" % "4.9.9").cross(CrossVersion.full),
  "org.scalatest" %% "scalatest" % "3.2.19" % Test,
  "jakarta.servlet" % "jakarta.servlet-api" % "6.0.0" % Provided,
  "ch.qos.logback" % "logback-classic" % "1.5.6" % Runtime,
  "org.slf4j" % "slf4j-api" % "2.0.16" % Optional,
  ("org.apache.httpcomponents" % "httpclient" % "4.5.14")
    .exclude("commons-logging", "commons-logging")
    .excludeAll(ExclusionRule(organization = "log4j"))
)

dependencyOverrides += "com.fasterxml.jackson.core" % "jackson-databind" % "2.17.2"

mimaPreviousArtifacts := Set("com.example" %% "scala2-sample" % "1.0.0")
