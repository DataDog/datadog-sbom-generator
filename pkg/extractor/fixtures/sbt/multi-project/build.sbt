ThisBuild / scalaVersion := "2.13.14"

val commonSettings = Seq(
  libraryDependencies += Dependencies.scalatest
)

lazy val core = (project in file("core"))
  .settings(
    commonSettings,
    libraryDependencies += Dependencies.catsCore
  )

lazy val api = (project in file("api"))
  .dependsOn(core)
  .settings(
    commonSettings,
    libraryDependencies ++= Dependencies.http4sDeps
  )
