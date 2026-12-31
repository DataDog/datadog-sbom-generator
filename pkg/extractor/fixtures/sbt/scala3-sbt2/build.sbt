ThisBuild / scalaVersion := "3.3.3"

lazy val app = (project in file("app"))
  .settings(
    Shared.commonSettings,
    libraryDependencies ++= Seq(
      ("com.example" %% "legacy-lib" % "1.2.0").cross(CrossVersion.for3Use2_13)
    )
  )

lazy val javaOnly = (project in file("java-only"))
  .settings(
    scalaVersion := "2.13.14",
    autoScalaLibrary := false,
    libraryDependencies += "org.slf4j" % "slf4j-api" % "2.0.16"
  )

lazy val shared = crossProject(JSPlatform, JVMPlatform)
  .in(file("shared"))
  .settings(
    libraryDependencies += "org.typelevel" %%% "kittens" % "3.3.0"
  )
  .jsSettings(
    libraryDependencies += "org.scala-js" %%% "scalajs-dom" % "2.8.0"
  )
