ThisBuild / scalaVersion := "3.3.3"

lazy val app = (project in file("app"))
  .settings(
    Shared.commonSettings,
    libraryDependencies ++= Seq(
      ("com.example" %% "legacy-lib" % "1.2.0").cross(CrossVersion.for3Use2_13),
      "org.scalameta" %% "munit" % "1.0.0" % Test
    )
  )

lazy val shared = crossProject(JSPlatform, JVMPlatform)
  .in(file("shared"))
  .settings(
    libraryDependencies += "org.typelevel" %%% "kittens" % "3.3.0"
  )
