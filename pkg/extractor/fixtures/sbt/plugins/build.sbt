name := "plugins-sample"
scalaVersion := "2.13.14"

addCompilerPlugin("org.typelevel" %% "kind-projector" % "0.13.3" cross CrossVersion.full)

libraryDependencies ++= Seq(
  compilerPlugin("com.olegpy" %% "better-monadic-for" % "0.3.1"),
  "org.typelevel" %% "cats-core" % "2.12.0"
)
