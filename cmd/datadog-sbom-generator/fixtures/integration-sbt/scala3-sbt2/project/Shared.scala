object Shared:
  val circeVersion = "0.14.9"

  def commonSettings =
    Seq(
      libraryDependencies += "io.circe" %% "circe-core" % circeVersion
    )
