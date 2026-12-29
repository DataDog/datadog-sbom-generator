import sbt._

object Dependencies {
  val catsVersion = "2.12.0"
  val http4sVersion = "0.23.27"

  val catsCore = "org.typelevel" %% "cats-core" % catsVersion
  val scalatest = "org.scalatest" %% "scalatest" % "3.2.19" % Test

  val http4sDeps = Seq(
    "org.http4s" %% "http4s-dsl" % http4sVersion,
    "org.http4s" %% "http4s-ember-server" % http4sVersion
  )
}
