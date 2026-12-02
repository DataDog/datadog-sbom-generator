rootProject.name = "custom-build-file-name"

include("worker")
project(":worker").buildFileName = "worker.gradle.kts"
