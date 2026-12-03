plugins {
  `java-library`
}

repositories {
  mavenCentral()
}

dependencies {
  implementation("org.jsoup:jsoup:1.14.2")
}

dependencyLocking {
  lockAllConfigurations()
}
