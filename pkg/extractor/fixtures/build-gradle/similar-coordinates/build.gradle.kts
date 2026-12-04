plugins {
  `java-library`
}

repositories {
  mavenCentral()
}

dependencies {
  implementation("com.h2database:h2:1.4.200")
  implementation("com.h2database:h2-mvstore:1.4.200")
  testImplementation("com.h2database:h2:1.4.200")
}
