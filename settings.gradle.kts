pluginManagement {
    repositories {
        maven("https://maven.fabricmc.net/") {
            content { includeGroupByRegex("net\\.fabricmc(\\..*)?") }
        }
        gradlePluginPortal()
        mavenCentral()
    }
    val fabricProperties = java.util.Properties()
    file("fabric/gradle.properties").reader(Charsets.UTF_8).use { fabricProperties.load(it) }
    plugins {
        id("net.fabricmc.fabric-loom") version fabricProperties.getProperty("loom_version")
        id("net.fabricmc.fabric-loom-remap") version fabricProperties.getProperty("loom_version")
        id("net.neoforged.moddev") version "2.0.150"
        id("net.neoforged.moddev.legacyforge") version "2.0.150"
    }
}

plugins {
    id("dev.kikugie.stonecutter") version "0.10.1"
}

rootProject.name = "Krypt04Mcg"

stonecutter {
    create(rootProject) {
        for (file in file("gradle/minecraft").listFiles().orEmpty()
            .filter { it.isFile && it.extension == "properties" }
            .sortedBy { it.name }) {
            val minecraft = file.nameWithoutExtension
            version("fabric-$minecraft", minecraft).buildscript("fabric/build.gradle")
            val dependencies = java.util.Properties()
            file.reader(Charsets.UTF_8).use { dependencies.load(it) }
            if (dependencies.containsKey("neo_version")) {
                val script = if (dependencies.containsKey("userdev_version")) "userdev.gradle" else "build.gradle"
                version("neoforge-$minecraft", minecraft).buildscript("neoforge/$script")
            }
        }
        vcsVersion.set("fabric-26.4")
    }
}
