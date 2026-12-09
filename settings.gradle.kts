import java.util.Properties

pluginManagement {
    repositories {
        maven("https://maven.fabricmc.net/") {
            content { includeGroupByRegex("net\\.fabricmc(\\..*)?") }
        }
        gradlePluginPortal()
        mavenCentral()
    }
    val fabricProperties = Properties()
    file("fabric/gradle.properties").reader(Charsets.UTF_8).use { fabricProperties.load(it) }
    plugins {
        id("net.fabricmc.fabric-loom") version fabricProperties.getProperty("loom_version")
        id("net.neoforged.moddev") version "2.0.150"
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
            version("neoforge-$minecraft", minecraft).buildscript("neoforge/build.gradle")
        }
        vcsVersion.set("fabric-26.4")
    }
}
