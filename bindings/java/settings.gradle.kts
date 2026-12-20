pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        mavenCentral()
    }
}

rootProject.name = "cb2-jvm"

include("cb2", "cb2-kotlin", "bench", "examples:token-service", "examples:token-tour", "cb2-oauth")
project(":cb2-oauth").projectDir = file("../../oauth/java")
