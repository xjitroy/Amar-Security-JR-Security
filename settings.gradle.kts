pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven {
            url = uri(file(".tools/local-maven"))
        }
        google()
        mavenCentral()
    }
}
rootProject.name = "AppControlPro"
include(":app")
