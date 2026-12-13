import java.net.URI
import java.time.Duration

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.appcontrol.pro"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "com.appcontrol.pro"
        minSdk = 30
        targetSdk = 36
        versionCode = 13
        versionName = "2.1.10"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildTypes {
        getByName("debug") {
            isMinifyEnabled = false
        }
        getByName("release") {
            isDebuggable = false
            isJniDebuggable = false
            // R8 minification repeatedly OOM-killed on the build VM (2026-12-06);
            // shipped v1.0.0 without minification. Re-enable on a larger build
            // machine; proguard-rules.pro already keeps JNI + Shizuku service.
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
        aidl = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        // Robolectric rendered-verification harness (v2.1.4 Worker C):
        // unit tests render real Compose screens, so they need the
        // merged Android resources on the test classpath.
        unitTests.isIncludeAndroidResources = true
        unitTests.all {
            // v2.1.4 harness throughput — Checker 3 proven
            // config (2026-12-08, 4 runs) supersedes the
            // Checker 1 r2 fork-reuse theory: Robolectric
            // native-graphics render classes in ONE shared test
            // JVM accumulate native/graphics state until GC
            // thrash/OOM (D1/D2 cap hits, loop 9); per-class
            // forks (forkEvery=1, 768m) finished Checker 3's
            // chunk in 85 seconds. Cold-start cost per class
            // is seconds; shared-JVM accumulation cost was
            // unbounded. Per-class fork with bounded heap.
            it.maxHeapSize = "768m"
            it.minHeapSize = "256m"
            it.maxParallelForks = 1
            it.forkEvery = 1
            // Loop 9 slot backstop: no test task may hold the
            // build slot beyond 25 min (A3 held it 1h). Per-
            // method @Test(timeout) bounds in the render
            // harness are the primary guard; this is the last
            // resort so a hung worker can never starve the
            // queue again.
            it.timeout.set(Duration.ofMinutes(25))
            it.jvmArgs(
                "-Djava.net.preferIPv4Stack=true",
                "-XX:MaxMetaspaceSize=384m",
                "-XX:+UseG1GC",
            )
            // Rendered-evidence PNG output (see RenderHarness): the
            // coordinator re-run sets V214_RENDERS_DIR; default keeps
            // renders inside the build directory.
            it.systemProperty(
                "v214.renders.dir",
                System.getenv("V214_RENDERS_DIR")
                    ?: layout.buildDirectory.dir("v214-renders").get().asFile.absolutePath,
            )
            // Matrix slicing (Batch D1): forward the runner's
            // slice selection into the test JVM.
            System.getProperty("v214.matrix.theme")?.let { theme ->
                it.systemProperty("v214.matrix.theme", theme)
            }
            System.getProperty("v214.matrix.mode")?.let { mode ->
                it.systemProperty("v214.matrix.mode", mode)
            }
            // Robolectric runtime artifacts (android-all, native
            // graphics runtime) resolve into the project-local cache
            // under .tools/robolectric-deps (pre-seeded with the
            // SDK 36 android-all jar); missing artifacts download
            // through the same egress proxy Gradle uses, taken from
            // the environment at configuration time (never stored).
            it.systemProperty(
                "robolectric.dependency.dir",
                rootProject.file(".tools/robolectric-deps").absolutePath,
            )
            val proxyUrl = System.getenv("https_proxy") ?: System.getenv("HTTPS_PROXY")
            if (!proxyUrl.isNullOrBlank()) {
                val proxy = URI(proxyUrl)
                if (proxy.host != null) {
                    it.systemProperty("https.proxyHost", proxy.host)
                    it.systemProperty("https.proxyPort", proxy.port.toString())
                    it.systemProperty("http.proxyHost", proxy.host)
                    it.systemProperty("http.proxyPort", proxy.port.toString())
                    val userInfo = proxy.userInfo
                    if (!userInfo.isNullOrBlank() && ":" in userInfo) {
                        it.systemProperty("https.proxyUser", userInfo.substringBefore(":"))
                        it.systemProperty("https.proxyPassword", userInfo.substringAfter(":"))
                        it.systemProperty("http.proxyUser", userInfo.substringBefore(":"))
                        it.systemProperty("http.proxyPassword", userInfo.substringAfter(":"))
                    }
                }
            }
        }
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    constraints {
        implementation("androidx.room:room-ktx:2.8.3")
        implementation("androidx.room:room-runtime:2.8.3")
        implementation("com.google.guava:listenablefuture:9999.0-empty-to-avoid-conflict-with-guava")
    }
    implementation("com.google.guava:guava:33.3.1-android")
    implementation(libs.core.ktx)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.compose.icons)
    implementation(libs.compose.preview)
    debugImplementation(libs.compose.tooling)
    implementation(libs.activity.compose)
    implementation(libs.lifecycle.compose)
    implementation(libs.lifecycle.viewmodel)
    implementation(libs.navigation.compose)
    implementation(libs.coroutines.android)
    implementation(libs.datastore)
    implementation(libs.work)
    implementation(libs.documentfile)
    implementation(libs.shizuku.api)
    implementation(libs.shizuku.provider)

    testImplementation(libs.junit)
    testImplementation(libs.org.json)
    // v2.1.4 rendered-verification harness (Worker C): Robolectric
    // native-graphics rendering + Compose semantics/tap testing.
    // Test-only; the shipped APK is unaffected.
    testImplementation(libs.robolectric)
    testImplementation(platform(libs.compose.bom))
    testImplementation(libs.compose.ui.test.junit4)
    testImplementation(libs.coroutines.test)
    debugImplementation(libs.compose.ui.test.manifest)
}
