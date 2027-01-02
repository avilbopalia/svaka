import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.util.Properties
import java.io.File as JFile

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
    alias(libs.plugins.kover)
    alias(libs.plugins.detekt)
    alias(libs.plugins.ktlint)
}

// Release signing is opt-in via a git-ignored signing.properties (see
// signing.properties.example). Without it, release builds are unsigned.
val signingProps = Properties()
val signingPropsFile = rootProject.file("signing.properties")
if (signingPropsFile.exists()) {
    signingPropsFile.inputStream().use { signingProps.load(it) }
}

val skipRust = (project.findProperty("skipRust") as String?)?.equals("true", ignoreCase = true) == true
val rustAbis =
    ((project.findProperty("rustAbis") as String?) ?: "arm64-v8a")
        .split(',').map { it.trim() }.filter { it.isNotEmpty() }

android {
    namespace = "com.svaka.messenger"
    compileSdk = 35
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.svaka.messenger"
        minSdk = 30
        targetSdk = 35
        versionCode = 20
        versionName = "1.0.19"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables { useSupportLibrary = true }
        ndk { abiFilters += rustAbis }
        buildConfigField("String", "APPLICATION_ID_BASE", "\"com.svaka.messenger\"")
        buildConfigField("boolean", "QA_HOOKS", "false")
    }

    signingConfigs {
        if (signingPropsFile.exists()) {
            create("release") {
                storeFile = file(signingProps.getProperty("storeFile"))
                storePassword = signingProps.getProperty("storePassword")
                keyAlias = signingProps.getProperty("keyAlias")
                keyPassword = signingProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".dev"
            versionNameSuffix = "-dev"
            isMinifyEnabled = false
            buildConfigField("boolean", "QA_HOOKS", "false")
        }
        create("qaRelease") {
            initWith(getByName("release"))
            applicationIdSuffix = ".qa"
            versionNameSuffix = "-qa"
            isMinifyEnabled = true
            isDebuggable = false
            matchingFallbacks += listOf("release")
            buildConfigField("boolean", "QA_HOOKS", "true")
        }
        release {
            if (signingPropsFile.exists()) {
                signingConfig = signingConfigs.getByName("release")
            }
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            buildConfigField("boolean", "QA_HOOKS", "false")
        }
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
        warningsAsErrors = false
        error += setOf("HardcodedText")
        disable += setOf("GradleDependency", "OldTargetApi", "AndroidGradlePluginVersion")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlin {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
            freeCompilerArgs.addAll("-Xjvm-default=all")
        }
    }
    buildFeatures {
        aidl = true
        compose = true
        buildConfig = true
    }
    testOptions {
        unitTests.isIncludeAndroidResources = true
        unitTests.isReturnDefaultValues = true
    }
    packaging {
        resources {
            excludes +=
                setOf(
                    "/META-INF/{AL2.0,LGPL2.1}",
                    "META-INF/DEPENDENCIES",
                    "META-INF/LICENSE*",
                    "META-INF/NOTICE*",
                    "META-INF/INDEX.LIST",
                    "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                )
        }
    }
    sourceSets["main"].jniLibs.srcDir(layout.buildDirectory.dir("generated/jniLibs"))
}

// Keep all Kotlin runtime artifacts on the pinned compiler version. Some 2026 libraries
// declare stdlib 2.3.x transitively, which Kotlin 2.0.21 cannot read.
configurations.configureEach {
    resolutionStrategy {
        val kv = libs.versions.kotlin.get()
        force(
            "org.jetbrains.kotlin:kotlin-stdlib:$kv",
            "org.jetbrains.kotlin:kotlin-stdlib-common:$kv",
            "org.jetbrains.kotlin:kotlin-stdlib-jdk7:$kv",
            "org.jetbrains.kotlin:kotlin-stdlib-jdk8:$kv",
            "org.jetbrains.kotlin:kotlin-reflect:$kv",
            // Fragment 1.2.5 (pulled by biometric 1.1.0) intercepts any onActivityResult whose
            // upper 16 bits are non-zero, which swallows ActivityResult API callbacks such as
            // the document picker. 1.5.4 removed that routing.
            "androidx.fragment:fragment:1.5.4",
        )
    }
}
ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
    arg("room.incremental", "true")
}

dependencies {
    implementation(platform("org.jetbrains.kotlin:kotlin-bom:${libs.versions.kotlin.get()}"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.compose.foundation)
    debugImplementation(libs.androidx.compose.ui.tooling)
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)
    implementation(libs.sqlcipher.android)
    implementation(libs.androidx.sqlite)
    implementation(libs.tink.android)

    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.okhttp)
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.paging.runtime)
    implementation(libs.androidx.paging.compose)

    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)

    implementation(libs.androidx.media3.exoplayer)
    implementation(libs.androidx.media3.datasource)
    implementation(libs.androidx.media3.common)
    implementation(libs.unifiedpush.connector) {
        // Connector 3.3.x declares JVM tink; the Android artifact is provided explicitly above.
        exclude(group = "com.google.crypto.tink", module = "tink")
    }
    implementation(libs.androidx.documentfile)
    implementation(libs.webrtc.android)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.turbine)
    testImplementation(libs.okhttp.mockwebserver)
    testImplementation(libs.robolectric)
    testImplementation(libs.androidx.compose.ui.test.junit4)
    testImplementation(libs.androidx.test.ext.junit)

    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.espresso.core)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.room.testing)
}

val buildRustAndroid by tasks.registering(Exec::class) {
    group = "build"
    description = "Builds the svaka-jni cdylib for configured Android ABIs."
    workingDir = rootProject.projectDir
    commandLine(listOf("bash", "scripts/build-rust-android.sh") + rustAbis)
    onlyIf { !skipRust }
    inputs.files(fileTree("rust") { include("**/*.rs", "**/Cargo.toml", "Cargo.lock") })
    outputs.dir(layout.buildDirectory.dir("generated/jniLibs"))
}

tasks.named("preBuild") {
    dependsOn(buildRustAndroid)
}

// Emits the resolved production runtime/compile classpath coordinates for license gating.
tasks.register("writeRuntimeArtifacts") {
    group = "verification"
    description = "Writes resolved release classpath coordinates to build/reports/runtime-artifacts.txt."
    doLast {
        val names =
            listOf("releaseRuntimeClasspath", "releaseCompileClasspath")
                .flatMap { name ->
                    configurations.getByName(name).resolvedConfiguration.resolvedArtifacts.map {
                        "${it.moduleVersion.id.group}:${it.moduleVersion.id.name}:${it.moduleVersion.id.version}"
                    }
                }
                .distinct()
                .sorted()
        val out = layout.buildDirectory.file("reports/runtime-artifacts.txt").get().asFile
        out.parentFile.mkdirs()
        out.writeText(names.joinToString("\n") + "\n")
        logger.lifecycle("Wrote ${names.size} runtime artifacts to $out")
    }
}

// Package offline guide and third-party notices into app assets.
// THIRD_PARTY_NOTICES.md is a build-generated artifact (never tracked in git): it is
// generated from resolved dependencies by scripts/gen_notices.py.
val svakaGeneratedAssets = layout.buildDirectory.dir("generated/svakaAssets")
val thirdPartyNoticesDir = layout.buildDirectory.dir("generated/thirdPartyNotices")
val thirdPartyNoticesFile = thirdPartyNoticesDir.map { it.file("THIRD_PARTY_NOTICES.md") }

tasks.register<Exec>("generateThirdPartyNotices") {
    group = "verification"
    description = "Generates THIRD_PARTY_NOTICES.md into build output from resolved dependencies."
    dependsOn("writeRuntimeArtifacts")
    workingDir = rootProject.projectDir
    commandLine(
        "python3",
        rootProject.file("scripts/gen_notices.py").absolutePath,
        "--out",
        thirdPartyNoticesFile.get().asFile.absolutePath,
    )
    inputs.files(
        rootProject.file("scripts/gen_notices.py"),
        rootProject.file("scripts/ci_gates.py"),
        rootProject.file("scripts/gradle-license-fallbacks.json"),
        rootProject.file("rust/Cargo.lock"),
    )
    inputs.dir(rootProject.file("docs/licenses"))
    inputs.dir(rootProject.file("dist/mpl-sources"))
    outputs.file(thirdPartyNoticesFile)
}

abstract class BundleOfflineAssets
    @javax.inject.Inject
    constructor() : DefaultTask() {
        @get:org.gradle.api.tasks.InputDirectory
        @get:org.gradle.api.tasks.PathSensitive(org.gradle.api.tasks.PathSensitivity.RELATIVE)
        abstract val offlineDir: org.gradle.api.file.DirectoryProperty

        @get:org.gradle.api.tasks.InputFile
        @get:org.gradle.api.tasks.PathSensitive(org.gradle.api.tasks.PathSensitivity.RELATIVE)
        abstract val noticesFile: org.gradle.api.file.RegularFileProperty

        @get:org.gradle.api.tasks.OutputDirectory
        abstract val outputDir: org.gradle.api.file.DirectoryProperty

        @org.gradle.api.tasks.TaskAction
        fun bundle() {
            val out = outputDir.get().asFile
            out.deleteRecursively()
            offlineDir.get().asFile.copyRecursively(JFile(out, "offline"), overwrite = true)
            val legal = JFile(out, "legal").apply { mkdirs() }
            noticesFile.get().asFile.copyTo(JFile(legal, "THIRD_PARTY_NOTICES.md"), overwrite = true)
        }
    }

// Offline help and notices ship in every variant (debug and QA builds show the same in-app help
// as release). AGP's addGeneratedSourceDirectory declares the task dependency for every consumer
// (merge assets, lint vital model, …) automatically — a plain sourceSets.srcDir triggers Gradle's
// implicit-dependency validation.
val bundleOfflineAssets = tasks.register<BundleOfflineAssets>("bundleOfflineAssets") {
    dependsOn("generateThirdPartyNotices")
    offlineDir.set(rootProject.layout.projectDirectory.dir("docs/offline"))
    noticesFile.set(thirdPartyNoticesFile)
    outputDir.set(svakaGeneratedAssets)
}

androidComponents {
    onVariants { variant ->
        variant.sources.assets?.addGeneratedSourceDirectory(bundleOfflineAssets, BundleOfflineAssets::outputDir)
    }
}

// Robolectric + Compose test rules leak static idling state across classes in the same JVM
// (mixing createEmptyComposeRule and createComposeRule poisons the second class), so give
// every test class a fresh JVM.
tasks.withType<Test>().configureEach {
    forkEvery = 1
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom(rootProject.file("config/detekt/detekt.yml"))
    source.setFrom("src/main/java", "src/test/java")
}

ktlint {
    android.set(true)
    filter {
        exclude { it.file.path.contains("/build/") }
    }
}
