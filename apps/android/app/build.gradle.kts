import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.1.21"
    id("org.jetbrains.kotlin.plugin.compose") version "2.1.21"
}

// AAPT requires lowercase resource names. Keep the licensed source shared by all
// clients; only the variant's generated resources contain the Android spelling.
abstract class PrepareUiFont : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val source: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val display: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val license: RegularFileProperty

    @get:OutputDirectory
    abstract val resources: DirectoryProperty

    @TaskAction
    fun prepare() {
        source.get().asFile.copyTo(resources.file("font/hytangmeiren55w.ttf").get().asFile, overwrite = true)
        display.get().asFile.copyTo(resources.file("font/clashnext_display.ttf").get().asFile, overwrite = true)
        license.get().asFile.copyTo(resources.file("raw/clashnext_display_ofl.txt").get().asFile, overwrite = true)
    }
}

androidComponents.onVariants { variant ->
    val font = tasks.register<PrepareUiFont>("prepare${variant.name.replaceFirstChar { it.uppercaseChar() }}UiFont") {
        source.set(layout.projectDirectory.file("../../shared/fonts/HYTangMeiRen55W.ttf"))
        display.set(layout.projectDirectory.file("../../shared/fonts/ClashNextDisplay.ttf"))
        license.set(layout.projectDirectory.file("../../shared/fonts/ClashNextDisplay-OFL.txt"))
    }
    variant.sources.res?.addGeneratedSourceDirectory(font, PrepareUiFont::resources)
}

android {
    namespace = "zone.routeforge.clashnext.android"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "zone.routeforge.clashnext.android"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "zone.routeforge.clashnext.android.FixtureInstrumentation"

        ndk {
            abiFilters += listOf("x86_64", "arm64-v8a")
        }
        externalNativeBuild {
            cmake {
                arguments.add("-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON")
            }
        }
    }

    sourceSets.getByName("androidTest").assets.srcDir("../../../fixtures/client-contract/backup")

    buildTypes.getByName("debug") {
        applicationIdSuffix = ".debug"
        externalNativeBuild.cmake.arguments.add("-DCN_NATIVE_SCRIPTS=ON")
    }
    providers.environmentVariable("CN_ANDROID_CI_KEYSTORE").orNull?.let { keystore ->
        signingConfigs.getByName("debug") {
            storeFile = file(keystore)
            storeType = "PKCS12"
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildFeatures {
        compose = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.03.00"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.lifecycle:lifecycle-viewmodel:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
}
