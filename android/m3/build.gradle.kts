plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Modern Cairn: Material 3 (Jetpack Compose) UI. Runs on Android 5.0+ (API 21), targets API 36.
// Shares the Rust core (app/src/v5/jniLibs), and the Kotlin logic and resources
// from the app module. Its own package is github.guyyus.cairn.m3.
android {
    namespace = "github.guyyus.cairn"
    compileSdk = 36

    defaultConfig {
        applicationId = "github.guyyus.cairn.m3"
        minSdk = 21
        targetSdk = 36
        versionCode = 12
        versionName = "0.2.0"
        ndk {
            abiFilters += "armeabi-v7a"
            abiFilters += "arm64-v8a"
        }
    }

    buildFeatures {
        compose = true
    }

    composeOptions {
        kotlinCompilerExtensionVersion = "1.5.10"
    }

    sourceSets {
        getByName("main") {
            java.srcDirs("src/main/java", "../app/src/main/java")
            res.srcDirs("src/main/res", "../app/src/main/res")
            jniLibs.srcDirs("../app/src/v5/jniLibs")
        }
    }

    signingConfigs {
        create("release") {
            val ks = file("../keystore/release.jks")
            val pass = System.getenv("KSP")
            if (ks.exists() && !pass.isNullOrEmpty()) {
                storeFile = ks
                storePassword = pass
                keyAlias = "cairn"
                keyPassword = pass
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
        }
    }

    applicationVariants.all {
        if (buildType.name == "release") {
            outputs.all {
                (this as com.android.build.gradle.internal.api.BaseVariantOutputImpl).outputFileName =
                    "cairn-m3-0.1.0.apk"
            }
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    kotlinOptions {
        jvmTarget = "1.8"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.activity:activity-compose:1.8.2")
    implementation(platform("androidx.compose:compose-bom:2024.02.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
}
