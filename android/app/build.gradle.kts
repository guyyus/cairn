plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "github.guyyus.cairn"
    compileSdk = 34

    defaultConfig {
        applicationId = "github.guyyus.cairn"
        minSdk = 16
        targetSdk = 32
        versionCode = 12
        versionName = "0.1.0"
    }

    // Two APKs from one source tree:
    //   v4 = Android 4.1+ (API 16), armeabi-v7a, core in src/v4/jniLibs
    //   v5 = Android 5.0+ (API 21), armeabi-v7a + arm64-v8a, core in src/v5/jniLibs
    flavorDimensions += "api"
    productFlavors {
        create("v4") {
            dimension = "api"
            minSdk = 16
            ndk {
                abiFilters += "armeabi-v7a"
            }
        }
        create("v5") {
            dimension = "api"
            minSdk = 21
            ndk {
                abiFilters += "armeabi-v7a"
                abiFilters += "arm64-v8a"
            }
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
            val tag = if (flavorName == "v4") "4" else "5"
            outputs.all {
                (this as com.android.build.gradle.internal.api.BaseVariantOutputImpl).outputFileName =
                    "cairn-0.1.0_$tag.apk"
            }
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
        disable += setOf("ExpiredTargetSdkVersion")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    kotlinOptions {
        jvmTarget = "1.8"
    }
}
