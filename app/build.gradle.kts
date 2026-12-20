plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.t4r4l.endpointmanager"
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    defaultConfig {
        applicationId = "com.t4r4l.endpointmanager"
        minSdk = 23
        targetSdk = 36
        versionCode = 12
        versionName = "1.0.0"
    }

    buildFeatures { buildConfig = true }

    buildTypes {
        debug {
            manifestPlaceholders["testOnly"] = "true"
        }
        release {
            isMinifyEnabled = false
            manifestPlaceholders["testOnly"] = "false"
        }
    }
}
