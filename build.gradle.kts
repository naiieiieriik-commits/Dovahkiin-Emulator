plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "com.dovahkiin.emulator"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.dovahkiin.emulator"
        minSdk = 26
        targetSdk = 35
        versionCode = 6
        versionName = "0.6"
        externalNativeBuild {
            cmake { cppFlags += "-std=c++17" }
        }
    }
    externalNativeBuild {
        cmake { path = file("src/main/cpp/CMakeLists.txt"); version = "3.22.1" }
    }
}
