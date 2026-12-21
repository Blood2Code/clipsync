plugins {
    kotlin("jvm") version "2.4.0"
    `maven-publish`
}

group = "uz.joinlab.clipsync"
version = "0.1.0"

repositories { mavenCentral() }

kotlin { jvmToolchain(17) }

// The crypto is the Android app's own (android-core): one implementation, pinned by tests/vectors.
// Only the files with no Android dependency are compiled here.
sourceSets.main {
    kotlin.srcDir("../../android-core/src/main/java")
    kotlin.include(
        "com/clipsync/sdk/**",
        "com/clipsync/core/Crypto.kt", "com/clipsync/core/Account.kt", "com/clipsync/core/Blob.kt",
        "com/clipsync/core/FileNames.kt", "com/clipsync/core/PairingUri.kt",
    )
}

dependencies {
    api("org.json:json:20250517")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87") // Argon2id
    testImplementation(kotlin("test"))
}

tasks.test { useJUnitPlatform() }
