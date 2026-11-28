import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import javax.inject.Inject

buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.21")
    }
}

plugins {
    id("com.android.library") version "9.5.1"
    `maven-publish`
}

group = providers.gradleProperty("cb2.group").get()
version = providers.gradleProperty("cb2.version").get()

val depsRoot: String = providers.environmentVariable("CB2_DEPS_ROOT")
    .orElse(layout.buildDirectory.dir("android-deps").map { it.asFile.absolutePath }).get()
val javaBinding = layout.projectDirectory.dir("../java")
val repoVectors = layout.projectDirectory.dir("../../tests/vectors").asFile

/** Copies the shared sources of the JVM binding that the Android library compiles. */
abstract class SharedSources : DefaultTask() {
    @get:InputDirectory
    abstract val source: DirectoryProperty

    @get:Input
    abstract val excludes: ListProperty<String>

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @get:Inject
    abstract val files: FileSystemOperations

    @TaskAction
    fun copy() {
        val skip = excludes.get()
        files.sync {
            from(source) { exclude(skip) }
            into(output)
        }
    }
}

val sharedJava = tasks.register<SharedSources>("sharedJava") {
    description = "The Java API of bindings/java/cb2 without module-info and the JVM HandleCleaner."
    source = javaBinding.dir("cb2/src/main/java")
    excludes = listOf("module-info.java", "com/cipherbird/cb2/HandleCleaner.java")
    output = layout.buildDirectory.dir("generated/cb2/java")
}

val sharedKotlin = tasks.register<SharedSources>("sharedKotlin") {
    description = "The Kotlin extensions of bindings/java/cb2-kotlin."
    source = javaBinding.dir("cb2-kotlin/src/main/kotlin")
    excludes = listOf()
    output = layout.buildDirectory.dir("generated/cb2/kotlin")
}

android {
    namespace = "com.cipherbird.cb2.android"
    compileSdk = 36
    ndkVersion = "30.0.16248370"

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
        externalNativeBuild {
            cmake {
                arguments += listOf(
                    "-DCB2_DEPS_ROOT=$depsRoot",
                    "-DCB2_PQ=ON",
                    "-DCB2_OPENSSL_CHACHA=OFF",
                    "-DANDROID_STL=c++_static",
                )
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("androidTest") {
            java.directories.add(javaBinding.dir("cb2/src/test/java").asFile.absolutePath)
            kotlin.directories.add(javaBinding.dir("cb2-kotlin/src/test/kotlin").asFile.absolutePath)
            assets.directories.add(repoVectors.absolutePath)
        }
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        disable += setOf("GradleDependency", "AndroidGradlePluginVersion", "NewerVersionAvailable")
        targetSdk = 36
    }

    testOptions {
        targetSdk = 36
    }

    packaging {
        resources {
            excludes += setOf("META-INF/LICENSE.md", "META-INF/LICENSE-notice.md")
        }
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

androidComponents {
    onVariants { variant ->
        variant.sources.java?.addGeneratedSourceDirectory(sharedJava, SharedSources::output)
        variant.sources.kotlin?.addGeneratedSourceDirectory(sharedKotlin, SharedSources::output)
    }
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
        allWarningsAsErrors = true
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-Xlint:all,-options,-classfile", "-Werror"))
}

dependencies {
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("org.junit.jupiter:junit-jupiter-api:5.14.4")
}

publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "cb2-android"
            afterEvaluate {
                from(components["release"])
            }
            pom {
                name = "cb2 for Android"
                description = "cb2 tokens and holder proofs for Android and Wear OS apps: the Java API and " +
                    "Kotlin extensions of bindings/java over libcb2_c.so and its JNI glue"
                url = "https://github.com/Crdzbird/cb2"
                licenses {
                    license {
                        name = "MIT License"
                        url = "https://opensource.org/licenses/MIT"
                    }
                }
            }
        }
    }
    repositories {
        maven {
            name = "local"
            url = uri(layout.buildDirectory.dir("maven"))
        }
    }
}
