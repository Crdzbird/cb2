import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import javax.inject.Inject

buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.5.0")
    }
}

plugins {
    id("com.android.library") version "9.5.3"
    `maven-publish`
}

group = providers.gradleProperty("cb2.group").get()
version = providers.gradleProperty("cb2.version").get()

val enginesDir: String = providers.environmentVariable("CB2_ANDROID_ENGINES")
    .orElse(layout.buildDirectory.dir("engines").map { it.asFile.absolutePath }).get()
val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")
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

/** Puts licence texts into the folder cb2 of the assets. */
abstract class Licences : DefaultTask() {
    @get:InputFiles
    abstract val texts: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @get:Inject
    abstract val files: FileSystemOperations

    @TaskAction
    fun copy() {
        files.sync {
            from(texts) { into("cb2") }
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

val licences = tasks.register<Licences>("licences") {
    description = "The licences of cb2 and of the libraries inside its engine, as assets."
    texts.from("../../LICENSE", "../../THIRD_PARTY_NOTICES.txt")
    output = layout.buildDirectory.dir("generated/cb2/assets")
}

val sharedKotlin = tasks.register<SharedSources>("sharedKotlin") {
    description = "The Kotlin extensions of bindings/java/cb2-kotlin."
    source = javaBinding.dir("cb2-kotlin/src/main/kotlin")
    excludes = listOf()
    output = layout.buildDirectory.dir("generated/cb2/kotlin")
}

android {
    namespace = "com.cipherbird.cb2.android"
    compileSdk = 37

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
        ndk {
            abiFilters += abis
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main") {
            jniLibs.directories.add(enginesDir)
        }
        getByName("androidTest") {
            java.directories.add(javaBinding.dir("cb2/src/test/java").asFile.absolutePath)
            kotlin.directories.add(javaBinding.dir("cb2-kotlin/src/test/kotlin").asFile.absolutePath)
            assets.directories.add(repoVectors.absolutePath)
        }
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        disable += setOf("ChromeOsAbiSupport", "GradleDependency", "AndroidGradlePluginVersion", "NewerVersionAvailable")
        targetSdk = 37
    }

    testOptions {
        targetSdk = 37
    }

    packaging {
        jniLibs {
            keepDebugSymbols += "**/libcb2_jni.so"
        }
        resources {
            excludes += setOf("META-INF/LICENSE.md", "META-INF/LICENSE-notice.md")
        }
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

val requireEngines = tasks.register("requireEngines") {
    description = "Stops when the engine of an ABI is missing."
    val engines = abis.map { File(enginesDir, "$it/libcb2_jni.so") }
    doLast {
        val missing = engines.filterNot { it.isFile }
        if (missing.isNotEmpty()) {
            throw GradleException("No engine at ${missing.joinToString()}: run scripts/build-aar.sh")
        }
    }
}

tasks.named("preBuild") {
    dependsOn(requireEngines)
}

androidComponents {
    onVariants { variant ->
        variant.sources.java?.addGeneratedSourceDirectory(sharedJava, SharedSources::output)
        variant.sources.assets?.addGeneratedSourceDirectory(licences, Licences::output)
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
    androidTestImplementation("org.junit.jupiter:junit-jupiter-api:6.1.3")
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
                    "Kotlin extensions of bindings/java with the native library inside"
                url = "https://github.com/Crdzbird/cb2"
                licenses {
                    license {
                        name = "MIT License"
                        url = "https://opensource.org/licenses/MIT"
                    }
                }
                developers {
                    developer {
                        id = "crdzbird"
                        name = "crdzbird"
                        url = "https://github.com/Crdzbird"
                    }
                }
                scm {
                    url = "https://github.com/Crdzbird/cb2"
                    connection = "scm:git:https://github.com/Crdzbird/cb2.git"
                    developerConnection = "scm:git:ssh://git@github.com/Crdzbird/cb2.git"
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
