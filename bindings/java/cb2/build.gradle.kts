/** Stops the build when an engine scripts/engine/build_engines.sh makes is missing. */
abstract class RequireEngines : DefaultTask() {
    @get:Input
    abstract val root: Property<String>

    @get:Input
    abstract val targets: SetProperty<String>

    @TaskAction
    fun check() {
        val missing = targets.get().filter { target ->
            File(root.get(), target).list().orEmpty().none { "cb2_jni." in it }
        }
        if (missing.isNotEmpty()) {
            throw GradleException(
                "No engine for ${missing.joinToString()} in ${root.get()}: " +
                    "run scripts/engine/build_engines.sh --jni ${missing.joinToString(" ")}",
            )
        }
    }
}

plugins {
    `java-library`
    `maven-publish`
}

description = "cb2 tokens for Java: cb2.local, cb2.public, kcb2.seal and holder proofs over the cb2 C ABI"

val hostOs: String = System.getProperty("os.name").lowercase().let {
    when {
        it.startsWith("mac") || it.startsWith("darwin") -> "macos"
        it.startsWith("windows") -> "windows"
        it.startsWith("linux") -> "linux"
        else -> it.replace(Regex("[^a-z0-9]"), "")
    }
}
val hostArch: String = System.getProperty("os.arch").lowercase().let {
    when (it) {
        "amd64", "x86_64", "x64" -> "x86_64"
        "aarch64", "arm64" -> "aarch64"
        else -> it.replace(Regex("[^a-z0-9_]"), "")
    }
}
val platform = "$hostOs-$hostArch"

/** The folders of scripts/engine/build_engines.sh and what the jar calls them. */
val engines = mapOf(
    "macosx-arm64" to "macos-aarch64",
    "macosx-x86_64" to "macos-x86_64",
    "linux-x86_64" to "linux-x86_64",
    "linux-aarch64" to "linux-aarch64",
    "windows-x86_64" to "windows-x86_64",
)
val enginesDir: Directory = layout.projectDirectory.dir(
    providers.gradleProperty("cb2.engines")
        .orElse(providers.environmentVariable("CB2_ENGINES"))
        .orElse(rootDir.resolve("../../engines").canonicalPath).get(),
)
val nativeDir = layout.buildDirectory.dir("generated/native")
val nativeRoot = "com/cipherbird/cb2/native"

val requireEngine = tasks.register<RequireEngines>("requireEngine") {
    description = "Stops when the engine of this computer is missing."
    root = enginesDir.asFile.path
    targets = engines.filterValues { it == platform }.keys
}

val requireEngines = tasks.register<RequireEngines>("requireEngines") {
    description = "Stops when the engine of any platform of the jar is missing."
    root = enginesDir.asFile.path
    targets = engines.keys
}

val bundleNative = tasks.register<Sync>("bundleNative") {
    description = "Collects the engine of every platform there is one for as jar resources."
    dependsOn(requireEngine)
    into(nativeDir)
    engines.forEach { (target, name) ->
        into("$nativeRoot/$name") {
            from(enginesDir.dir(target)) { include("*cb2_jni.*") }
        }
    }
}

tasks.withType<AbstractPublishToMaven>().configureEach {
    dependsOn(requireEngines)
}

tasks.jar {
    from(rootDir.resolve("../..")) {
        include("LICENSE", "THIRD_PARTY_NOTICES.txt")
        into("META-INF")
    }
}

sourceSets.main {
    resources.srcDir(bundleNative)
}

java {
    withSourcesJar()
    withJavadocJar()
}

tasks.named<Jar>("sourcesJar") {
    exclude("$nativeRoot/**")
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

tasks.javadoc {
    (options as StandardJavadocDocletOptions).apply {
        addStringOption("Xdoclint:all", "-quiet")
        addBooleanOption("Xwerror", true)
    }
}

dependencies {
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty("cb2.test.source", "bundled:$platform")
}

val testLibraryPath = tasks.register<Test>("testLibraryPath") {
    description = "Runs the tests with the engine found on java.library.path instead of in the jar."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    dependsOn(bundleNative)
    systemProperty("cb2.jni.bundled", "false")
    systemProperty("java.library.path", nativeDir.get().dir("$nativeRoot/$platform").asFile.path)
    systemProperty("cb2.test.source", "library-path")
}

tasks.check {
    dependsOn(testLibraryPath)
}

publishing {
    publications {
        register<MavenPublication>("maven") {
            artifactId = "cb2"
            from(components["java"])
            pom {
                name = "cb2"
                description = project.description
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
            url = uri(rootProject.layout.buildDirectory.dir("maven"))
        }
    }
}
