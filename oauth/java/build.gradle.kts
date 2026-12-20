plugins {
    `java-library`
    `maven-publish`
}

description = "cb2 with OAuth and JWT: exchange the JWT of a login provider for a cb2 token, issue cb2 " +
    "access tokens with introspection, or hand out a JWT"

java {
    withSourcesJar()
    withJavadocJar()
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.compilerArgs.addAll(listOf("-Xlint:all,-classfile", "-Werror"))
}

tasks.javadoc {
    (options as StandardJavadocDocletOptions).apply {
        addStringOption("Xdoclint:all", "-quiet")
        addBooleanOption("Xwerror", true)
    }
}

dependencies {
    api(project(":cb2"))
    api(libs.nimbus.jose.jwt)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
    testRuntimeOnly(libs.tink)
}

tasks.jar {
    manifest {
        attributes("Automatic-Module-Name" to "com.cipherbird.cb2.oauth")
    }
    from(rootDir.resolve("../..")) {
        include("LICENSE")
        into("META-INF")
    }
}

val exampleSources: SourceSet = sourceSets.create("example") {
    compileClasspath += sourceSets.main.get().output + sourceSets.main.get().compileClasspath
    runtimeClasspath += sourceSets.main.get().output + sourceSets.main.get().runtimeClasspath
}

tasks.register<JavaExec>("example") {
    description = "Runs the example with tokens in both directions"
    group = "application"
    classpath = exampleSources.runtimeClasspath
    mainClass = "BridgeExample"
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.check {
    dependsOn(exampleSources.compileJavaTaskName)
}

tasks.test {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    inputs.file("../vectors/cases.json")
    environment("ISSUER", providers.environmentVariable("ISSUER").getOrElse(""))
    environment("TOKENS", providers.environmentVariable("TOKENS").getOrElse(""))
}

publishing {
    publications {
        register<MavenPublication>("maven") {
            artifactId = "cb2-oauth"
            from(components["java"])
            pom {
                name = "cb2-oauth"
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
