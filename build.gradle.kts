import net.ltgt.gradle.errorprone.errorprone

plugins {
    java
    id("io.quarkus") version "4.0.2.1" // Inlined for Dependabot version management
    id("com.diffplug.spotless") version "8.12.0"
    id("net.ltgt.errorprone") version "5.2.0"
}

repositories {
    mavenCentral()
}

group = "com.beachape.aminam"
version = "1.0.0-SNAPSHOT"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(25))
    }
}

val errorProneVersion = "2.53.0"
val errorProneSupportVersion = "0.32.0"
val nullAwayVersion = "0.14.4"

configurations.all {
    resolutionStrategy {
        // dev.cel 0.15.0 is built against protobuf-java 4.36.2; the Quarkus BOM forces an older one,
        // which trips protobuf's gencode/runtime version check. The newer runtime is backwards
        // compatible with the BOM's gencode, so force it.
        force("com.google.protobuf:protobuf-java:4.37.0")
    }
}

dependencies {
    implementation(enforcedPlatform("io.quarkus.platform:quarkus-bom:4.0.2.1")) // Inlined for Dependabot version management
    implementation("io.quarkus:quarkus-rest")
    implementation("io.quarkus:quarkus-rest-jackson")
    implementation("io.quarkus:quarkus-arc")
    implementation("io.quarkus:quarkus-virtual-threads")
    implementation("io.quarkus:quarkus-hibernate-orm-panache")
    implementation("io.quarkus:quarkus-hibernate-validator")
    implementation("io.quarkus:quarkus-jdbc-postgresql")
    implementation("io.quarkus:quarkus-flyway")
    implementation("io.quarkus:quarkus-security")
    implementation("io.quarkus:quarkus-smallrye-jwt-build")
    implementation("io.quarkus:quarkus-redis-client")
    implementation("io.quarkus:quarkus-smallrye-openapi")
    implementation("io.smallrye:smallrye-jwt")
    implementation("com.password4j:password4j:1.8.4")
    implementation("dev.cel:cel:0.16.0")
    implementation("org.jspecify:jspecify:1.0.1")
    constraints {
        implementation("com.google.re2j:re2j:1.9") {
            because("dev.cel 0.15.0 asks for 1.8, whose compiler can exhaust the heap or never return")
        }
    }
    testImplementation("io.quarkus:quarkus-junit")
    testImplementation("io.quarkus:quarkus-junit-mockito")
    testImplementation("io.rest-assured:rest-assured")
    testImplementation("org.assertj:assertj-core:3.27.7")

    errorprone("com.google.errorprone:error_prone_core:$errorProneVersion")
    errorprone("com.uber.nullaway:nullaway:$nullAwayVersion")
    errorprone("tech.picnic.error-prone-support:error-prone-contrib:$errorProneSupportVersion")
}

spotless {
    java {
        importOrder()
        removeUnusedImports()
        googleJavaFormat()
        formatAnnotations()
        targetExclude("**/generated/**", "**/build/**")
    }
    kotlinGradle {
        ktlint()
    }
}

tasks.withType<JavaCompile>().configureEach {
    val isTest = name.contains("test", ignoreCase = true)

    options.encoding = "UTF-8"
    options.compilerArgs.addAll(
        listOf(
            "-parameters",
            "-Xlint:all",
            "-Xlint:-serial",
            "-Xlint:-classfile",
            "-Xlint:-processing",
        ) + if (isTest) emptyList() else listOf("-Werror"),
    )

    options.errorprone {
        allErrorsAsWarnings.set(false)
        disableWarningsInGeneratedCode.set(true)
        excludedPaths.set(".*/build/generated/.*")
        allDisabledChecksAsWarnings.set(true)

        disable(
            "Java8ApiChecker",
            "WildcardImport",
            "CanonicalAnnotationSyntax",
            "LexicographicalAnnotationListing",
            "LexicographicalAnnotationAttributeListing",
            "RemoveUnusedImports",
            "RequireExplicitNullMarking",
            "AddNullMarkedToClass",
            "LexicographicalPermitsListing",
            "MissingJavadoc", // Names carry the meaning here; doc comments are for what they cannot say
            "ImmutableMemberCollection", // Don't want to pull in Guava at the moment
            "CollectorMutability", // ditto: it pushes Guava's toImmutableSet; plain toSet is fine
            *(if (isTest) arrayOf("IdentifierName", "CatchingUnchecked", "NonFinalStaticField") else emptyArray()),
        )

        option("NullAway:AnnotatedPackages", "com.beachape.aminam")
        option(
            "NullAway:ExcludedClassAnnotations",
            "javax.annotation.processing.Generated,jakarta.annotation.Generated",
        )
        option(
            "NullAway:ExcludedFieldAnnotations",
            "jakarta.inject.Inject,org.eclipse.microprofile.config.inject.ConfigProperty," +
                "jakarta.persistence.Id,jakarta.persistence.Column",
        )

        error("NullAway")
    }
}

tasks.withType<Test> {
    useJUnitPlatform()
    testLogging {
        events("passed", "skipped", "failed")
    }
}
