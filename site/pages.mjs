/** Whether the packages are on their registries. Turn it on in the release commit. */
export const RELEASED = false;

export const REPOSITORY = "https://github.com/Crdzbird/cb2";
export const ADDRESS = "https://crdzbird.github.io/cb2/";

/**
 * The documentation, in the order of the menu. Each page is a Markdown file
 * of the repository; links between these files become links between pages.
 */
export const GROUPS = [
    {
        title: "Start here",
        pages: [
            { slug: "guide", file: "docs/GUIDE.md", title: "Guide" },
            { slug: "from-jwt", file: "docs/FROM_JWT.md", title: "Moving from JWT" },
            { slug: "from-paseto", file: "docs/MIGRATION.md", title: "Moving from PASETO" },
            { slug: "overview", file: "README.md", title: "Overview and C++" },
            { slug: "changelog", file: "CHANGELOG.md", title: "What changed" },
        ],
    },
    {
        title: "Languages",
        pages: [
            { slug: "javascript", file: "bindings/js/README.md", title: "JavaScript", install: "npm install cb2", runs: "Node 22.12 or later, and browsers" },
            { slug: "python", file: "bindings/python/README.md", title: "Python", install: "pip install cb2", runs: "macOS, Linux, Windows; Python 3.10 or later" },
            { slug: "java", file: "bindings/java/README.md", title: "Java and Kotlin", install: "io.github.crdzbird:cb2", runs: "macOS, Linux, Windows; Java 17 or later" },
            { slug: "dotnet", file: "bindings/dotnet/README.md", title: "C#", install: "dotnet add package Cb2", runs: "macOS, Linux, Windows; .NET 8 or later" },
            { slug: "go", file: "bindings/go/README.md", title: "Go", install: "go get github.com/Crdzbird/cb2/bindings/go", runs: "macOS, Linux, Windows; needs cgo" },
            { slug: "rust", file: "bindings/rust/README.md", title: "Rust", install: "cargo add cb2-token", runs: "macOS, Linux, Windows; Rust 1.88 or later" },
            { slug: "php", file: "bindings/php/README.md", title: "PHP", install: "pie install crdzbird/cb2", runs: "macOS and Linux; PHP 8.2 or later" },
            { slug: "swift", file: "bindings/swift/README.md", title: "Swift", install: "github.com/Crdzbird/cb2", runs: "macOS 13, iOS 16, watchOS 10" },
            { slug: "android", file: "bindings/android/README.md", title: "Android", install: "io.github.crdzbird:cb2-android", runs: "Android 8 and Wear OS" },
            { slug: "dart", file: "bindings/dart/README.md", title: "Dart", install: "dart pub add cb2", runs: "Native programs and the web" },
            { slug: "flutter", file: "bindings/flutter/cb2_flutter/README.md", title: "Flutter", install: "flutter pub add cb2_flutter", runs: "Phones, computers and the web" },
            { slug: "c", file: "bindings/c/README.md", title: "C", install: "one archive per computer", runs: "macOS, Linux, Windows" },
        ],
    },
    {
        title: "With OAuth and JWT",
        pages: [
            { slug: "oauth", file: "docs/OAUTH.md", title: "Examples and rules" },
            { slug: "oauth-javascript", file: "oauth/js/README.md", title: "cb2-oauth for JavaScript" },
            { slug: "oauth-python", file: "oauth/python/README.md", title: "cb2-oauth for Python" },
            { slug: "oauth-java", file: "oauth/java/README.md", title: "cb2-oauth for Java and Kotlin" },
            { slug: "oauth-dotnet", file: "oauth/dotnet/README.md", title: "Cb2.OAuth for .NET" },
            { slug: "oauth-go", file: "oauth/go/README.md", title: "cb2oauth for Go" },
            { slug: "oauth-rust", file: "oauth/rust/README.md", title: "cb2-oauth for Rust" },
            { slug: "oauth-php", file: "oauth/php/README.md", title: "cb2-oauth for PHP" },
        ],
    },
    {
        title: "How it works",
        pages: [
            { slug: "security", file: "docs/SECURITY.md", title: "Security" },
            { slug: "sender-constraint", file: "docs/SENDER_CONSTRAINT.md", title: "Tokens tied to a client" },
            { slug: "spec", file: "docs/SPEC.md", title: "Specification" },
            { slug: "protocol", file: "docs/PROTOCOL.md", title: "Wire format" },
        ],
    },
    {
        title: "The project",
        pages: [
            { slug: "verification", file: "docs/VERIFICATION.md", title: "What was tested" },
            { slug: "releasing", file: "docs/RELEASING.md", title: "Releasing" },
        ],
    },
];

export const PAGES = GROUPS.flatMap((group) => group.pages);
