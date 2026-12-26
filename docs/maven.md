# Using with Maven

Add the sanitizer from [Maven Central](https://central.sonatype.com/artifact/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer)
to the `<dependencies>` section of your `pom.xml`.

```xml
<dependency>
    <groupId>com.googlecode.owasp-java-html-sanitizer</groupId>
    <artifactId>owasp-java-html-sanitizer</artifactId>
    <version>20261226.1</version>
</dependency>
```

Pin an exact version. Avoid Maven version ranges so that a new release
does not silently change the version requested by your build. Configure
Renovate or Dependabot to propose updates, then review the
[change log](../change_log.md) and run your policy tests before merging.
Only the [latest release](../SECURITY.md) receives security updates.

The sanitizer JAR is self-contained: the `java8-shim` and `java10-shim` artifacts
are bundled inside it and do **not** need to be declared as separate dependencies,
including when using the JPMS module path.

In releases after 20260924.2, every class outside `META-INF/versions/` is
Java 8 bytecode, so a Java 8 build that checks its dependencies with the Maven
Enforcer rule `enforceBytecodeVersion` and a `maxJdkVersion` of 1.8 accepts
the JAR without `ignoreClasses`.  The shim for Java 10 and later is in
`META-INF/versions/10/`, which Java 8 never reads and which that rule allows
unless it is set to `strict`, which holds versioned classes to `maxJdkVersion`
too.

On the module path the JAR is an explicit module named
`owasp.java.html.sanitizer` that exports the `org.owasp.html` package:

```java
module com.example.app {
    requires owasp.java.html.sanitizer;
}
```

See [Java compatibility](../README.md#java-compatibility) and the
[upgrade guide for 20240325.1](../README.md#upgrading-from-202403251).
For API details, read the [latest hosted Javadocs](https://javadoc.io/doc/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer/latest/index.html)
or ask in [GitHub Discussions](https://github.com/OWASP/java-html-sanitizer/discussions/categories/q-a).
