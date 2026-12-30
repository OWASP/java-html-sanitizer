# OWASP Java HTML Sanitizer

[![Build](https://github.com/OWASP/java-html-sanitizer/actions/workflows/build.yml/badge.svg)](https://github.com/OWASP/java-html-sanitizer/actions/workflows/build.yml) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/2602/badge)](https://www.bestpractices.dev/projects/2602) [![Maven Central](https://img.shields.io/maven-central/v/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer.svg)](https://central.sonatype.com/artifact/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer)

OWASP Java HTML Sanitizer helps prevent cross-site scripting (XSS) when
you embed untrusted HTML in a web page.
Choose a [prepackaged policy](#prepackaged-policies) or
[build your own](#crafting-a-policy) to specify which elements, attributes
and URL protocols to keep.

**Java 8+ · Zero runtime dependencies.** The published JAR includes both
compatibility shims. You only need the sanitizer dependency.

[Latest hosted Javadocs](https://javadoc.io/doc/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer/latest/index.html) ·
[Release notes](change_log.md) ·
[Latest GitHub release](https://github.com/OWASP/java-html-sanitizer/releases/latest) ·
[Security policy](SECURITY.md)

## Table of Contents

*  [Getting Started](#getting-started)
*  [Java compatibility](#java-compatibility)
*  [Upgrading from 20240325.1](#upgrading-from-202403251)
*  [Upgrading from 20261228.1](#upgrading-from-202612281)
*  [Security maintenance and supported versions](#security-maintenance-and-supported-versions)
*  [Repository Layout](#repository-layout)
*  [Prepackaged Policies](#prepackaged-policies)
*  [Crafting a policy](#crafting-a-policy)
*  [Custom policies](#custom-policies)
*  [Where to put the output](#where-to-put-the-output)
*  [Preprocessors](#preprocessors)
*  [Telemetry](#telemetry)
*  [Questions\?](#questions)
*  [Contributing](#contributing)
*  [License](#license)
*  [Credits](#credits)

## Getting Started

Use [Maven Central](https://central.sonatype.com/artifact/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer) and pin an exact version.
The examples below pin a release. The badge above shows the latest one on
Maven Central, which can lag behind this page right after a release.

### Maven

Add this dependency inside `<dependencies>` in your `pom.xml`.

```xml
<dependency>
    <groupId>com.googlecode.owasp-java-html-sanitizer</groupId>
    <artifactId>owasp-java-html-sanitizer</artifactId>
    <version>20261230.1</version>
</dependency>
```

### Gradle

The same declaration works in `build.gradle.kts` (Kotlin) and `build.gradle` (Groovy).

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("com.googlecode.owasp-java-html-sanitizer:owasp-java-html-sanitizer:20261230.1")
}
```

Configure Renovate or Dependabot to open pull requests for newer versions.
Avoid version ranges and dynamic selectors such as `+`. Review the
[release notes](change_log.md) and run your policy tests before merging.

See the [Maven guide](docs/maven.md) for module path and bytecode checks,
or [Getting Started](docs/getting_started.md) for installation without Maven.
If the hosted Javadocs lag behind a release, download the
[Javadoc JAR](https://repo.maven.apache.org/maven2/com/googlecode/owasp-java-html-sanitizer/owasp-java-html-sanitizer/20261230.1/owasp-java-html-sanitizer-20261230.1-javadoc.jar) and open `index.html` after extracting it.

## Java compatibility

| Task | Java requirement |
| --- | --- |
| Run an application with the published JAR | Java 8 or newer |
| Use the Java module path (JPMS) | Java 9 or newer. Use `requires owasp.java.html.sanitizer;` |
| Build and test the sanitizer from source | JDK 11 or newer. CI runs on JDK 11, 17, 21 and 25 |

## Upgrading from 20240325.1

Several published [vulnerabilities](docs/vulnerabilities.md) affect
`20240325.1`, including the XSS in CVE-2025-66021. That release no longer
receives fixes.

1. Update to the latest release in your build. Remove any explicit
   `java8-shim` or `java10-shim` dependencies. Since `20260921.1` both
   ship inside the sanitizer JAR. Modular applications should import
   only the exported `org.owasp.html` package.
2. **Breaking:** if your code imports `org.owasp.html.examples`, such as
   `EbayPolicyExample`, it no longer compiles, and code already compiled
   against them can fail at run time. Since `20260921.1` those classes are not
   in the JAR. Copy the current version from
   [examples](examples/README.md) into your own source and adapt it.
3. **Combined policies can allow more URLs.** Since `20260921.1`, when you
   combine factories with `PolicyFactory.and`, the default URL check of one
   that neither allows a URL protocol nor calls `allowOnlyRelativeUrls()` no
   longer blocks the absolute URLs that the other allows. Its `matching(...)`
   policies still apply.
   `Sanitizers.LINKS.and(yours)` can now keep links that `20240325.1`
   dropped. If a factory must keep URLs relative, call
   `allowOnlyRelativeUrls()` on its builder.
4. **Custom URL checks run before the protocol check.** Since `20260921.1`,
   `matching(...)` policies on URL attributes such as `href` can be given a
   `javascript:` URL. From `20260921.1` to `20261226.1` they also see any
   spaces, tabs and line breaks around the URL, so a check such as
   `url.startsWith("https://blocked.example/")` can miss a URL with one of
   these in front. In those releases, check `url.trim()` instead. Releases
   after `20261226.1` trim the URL for you. Prefix checks also miss
   `HTTPS://`. It is safer to parse the URL and allow only the schemes and
   hosts you expect. For a list of URLs, such as `srcset` or `ping`, the
   policy gets the whole list, so split it and check each URL.
   If a policy rewrites URLs, put a `FilterUrlByProtocolAttributePolicy`
   ahead of it, as the Javadoc of `matching` shows.
5. Run your policies against representative HTML and compare the rendered
   output. Check links, lists, forms, tables and any SVG or MathML you
   allow. Test both the content you want to keep and what should be removed.
   Since `20260921.1`:
   * `Sanitizers.TABLES` also keeps valid `colspan`, `rowspan`, `headers` and
     `scope` attributes on cells, and `Sanitizers.IMAGES` keeps
     `loading="lazy"` and `loading="eager"`.
   * Text that looks like a tag is removed from HTML `style` and `script`
     elements that a policy keeps. In SVG and MathML it is still escaped.
   * Text in dropped elements such as `noscript` and `object` stays hidden
     even when it is in a nested element that is also dropped, and
     `disallowTextIn` also applies to elements that a policy drops or renames.
     A nested element that the policy keeps can still show its own text.
   * An `HtmlChangeListener` can receive different reports. For example,
     an element that a policy renames is no longer reported as discarded.

   If you allow SVG, later releases also check URLs in `xlink:href` and in
   attributes such as `fill`, limit which attributes an animation can change,
   and drop `image` elements outside SVG and MathML.
6. Check inline styles. Since `20261226.1`, `allowAttributes("style").onElements(...)`
   uses `CssSchema.DEFAULT` when you supply neither `allowStyling` nor a
   custom `matching(...)` policy. Properties and values outside that schema
   are dropped, and so is every `url(...)` unless the policy calls
   `allowUrlsInStyles`. Absolute URLs also need `allowUrlProtocols`.
   For example, removing `display: none` can make previously hidden text
   visible. The `20261226.1` entry in the [change log](change_log.md) explains
   how to allow more. Retest combined policies as well.
7. Make the changes in [Upgrading from 20261228.1](#upgrading-from-202612281).
8. If you store sanitized HTML, treat output from an older version as
   untrusted. Upgrading the JAR only affects HTML processed after the
   upgrade. Sanitize the original input again with the updated policy. If you
   no longer have it, sanitize the stored output before you serve it.

See the [change log](change_log.md) for all intervening releases.

## Upgrading from 20261228.1

Check your own policies. The [change log](change_log.md) has the details.

* Put the output in a `<div>` of its own, if you do not already. See
  [Where to put the output](#where-to-put-the-output).
* An attribute without a value, such as `alt`, is now empty. Those that are
  on whenever they are there, such as `checked`, come out as before. A space
  now ends a value without quotes. Check what your `matching(...)` policies
  and element policies expect. A policy that does not accept an empty value
  now drops such an attribute. An `iframe` that loses its `sandbox` this way is
  not restricted.
* URLs and CSS that your own `ElementPolicy` copies from an attribute of the
  same element are now checked, but not by your `matching(...)` policies. The
  same goes for a URL that it makes by adding a path or a query to such a URL.
  Check a value that you take from another element yourself. If your policy
  decodes or cuts a URL, changes a value in more than one way or puts CSS
  together, check the result yourself. The sanitizer can miss a URL then. If
  your policy adds anything to a style, even a `;`, the sanitizer does not check
  that style. There is one exception: if the `style` attribute that your policy
  was given has a `;` in a string or a URL, the sanitizer checks the whole new
  style. Then CSS or a URL that your policy added can be left out. The sanitizer
  writes a URL or style that counts as one from the HTML in the same way as one
  in the HTML. For example, a space in a URL becomes `%20`, and `(` becomes
  `%28`.
* If images or links disappear, for example because your policy copies
  `data-src` to `src`, call `allowUrlProtocols` for the protocols that you want.
  If you combine policies with `and()`, a factory counts if it allows the
  element, or if it allows on all elements the attribute that your policy
  writes. Each of those that lists protocols has to allow the URL. One that
  calls `allowOnlyRelativeUrls()` allows only relative URLs. For an absolute
  URL, at least one of them has to allow its protocol. If one factory disallows
  the attribute on all elements, only those that allow the element count. For a
  URL that starts with `//`, allow both `http` and `https`. `Sanitizers.LINKS`
  does not allow `tel:`, and `Sanitizers.IMAGES` does not allow `data:`. To
  allow such a URL, use a factory of your own in place of these.
* If styles that your policy copies disappear, call `allowStyling()` and also
  `allowStyling(schema)` with a `CssSchema` that has the missing properties.
  The second alone would drop all others. If your schema changes a property of
  `CssSchema.DEFAULT`, call only the second, with a schema from
  `CssSchema.DEFAULT.withOverrides(...)`. Calling both then throws an
  exception. Each of the two also keeps `style` attributes from the HTML, on
  all elements. For URLs in styles, and in SVG attributes such as `fill`, also
  call `allowUrlsInStyles`, and `allowUrlProtocols` for absolute URLs.
* With `and()`, other factories can limit copied styles too: one that calls
  `allowStyling`, as `Sanitizers.STYLES` does, one that allows `style` on all
  elements, and one that allows `style` on the element without a `matching(...)`
  policy. Each of them has to allow the property. For URLs, each has to call
  `allowUrlsInStyles`. `Sanitizers.STYLES` does not, so use a factory of your
  own in its place. For absolute URLs, one of these factories also has to call
  `allowUrlProtocols`. Also, each factory that allows the element, or `style` on
  all elements, and that lists protocols has to allow the protocol of the URL.
* The sanitizer can now call your element and attribute policies more than
  once for an element. So the result of a policy must not depend on earlier
  calls, as in one that numbers elements.
* A URL that your `ElementPolicy` writes itself is now left out if it looks as
  if it comes from the HTML and the builder does not allow it. It looks so if
  the attributes that the policy was given on that element have its protocol
  and host. `http:`, `https:`, `ws:`, `wss:`, `ftp:` and `//` count as one
  protocol. For a URL without a host, such as `x-app:open`, the protocol is
  enough, also at the end of a longer word. But `mailto:`, `tel:` and `sms:`
  URLs also need the address or number there, and some `data:` URLs the media
  type. Call `allowUrlProtocols` for the protocols of your own URLs.
* The `attributeName` that your `ElementPolicy` gives an SVG animation may no
  longer be a name such as `href` or `fill`.
* A `javascript:` or `vbscript:` URL that your `ElementPolicy` makes itself
  is now dropped from an attribute with one URL, such as `href`, even if you
  allow that protocol. One that it copies from the HTML stays only if you
  allow that protocol.
* An attribute that your `ElementPolicy` adds now replaces the one in the
  HTML. To add a class to those in the HTML, change the value that is
  there. If you combine element policies with `and()`, do not let two of them
  give one attribute different values. One can be lost, or the element dropped.
* `and()` now keeps a `disallowAttributes(...).globally()` on all elements.
* If one factory calls `allowElements("x")` and then `disallowElements("x")`,
  and you combine it with one that calls `disallowTextIn("x")`, the text in
  `x` is now left out.
* URLs in `marker` and `environmentmap` attributes are now checked. In `marker`,
  each `url(...)` other than a fragment such as `url(#a)` now needs
  `allowUrlsInStyles`, also a relative one. Absolute URLs in both attributes
  also need `allowUrlProtocols`.
* If you use `disallowTextIn`, or drop `object`, to hide text, test it again. In
  broken HTML, or if your policy allows `tr` or `td` but no `table`, or `dt` or
  `dd` but no `dl`, some text that was hidden before can now come out. Some
  other text can be left out.
* If your policy allows `html`, allow `body` too. Without it, some text can now
  be left out.
* Links, formatting and paragraphs can end in other places. For example,
  formatting that is still open at the end of a `dt`, `dd` or `button` now ends
  there, and goes on without its attributes, such as `class`. A link does not go
  on.
* If an element policy adds or changes URLs or styles, limit the length of the
  HTML that you accept. The new checks take time.
* If you combine `CssSchema`s of your own with `and()` or `intersection`, check
  the properties with a vendor prefix and the quoted strings. Some styles that
  were kept are now dropped, and some that were dropped are now kept.
* A preprocessor, and a `Policy` of your own that you pass to
  `HtmlSanitizer.sanitize`, get the new values of attributes without quotes or
  without a value too. `</br>` now reaches them as a start tag of `br`, not as
  an end tag.
* If you copied the eBay example, copy its `ONSITE_URL` again. The old one
  allowed other hosts, as in `//other.example/`.
* SVG links with `xlink:show="new"` now get `noopener` and `noreferrer`.
* If you compare the output as text, some of it is now different, above all
  lists, tables, headings, buttons, `ruby`, links, SVG and MathML. So are
  `</br>`, some character references, `srcset`, `usemap` and some styles.
  Items of a `dir`, or of an `ol` that you do not allow, get a `ul` if you allow
  `ul` and `li`. If the policy drops a `table` because it has no attributes, or
  your `ElementPolicy` drops it, its rows and cells are left out too, but not
  their text. An `HtmlChangeListener` can get different reports for these. It
  does not hear of a dropped URL that your `ElementPolicy` added under a name
  that the HTML did not have, such as `src` copied from `data-src`.

## Security maintenance and supported versions

**Only the latest release receives updates, including security fixes.**
Check the [security policy](SECURITY.md) for the supported version and
private reporting instructions. Do not open a public issue for a suspected
vulnerability, whether a bypass or a denial of service. In your report, include example input and what it does.

Watch [security advisories](https://github.com/OWASP/java-html-sanitizer/security/advisories)
and [releases](https://github.com/OWASP/java-html-sanitizer/releases) for updates.
See the [vulnerability history](docs/vulnerabilities.md) and
[attack review ground rules](docs/attack_review_ground_rules.md) for details.

## Repository Layout

From the repository root, build all Maven
modules and run their tests with:

```sh
./mvnw clean verify
```

The Maven wrapper pins the required Maven version.  If you select a module
with `-pl`, also use `-am` so Maven builds the modules it depends on.

* [owasp-java-html-sanitizer/](owasp-java-html-sanitizer/README.md) contains the
  published library, its tests, and its Java module descriptor.
* [java8-shim/](java8-shim/README.md) and
  [java10-shim/](java10-shim/README.md) implement
  compatibility code that is bundled into the library JAR.
* [examples/](examples/README.md) contains sample policies to read and copy;
  it is tested but not published.
* [empiricism/](empiricism/README.md) contains the browser experiments used
  to generate the sanitizer's HTML element tables.
* [docs/](docs/README.md) contains user, security, and historical documentation.

## Prepackaged Policies

You can use
[prepackaged policies](https://www.javadoc.io/doc/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer/latest/org/owasp/html/Sanitizers.html):

```Java
PolicyFactory policy = Sanitizers.FORMATTING.and(Sanitizers.LINKS);
String safeHTML = policy.sanitize(untrustedHTML);
```

Put the result in a `<div>` of its own. See
[Where to put the output](#where-to-put-the-output).

## Crafting a policy

The
[tests](https://github.com/OWASP/java-html-sanitizer/blob/main/owasp-java-html-sanitizer/src/test/java/org/owasp/html/HtmlPolicyBuilderTest.java)
show how to configure your own
[policy](https://www.javadoc.io/doc/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer/latest/org/owasp/html/HtmlPolicyBuilder.html):

```Java
PolicyFactory policy = new HtmlPolicyBuilder()
    .allowElements("a")
    .allowUrlProtocols("https")
    .allowAttributes("href").onElements("a")
    .requireRelNofollowOnLinks()
    .toFactory();
String safeHTML = policy.sanitize(untrustedHTML);
```

## Custom Policies

You can write
[custom policies](https://www.javadoc.io/doc/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer/latest/org/owasp/html/ElementPolicy.html)
to do things like changing `h1`s to `div`s with a certain class:

```Java
PolicyFactory policy = new HtmlPolicyBuilder()
    .allowElements("p")
    .allowElements(
        (String elementName, List<String> attrs) -> {
          // Add a class attribute.
          attrs.add("class");
          attrs.add("header-" + elementName);
          // Return elementName to include, null to drop.
          return "div";
        }, "h1", "h2", "h3", "h4", "h5", "h6")
    .toFactory();
String safeHTML = policy.sanitize(untrustedHTML);
```

Please note that the elements "a", "font", "img", "input" and "span"
need to be explicitly allowed using the `allowWithoutAttributes()`
method if you want them to be allowed through the filter when these
elements do not include any attributes.

An attribute that the policy adds replaces the one of the same name from the
HTML. If this policy also allowed `class` from the HTML, the `class` above would
replace it. URLs and CSS that the policy copies from the HTML are checked, as
the Javadoc of `ElementPolicy` explains.

[Attribute policies](https://www.javadoc.io/doc/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer/latest/org/owasp/html/AttributePolicy.html) allow running custom code too.  Adding an attribute policy does not weaken the URL attribute checks, or the CSS vetting that `allowStyling` and `allowAttributes("style").globally()` set up. Without those, `allowAttributes("style").onElements(...)` vets the value against `CssSchema.DEFAULT`. A `matching(...)` policy there, other than `AttributePolicy.IDENTITY_ATTRIBUTE_POLICY`, replaces that vetting and is the only check on the value.

```Java
PolicyFactory myPolicy = new HtmlPolicyBuilder()
    .allowElements("div", "span")
    .allowAttributes("data-foo")
        .matching(
            (String elementName, String attributeName, String value) -> {
              // Return value for the attribute or null to drop.
              return value;
            })
        .onElements("div", "span")
    .toFactory();
```

## Where to put the output

Put the sanitized HTML in a `<div>` of its own, and close that `<div>` after
it. Otherwise even safe output can end an element of the page around it. A
`<div>` does not protect all elements, so check what your policy allows:

* The `<div>` itself ends a `<p>` of the page. Do not put it in a `<p>`.
* An `<a>`, `<nobr>`, `<button>` or `<form>` in the output ends one of the
  same kind in the page. A `<dt>` or `<dd>` in the output ends a `<dt>` or
  `<dd>` of the page.
* If you allow `<li>` but not `<ul>`, or `<ul>` only with attributes, or parts
  of a table but no `<table>`, the output can have them on their own. They then
  end a list item or table cell of the page.
* If you allow `<html>` or `<body>`, a browser gives their attributes to the
  `<html>` or `<body>` of the page, unless that has them already.
* `<base>`, `<style>`, `<link>` and `<meta>` can act on the whole page, in a
  `<div>` or not. Do not allow them for HTML that you show in your own page.

Without the `<div>`, a heading in the output also ends a heading of the page,
and a block inside a `<p>` of the output can end an element such as a `<span>`,
`<label>`, `<sup>` or `<ruby>`.

A policy that allows `class`, `id` or `style` also lets the HTML use your
page's style sheets and names, or cover other parts of the page. To rule that
out, show the output in an `<iframe sandbox>`. If you use `srcdoc` for that,
escape the whole output for an HTML attribute first.

## Preprocessors

Preprocessors allow inserting text and large scale structural changes.

```Java
PolicyFactory myPolicy = new HtmlPolicyBuilder()
    .withPreprocessor(
        (HtmlStreamEventReceiver r) -> {
          // Provide user with info about links before they click.
          // Before:                       <a href="https://example.com/...">
          // After:  (https://example.com) <a href="https://example.com/...">
          // The label is a hint and must not be relied on; see below.
          return new HtmlStreamEventReceiverWrapper(r) {
            @Override public void openTag(String elementName, List<String> attrs) {
              if ("a".equals(elementName)) {
                // Attributes alternate between names and values.  The list may
                // be a linked list, so use an iterator and not get(i).
                for (Iterator<String> it = attrs.iterator(); it.hasNext();) {
                  String name = it.next();
                  String url = it.next();
                  if ("href".equals(name)) {
                    String origin;
                    try {
                      URI uri = new URI(url);
                      String scheme = uri.getScheme();
                      String authority = uri.getRawAuthority();
                      if (scheme == null && authority == null) {
                        origin = null;
                      } else {
                        origin = (scheme != null ? scheme + ":" : "")
                               + (authority != null ? "//" + authority : "");
                      }
                    } catch (URISyntaxException ex) {
                      origin = "about:invalid";
                    }
                    if (origin != null) {
                      text(" (" + origin + ") ");
                    }
                  }
                }
              }
              super.openTag(elementName, attrs);
            }
          };
        })
     .allowElements("a")
     .allowAttributes("href").onElements("a")
     .allowStandardUrlProtocols()
    ...
    .toFactory();

```

Do not rely on such a label to tell where a link leads. `java.net.URI` and
browsers read some URLs differently: browsers can follow `https:evil.example`,
`\\evil.example/` and `///evil.example/` to `evil.example`, while the example
labels the first `https:`, the second `about:invalid` and the third not at all.

The sanitizer applies the policy to whatever a preprocessor emits. The
preprocessor itself sees HTML that no policy has checked, so treat what it
receives as untrusted and use only the final sanitized output.

Run the policy with `PolicyFactory.sanitize`, as in the examples above. In
`20261226.1` and earlier, `HtmlSanitizer.sanitize` skips the preprocessor of a
policy from `HtmlPolicyBuilder.build` or `PolicyFactory.apply` unless you also
pass it as the third argument. Later versions need that argument only if you
wrap the policy in a `Policy` of your own. When you pass it, pass the same
object that you gave to `withPreprocessor`, so that later versions do not run
it twice. If you called `withPreprocessor` more than once, combine the objects
with `HtmlStreamEventProcessor.Processors.compose(first, second)`.

## Telemetry

When a policy rejects an element or attribute it notifies an [HtmlChangeListener](https://www.javadoc.io/doc/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer/latest/org/owasp/html/HtmlChangeListener.html).

You can use this to keep track of policy violation trends and find out when someone
is making an effort to breach your security.

```Java
PolicyFactory myPolicyFactory = ...;
// If you need to associate reports with some context, you can do so.
MyContextClass myContext = ...;

String sanitizedHtml = myPolicyFactory.sanitize(
    unsanitizedHtml,
    new HtmlChangeListener<MyContextClass>() {
      @Override
      public void discardedTag(MyContextClass context, String elementName) {
        // ...
      }
      @Override
      public void discardedAttributes(
          MyContextClass context, String elementName, String... attributeNames) {
        // ...
      }
    },
    myContext);
```

`discardedAttributes` also fires for attributes rejected from an element that
was then dropped for having none left, such as a link whose only `href` was
rejected.  Two default methods carry more detail for listeners that override
them: `discardedAttribute` receives each rejected attribute's value, and
`discardedText` receives tag-like content the policy removed from a kept
literal-content element, and content the renderer could not emit from one.

**Note**: If a string sanitizes with no change notifications, it is not the case
that the input string is necessarily safe to use. Only use the output of the sanitizer.

The sanitizer ensures that the output is in a sub-set of HTML that commonly
used HTML parsers will agree on the meaning of, but the absence of
notifications does not mean that the input is in such a sub-set,
only that it does not contain structural content that was removed.

See ["Why sanitize when you can validate"](https://github.com/OWASP/java-html-sanitizer/blob/main/docs/html-validation.md) for more on this topic.

## Questions?

Ask in [GitHub Discussions](https://github.com/OWASP/java-html-sanitizer/discussions/categories/q-a)
or subscribe to the
[mailing list](https://groups.google.com/g/owasp-java-html-sanitizer-support).
For vulnerabilities, follow the [private reporting instructions](SECURITY.md).

## Contributing

The project is led by [Jim Manico](https://github.com/jmanico).  Release
management and maintenance are shared with
[Abhishek](https://github.com/mrabhishek),
[Andres Almiray](https://github.com/aalmiray),
[Ben Evans](https://github.com/kittylyst),
[Erik Costlow](https://github.com/erikcostlow) and
[Brian Fox](https://github.com/brianf).
[Mike Samuel](https://github.com/mikesamuel) founded the project and wrote the
original sanitizer; he is no longer involved in day-to-day maintenance.

If you would like to contribute, open an
[issue](https://github.com/OWASP/java-html-sanitizer/issues) -- that is the
best way to reach the maintainers.

We welcome [issue reports](https://github.com/OWASP/java-html-sanitizer/issues) and PRs.
PRs that change behavior or that add functionality should include both positive and
[negative tests](https://www.guru99.com/negative-testing.html).

Please be aware that contributions fall under the project's dual license:
`Apache-2.0 OR BSD-2-Clause`, at the recipient's option. See
[COPYING](https://github.com/OWASP/java-html-sanitizer/blob/main/COPYING).

## License

Dual licensed: **`Apache-2.0 OR BSD-2-Clause`**.  You may use this software
under either the [Apache License, Version 2.0](LICENSE) or the BSD 2-Clause
License, at your option -- you do not need to comply with both.

[COPYING](COPYING) is the authoritative statement of the grant and contains
the full text of both licenses.  `LICENSE` holds only the Apache-2.0 arm, so
that automated tooling which understands a single license file detects one;
it does not narrow the choice offered by `COPYING`.

Every source file carries an SPDX identifier.  Two AntiSamy-derived test
files are third-party code under `BSD-3-Clause` and are listed under
THIRD-PARTY CODE in `COPYING`; they are not compiled into the published
artifact.

## Credits

[Thanks to everyone who has helped with criticism and code](docs/credits.md)

[Security hall of fame](docs/hall_of_fame.md): researchers who reported
vulnerabilities privately
