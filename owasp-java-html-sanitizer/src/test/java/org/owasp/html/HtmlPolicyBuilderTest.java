// Copyright (c) 2011, Mike Samuel
// All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
// Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
// Redistributions in binary form must reproduce the above copyright
// notice, this list of conditions and the following disclaimer in the
// documentation and/or other materials provided with the distribution.
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
// COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
// BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
// ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

package org.owasp.html;

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import javax.annotation.Nullable;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.owasp.shim.Java8Shim.j8;

@SuppressWarnings({"HttpUrlsUsage", "RedundantSuppression", "UnnecessaryUnicodeEscape"})
class HtmlPolicyBuilderTest {

  static final String EXAMPLE = String.join(
      "\n",
      "<h1 id='foo'>Header</h1>",
      "<p onclick='alert(42)'>Paragraph 1<script>evil()</script></p>",
      ("<p><a href='java\0script:bad()'>Click</a> <a href='foo.html'>me</a>"
       + " <a href='http://outside.org/'>out</a></p>"),
      ("<p><img src=canary.png alt=local-canary>" +
       "<img src='http://canaries.org/canary.png'></p>"),
      "<p><b style=font-size:bigger>Fancy</b> with <i><b>soupy</i> tags</b>.",
      "<p style='color: expression(foo()); text-align: center;",
      "          /* direction: ltr */; font-weight: bold'>Stylish Para 1</p>",
      "<p style='color: red; font-weight; expression(foo());",
      "          direction: rtl; font-weight: bold'>Stylish Para 2</p>",
      "");

  /**
   * allowAttributes("style").globally() installs a default schema so that
   * styling is sanitized at all, but it must not overrule a schema the caller
   * named -- in either order.  Unioning silently handed back CssSchema.DEFAULT
   * to a caller who asked for something narrower.
   */
  @Test
  void testGloballyDoesNotWidenAnExplicitStylingSchema() {
    CssSchema colorOnly = CssSchema.withProperties(Arrays.asList("color"));
    String css = "color:red;font-weight:bold;width:10px";

    PolicyFactory globallyFirst = new HtmlPolicyBuilder()
        .allowElements("div")
        .allowAttributes("style").globally()
        .allowStyling(colorOnly)
        .toFactory();
    assertEquals(
        "<div style=\"color:red\">x</div>",
        globallyFirst.sanitize("<div style=\"" + css + "\">x</div>"));

    PolicyFactory stylingFirst = new HtmlPolicyBuilder()
        .allowElements("div")
        .allowStyling(colorOnly)
        .allowAttributes("style").globally()
        .toFactory();
    assertEquals(
        "<div style=\"color:red\">x</div>",
        stylingFirst.sanitize("<div style=\"" + css + "\">x</div>"));
  }

  /** With no explicit schema, allowing style globally still sanitizes it. */
  @Test
  void testGloballyStillInstallsADefaultStylingSchema() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("div")
        .allowAttributes("style").globally()
        .toFactory();
    assertEquals(
        "<div style=\"color:red\">x</div>",
        p.sanitize("<div style=\"color:red;position:fixed\">x</div>"));
  }

  /** Two explicit schemas still combine, which is the documented behaviour. */
  @Test
  void testTwoExplicitStylingSchemasStillUnion() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("div")
        .allowAttributes("style").onElements("div")
        .allowStyling(CssSchema.withProperties(Arrays.asList("color")))
        .allowStyling(CssSchema.withProperties(Arrays.asList("font-weight")))
        .toFactory();
    assertEquals(
        "<div style=\"color:red;font-weight:bold\">x</div>",
        p.sanitize("<div style=\"color:red;font-weight:bold;width:10px\">x</div>"));
  }

  @Test
  void testTextFilter() {
    assertEquals(
        String.join(
            "\n",

            "Header",
            "Paragraph 1",
            "Click me out",
            "",
            "Fancy with soupy tags.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()));
  }

  @Test
  void testCannedFormattingTagFilter() {
    assertEquals(
        String.join(
            "\n",
            "Header",
            "Paragraph 1",
            "Click me out",
            "",
            "<b>Fancy</b> with <i><b>soupy</b></i><b> tags</b>.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowCommonInlineFormattingElements()));
  }

  @Test
  void testCannedFormattingTagFilterNoItalics() {
    assertEquals(
        String.join(
            "\n",
            "Header",
            "Paragraph 1",
            "Click me out",
            "",
            "<b>Fancy</b> with <b>soupy</b><b> tags</b>.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowCommonInlineFormattingElements()
              .disallowElements("I")));
  }

  @Test
  void testSimpleTagFilter() {
    assertEquals(
        String.join(
            "\n",
            "<h1>Header</h1>",
            "Paragraph 1",
            "Click me out",
            "",
            "Fancy with <i>soupy</i> tags.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowElements("h1", "i")));
  }

  @Test
  void testLinksAllowed() {
    assertEquals(
        String.join(
            "\n",
            "Header",
            "Paragraph 1",
            // We haven't allowed any protocols so only relative URLs are OK.
            "Click <a href=\"foo.html\">me</a> out",
            "",
            "Fancy with soupy tags.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowElements("a")
              .allowAttributes("href").onElements("a")));
  }

  @Test
  void testExternalLinksAllowed() {
    assertEquals(
        String.join(
            "\n",
            "Header",
            "Paragraph 1",
            "Click <a href=\"foo.html\">me</a>"
            + " <a href=\"http://outside.org/\">out</a>",
            "",
            "Fancy with soupy tags.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowElements("a")
              // Allows http.
              .allowStandardUrlProtocols()
              .allowAttributes("href").onElements("a")));
  }

  @Test
  void testLinksWithNofollow() {
    assertEquals(
        String.join(
            "\n",
            "Header",
            "Paragraph 1",
            "Click <a href=\"foo.html\" rel=\"nofollow\">me</a> out",
            "",
            "Fancy with soupy tags.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowElements("a")
              // Allows http.
              .allowAttributes("href").onElements("a")
              .requireRelNofollowOnLinks()));
  }

  @Test
  void testLinksWithNofollowAlreadyPresent() {
    assertEquals(
        "html <a href=\"/\" rel=\"nofollow\">link</a>",
        apply(
            new HtmlPolicyBuilder()
              .allowElements("a")
              .allowAttributes("href").onElements("a")
              .requireRelNofollowOnLinks(),
            "html <a href='/' rel='nofollow'>link</a>"));
  }

  @Test
  void testImagesAllowed() {
    assertEquals(
        String.join(
            "\n",
            "Header",
            "Paragraph 1",
            "Click me out",
            "<img src=\"canary.png\" alt=\"local-canary\" />",
            // HTTP img not output because only HTTPS allowed.
            "Fancy with soupy tags.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowElements("img")
              .allowAttributes("src", "alt").onElements("img")
              .allowUrlProtocols("https")));
  }

  @Test
  void testStyleFiltering() {
    assertEquals(
        String.join(
            "\n",
            "<h1>Header</h1>",
            "<p>Paragraph 1</p>",
            "<p>Click me out</p>",
            "<p></p>",
            "<p><b>Fancy</b> with <i><b>soupy</b></i><b> tags</b>.",
            ("</p><p style=\"text-align:center;font-weight:bold\">"
             + "Stylish Para 1</p>"),
            ("<p style=\"color:red;direction:rtl;font-weight:bold\">"
             + "Stylish Para 2</p>"),
            ""),
        apply(new HtmlPolicyBuilder()
              .allowCommonInlineFormattingElements()
              .allowCommonBlockElements()
              .allowStyling()
              .allowStandardUrlProtocols()));
  }

  @Test
  void testSpecificStyleFilterung() {
    assertEquals(
        String.join(
            "\n",
            "<h1>Header</h1>",
            "<p>Paragraph 1</p>",
            "<p>Click me out</p>",
            "<p></p>",
            "<p><b>Fancy</b> with <i><b>soupy</b></i><b> tags</b>.",
            "</p><p style=\"text-align:center\">Stylish Para 1</p>",
            "<p style=\"color:red\">Stylish Para 2</p>",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowCommonInlineFormattingElements()
              .allowCommonBlockElements()
              .allowStyling(CssSchema.withProperties(
                  j8().listOf("color", "text-align", "font-size")))
              .allowStandardUrlProtocols()));
  }

  @Test
  void testCustomPropertyStyleFiltering() {
    assertEquals(
        String.join(
            "\n",
            "<h1>Header</h1>",
            "<p>Paragraph 1</p>",
            "<p>Click me out</p>",
            "<p></p>",
            "<p><b>Fancy</b> with <i><b>soupy</b></i><b> tags</b>.",
            "</p><p style=\"text-align:center\">Stylish Para 1</p>",
            "<p>Stylish Para 2</p>",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowCommonInlineFormattingElements()
              .allowCommonBlockElements()
              .allowStyling(
                  CssSchema.withProperties(
                      j8().mapOfEntries(
                          j8().mapEntry("text-align",
                              new CssSchema.Property(0,
                                  j8().setOf("center"),
                                  j8().mapOfEntries())))))
              .allowStandardUrlProtocols()));
  }

  @Test
  void testUnionStyleFiltering() {
    assertEquals(
        String.join(
            "\n",
            "<h1>Header</h1>",
            "<p>Paragraph 1</p>",
            "<p>Click me out</p>",
            "<p></p>",
            "<p><b>Fancy</b> with <i><b>soupy</b></i><b> tags</b>.",
            "</p><p style=\"text-align:center\">Stylish Para 1</p>",
            "<p style=\"color:red\">Stylish Para 2</p>",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowCommonInlineFormattingElements()
              .allowCommonBlockElements()
              .allowStyling(CssSchema.withProperties(
                  j8().listOf("color", "text-align")))
              .allowStyling( // union allowed style properties
                   CssSchema.withProperties(j8().listOf("font-size")))
              .allowStandardUrlProtocols()));
  }

  @Test
  void testCustomPropertyStyleFilteringDisallowed() {
    assertEquals(
        String.join(
            "\n",
            "<h1>Header</h1>",
            "<p>Paragraph 1</p>",
            "<p>Click me out</p>",
            "<p></p>",
            "<p><b>Fancy</b> with <i><b>soupy</b></i><b> tags</b>.",
            "</p><p>Stylish Para 1</p>",
            "<p>Stylish Para 2</p>",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowCommonInlineFormattingElements()
              .allowCommonBlockElements()
              .allowStyling(
                      CssSchema.withProperties(
                          j8().mapOfEntries(
                              j8().mapEntry("text-align",
                                  new CssSchema.Property(0,
                                      j8().setOf("left", "right"),
                                      j8().mapOfEntries())))))
              .allowStandardUrlProtocols()));
  }

  @Test
  void testElementTransforming() {
    assertEquals(
        String.join(
            "\n",
            "<div class=\"header-h1\">Header</div>",
            "<p>Paragraph 1</p>",
            "<p>Click me out</p>",
            "<p></p>",
            "<p>Fancy with soupy tags.",
            "</p><p>Stylish Para 1</p>",
            "<p>Stylish Para 2</p>",
            ""),
        apply(new HtmlPolicyBuilder()
              .allowElements("h1", "p", "div")
              .allowElements(
                  (elementName, attrs) -> {
                    attrs.add("class");
                    attrs.add("header-" + elementName);
                    return "div";
                  },
                  "h1")));
  }

  @Test
  void testBodyTransforming() {
    assertEquals(
        "<div>foo</div>",
        apply(
            new HtmlPolicyBuilder()
            .allowElements(
                (elementName, attrs) -> "div",
                "body")
            .allowElements("div"),
            "<body>foo</body>"));
  }
  @Test
  void testAllowUrlProtocols() {
    assertEquals(
        String.join(
            "\n",
            "Header",
            "Paragraph 1",
            "Click me out",
            "<img src=\"canary.png\" alt=\"local-canary\" />"
            + "<img src=\"http://canaries.org/canary.png\" />",
            "Fancy with soupy tags.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
            .allowElements("img")
            .allowAttributes("src", "alt").onElements("img")
            .allowUrlProtocols("http")));
  }

  @Test
  void testDisallowUrlProtocols() {
    assertEquals(
        String.join(
            "\n",
            "Header",
            "Paragraph 1",
            "Click me out",
            "<img src=\"canary.png\" alt=\"local-canary\" />",
            "Fancy with soupy tags.",
            "Stylish Para 1",
            "Stylish Para 2",
            ""),
        apply(new HtmlPolicyBuilder()
            .allowElements("img")
            .allowAttributes("src", "alt").onElements("img")
            .allowUrlProtocols("http", "https")
            .disallowUrlProtocols("http")));
  }

  @Test
  void testPossibleFalloutFromIssue5() {
    assertEquals(
        "Bad",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("a")
            .allowAttributes("href").onElements("a")
            .allowUrlProtocols("http"),

            "<a href='javascript:alert(1337)//:http'>Bad</a>"));
  }

  @Test
  void testTextInOption() {
    assertEquals(
        "<select><option>1</option><option>2</option></select>",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("select", "option"),

            "<select>\n  <option>1</option>\n  <option>2</option>\n</select>"));
  }

  @Test
  void testEntities() {
    assertEquals(
        "(Foo)\u00a0(Bar)\u2666\u2666\u2666\u2666(Baz)"
        + "&#x14834;&#x14834;&#x14834;(Boo)",
        apply(
            new HtmlPolicyBuilder(),
            "(Foo)&nbsp;(Bar)&diams;&#9830;&#x2666;&#X2666;(Baz)"
            + "\ud812\udc34&#x14834;&#x014834;(Boo)"));
  }

  @Test
  void testImageTag() {
    assertEquals(
        ""
        + "<img src=\"http://example.com/foo.png\" />"
        + "<img src=\"http://example.com/bar.png\" />"
        + "<img />",  // OK if this isn't here too.

        apply(
            new HtmlPolicyBuilder()
            .allowElements("img")
            .allowElements((elementName, attrs) -> "img", "image")
            .allowAttributes("src").onElements("img", "image")
            .allowStandardUrlProtocols(),
            ""
            + "<image src=\"http://example.com/foo.png\" />"
            + "<Image src=\"http://example.com/bar.png\">"
            + "<IMAGE>"));
  }

  @Test
  void testImgSrcsetSyntax() {
    assertEquals(
        ""
        + "<img srcset=\"http://example.com/foo.png\" />\n"
        + "<img srcset=\"http://example.com/foo.png 640w\" />\n"
        + "<img srcset=\"http://example.com/foo.png 48x\" />\n"
        + "<img srcset=\"http://example.com/foo.png .123x\" />\n"
        + "<img srcset=\"http://example.com/foo.png .123e2x\" />\n"
        + "<img srcset=\"http://example.com/foo.png 123.456E-1x\" />\n"
        + "<img srcset=\"http://example.com/foo.png -123x\" />\n"
        + "no float: \n"
        + "no fraction: \n"
        + "no exponent: \n"
        + "<img srcset=\"/big.png 64w , /little.png\" />\n"
        + "<img srcset=\"/big.png 64w , /little.png\" />\n"
        + "<img srcset=\"/big.png 64w , /little.png\" />\n"
        + "<img srcset=\"foo%2cbar.png\" />\n"
        + "empty: \n"
        + "only space: \n"
        + "only comma: \n"
        + "comma at end: <img srcset=\"foo.png\" />\n"
        + "comma stuck to url: \n"
        + "commas inside: <img srcset=\"foo.png%2c%2cbar.png\" />\n"
        + "double commas 1: \n"
        + "double commas 2: \n"
        + "bad url: <img srcset=\"foo.png 1w\" />\n",

        apply(
            new HtmlPolicyBuilder()
            .allowElements("img")
            .allowAttributes("srcset").onElements("img")
            .allowStandardUrlProtocols(),
            ""
            + "<img srcset=\"http://example.com/foo.png\" />\n"
            + "<img srcset=\"http://example.com/foo.png 640w\" />\n"
            + "<img srcset=\"http://example.com/foo.png 48x\" />\n"
            + "<img srcset=\"http://example.com/foo.png .123x\" />\n"
            + "<img srcset=\"http://example.com/foo.png .123e2x\" />\n"
            + "<img srcset=\"http://example.com/foo.png 123.456E-1x\" />\n"
            + "<img srcset=\"http://example.com/foo.png -123x\" />\n"
            + "no float: <img srcset=\"http://example.com/foo.png -x\" />\n"
            + "no fraction: <img srcset=\"http://example.com/foo.png -.e1\" />\n"
            + "no exponent: <img srcset=\"http://example.com/foo.png -1e+x\" />\n"
            + "<img srcset=\"/big.png 64w, /little.png\" />\n"
            + "<img srcset=\" /big.png 64w , /little.png\" />\n"
            + "<img srcset=\"\t\t/big.png 64w\r\n,/little.png\t\t\" />\n"
            + "<img srcset=\"foo,bar.png\" />\n"
            + "empty: <img srcset=\"\" />\n"
            + "only space: <img srcset=\"  \" />\n"
            + "only comma: <img srcset=\",\" />\n"
            + "comma at end: <img srcset=\"foo.png ,\" />\n"  // ok
            + "comma stuck to url: <img srcset=\"bar.png,\" />\n"  // not ok
            + "commas inside: <img srcset=\"foo.png,,bar.png\" />\n"  // escaped
            + "double commas 1: <img srcset=\"a ,, b\" />\n"  // not ok
            + "double commas 2: <img srcset=\"a , , b\" />\n"  // not ok
            + "bad url: <img srcset=\"foo.png 1w, javascript:evil()\" />\n"
            ));
  }

  @Test
  void testUrlChecksLayer() {
    assertEquals(
        ""
        + "<img src=\"http://example.com/OK.png\" />\n"
        + "\n"
        + "<img srcset=\"http://example.com/bar.png#OK 1w\" />",

        apply(
            new HtmlPolicyBuilder()
            .allowElements("img")
            .allowAttributes("src", "srcset")
                .matching(Pattern.compile(".*OK.*"))
                .onElements("img")
            .allowStandardUrlProtocols(),
            ""
            + "<img src=\"http://example.com/OK.png\" />\n"
            + "<img src=\"http://example.com/\" />\n"
            + "<img srcset=\"http://example.com/bar.png#OK 1w, javascript:alert%28%27OK%27%29\">"
            )
        );
  }

  /**
   * disallowAttributes rejects every value, and joining a policy onto one that
   * already rejects everything cannot widen it, so a matching call after
   * disallowAttributes does nothing.  Pinned because it reads as though it
   * should reject only the matching values.
   */
  @Test
  void testMatchingAfterDisallowAttributesHasNoEffect() {
    String withMatching = apply(
        new HtmlPolicyBuilder()
        .allowUrlProtocols("http", "https")
        .allowElements("img")
        .allowAttributes("src").onElements("img")
        .disallowAttributes("src")
            .matching(Pattern.compile(".*example.*")).onElements("img"),
        "<img src=\"http://other.example/a.png\">");

    assertEquals("", withMatching, "the non-matching src is dropped too");
  }

  /**
   * The URL protocol guard runs after the policies an author attaches with
   * matching, so it vets what they produce: a rewrite cannot hand the output
   * a protocol the builder did not allow, while a rewrite to an allowed one
   * survives.
   */
  @Test
  void testUrlProtocolGuardVetsWhatAMatchingPolicyProduces() {
    assertEquals(
        "x",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("a")
            .allowAttributes("href")
                .matching((elementName, attributeName, value) ->
                    "javascript:" + value)
                .onElements("a")
            .allowUrlProtocols("http"),
            "<a href='/x'>x</a>"));
    assertEquals(
        "<a href=\"http://example.com/x\">x</a>",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("a")
            .allowAttributes("href")
                .matching((elementName, attributeName, value) ->
                    "http://example.com" + value)
                .onElements("a")
            .allowUrlProtocols("http"),
            "<a href='/x'>x</a>"));
  }

  /**
   * Issue #454.  A matching policy on a URL attribute runs before the
   * protocol guard, so it sees the value after entity decoding and trimming
   * but before the guard percent-encodes parentheses, and before the guard
   * has rejected anything.  A pattern that expects the normalized form, or
   * the whitespace around the URL, rejects the value, which fails closed.
   */
  @Test
  void testMatchingPoliciesSeeTheTrimmedUrlBeforeTheProtocolGuard() {
    List<String> seen = new ArrayList<>();
    AttributePolicy record = (elementName, attributeName, value) -> {
      seen.add(value);
      return value;
    };
    String links =
        "<a href=\" http://example.com/a&#40;b) \">x</a>"
        + "<a href=\"javascript:alert(1)\">y</a>";

    assertEquals(
        "<a href=\"http://example.com/a%28b%29\">x</a>y",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("a")
            .allowAttributes("href").matching(record).onElements("a")
            .allowUrlProtocols("http"),
            links));
    assertEquals(
        Arrays.asList("http://example.com/a(b)", "javascript:alert(1)"),
        seen);

    Pattern normalized = Pattern.compile("http://example\\.com/a%28b%29");
    Pattern untrimmed = Pattern.compile(" http://example\\.com/a\\(b\\) ");
    Pattern trimmed = Pattern.compile("http://example\\.com/a\\(b\\)");
    for (Pattern rejects : Arrays.asList(normalized, untrimmed)) {
      assertEquals(
          "xy",
          apply(
              new HtmlPolicyBuilder()
              .allowElements("a")
              .allowAttributes("href").matching(rejects).onElements("a")
              .allowUrlProtocols("http"),
              links));
    }
    assertEquals(
        "<a href=\"http://example.com/a%28b%29\">x</a>y",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("a")
            .allowAttributes("href").matching(trimmed).onElements("a")
            .allowUrlProtocols("http"),
            links));
  }

  /**
   * Whitespace that the URL protocol guard trims, as HTML source.  The lexer
   * drops a form feed itself, so only a value from elsewhere can hold one.
   */
  private static final List<String> URL_PADDING = Collections.unmodifiableList(
      Arrays.asList(" ", "&#9;", "&#10;", "&#12;", "&#13;", " &#13;&#10;&#9; "));

  /** Rejects by prefix, as a blocklist written for trimmed URLs does. */
  private static final AttributePolicy NOT_BLOCKED =
      (elementName, attributeName, value) ->
          value.startsWith("https://blocked.example/") ? null : value;

  private static HtmlPolicyBuilder httpsLinks() {
    return new HtmlPolicyBuilder()
        .allowElements("a")
        .allowUrlProtocols("https");
  }

  /**
   * Issue #555.  The guard trims a URL after the matching policies ran, so a
   * policy has to see it trimmed too, or whitespace would carry a URL past a
   * check on how it starts.  That holds wherever the policy was attached.
   */
  @Test
  void testWhitespaceDoesNotCarryAUrlPastAMatchingPolicy() {
    PolicyFactory perElement = httpsLinks()
        .allowAttributes("href").matching(NOT_BLOCKED).onElements("a")
        .toFactory();
    PolicyFactory global = httpsLinks()
        .allowAttributes("href").matching(NOT_BLOCKED).globally()
        .toFactory();
    PolicyFactory plain = httpsLinks()
        .allowAttributes("href").onElements("a")
        .toFactory();
    PolicyFactory plainGlobal = httpsLinks()
        .allowAttributes("href").globally()
        .toFactory();
    PolicyFactory otherRule = httpsLinks()
        .allowAttributes("href").matching(Pattern.compile("(?s).*example.*"))
        .onElements("a")
        .toFactory();
    PolicyFactory otherGlobalRule = httpsLinks()
        .allowAttributes("href").matching(Pattern.compile("(?s).*example.*"))
        .globally()
        .toFactory();

    Map<String, PolicyFactory> factories = new LinkedHashMap<>();
    factories.put("per element", perElement);
    factories.put("global", global);
    factories.put(
        "per element, and any value globally",
        httpsLinks()
        .allowAttributes("href").matching(NOT_BLOCKED).onElements("a")
        .allowAttributes("href").globally()
        .toFactory());
    factories.put(
        "per element, and another rule globally",
        httpsLinks()
        .allowAttributes("href").matching(NOT_BLOCKED).onElements("a")
        .allowAttributes("href").matching(Pattern.compile("(?s).*example.*"))
        .globally()
        .toFactory());
    factories.put(
        "standard protocols",
        new HtmlPolicyBuilder()
        .allowElements("a")
        .allowStandardUrlProtocols()
        .allowAttributes("href").matching(NOT_BLOCKED).onElements("a")
        .toFactory());
    // Allows no elements, so and() applies its rule to the other's elements.
    PolicyFactory globalOnly = new HtmlPolicyBuilder()
        .allowAttributes("href").matching(NOT_BLOCKED).globally()
        .toFactory();
    factories.put("plain.and(globalOnly)", plain.and(globalOnly));
    factories.put("globalOnly.and(plain)", globalOnly.and(plain));
    int i = 0;
    for (PolicyFactory rule : Arrays.asList(perElement, global)) {
      for (PolicyFactory other : Arrays.asList(
               plain, plainGlobal, otherRule, otherGlobalRule,
               Sanitizers.LINKS, perElement, global)) {
        factories.put("rule.and(other) " + i, rule.and(other));
        factories.put("other.and(rule) " + i, other.and(rule));
        ++i;
      }
    }

    for (Map.Entry<String, PolicyFactory> e : factories.entrySet()) {
      for (String before : URL_PADDING) {
        for (String after : URL_PADDING) {
          String blocked = e.getValue().sanitize(
              "<a href=\"" + before + "https://blocked.example/" + after
              + "\">x</a>");
          assertFalse(
              blocked.contains("blocked.example"),
              e.getKey() + " [" + before + "]: " + blocked);
          String ok = e.getValue().sanitize(
              "<a href=\"" + before + "https://ok.example/" + after
              + "\">x</a>");
          assertTrue(
              ok.contains(" href=\"https://ok.example/\""),
              e.getKey() + " [" + before + "]: " + ok);
        }
      }
    }
  }

  /**
   * Issue #555.  Every attribute whose guard trims the value trims it for the
   * matching policies as well, whatever the case of a namespaced name.
   */
  @Test
  void testMatchingPoliciesSeeTrimmedValuesOnEveryUrlAttribute() {
    for (String attributeName : new String[] {
        "action", "archive", "attributionsrc", "background", "cite",
        "classid", "codebase", "data", "dsync", "formaction", "href", "icon",
        "imagesrcset", "longdesc", "manifest", "ping", "poster", "profile",
        "src", "srcset", "usemap", "xlink:href", "XLINK:HREF",
    }) {
      List<String> seen = new ArrayList<>();
      PolicyFactory f = new HtmlPolicyBuilder()
          .allowElements("img")
          .allowUrlProtocols("https")
          .allowAttributes(attributeName)
              .matching((elementName, name, value) -> {
                seen.add(value);
                return value;
              })
              .onElements("img")
          .toFactory();
      assertEquals(
          "<img " + attributeName + "=\"https://ok.example/\" />",
          f.sanitize("<img " + attributeName
                     + "=\"&#10; https://ok.example/ &#9;\">"));
      assertEquals(Arrays.asList("https://ok.example/"), seen, attributeName);
    }
  }

  /** Issue #555.  Only URL attributes are trimmed. */
  @Test
  void testMatchingPoliciesSeeOtherAttributesAsWritten() {
    for (String attributeName : new String[] { "title", "style", "fill" }) {
      List<String> seen = new ArrayList<>();
      new HtmlPolicyBuilder()
          .allowElements("img")
          .allowAttributes(attributeName)
              .matching((elementName, name, value) -> {
                seen.add(value);
                return value;
              })
              .onElements("img")
          .toFactory()
          .sanitize("<img " + attributeName + "=\" red \">");
      assertEquals(Arrays.asList(" red "), seen, attributeName);
    }
  }

  /**
   * Issue #555.  A value that a preprocessor supplies did not pass through
   * the lexer and is trimmed all the same.  A control character that is not
   * HTML whitespace is not trimmed, so a check on how the URL starts misses
   * it, but the guard then rejects the protocol that the character is part of.
   */
  @Test
  void testMatchingPoliciesSeeTrimmedUrlsFromAPreprocessor() {
    String[] supplied = new String[1];
    PolicyFactory f = httpsLinks()
        .allowAttributes("href").matching(NOT_BLOCKED).onElements("a")
        .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
          @Override
          public void openTag(String elementName, List<String> attrs) {
            super.openTag(
                elementName,
                new ArrayList<>(Arrays.asList("href", supplied[0])));
          }
        })
        .toFactory();
    supplied[0] = "\t\r\n\f https://blocked.example/ ";
    assertEquals("x", f.sanitize("<a>x</a>"));
    supplied[0] = "\t\r\n\f https://ok.example/ ";
    assertEquals(
        "<a href=\"https://ok.example/\">x</a>", f.sanitize("<a>x</a>"));
    for (String control : new String[] { "\0", "\1", "\13", "\37" }) {
      supplied[0] = " " + control + "https://blocked.example/";
      assertEquals("x", f.sanitize("<a>x</a>"));
    }

    // Hostile size.
    char[] spaces = new char[300_000];
    Arrays.fill(spaces, ' ');
    String padding = new String(spaces);
    assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
      supplied[0] = padding + "https://blocked.example/" + padding;
      assertEquals("x", f.sanitize("<a>x</a>"));
      supplied[0] = padding + "https://ok.example/" + padding;
      assertEquals(
          "<a href=\"https://ok.example/\">x</a>", f.sanitize("<a>x</a>"));
      supplied[0] = padding;
      assertEquals("<a href=\"\">x</a>", f.sanitize("<a>x</a>"));
    });
  }

  /** Issue #555.  Events sent straight to the policy are trimmed as well. */
  @Test
  void testMatchingPoliciesSeeTrimmedUrlsFromADirectCaller() {
    for (String url : new String[] {
        "https://blocked.example/", "https://ok.example/" }) {
      StringBuilder sb = new StringBuilder();
      HtmlSanitizer.Policy policy = httpsLinks()
          .allowAttributes("href").matching(NOT_BLOCKED).onElements("a")
          .build(HtmlStreamRenderer.create(sb, Handler.DO_NOTHING));
      policy.openDocument();
      policy.openTag(
          "a", new ArrayList<>(Arrays.asList("href", "\t\r\n\f " + url + " ")));
      policy.text("x");
      policy.closeTag("a");
      policy.closeDocument();
      assertEquals(
          url.contains("blocked")
          ? "x" : "<a href=\"https://ok.example/\">x</a>",
          sb.toString());
    }
  }

  /**
   * Issue #555.  A policy on an attribute that holds a list of URLs sees the
   * whole list, trimmed at its two ends only.
   */
  @Test
  void testMatchingPoliciesSeeTheWholeUrlListTrimmedAtItsEnds() {
    String[][] cases = {
        { "srcset", "/a 1x ,\n /b 2x", "/a 1x , /b 2x" },
        { "imagesrcset", "/a 1x ,\n /b 2x", "/a 1x , /b 2x" },
        { "ping", "/a \t /b", "/a /b" },
        { "attributionsrc", "/a \t /b", "/a /b" },
    };
    for (String[] c : cases) {
      List<String> seen = new ArrayList<>();
      PolicyFactory f = new HtmlPolicyBuilder()
          .allowElements("img")
          .allowAttributes(c[0])
              .matching((elementName, attributeName, value) -> {
                seen.add(value);
                return value;
              })
              .onElements("img")
          .toFactory();
      assertEquals(
          "<img " + c[0] + "=\"" + c[2] + "\" />",
          f.sanitize("<img " + c[0] + "=\" \n" + c[1] + "\t \">"));
      assertEquals(Arrays.asList(c[1]), seen, c[0]);
    }
  }

  /**
   * Issue #555.  Only the first policy gets a trimmed value.  A later one gets
   * what the one before it returned, also when factories are combined.
   */
  @Test
  void testAUrlIsTrimmedOnlyBeforeTheFirstMatchingPolicy() {
    for (boolean global : new boolean[] { false, true }) {
      List<String> seen = new ArrayList<>();
      PolicyFactory first = httpsLinks()
          .allowAttributes("href").matching((elementName, name, value) -> {
            seen.add(value);
            return " " + value + " ";
          }).onElements("a")
          .toFactory();
      HtmlPolicyBuilder.AttributeBuilder href = new HtmlPolicyBuilder()
          .allowElements(global ? new String[0] : new String[] { "a" })
          .allowAttributes("href").matching((elementName, name, value) -> {
            seen.add(value);
            return value;
          });
      PolicyFactory second =
          (global ? href.globally() : href.onElements("a")).toFactory();
      assertEquals(
          "<a href=\"/p\">x</a>",
          first.and(second).sanitize("<a href=\" /p \">x</a>"));
      assertEquals(Arrays.asList("/p", " /p "), seen);
    }
  }

  /**
   * Issue #555.  Combining factories does not repeat a policy they share, so
   * a rewriting policy still rewrites a URL once, and it gets the trimmed one.
   */
  @Test
  void testARewritingPolicyRewritesTheTrimmedUrlOnce() {
    AttributePolicy redirector = (elementName, attributeName, url) ->
        "https://example.com/go?u=" + url;
    PolicyFactory a = httpsLinks()
        .allowAttributes("href").matching(redirector).onElements("a")
        .toFactory();
    PolicyFactory b = httpsLinks()
        .allowAttributes("href").matching(redirector).matching(NOT_BLOCKED)
        .onElements("a")
        .toFactory();
    for (PolicyFactory f : Arrays.asList(a, b, a.and(a), a.and(b), b.and(a))) {
      assertEquals(
          "<a href=\"https://example.com/go?u&#61;/p\">x</a>",
          f.sanitize("<a href=\" /p \">x</a>"));
    }
  }

  /**
   * Issue #555.  The CSS code trims the URLs in a style before the policy
   * given to allowUrlsInStyles sees them, however the whitespace is spelled.
   */
  @Test
  void testWhitespaceDoesNotCarryAStyleUrlPastItsPolicy() {
    List<String> seen = new ArrayList<>();
    PolicyFactory f = new HtmlPolicyBuilder()
        .allowElements("p", "svg", "path")
        .allowStyling()
        .allowAttributes("fill").onElements("path")
        .allowUrlsInStyles((elementName, attributeName, value) -> {
          seen.add(value);
          return NOT_BLOCKED.apply(elementName, attributeName, value);
        })
        .allowUrlProtocols("https")
        .toFactory();
    for (String space : new String[] {
        " ", "\\20 ", "\\9 ", "\\a ", "\\c ", "\\d " }) {
      String url = space + "https://blocked.example/";
      for (String css : new String[] {
          "url('" + url + "')", "url(" + url + ")", "'" + url + "'" }) {
        assertEquals(
            "<p>x</p>",
            f.sanitize(
                "<p style=\"background-image:" + css + "\">x</p>"), css);
        assertEquals(Arrays.asList("https://blocked.example/"), seen, css);
        seen.clear();
      }
      assertEquals(
          "<svg><path></path></svg>",
          f.sanitize("<svg><path fill=\"url('" + url + "')\"></path></svg>"));
      assertEquals(Arrays.asList("https://blocked.example/"), seen, url);
      seen.clear();
    }
  }

  /**
   * Issue #454.  A policy that rewrites one URL into another is handed the
   * unvetted value, so a redirector that wraps it produces an allowed URL
   * that carries a protocol the builder never allowed.  The guard passes
   * that, as it should, so the rewriter has to vet the protocol itself,
   * which putting a FilterUrlByProtocolAttributePolicy ahead of it does.
   */
  @Test
  void testARewritingPolicyMustVetTheProtocolItself() {
    AttributePolicy redirector = (elementName, attributeName, url) ->
        "https://example.com/go?u=" + url;
    String links =
        "<a href=\"javascript:alert(1)\">x</a>"
        + "<a href=\"https://other.example/p\">y</a>";

    assertEquals(
        "<a href=\"https://example.com/go?u&#61;javascript:alert%281%29\">x</a>"
        + "<a href=\"https://example.com/go?u&#61;https://other.example/p\">"
        + "y</a>",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("a")
            .allowAttributes("href").matching(redirector).onElements("a")
            .allowUrlProtocols("https"),
            links));

    assertEquals(
        "x"
        + "<a href=\"https://example.com/go?u&#61;https://other.example/p\">"
        + "y</a>",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("a")
            .allowAttributes("href")
                .matching(new FilterUrlByProtocolAttributePolicy(
                    Arrays.asList("https")))
                .matching(redirector)
                .onElements("a")
            .allowUrlProtocols("https"),
            links));
  }

  /**
   * Issue #454.  The policy given to allowUrlsInStyles runs before the
   * protocol guard too, so it is consulted even when no protocol was
   * allowed, sees a javascript: URL the guard goes on to drop, and on its
   * own admits only relative URLs.
   */
  @Test
  void testStyleUrlPolicyRunsBeforeTheProtocolGuard() {
    List<String> seen = new ArrayList<>();
    AttributePolicy record = (elementName, attributeName, value) -> {
      seen.add(value);
      return value;
    };
    CssSchema images =
        CssSchema.withProperties(Arrays.asList("background-image"));

    assertEquals(
        "<div>x</div>"
        + "<div style=\"background-image:url(&#39;/i.png&#39;)\">y</div>",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("div")
            .allowAttributes("style").onElements("div")
            .allowStyling(images)
            .allowUrlsInStyles(record),
            "<div style=\"background-image: url(javascript:alert%281%29)\">"
            + "x</div>"
            + "<div style=\"background-image: url(/i.png)\">y</div>"));
    assertEquals(
        Arrays.asList("javascript:alert%281%29", "/i.png"), seen);
  }

  /** Rejecting only some values means allowing the rest. */
  @Test
  void testAnInvertedAllowRejectsOnlyTheMatchingValues() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowUrlProtocols("http", "https")
        .allowElements("img")
        .allowAttributes("src")
            .matching((elementName, attributeName, value) ->
                value.contains("example") ? null : value)
            .onElements("img");

    assertEquals(
        "<img src=\"http://other.test/a.png\" />",
        apply(b, "<img src=\"http://other.test/a.png\">"));
    assertEquals(
        "", apply(b, "<img src=\"http://other.example/a.png\">"));
  }

  /**
   * The {@link Predicate} overload of {@code matching} keeps the values the
   * predicate accepts and drops the rest, just as the {@link Pattern} one
   * does.
   */
  @Test
  void testMatchingPredicateKeepsOnlyAcceptedValues() {
    Predicate<String> isNote = value -> value.startsWith("note-");
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("p")
        .allowAttributes("class")
            .matching(isNote)
            .onElements("p");

    assertEquals(
        "<p class=\"note-aside\">Hi</p>",
        apply(b, "<p class=\"note-aside\">Hi</p>"));
    assertEquals(
        "<p>Hi</p>", apply(b, "<p class=\"warning\">Hi</p>"),
        "the attribute goes, the element stays");
  }

  /**
   * That overload takes a {@code Predicate<? super String>}, so a predicate
   * written against a supertype fits as well.  Only the wildcard makes this
   * compile.
   */
  @Test
  void testMatchingAcceptsAPredicateOverASupertypeOfString() {
    Predicate<CharSequence> isNotEmpty = value -> value.length() != 0;
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("p")
        .allowAttributes("title")
            .matching(isNotEmpty)
            .onElements("p");

    assertEquals("<p title=\"t\">Hi</p>", apply(b, "<p title=\"t\">Hi</p>"));
    assertEquals("<p>Hi</p>", apply(b, "<p title=\"\">Hi</p>"));
  }

  /**
   * The {@code ignoreCase} flag of the value-set overloads picks whether the
   * value is lower-cased before it is looked up.  Every caller in the suite
   * passed {@code true}, so the case-sensitive arm -- the one that compares
   * the value as written -- went unexercised.
   */
  @Test
  void testMatchingComparesValuesAsWrittenUnlessIgnoringCase() {
    HtmlPolicyBuilder caseSensitive = new HtmlPolicyBuilder()
        .allowElements("p")
        .allowAttributes("class")
            .matching(false, "Note")
            .onElements("p");

    assertEquals(
        "<p class=\"Note\">Hi</p>",
        apply(caseSensitive, "<p class=\"Note\">Hi</p>"));
    assertEquals(
        "<p>Hi</p>", apply(caseSensitive, "<p class=\"note\">Hi</p>"),
        "a value that differs in case is not one of the allowed values");

    HtmlPolicyBuilder ignoringCase = new HtmlPolicyBuilder()
        .allowElements("p")
        .allowAttributes("class")
            .matching(true, "note")
            .onElements("p");

    assertEquals(
        "<p class=\"note\">Hi</p>",
        apply(ignoringCase, "<p class=\"Note\">Hi</p>"),
        "ignoring case keeps the lower-cased value, not the one written");
  }

  /**
   * {@code ignoreCase} lower-cases the value it looks up but not the values it
   * looks them up in, so an allowed value that is not already lower-case can
   * never be matched and the policy rejects everything.  It fails closed, but
   * silently: pinned so the asymmetry is visible to anyone changing it.
   */
  @Test
  void testMatchingIgnoringCaseNeverMatchesAnUpperCaseAllowedValue() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("p")
        .allowAttributes("class")
            .matching(true, "Note")
            .onElements("p");

    for (String written : new String[] { "Note", "note", "NOTE" }) {
      assertEquals(
          "<p>Hi</p>", apply(b, "<p class=\"" + written + "\">Hi</p>"),
          "nothing matches the allowed value `Note`");
    }
  }

  /** On Java 10 and later a repeated value used to throw. */
  @Test
  void testMatchingAcceptsRepeatedValues() {
    String[][] lists = {
        { "rtl", "rtl" }, { "rtl", "ltr", "rtl" },
        { "ltr", "rtl", "auto", "rtl", "ltr" },
    };
    for (String[] values : lists) {
      for (boolean ignoreCase : new boolean[] { false, true }) {
        HtmlPolicyBuilder b = new HtmlPolicyBuilder()
            .allowElements("p")
            .allowAttributes("dir").matching(ignoreCase, values)
            .onElements("p");
        assertEquals(
            "<p dir=\"rtl\">Hi</p>", apply(b, "<p dir=\"rtl\">Hi</p>"));
        assertEquals("<p>Hi</p>", apply(b, "<p dir=\"x\">Hi</p>"));
      }
    }
  }

  /** The other methods that take a list of names never minded repetition. */
  @Test
  void testRepeatedNamesAreAccepted() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("a", "p", "a", "p")
        .disallowElements("b", "b")
        .allowTextIn("p", "p")
        .disallowTextIn("i", "i")
        .allowWithoutAttributes("a", "a")
        .allowAttributes("href", "title", "href").onElements("a", "a")
        .disallowAttributes("id", "id").globally()
        .allowUrlProtocols("https", "https")
        .disallowUrlProtocols("http", "http")
        .requireRelsOnLinks("nofollow", "ugc", "nofollow")
        .skipRelsOnLinks("noopener", "noreferrer", "noopener")
        .allowStyling(CssSchema.withProperties(
            Arrays.asList("color", "color")));
    assertEquals(
        "<p style=\"color:red\"><a href=\"https://x.example/\""
        + " title=\"t\" rel=\"nofollow ugc\">y</a></p>",
        apply(b, "<p id=i style=color:red>"
            + "<a href=https://x.example/ title=t>y</a></p>"));
    assertEquals(
        2, new CssSchema.Property(0, j8().setOf(), Collections.emptyMap())
            .withLiterals("x", "y", "x").withoutLiterals("z", "z")
            .literals.size());
  }

  /**
   * The duplicate-attribute scan walks a flat list of alternating names and
   * values, so it has to compare names against names.  It used to compare
   * against values too, which dropped an attribute whose name matched an
   * earlier attribute's value.
   * <p>
   * Reaching that comparison takes three attributes, not two: the scan only
   * runs once the attribute's first letter has already been seen on the tag,
   * so {@code sizes} is here to put {@code s} in play and send {@code src}
   * down the scan path, where it used to collide with {@code alt}'s value.
   * Without an attribute in that role the test passes either way.
   */
  @Test
  void testAttributeNameMatchingAnEarlierValueIsNotADuplicate() {
    assertEquals(
        "<img sizes=\"100vw\" alt=\"src\""
        + " src=\"http://example.com/a.png\" />",

        apply(
            new HtmlPolicyBuilder()
            .allowElements("img")
            .allowAttributes("sizes", "alt", "src").onElements("img")
            .allowUrlProtocols("http", "https"),
            "<img sizes=\"100vw\" alt=\"src\""
            + " src=\"http://example.com/a.png\">")
        );
  }

  /** Genuine repeats are still dropped, keeping the first. */
  @Test
  void testRepeatedAttributeNamesStillCollapseToTheFirst() {
    assertEquals(
        "<img alt=\"first\" />",

        apply(
            new HtmlPolicyBuilder()
            .allowElements("img")
            .allowAttributes("alt").onElements("img"),
            "<img alt=\"first\" ALT=\"second\" alt=\"third\">")
        );
  }

  /**
   * One tag carrying many copies of an allowed attribute used to take time
   * quadratic in the tag.  The sanitizer keeps a tag's attributes in a
   * linked list, and the pass that drops repeated names read it by index,
   * walking the list for every attribute: 700 KB of {@code href=x} on one
   * {@code <a>} took over thirty seconds.  Each shape here takes well under
   * a second now.  Repeated names the policy does not allow never reached
   * that pass, and were already linear.
   */
  @Test
  void testRepeatedAllowedAttributesOnOneTagAreLinear() {
    final int n = 200000;
    final String hrefs = "<a " + repeat("href=x ", n) + ">t</a>";
    assertEquals(
        "<a href=\"x\" rel=\"nofollow\">t</a>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> Sanitizers.LINKS.sanitize(hrefs)));
    // The lexer lower-cases names, so case does not make them distinct.
    final String upper = "<a " + repeat("HREF=x ", n) + ">t</a>";
    assertEquals(
        "<a href=\"x\" rel=\"nofollow\">t</a>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> Sanitizers.LINKS.sanitize(upper)));
    // Two names, so each copy is compared against more than one kept name.
    final PolicyFactory titled = new HtmlPolicyBuilder()
        .allowElements("b")
        .allowAttributes("title", "class", "_t").globally()
        .toFactory();
    final String pairs = "<b " + repeat("title=x class=y ", n) + ">t</b>";
    assertEquals(
        "<b title=\"x\" class=\"y\">t</b>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> titled.sanitize(pairs)));
    // A name whose first letter is not a to z always takes the scan of the
    // names kept so far, rather than the first-letter shortcut.
    final String underscores = "<b " + repeat("_t=x ", n) + ">t</b>";
    assertEquals(
        "<b _t=\"x\">t</b>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> titled.sanitize(underscores)));
  }

  /**
   * A preprocessor can hand the policy an {@code ArrayList} of attributes
   * rather than the sanitizer's linked list.  Removing each rejected or
   * repeated attribute where it stood shifted the rest of that list, which
   * was quadratic in the tag, with or without a change listener.
   */
  @Test
  void testAttributesInAnArrayListAreFilteredInLinearTime() {
    final PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("b")
        .allowAttributes("title").globally()
        .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
          @Override
          public void openTag(String elementName, List<String> attrs) {
            underlying.openTag(elementName, new ArrayList<>(attrs));
          }
        })
        .toFactory();
    final String in = "<b " + repeat("title=x onclick=y ", 300000) + ">t</b>";
    assertEquals(
        "<b title=\"x\">t</b>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> policy.sanitize(in)));
    final int[] reported = new int[1];
    final HtmlChangeListener<Void> listener = new HtmlChangeListener<Void>() {
      @Override
      public void discardedTag(Void context, String elementName) {
        reported[0] = -1;
      }

      @Override
      public void discardedAttributes(
          Void context, String tagName, String... attributeNames) {
        reported[0] += attributeNames.length;
      }
    };
    assertEquals(
        "<b title=\"x\">t</b>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20),
            () -> policy.sanitize(in, listener, null)));
    assertEquals(599999, reported[0]);
  }

  /**
   * A caller that drives the policy itself has no tag balancer in front of
   * it and so no nesting limit.  What a start tag is judged by must not be
   * looked for among all the open elements each time, which took minutes
   * here.  Each shape takes well under a second now.
   */
  @Test
  void testManyStartTagsInDeepOutputAreLinear() {
    final int n = 100000;
    final PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements(
            "div", "svg", "object", "table", "tr", "td", "form", "template",
            "input", "select")
        .allowElements((name, attrs) -> "template", "section")
        .allowWithoutAttributes("input", "object")
        .toFactory();
    String[][] shapes = {
        // What is open first, what is then nested, and the start tags.
        { "", "div", "table", "td", "form", "template" },
        { "", "svg", "table", "td", "form", "template" },
        { "", "object", "table", "td", "form", "template" },
        { "", "td", "table", "td", "form", "template", "input", "select" },
        { "template", "div", "table", "td", "form", "template" },
        // The browser's context in the template is not known.
        { "section svg", "div", "form", "template" },
        { "section svg section", "div", "form", "template" },
    };
    for (String[] shape : shapes) {
      for (int i = 2; i < shape.length; ++i) {
        final String inner = shape[i];
        final StringBuilder sb = new StringBuilder();
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
          HtmlSanitizer.Policy p = policy.apply(
              HtmlStreamRenderer.create(sb, Handler.DO_NOTHING));
          p.openDocument();
          for (String name : shape[0].split(" ")) {
            if (!name.isEmpty()) { p.openTag(name, new ArrayList<>()); }
          }
          for (int k = 0; k < n; ++k) {
            p.openTag(shape[1], new ArrayList<>());
          }
          for (int k = 0; k < n; ++k) {
            p.openTag(inner, new ArrayList<>());
            p.closeTag(inner);
          }
          p.closeDocument();
        }, Arrays.toString(shape) + " " + inner);
        int first = sb.indexOf("<" + shape[1] + ">");
        assertTrue(first >= 0 && sb.lastIndexOf("</" + shape[1] + ">") > first,
            inner);
      }
    }
  }

  /**
   * Checks duplicate removal against a plain model on many random tags:
   * the first copy of each allowed name is kept, in input order, and every
   * later copy is dropped.  The names share first letters, include names
   * that skip the first-letter shortcut, differ only in case, and appear as
   * values of other attributes, which must not count as names.
   */
  @Test
  void testDuplicateRemovalKeepsTheFirstOfEachName() {
    String[] allowed = { "a", "ab", "abc", "b", "ba", "title", "_u" };
    String[] names = {
        "a", "ab", "abc", "b", "ba", "title", "_u", "AB", "Title", "zz",
        "onclick",
    };
    String[] values = { "v", "w", "ab", "title", "_u" };
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("p")
        .allowAttributes(allowed).onElements("p");
    List<String> allowedList = Arrays.asList(allowed);
    Random random = new Random(0x5eed);
    for (int trial = 0; trial < 2000; ++trial) {
      StringBuilder in = new StringBuilder("<p");
      Map<String, String> kept = new LinkedHashMap<>();
      for (int i = random.nextInt(14); --i >= 0;) {
        String name = names[random.nextInt(names.length)];
        String value = values[random.nextInt(values.length)];
        in.append(' ').append(name).append("=\"").append(value).append('"');
        String canon = name.toLowerCase(Locale.ROOT);
        if (allowedList.contains(canon) && !kept.containsKey(canon)) {
          kept.put(canon, value);
        }
      }
      in.append(">t</p>");
      StringBuilder want = new StringBuilder("<p");
      for (Map.Entry<String, String> e : kept.entrySet()) {
        want.append(' ').append(e.getKey())
            .append("=\"").append(e.getValue()).append('"');
      }
      want.append(">t</p>");
      assertEquals(want.toString(), apply(b, in.toString()), in.toString());
    }
  }

  @Test
  void testDuplicateAttributesDoNotReachElementPolicy() {
    final int[] idCount = new int[1];
    assertEquals(
        // The id that is emitted is the first that passes the attribute
        // starts-with-b filter.
        // The attribute policy sees 3 id elements, hence id-count=3.
        // The element policy sees 2 attributes, one "id" and one "href",
        // hence attr-count=2.
        "<a href=\"foo\" id=\"bar\" attr-count=\"2\" id-count=\"3\">link</a>",

        apply(
            new HtmlPolicyBuilder()
            .allowElements(
                (elementName, attrs) -> {
                  int nAttrs = attrs.size() / 2;
                  attrs.add("attr-count");
                  attrs.add("" + nAttrs);
                  attrs.add("id-count");
                  attrs.add("" + idCount[0]);
                  return elementName;
                },
                "a")
            .allowAttributes("id").matching(
                (elementName, attributeName, value) -> {
                  ++idCount[0];
                  return value.startsWith("b") ? value : null;
                })
            .onElements("a")
            .allowAttributes("href").onElements("a"),
            "<a href=\"foo\" id='far' id=\"bar\" href=baz id=boo>link</a>")
        );
  }

  @Test
  void testPreprocessors() {
    String input =
        "<h1 title='foo'>one</h1> <h2>Two!</h2> <h3>three</h3>"
        + " <h4>Four</h4> <h5>5</h5> <h6>seis</h6>";
    // We upper-case all text nodes and increment all header elements.
    // Since h7 is not white-listed, the incremented version of <h6> is dropped.
    // The title attribute value is not upper-cased.
    String expected =
        "<h2 title=\"foo\">ONE</h2> <h3>TWO!</h3> <h4>THREE</h4>"
        + " <h5>FOUR</h5> <h6>5</h6> SEIS";
    assertEquals(
        expected,

        apply(
            new HtmlPolicyBuilder()
            .allowElements("h1", "h2", "h3", "h4", "h5", "h6")
            .allowAttributes("title").globally()
            .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
              @Override
              public void text(String s) {
                underlying.text(s.toUpperCase(Locale.ROOT));
              }
              @Override
              public String toString() {
                return "shouty-text";
              }
            })
            .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
              @Override
              public void openTag(String elementName, List<String> attrs) {
                underlying.openTag(incr(elementName), attrs);
              }

              @Override
              public void closeTag(String elementName) {
                underlying.closeTag(incr(elementName));
              }

              String incr(String en) {
                if (en.length() == 2) {
                  char c0 = en.charAt(0);
                  char c1 = en.charAt(1);
                  if ((c0 == 'h' || c0 == 'H')
                      && '0' <= c1 && c1 <= '6') {
                    // h1 -> h2, h2 -> h3, etc.
                    return "h" + (c1 - '0' + 1);
                  }
                }
                return en;
              }

              @Override
              public String toString() {
                return "incr-headers";
              }
            }),

            input));
  }


  @Test
  void testPostprocessors() {
    String input =
        "<h1 title='foo'>one</h1> <h2>TWO!</h2> <h3>three</h3>"
        + " <h4>Four</h4> <h5>5</h5> <h6>seis</h6>";
    // We upper-case the first letter of each text nodes and increment all
    // header elements.
    // Since post-processors run after the policy, they can insert elements like
    // <h7> which are not white-listed.
    String expected =
        "<h2 title=\"foo\">One</h2> <h3>TWO!</h3> <h4>Three</h4>"
        + " <h5>Four</h5> <h6>5</h6> <h7>Seis</h7>";
    assertEquals(
        expected,

        apply(
            new HtmlPolicyBuilder()
            .allowElements("h1", "h2", "h3", "h4", "h5", "h6")
            .allowAttributes("title").globally()
            .withPostprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
              @Override
              public void text(String s) {
                if (!s.isEmpty()) {
                  int cp0 = s.codePointAt(0);
                  underlying.text(
                      new StringBuilder(s.length())
                      .appendCodePoint(Character.toUpperCase(cp0))
                      .append(s, Character.charCount(cp0), s.length())
                      .toString());
                }
              }
              @Override
              public String toString() {
                return "shouty-text";
              }
            })
            .withPostprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
              @Override
              public void openTag(String elementName, List<String> attrs) {
                underlying.openTag(incr(elementName), attrs);
              }

              @Override
              public void closeTag(String elementName) {
                underlying.closeTag(incr(elementName));
              }

              String incr(String en) {
                if (en.length() == 2) {
                  char c0 = en.charAt(0);
                  char c1 = en.charAt(1);
                  if ((c0 == 'h' || c0 == 'H')
                      && '0' <= c1 && c1 <= '6') {
                    // h1 -> h2, h2 -> h3, etc.
                    return "h" + (c1 - '0' + 1);
                  }
                }
                return en;
              }

              @Override
              public String toString() {
                return "incr-headers";
              }
            }),

            input));

  }

  @Test
  void testBackgroundImageWithUrl() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowStandardUrlProtocols()
        .allowStyling()
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowElements("div")
        .toFactory();
    String unsafeHtml = policy.sanitize(
        "<html><head><title>test</title></head><body>" +
        "<div style='"
        + "color: red; background-image: "
        + "url(http://example.com/foo.png)" +
        "'>div content" +
        "</div></body></html>");
    String safeHtml = policy.sanitize(unsafeHtml);
    String expected =
        "<div style=\""
        + "color:red;background-image:"
        + "url(&#39;http://example.com/foo.png&#39;)"
        + "\">div content</div>";
    assertEquals(expected, safeHtml);
  }

  @Test
  void testCalcInStyleAttribute() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowStyling()
        .allowElements("div")
        .toFactory();
    assertEquals(
        "<div style=\"width:calc( 100% - 20px );"
        + "max-height:calc( ( 50% - 2em ) / 2 )\">x</div>",
        policy.sanitize(
            "<div style=\"width: calc(100% - 20px);"
            + " max-height: calc((50% - 2em) / 2)\">x</div>"));
    // Nothing executable or URL-bearing survives inside calc().
    assertEquals(
        "<div style=\"width:calc( )\">x</div>",
        policy.sanitize(
            "<div style=\"width: calc(expression(alert(1)))\">x</div>"));
    assertEquals(
        "<div style=\"width:calc( 100% - )\">x</div>",
        policy.sanitize(
            "<div style=\"width: calc(100% - url(//evil.org/x))\">x</div>"));
  }

  @Test
  void testBackgroundImageWithImageFunction() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowStandardUrlProtocols()
        .allowStyling()
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowElements("div")
        .toFactory();
    String unsafeHtml = policy.sanitize(
        "<html><head><title>test</title></head><body>" +
        "<div style='" +
        "color: red; background-image: " +
        "image(\"blue sky.png\", blue)'>" +
        "div content" +
        "</div></body></html>");
    String safeHtml = policy.sanitize(unsafeHtml);
    String expected =
        "<div style=\""
        + "color:red;background-image:"
        + "image( url(&#39;blue%20sky.png&#39;) , blue )"
        + "\">div content</div>";
    assertEquals(expected, safeHtml);
  }

  @Test
  void testBackgroundWithUrls() {
    HtmlPolicyBuilder builder = new HtmlPolicyBuilder()
        .allowStandardUrlProtocols()
        .allowStyling()
        .allowElements("div");

    PolicyFactory noUrlsPolicy = builder.toFactory();
    PolicyFactory urlsPolicy = builder
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .toFactory();

    String unsafeHtml =
        "<div style=\"background:&quot;//evil.org/foo.png&quot;\"></div>";

    String safeWithUrls =
        "<div style=\"background:url(&#39;//evil.org/foo.png&#39;)\"></div>";
    String safeWithoutUrls = "<div></div>";

    assertEquals(safeWithoutUrls, noUrlsPolicy.sanitize(unsafeHtml));
    assertEquals(safeWithUrls, urlsPolicy.sanitize(unsafeHtml));
  }

  @Test
  void testBackgroundsThatViolateGlobalUrlPolicy() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowStandardUrlProtocols()
        .allowStyling()
        .allowElements("div")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .toFactory();

    String unsafeHtml =
        "<div style=\"background:'javascript:alert(1337)'\"></div>";
    String safeHtml = "<div></div>";

    assertEquals(safeHtml, policy.sanitize(unsafeHtml));

  }

  @Test
  void testSpanTagFilter() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("span")
        .allowWithoutAttributes("span")
        .toFactory();
    String unsafeHtml = policy.sanitize(
        "<span>test1</span>");
    String safeHtml = policy.sanitize(unsafeHtml);
    String expected =
        "<span>test1</span>";
    assertEquals(expected, safeHtml);
  }

  @Test
  void testLinkRels() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href").onElements("a")
        .allowAttributes("rel").onElements("a")
        .allowAttributes("target").onElements("a")
        .allowStandardUrlProtocols();

    PolicyFactory defaultLinkPolicy = b.toFactory();
    PolicyFactory externalLinkPolicy = b
        .requireRelsOnLinks("external")
        .toFactory();
    PolicyFactory noNoFollowPolicy = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href").onElements("a")
        //.allowAttributes("rel").onElements("a")
        .allowStandardUrlProtocols()
        .allowAttributes("target").onElements("a")
        .skipRelsOnLinks("noreferrer")
        .toFactory();

    PolicyFactory and0 = externalLinkPolicy.and(noNoFollowPolicy);
    PolicyFactory and1 = noNoFollowPolicy.and(externalLinkPolicy);

    String link = "<a target=T href=http://example.com/>eg</a>";

    assertEquals(
        "<a target=\"T\" href=\"http://example.com/\""
        + " rel=\"noopener noreferrer\">eg</a>",
        defaultLinkPolicy.sanitize(link));
    assertEquals(
        "<a target=\"T\" href=\"http://example.com/\""
        + " rel=\"external noopener noreferrer\">eg</a>",
        externalLinkPolicy.sanitize(link));
    assertEquals(
        "<a target=\"T\" href=\"http://example.com/\""
        + " rel=\"noopener\">eg</a>",
        noNoFollowPolicy.sanitize(link));
    assertEquals(
        "<a target=\"T\" href=\"http://example.com/\""
        + " rel=\"external noopener\">eg</a>",
        and0.sanitize(link));
    assertEquals(
        "<a target=\"T\" href=\"http://example.com/\""
        + " rel=\"external noopener\">eg</a>",
        and1.sanitize(link));
  }

  /**
   * An SVG link whose URL is in {@code xlink:href} is a link too, so it gets
   * the rels that one in {@code href} gets, in any case the policy allowed
   * the name in.
   */
  @Test
  void testLinkRelsOnSvgXlinkHref() {
    for (String name : new String[] { "xlink:href", "XLINK:HREF" }) {
      PolicyFactory nofollow = new HtmlPolicyBuilder()
          .allowElements("svg", "a")
          .allowAttributes("href", name, "target").onElements("a")
          .allowUrlProtocols("https")
          .requireRelNofollowOnLinks()
          .toFactory();
      PolicyFactory targetted = new HtmlPolicyBuilder()
          .allowElements("svg", "a")
          .allowAttributes(name, "target").onElements("a")
          .allowUrlProtocols("https")
          .toFactory();
      assertEquals(
          "<svg><a " + name + "=\"https://example.com/\" target=\"_blank\""
          + " rel=\"nofollow noopener noreferrer\">x</a>"
          + "<a href=\"https://example.com/\" target=\"_blank\""
          + " rel=\"nofollow noopener noreferrer\">y</a>"
          + "<a " + name + "=\"https://example.com/\""
          + " rel=\"nofollow\">z</a></svg>",
          nofollow.sanitize(
              "<svg><a " + name + "=\"https://example.com/\" target=_blank>x</a>"
              + "<a href=\"https://example.com/\" target=_blank>y</a>"
              + "<a " + name + "=\"https://example.com/\">z</a></svg>"),
          name);
      assertEquals(
          "<svg><a " + name + "=\"https://example.com/\" target=\"_blank\""
          + " rel=\"noopener noreferrer\">x</a></svg>",
          targetted.sanitize(
              "<svg><a " + name + "=\"https://example.com/\" target=_blank>x"
              + "</a></svg>"),
          name);
      // An anchor with neither is not a link and gets no rel.
      assertEquals(
          "<svg><a target=\"_blank\">x</a></svg>",
          nofollow.sanitize("<svg><a target=_blank>x</a></svg>"),
          name);
    }
  }

  @Test
  void testLinkRelsWhenRelPresent() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href").onElements("a")
        .allowAttributes("rel").onElements("a")
        .allowAttributes("target").onElements("a")
        .allowStandardUrlProtocols()
        .requireRelNofollowOnLinks()
        .toFactory();

    assertEquals(
        ""
        + "<a rel=\"external nofollow noopener noreferrer\""
        + " target=\"_blank\" href=\"http://example.com/\">eg</a>",

        pf.sanitize(
            "<a rel=external target=_blank href=http://example.com/>eg</a>"));

    assertEquals(
        ""
        + "<a rel=\"external nofollow noopener noreferrer\""
        + " target=\"windowname\" href=\"//example.com/\">eg</a>",

        pf.sanitize(
            "<A REL=external TARGET=windowname HREF=//example.com/ >eg</A>"
            ));
  }

  @Test
  void testRelLinksWhenRelIsPartOfData() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href").onElements("a")
        .allowAttributes("rel").onElements("a")
        .allowAttributes("target").onElements("a")
        .allowStandardUrlProtocols()
        .toFactory();
    String toSanitize = "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"https://google.com\">test</a>";
    assertEquals(toSanitize, pf.sanitize(toSanitize));
  }

  @Test
  void testRelLinksWithDuplicateRels() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href").onElements("a")
        .allowAttributes("rel").onElements("a")
        .allowAttributes("target").onElements("a")
        .allowStandardUrlProtocols()
        .toFactory();
    assertEquals("<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"https://google.com\">test</a>", pf.sanitize("<a target=\"_blank\" rel=\"noopener noreferrer noreferrer\" href=\"https://google.com\">test</a>"));
  }

  @Test
  void testRelLinksWithDuplicateRelsRequired() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href").onElements("a")
        .allowAttributes("rel").onElements("a")
        .allowAttributes("target").onElements("a")
        .allowStandardUrlProtocols()
        .requireRelsOnLinks("noreferrer")
        .toFactory();
    assertEquals("<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"https://google.com\">test</a>", pf.sanitize("<a target=\"_blank\" rel=\"noopener noreferrer noreferrer\" href=\"https://google.com\">test</a>"));
  }

  @Test
  void testFailFastOnSpaceSeparatedStrings() {
    // Should be ("nofollow", "noreferrer")
    assertThrows(
        IllegalArgumentException.class,
        () -> new HtmlPolicyBuilder().requireRelsOnLinks("nofollow noreferrer"));
    assertThrows(
        IllegalArgumentException.class,
        () -> new HtmlPolicyBuilder().skipRelsOnLinks("nofollow noreferrer"));
  }

  @Test
  void testEmptyDefaultLinkRelsSet() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href", "target").onElements("a")
        .allowStandardUrlProtocols()
        .skipRelsOnLinks("noopener", "noreferrer")
        .toFactory();

    assertEquals(
        "<a href=\"http://example.com\" target=\"_blank\">eg</a>",
        pf.sanitize("<a href=\"http://example.com\" target=\"_blank\">eg</a>"));
  }

  @Test
  void testRequireAndSkipRels() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href", "target").onElements("a")
        .allowStandardUrlProtocols()
        .requireRelsOnLinks("noreferrer")
        .skipRelsOnLinks("noopener", "noreferrer")
        .toFactory();

    assertEquals(
            "<a href=\"http://example.com\" target=\"_blank\">eg</a>",
            pf.sanitize("<a href=\"http://example.com\" target=\"_blank\">eg</a>"));

    assertEquals(
            "<a href=\"http://example.com\" target=\"_blank\">eg</a>",
            pf.sanitize("<a href=\"http://example.com\" rel=noreferrer target=\"_blank\">eg</a>"));

    assertEquals(
            "<a href=\"http://example.com\" target=\"_blank\">eg</a>",
            pf.sanitize("<a href=\"http://example.com\" rel=noopener target=\"_blank\">eg</a>"));
  }

  @Test
  void testSkipAndRequireRels() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href", "target").onElements("a")
        .allowStandardUrlProtocols()
        .skipRelsOnLinks("noopener", "noreferrer")
        .requireRelsOnLinks("noreferrer")
        .toFactory();

    assertEquals(
            "<a href=\"http://example.com\" target=\"_blank\" rel=\"noreferrer\">eg</a>",
            pf.sanitize("<a href=\"http://example.com\" target=\"_blank\">eg</a>"));

    assertEquals(
            "<a href=\"http://example.com\" target=\"_blank\" rel=\"noreferrer\">eg</a>",
            pf.sanitize("<a href=\"http://example.com\" rel=noreferrer target=\"_blank\">eg</a>"));

    assertEquals(
            "<a href=\"http://example.com\" target=\"_blank\" rel=\"noreferrer\">eg</a>",
            pf.sanitize("<a href=\"http://example.com\" rel=noopener target=\"_blank\">eg</a>"));
  }

  @Test
  void testOverflowWrap() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("span")
        .allowStyling(CssSchema.union(CssSchema.DEFAULT, CssSchema.withProperties(j8().listOf("overflow-wrap"))))
        .toFactory();

    assertEquals(
        "<span style=\"overflow-wrap:anywhere\">Something</span>",
        pf.sanitize("<span style=\"overflow-wrap: anywhere\">Something</span>"));

    assertEquals(
        "<span style=\"overflow-wrap:inherit\">Something</span>",
        pf.sanitize("<span style=\"overflow-wrap: inherit\">Something</span>"));

    assertEquals(
        "Something",
        pf.sanitize("<span style=\"overflow-wrap: something\">Something</span>"));
  }

  @Test
  void testOverflowWrapNotAllowed() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("span")
        .allowStyling()
        .toFactory();

    assertEquals(
        "Something",
        pf.sanitize("<span style=\"overflow-wrap: anywhere\">Something</span>"));
  }

  @Test
  void testExplicitRelsSkip() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href", "target", "rel").onElements("a")
        .allowStandardUrlProtocols()
        .skipRelsOnLinks("noopener", "noreferrer")
        .toFactory();

    assertEquals(
        "<a href=\"http://example.com\" target=\"_blank\">text</a>",
        pf.sanitize(
            "<a href=\"http://example.com\" target=\"_blank\""
            + " rel=\"noopener\">text</a>"));
    assertEquals(
        "<a href=\"http://example.com\" target=\"_blank\">text</a>",
        pf.sanitize(
            "<a href=\"http://example.com\" target=\"_blank\""
            + " rel=\"noreferrer noopener\">text</a>"));
    assertEquals(
        "<a href=\"http://example.com\" target=\"_blank\" rel=\"nofoo nobar nobaz\">text</a>",
        pf.sanitize(
            "<a href=\"http://example.com\" target=\"_blank\""
            + " rel=\"nofoo noopener nobar  NOREFERRER nobaz \">text</a>"));
  }

  @Test
  void testScopingExitInNoContent() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td", "noscript")
        .toFactory();

    assertEquals(
        "<table><tr><td>foo<noscript></noscript></td><td>bar</td></tr></table>",
        pf.sanitize("<table><tr><td>foo<noscript></table></noscript><td>bar"));

  }

  @Test
  void testIssue80() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td", "tbody")
        .toFactory();

    assertEquals(
        "<table><tbody>"
        + "<tr><td>td1</td><td>td2</td></tr>"
        + "<tr><td>new line</td></tr>"
        + "</tbody></table>",
        pf.sanitize(
            "<table><tbody>"
            + "<tr><td>td1</td><td>td2</tr>"
            + "<td>new line</tbody></table>"));
  }

  @Test
  void testDirLi() {
    assertEquals(
        "<dir compact=\"compact\"><li>something</li></dir>",
        apply(
            new HtmlPolicyBuilder()
            .allowElements("dir", "li", "ul")
            .allowAttributes("compact").onElements("dir"),
            "<dir compact=\"compact\"><li>something</li></dir>"));
  }

  @Test
  void testDisallowTextIn() {
    HtmlPolicyBuilder sharedPolicyBuilder = new HtmlPolicyBuilder()
        .allowElements("div")
        .allowAttributes("style").onElements("div");

    PolicyFactory allowPolicy = sharedPolicyBuilder.toFactory();
    assertEquals("<div style=\"color:red\">Some Text</div>",
        allowPolicy.sanitize("<div style=\"color:red\">Some Text</div>"));

    PolicyFactory disallowTextPolicy =
        sharedPolicyBuilder.disallowTextIn("div").toFactory();
    assertEquals("<div style=\"color:red\"></div>",
        disallowTextPolicy.sanitize(
            "<div style=\"color:red\">Some Text</div>"));
  }

  @Test
  void testDisallowAttribute() {
    HtmlPolicyBuilder sharedPolicyBuilder = new HtmlPolicyBuilder()
        .allowElements("div", "p")
        .allowAttributes("style").onElements("div", "p");

    PolicyFactory allowPolicy = sharedPolicyBuilder.toFactory();
    assertEquals(
        "<p style=\"color:red\">Some</p><div style=\"color:red\">Text</div>",
            allowPolicy.sanitize(
                "<p style=\"color:red\">Some</p><div style=\"color:red\">Text</div>"));

    PolicyFactory disallowTextPolicy =
        sharedPolicyBuilder.disallowAttributes("style").onElements("p").toFactory();
    assertEquals("<p>Some</p><div style=\"color:red\">Text</div>",
        disallowTextPolicy.sanitize(
            "<p style=\"color:red\">Some</p><div style=\"color:red\">Text</div>"));
  }

  /**
   * A style attribute allowed on some elements is vetted like one allowed
   * globally when neither a schema nor a policy of the author's vets it.
   */
  @Test
  void testStyleOnElementsWithoutASchemaIsVetted() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("div", "p")
        .allowAttributes("style").onElements("div")
        .allowOnlyRelativeUrls()
        .toFactory();
    String[][] cases = {
        { "color:red", " style=\"color:red\"" },
        { "position:fixed;top:0;left:0;width:100%;height:100%;z-index:9999",
          " style=\"width:100%;height:100%\"" },
        { "background:url(https://attacker.example/x)", "" },
        { "background-image:url(/local.png)", "" },
        { "display:none", "" },
        { "behavior:url(x.htc);-moz-binding:url(x.xml#x)", "" },
        { "width:expression(alert(1))", "" },
        { "}</style><script>alert(1)</script>", "" },
    };
    for (String[] c : cases) {
      assertEquals(
          "<div" + c[1] + ">x</div><p>y</p>",
          p.sanitize("<div style=\"" + c[0] + "\">x</div>"
                     + "<p style=\"" + c[0] + "\">y</p>"),
          c[0]);
    }
  }

  /** A schema or policy the author names is used in place of the default. */
  @Test
  void testStyleOnElementsKeepsTheAuthorsOwnVetting() {
    String html = "<div style=\"display:none;color:red\">x</div>";
    CssSchema display = CssSchema.withProperties(Arrays.asList("display"));
    assertEquals(
        "<div style=\"display:none\">x</div>",
        new HtmlPolicyBuilder().allowElements("div")
            .allowAttributes("style").onElements("div")
            .allowStyling(display).toFactory().sanitize(html));
    assertEquals(
        "<div style=\"display:none\">x</div>",
        new HtmlPolicyBuilder().allowElements("div")
            .allowAttributes("style").matching(display.toAttributePolicy())
            .onElements("div").toFactory().sanitize(html));
    assertEquals(
        html,
        new HtmlPolicyBuilder().allowElements("div")
            .allowAttributes("style")
            .matching(Pattern.compile("display:none;color:red"))
            .onElements("div").toFactory().sanitize(html));
  }

  /** URLs in a style with no schema still need allowUrlsInStyles. */
  @Test
  void testStyleOnElementsWithoutASchemaVetsUrls() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("div")
        .allowAttributes("style").onElements("div")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowUrlProtocols("https")
        .toFactory();
    assertEquals(
        "<div style=\"background-image:url(&#39;https://example.com/i&#39;)\">"
        + "x</div><div>y</div>",
        p.sanitize(
            "<div style=\"background-image:url(https://example.com/i)\">x</div>"
            + "<div style=\"background-image:url(javascript:alert%281%29)\">y"
            + "</div>"));
  }

  /** A pattern that runs out of stack on a long value rejects the value. */
  @Test
  void testPatternThatRecursesRejectsLongValues() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("span")
        .allowAttributes("class").matching(Pattern.compile("(?:[a-z]|-|_| )*"))
        .onElements("span")
        .toFactory();
    assertEquals(
        "<span class=\"a-b c\">x</span>",
        p.sanitize("<span class=\"a-b c\">x</span>"));
    char[] longValue = new char[1 << 20];
    Arrays.fill(longValue, 'a');
    // A span left without attributes is dropped too.
    assertEquals(
        "x",
        p.sanitize("<span class=\"" + new String(longValue) + "\">x</span>"));
  }

  /** However the author's policy comes to recurse, the value is rejected. */
  @Test
  void testAttributePolicyThatRunsOutOfStackRejectsTheValue() {
    Pattern recursive = Pattern.compile("(?:[a-z]|-|_| )*");
    char[] chars = new char[1 << 20];
    Arrays.fill(chars, 'a');
    String longValue = new String(chars);
    AttributePolicy matcher = (elementName, attributeName, value) ->
        recursive.matcher(value).matches() ? value : null;

    PolicyFactory[] titles = {
        new HtmlPolicyBuilder().allowElements("div")
            .allowAttributes("title").matching(recursive.asPredicate())
            .onElements("div").toFactory(),
        new HtmlPolicyBuilder().allowElements("div")
            .allowAttributes("title").matching(matcher)
            .onElements("div").toFactory(),
        new HtmlPolicyBuilder().allowElements("div")
            .allowAttributes("title").matching(matcher)
            .globally().toFactory(),
    };
    for (PolicyFactory p : titles) {
      assertEquals(
          "<div title=\"ab\">x</div>",
          p.sanitize("<div title=\"ab\">x</div>"));
      List<String> discarded = new ArrayList<>();
      assertEquals(
          "<div>x</div><div title=\"b\">y</div>",
          p.sanitize(
              "<div title=\"" + longValue + "\">x</div>"
              + "<div title=\"b\">y</div>",
              new HtmlChangeListener<List<String>>() {
                public void discardedTag(List<String> out, String name) {
                  out.add("<" + name + ">");
                }

                public void discardedAttributes(
                    List<String> out, String tagName, String... names) {
                  out.add(tagName + " " + String.join(" ", names));
                }
              },
              discarded));
      assertEquals(Arrays.asList("div title"), discarded);
    }

    PolicyFactory urls = new HtmlPolicyBuilder()
        .allowElements("div")
        .allowAttributes("style").onElements("div")
        .allowUrlsInStyles(matcher)
        .toFactory();
    assertEquals(
        "<div>x</div>",
        urls.sanitize(
            "<div style=\"background-image:url(" + longValue + ")\">x</div>"));
    // That value is too long to reach the author's policy.  This one does.
    int[] calls = new int[1];
    AttributePolicy recursing = new AttributePolicy() {
      public @Nullable String apply(
          String elementName, String attributeName, String value) {
        ++calls[0];
        return apply(elementName, attributeName, value);
      }
    };
    PolicyFactory[] recursingUrls = {
        new HtmlPolicyBuilder().allowElements("div")
            .allowAttributes("style").onElements("div")
            .allowUrlProtocols("https").allowUrlsInStyles(recursing)
            .toFactory(),
        new HtmlPolicyBuilder().allowElements("div")
            .allowStyling()
            .allowUrlProtocols("https").allowUrlsInStyles(recursing)
            .toFactory(),
    };
    for (PolicyFactory p : recursingUrls) {
      calls[0] = 0;
      assertEquals(
          "<div>x</div><div style=\"color:red\">y</div>",
          p.sanitize(
              "<div style=\"background-image:url(https://e.com/a)\">x</div>"
              + "<div style=\"color:red\">y</div>"));
      assertTrue(calls[0] > 1);
    }

    PolicyFactory element = new HtmlPolicyBuilder()
        .allowElements(
            (name, attrs) -> attrs.stream().allMatch(
                s -> recursive.matcher(s).matches()) ? name : null,
            "div")
        .allowAttributes("title").onElements("div")
        .toFactory();
    assertEquals(
        "x<div title=\"b\">y</div>",
        element.sanitize(
            "<div title=\"" + longValue + "\">x</div>"
            + "<div title=\"b\">y</div>"));
  }

  /**
   * The renderer elides a form feed, so a {@code <} before one, in the text
   * of an element written as it is, must not wait for a name to follow it.
   */
  @Test
  void testElidedSpaceDoesNotHideATagInLiteralText() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("title", "style")
        .allowTextIn("title", "style")
        .toFactory();
    for (String gap : new String[] {
        "\f", "\f\f", "\0", "\u000b", "\f\0", "\ufffe", "\ud800", "\u007f",
        "",
    }) {
      String[][] chunkings = {
          { "<" + gap + "/title", ">", "<" + gap + "img src=x onerror=f() ",
            ">" },
          { "<", gap + "/title", ">", "<", gap, "img src=x onerror=f() ", ">" },
          { "<" + gap, "/title>", "<" + gap, "img src=x onerror=f() >" },
          { "<" + gap + "/title><" + gap + "img src=x onerror=f() >" },
          // A dropped tag between the '<' and the rest.
          { "<" + gap + "<b>/title><" + gap + "<b>img src=x onerror=f() >" },
          { "<" + gap + "<b>", "/title>", "<" + gap + "<b>",
            "img src=x onerror=f() >" },
          { "</" + gap + "<b>title><" + gap + "i<b>mg src=x onerror=f() >" },
          { "<" + gap + "/" + gap + "ti" + gap + "<b>tle>" },
          { "<" + gap + "img<b> src=x onerror=f() >" },
          { "<" + gap + "<" + gap + "<b>/title>" },
      };
      for (String[] chunks : chunkings) {
        StringBuilder sb = new StringBuilder();
        HtmlSanitizer.Policy policy = p.apply(
            HtmlStreamRenderer.create(sb, Handler.DO_NOTHING));
        policy.openDocument();
        policy.openTag("title", new ArrayList<>());
        policy.openTag("style", new ArrayList<>());
        for (String chunk : chunks) { policy.text(chunk); }
        policy.closeTag("style");
        policy.closeTag("title");
        policy.closeDocument();
        String out = sb.toString();
        String message = Arrays.toString(chunks) + " gave " + out;
        assertFalse(out.contains("<img"), message);
        assertTrue(out.endsWith("</style></title>"), message);
        assertEquals(
            out.lastIndexOf("</title"), out.indexOf("</title"), message);
      }
    }
    // A space that the output keeps still lets the '<' stay.
    assertEquals(
        "<style>a < b</style>", p.sanitize("<style>a < b</style>"));
  }

  @Test
  void testCreativeCSSStyling() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("p")
        .allowAttributes("style").onElements("p").allowStyling().toFactory();

    assertEquals("<p>Some</p>",
            policy.sanitize("<p style=\"{display:none\">Some</p>"));

    assertEquals("<p style=\"color:red\">Some</p>",
            policy.sanitize("<p style=\"{display:none;};color:red\">Some</p>"));

    assertEquals("<p style=\"color:red\">Some</p>",
            policy.sanitize("<p style=\"{display:none;}color:red\">Some</p>"));

    assertEquals("<p style=\"color:red\">Some</p>",
            policy.sanitize("<p style=\"display:none }; color:red\">Some</p>"));

    assertEquals("<p style=\"color:red\">Some</p>",
            policy.sanitize("<p style=\"{display:none;}}color:red\">Some</p>"));
  }

  @Test
  void testScriptTagWithCommentBlockContainingHtmlCommentEnd() {
    PolicyFactory scriptSanitizer = new HtmlPolicyBuilder()
        // allow scripts of type application/json
        .allowElements(
            (elementName, attrs) -> {
              int typeIndex = attrs.indexOf("type");
              if (typeIndex < 0 || attrs.size() < typeIndex + 1
                  || !attrs.get(typeIndex + 1).equals("application/json")) {
                return null;
              }
              return elementName;
            },
            "script")
        // allow contents in this script tag
        .allowTextIn("script")
        // keep type attribute in application/json script tag
        .allowAttributes("type").matching(true, j8().setOf("application/json")).onElements("script")
        .toFactory();

    String mismatchedHtmlComments = "<script type=\"application/json\">\n" +
            "<!--\n" +
            "{\"field\":\"-->\"}\n" +
            "// -->\n" +
            "</script>";
    assertEquals(
        "<script type=\"application/json\"></script>",
        scriptSanitizer.sanitize(mismatchedHtmlComments));

    String htmlMetaCharsEscaped = "<script type=\"application/json\">\n" +
        "<!--\n" +
        "{\"field\":\"--\\u003c\"}\n" +
        "// -->\n" +
        "</script>";
    assertEquals(
        htmlMetaCharsEscaped,
        scriptSanitizer.sanitize(htmlMetaCharsEscaped));
  }

  @Test
  void testNoscriptInAttribute() {
    PolicyFactory pf = new HtmlPolicyBuilder()
        .allowElements("img", "p", "noscript")
        .allowAttributes("title").globally()
        .allowAttributes("img").onElements("img")
        .toFactory();

    assertEquals(
        "<noscript>"
        + "<p title=\"&lt;/noscript&gt;&lt;img src&#61;x onerror&#61;alert(1)&gt;\">"
        + "</p>"
        + "</noscript>",
        pf.sanitize(
            "<noscript><p title=\"</noscript><img src=x onerror=alert(1)>\">"));
  }

  @Test
  void testTableStructure() {
    String input =
        "<TABLE>"
        + "<TR><TD>Foo<TD>Bar"
        + "<TR><TH>Baz<TH>Boo<TH>Far<TH>Faz"
        + "<TR><TD>Oink<TD>Doink<TD>Poink<TD>Toink";
    String sanitized = Sanitizers.TABLES.sanitize(input);
    assertEquals(
            ("<table><tbody>"
             + "<tr><td>Foo</td><td>Bar</td></tr>"
             + "<tr><th>Baz</th><th>Boo</th><th>Far</th><th>Faz</th></tr>"
             + "<tr><td>Oink</td><td>Doink</td><td>Poink</td><td>Toink</td></tr>"
             + "</tbody></table>"),
        sanitized);
  }

  @Test
  void testSvgNames() {
    PolicyFactory policyFactory = new HtmlPolicyBuilder()
            .allowElements("svg", "animateColor")
            .allowAttributes("viewBox").onElements("svg")
            .toFactory();
    String svg = "<svg viewBox=\"0 0 0 0\"><animateColor></animateColor></svg>";
    assertEquals(svg, policyFactory.sanitize(svg));
  }

  @Test
  void testRawTextElementsInsideForeignContent() {
    PolicyFactory policyFactory = new HtmlPolicyBuilder()
            .allowElements("svg", "math", "style")
            .allowTextIn("style")
            .toFactory();
    // Outside svg/math, style content is raw text and is emitted verbatim.
    assertEquals(
        "<style>a &amp; b</style>",
        policyFactory.sanitize("<style>a &amp; b</style>"));
    // Inside svg/math, browsers decode character references in style content,
    // so it is escaped once, not twice.
    assertEquals(
        "<svg><style>a &amp; b &lt;c&gt;</style></svg>",
        policyFactory.sanitize("<svg><style>a &amp; b &lt;c&gt;</style></svg>"));
    assertEquals(
        "<math><style>a &amp; b</style></math>",
        policyFactory.sanitize("<math><style>a &amp; b</style></math>"));
    assertEquals(
        "<svg><style>a &amp; b</style></svg><style>c &amp; d</style>",
        policyFactory.sanitize(
            "<svg><style>a &amp; b</style></svg><style>c &amp; d</style>"));
  }

  @Test
  void testTextareaIsNotTextArea() {
    String input = "<textarea>x</textarea><textArea>y</textArea>";
    PolicyFactory textareaPolicy = new HtmlPolicyBuilder().allowElements("textarea").toFactory();
    PolicyFactory textAreaPolicy = new HtmlPolicyBuilder().allowElements("textArea").toFactory();
    assertEquals("<textarea>x</textarea>y", textareaPolicy.sanitize(input));
    assertEquals("x<textArea>y</textArea>", textAreaPolicy.sanitize(input));
  }

  @Test
  void testHtmlPolicyBuilderDefinitionWithNoAttributesDefinedGlobally() {
    // Does not crash with a runtime exception
    new HtmlPolicyBuilder().allowElements().allowAttributes().globally().toFactory();
  }

  @Test
  void testCSSTextAlign() {
    HtmlPolicyBuilder builder = new HtmlPolicyBuilder();
    PolicyFactory factory = builder.allowElements("span")
        .allowAttributes("style").onElements("span").allowStyling()
        .toFactory();

    // Every value text-align accepts: the keywords from the CSS Text spec
    // followed by the CSS-wide keywords, which are valid on any property.
    for (String value
         : new String[] {
             "center", "end", "inherit", "justify", "justify-all",
             "match-parent", "start", "left", "right", "initial", "revert",
             "revert-layer", "unset" }) {
      String toSanitize = "<span style=\"text-align:" + value + "\">x</span>";
      assertEquals(toSanitize, factory.sanitize(toSanitize), value);
    }

    String toSanitizeTextAlignFoo = "<span style=\"text-align:foo\">foo</span>";
    assertEquals("foo", factory.sanitize(toSanitizeTextAlignFoo));
  }

  @Test
  void testCSSWideKeywords() {
    HtmlPolicyBuilder builder = new HtmlPolicyBuilder();
    PolicyFactory factory = builder.allowElements("span")
        .allowAttributes("style").onElements("span").allowStyling()
        .toFactory();

    // Not just text-align: the CSS-wide keywords reset any property.
    for (String property
         : new String[] { "color", "font-size", "text-decoration" }) {
      for (String keyword
           : new String[] {
               "inherit", "initial", "revert", "revert-layer", "unset" }) {
        String toSanitize =
            "<span style=\"" + property + ":" + keyword + "\">x</span>";
        assertEquals(
            toSanitize, factory.sanitize(toSanitize), property + ":" + keyword);
      }
    }

    // They are whole values, not arguments to a function, so inside rgb(...)
    // "initial" is dropped like any other word the function does not take.
    assertEquals(
        factory.sanitize("<span style=\"color:rgb(foo,0,0)\">x</span>"),
        factory.sanitize("<span style=\"color:rgb(initial,0,0)\">x</span>"));
  }

  @Test
  void testCSSFontSize() {
    HtmlPolicyBuilder builder = new HtmlPolicyBuilder();
    PolicyFactory factory = builder.allowElements("span")
        .allowAttributes("style").onElements("span").allowStyling()
        .toFactory();
    String toSanitizeXXXLarge = "the <span style=\"font-size:xxx-large\">large</span> formatting issue with chrome";
    assertEquals(toSanitizeXXXLarge, factory.sanitize(toSanitizeXXXLarge));

    String toSanitizeMedium = "the <span style=\"font-size:medium\">medium</span> formatting issue with chrome";
    assertEquals(toSanitizeMedium, factory.sanitize(toSanitizeMedium));
  }

  @Test
  void testCSSChildCombinator() {
    HtmlPolicyBuilder builder = new HtmlPolicyBuilder();

    PolicyFactory factory = builder.allowElements("span","style","h1").allowTextIn("style","h1")
        .allowAttributes("type").onElements("style").allowStyling()
        .toFactory();

    String toSanitize = "<style type=\"text/css\">\n"
        + "<!--\n"
        + ".hdg-1 {\n"
        + "width:100%;\n"
        + "}\n"
        + "\n"
        + ".hdg-1>._inner {\n"
        + "background-color: #999;\n"
        + "}\n"
        + "-->\n"
        + "</style>\n"
        + "<h1>Test</h1>\n"
        + "\n"
        + "<style>\n"
        + "<!--\n"
        + ".hdg-1 {\n"
        + "width:100%;\n"
        + "}\n"
        + "\n"
        + ".hdg-1>._inner {\n"
        + "background-color: #666;\n"
        + "}\n"
        + "-->\n"
        + "</style>";
    assertEquals(toSanitize, factory.sanitize(toSanitize));
  }

  /** The input from #113: children of a template came out as its siblings. */
  @Test
  void testTemplateKeepsItsChildren() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("template", "b", "a")
        .allowAttributes("id").onElements("template")
        .allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols();
    assertEquals(
        "<template id=\"something\"><b>"
        + "<a href=\"https://www.google.com\"> google </a></b></template>",
        apply(
            b,
            "<template id=\"something\"><b>"
            + "<a href=https://www.google.com> google </a></b></template>"));
  }

  /**
   * The javadoc of {@link HtmlPolicyBuilder#disallowTextIn} names
   * {@code <template>} as the element it exists for.  While the tables said a
   * template could hold no text, the balancer moved the text out before the
   * policy could suppress it.
   */
  @Test
  void testDisallowTextInTemplate() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("template", "h1")
        .disallowTextIn("template");
    assertEquals(
        "<h1>allowed text</h1><template></template>",
        apply(b, "<h1>allowed text</h1><template>excluded-text</template>"));
  }

  /**
   * The text gate was set from the last tag alone, so a dropped tag inside an
   * element whose content is never shown reset it and let the content
   * through.  Text now belongs to the nearest enclosing element the policy
   * kept, and a dropped element in between suppresses it only if its content
   * is never shown.  Regression test for #444.
   */
  @Test
  void testDroppedTagInsideSuppressedContentDoesNotResetTheTextGate() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("h1", "div");
    assertEquals("", apply(b, "<noscript>text</noscript>"));
    assertEquals("", apply(b, "<noscript><b>text</b></noscript>"));
    assertEquals("", apply(b, "<noscript><b>a</b>b</noscript>"));
    // A dropped void element never goes on the stack, so it must not reset
    // the gate either.
    assertEquals("", apply(b, "<noscript><img>text</noscript>"));
    assertEquals(
        "<div>z</div>",
        apply(b, "<div><object><b>x</b>y</object>z</div>"));
    // A kept element inside is a text container in its own right.
    assertEquals(
        "<div>shown</div>",
        apply(b, "<noscript><div>shown</div></noscript>"));
  }

  /**
   * The same slip seen through {@code disallowTextIn}: a dropped {@code <p>}
   * between the text and the kept template reset the gate.  Part of #444.
   */
  @Test
  void testDisallowTextInReachesPastADroppedChild() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("template", "h1")
        .disallowTextIn("template");
    assertEquals(
        "<template></template>",
        apply(b, "<template><p>excluded-text</p></template>"));
    assertEquals(
        "<template><h1>shown</h1></template>",
        apply(b, "<template><h1>shown</h1></template>"));
  }

  /**
   * {@code disallowTextIn(x)} applies when the policy drops {@code x} too.
   * The builder used to discard the disallowed names when it compiled, so a
   * policy that disallowed both the template element and text in it still
   * emitted the template's text as bare text.  The policy and input are the
   * ones reported in #194.
   */
  @Test
  void testDisallowTextInAppliesToADroppedElement() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .disallowElements("template")
        .disallowTextIn("template")
        .allowElements("h1");
    assertEquals(
        "<h1>allowed text</h1>",
        apply(
            b,
            "<html><h1>allowed text</h1><template><p>excluded-text</p>"
            + "</template><script>script-text</script><html>"));
    // Text after the dropped element resumes.
    assertEquals("after", apply(b, "<template>hidden</template>after"));
    // Text inside an allowed element nested in the dropped one belongs to
    // that element, and is not affected.
    assertEquals(
        "<h1>shown</h1>",
        apply(b, "<template><h1>shown</h1></template>"));

    // An allowed element that is dropped for having no attributes is dropped
    // all the same, so the text in it goes too.
    HtmlPolicyBuilder noBareSpans = new HtmlPolicyBuilder()
        .allowElements("span")
        .allowAttributes("title").onElements("span")
        .disallowTextIn("span");
    assertEquals(
        "<span title=\"t\"></span>",
        apply(noBareSpans, "<span title=t>x</span>"));
    assertEquals("", apply(noBareSpans, "<span>x</span>"));
  }

  /**
   * {@code and} carries a {@code disallowTextIn} over from either factory,
   * unless the other allows text in that element: grants union under
   * {@code and}, as they do for elements and attributes.
   */
  @Test
  void testAndCombinesDisallowedTextContainers() {
    PolicyFactory headings = new HtmlPolicyBuilder()
        .allowElements("h1").toFactory();
    PolicyFactory noTemplateText = new HtmlPolicyBuilder()
        .disallowTextIn("template").toFactory();
    String html = "<h1>a</h1><template>hidden</template>";
    assertEquals("<h1>a</h1>hidden", headings.sanitize(html));
    assertEquals("<h1>a</h1>", headings.and(noTemplateText).sanitize(html));
    assertEquals("<h1>a</h1>", noTemplateText.and(headings).sanitize(html));

    PolicyFactory templates = new HtmlPolicyBuilder()
        .allowElements("template").toFactory();
    assertEquals(
        "<h1>a</h1><template>hidden</template>",
        headings.and(noTemplateText).and(templates).sanitize(html));

    // Disallowing the element in one factory grants nothing, so it does not
    // cancel the other factory's disallowTextIn.
    PolicyFactory noDivs = new HtmlPolicyBuilder()
        .disallowElements("div").toFactory();
    PolicyFactory noDivText = new HtmlPolicyBuilder()
        .disallowTextIn("div").toFactory();
    assertEquals("", noDivText.and(noDivs).sanitize("<div>hidden</div>"));
    assertEquals("", noDivs.and(noDivText).sanitize("<div>hidden</div>"));
  }

  /**
   * Allowing an element allows text in it unless something disallows the
   * element, whichever call comes first.  An element allowed and then
   * disallowed used to keep the grant, which cancelled the other factory's
   * {@code disallowTextIn}.  An explicit {@code allowTextIn} or
   * {@code disallowTextIn} decides in every order, the last one if there are
   * several.
   */
  @Test
  void testImplicitTextGrantDoesNotDependOnCallOrder() {
    PolicyFactory noText = new HtmlPolicyBuilder()
        .disallowTextIn("p").toFactory();
    String html = "<p>x</p>";
    // Every sequence of up to four of the calls: + and - allow and disallow
    // the element, T and t allow and disallow text in it.
    List<String> sequences = new ArrayList<>();
    sequences.add("");
    for (int i = 0; i < sequences.size(); ++i) {
      String calls = sequences.get(i);
      if (calls.length() < 4) {
        for (char call : "+-Tt".toCharArray()) { sequences.add(calls + call); }
      }
      HtmlPolicyBuilder b = new HtmlPolicyBuilder();
      Boolean explicit = null;
      for (char call : calls.toCharArray()) {
        switch (call) {
          case '+': b.allowElements("p"); break;
          case '-': b.disallowElements("p"); break;
          case 'T': b.allowTextIn("p"); explicit = true; break;
          default: b.disallowTextIn("p"); explicit = false; break;
        }
      }
      PolicyFactory f = b.toFactory();
      boolean kept = calls.indexOf('+') >= 0 && calls.indexOf('-') < 0;
      String open = kept ? "<p>" : "";
      String close = kept ? "</p>" : "";
      // Text in an element that is dropped stays unless it is disallowed.
      boolean text = explicit == null || explicit;
      assertEquals(open + (text ? "x" : "") + close, f.sanitize(html), calls);
      // Only a grant cancels the other factory's disallowTextIn.
      boolean grant = explicit != null ? explicit : kept;
      String want = open + (grant ? "x" : "") + close;
      assertEquals(want, f.and(noText).sanitize(html), calls);
      assertEquals(want, noText.and(f).sanitize(html), calls);
    }
  }

  /** Calls after {@code toFactory} count for the next factory only. */
  @Test
  void testImplicitTextGrantOfAReusedBuilder() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("p");
    PolicyFactory noText = new HtmlPolicyBuilder()
        .disallowTextIn("p").toFactory();
    PolicyFactory before = b.toFactory();
    PolicyFactory after = b.disallowElements("p").toFactory();
    assertEquals("<p>x</p>", before.and(noText).sanitize("<p>x</p>"));
    assertEquals("", after.and(noText).sanitize("<p>x</p>"));
  }

  /**
   * A kept element is judged by the name it was kept under, so a policy that
   * renames {@code span} to {@code div} would otherwise honour
   * {@code disallowTextIn("span")} only when the span happened to be dropped.
   * The rule follows the name the author wrote.
   */
  @Test
  void testDisallowTextInFollowsARenamedElement() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "div", "span")
        .allowElements("div")
        .allowAttributes("title").onElements("span")
        .disallowTextIn("span");
    assertEquals(
        "<div title=\"t\"></div>", apply(b, "<span title=t>hi</span>"));
    assertEquals("", apply(b, "<span>hi</span>"));
    assertEquals("<div>hi</div>", apply(b, "<div>hi</div>"));
  }

  /**
   * Once a kept child closes, the text that follows it is still inside the
   * dropped element, and stays suppressed.  The old gate reset to the nearest
   * kept ancestor at every close tag, so that text leaked.
   */
  @Test
  void testSuppressionResumesAfterAKeptChildCloses() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("p");
    assertEquals("<p>b</p>", apply(b, "<noscript>a<p>b</p>c</noscript>"));
    // Text after the dropped element itself is unaffected.
    assertEquals("<p>b</p>d", apply(b, "<noscript>a<p>b</p>c</noscript>d"));
    assertEquals(
        "<p>b</p>",
        apply(
            b.disallowTextIn("template"), "<template>a<p>b</p>c</template>"));
  }

  /**
   * The other side of the gate following the nearest kept element: text inside
   * a dropped child of a kept element that cannot hold text itself is not
   * written straight into that element.  A browser would not keep text
   * directly inside a {@code <tr>} either: it foster-parents the text out of
   * the table.  The balancer closes the table's output ahead of such text, so
   * it is written beside the table rather than dropped, and the output is a
   * fixed point.  Policies that allow the cells are unaffected.
   */
  @Test
  void testTextInADroppedCellOfAKeptRowIsKeptBesideTheTable() {
    String table = "<table><tr><td>cell</td></tr></table>";
    String out = apply(
        new HtmlPolicyBuilder().allowElements("table", "tbody", "tr"), table);
    assertEquals("<table><tbody><tr></tr></tbody></table>cell", out);
    assertEquals(
        out,
        apply(new HtmlPolicyBuilder().allowElements("table", "tbody", "tr"),
              out));
    assertEquals(
        "<table><tbody><tr><td>cell</td></tr></tbody></table>",
        apply(
            new HtmlPolicyBuilder().allowElements("table", "tbody", "tr", "td"),
            table));
  }

  /**
   * Whether an element may hold text is said of the name the author wrote,
   * which is the name {@code allowElements(ElementPolicy, String...)} takes,
   * so a rename to a name the policy does not allow in its own right keeps
   * the text (#445).  The gate used to follow the emitted name, so the span
   * survived as an empty div.
   */
  @Test
  void testTextSurvivesARenameToAnUnallowedName() {
    assertEquals(
        "<div>hi</div>",
        apply(
            new HtmlPolicyBuilder()
                .allowElements((name, attrs) -> "div", "span")
                .allowWithoutAttributes("span"),
            "<span>hi</span>"));
    assertEquals(
        "<div>hi</div> <div>x<i>y</i>z</div>",
        apply(
            new HtmlPolicyBuilder()
                .allowElements((name, attrs) -> "div", "b")
                .allowElements("i"),
            "<b>hi</b> <b>x<i>y</i>z</b>"));
  }

  /**
   * {@code allowTextIn} takes the name the author wrote too, so it reaches a
   * renamed element, and without it the text of a raw-text element written
   * under that name stays out, whatever the policy renames it to.
   */
  @Test
  void testAllowTextInFollowsTheInputNameOfARenamedElement() {
    HtmlPolicyBuilder styleToDiv = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "div", "style");
    assertEquals(
        "<div></div>", apply(styleToDiv, "<style>a<b</style>"));
    assertEquals(
        "<div>a&lt;b</div>",
        apply(styleToDiv.allowTextIn("style"), "<style>a<b</style>"));
  }

  /**
   * A rename into an element whose content a browser reads literally is held
   * to the bar the builder sets for that name: text in a {@code style} needs
   * {@code allowTextIn("style")} whether the author wrote {@code <style>} or
   * a {@code <div>} the policy turned into one.  Otherwise a rename would be
   * a way to write raw stylesheet or script text without saying so.
   */
  @Test
  void testRenameIntoALiteralContentElementStillNeedsAllowTextInOnTheTarget() {
    HtmlPolicyBuilder divToStyle = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "style", "div");
    assertEquals(
        "<style></style>", apply(divToStyle, "<div>a{b:c}</div>"));
    assertEquals(
        "<style>a{b:c}</style>",
        apply(divToStyle.allowTextIn("style"), "<div>a{b:c}</div>"));
  }

  /** A nested kept element does not override a literal element's text gate. */
  @Test
  void testNestedElementInsideRenamedLiteralContentUsesOuterTextGate() {
    HtmlPolicyBuilder divToStyle = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "style", "div")
        .allowElements("b", "style");
    String html = "<div>a<b>bold</b>c</div><b>after</b>";

    assertEquals("<style></style><b>after</b>", apply(divToStyle, html));
    assertEquals(
        "<style>aboldc</style><b>after</b>",
        apply(divToStyle.allowTextIn("style"), html));
  }

  /**
   * A void element renamed to one that is not void is closed at once (#450).
   * The lexer never produces a close tag for {@code br}, and the balancer,
   * which also goes by the input name, never synthesizes one, so the renamed
   * element used to stay open until its parent closed and swallowed every
   * sibling after it.  Same result whether or not the target may hold text:
   * the text after the void element belongs to the paragraph.
   */
  @Test
  void testVoidElementRenamedToANonVoidOneIsClosedAtOnce() {
    String html = "<p>a<br>b<i>c</i>d</p><p>e</p>";
    assertEquals(
        "<p>a<span></span>bcd</p><p>e</p>",
        apply(
            new HtmlPolicyBuilder()
                .allowElements((name, attrs) -> "span", "br")
                .allowElements("p", "span"),
            html));
    assertEquals(
        "<p>a<span></span>bcd</p><p>e</p>",
        apply(
            new HtmlPolicyBuilder()
                .allowElements((name, attrs) -> "span", "br")
                .allowElements("p"),
            html));
  }

  /**
   * The balancer caps how deep the output nests, but it never counts a void
   * input element, so the phantom entries of #450 nested past the cap: three
   * hundred {@code <br>} renamed to {@code span} came out as three hundred
   * spans inside one another.
   */
  @Test
  void testVoidElementRenamedToANonVoidOneDoesNotNest() {
    StringBuilder html = new StringBuilder();
    StringBuilder expected = new StringBuilder();
    for (int i = 0; i < 300; ++i) {
      html.append("<br>");
      expected.append("<span></span>");
    }
    assertEquals(
        expected.toString(),
        apply(
            new HtmlPolicyBuilder()
                .allowElements((name, attrs) -> "span", "br")
                .allowElements("span"),
            html.toString()));
  }

  /**
   * The reverse rename, to a void element, has nothing to close in the
   * output, and the text after the void element belongs to the enclosing
   * container, as it does after a dropped element.  Text was disallowed in
   * the element by the name the author wrote, so that still holds.
   */
  @Test
  void testNonVoidElementRenamedToAVoidOne() {
    HtmlPolicyBuilder spanToBr = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "br", "span")
        .allowWithoutAttributes("span")
        .allowElements("p");
    assertEquals(
        "<p>x<br />yz</p>", apply(spanToBr, "<p>x<span>y</span>z</p>"));
    assertEquals(
        "<p>x<br />z</p>",
        apply(spanToBr.disallowTextIn("span"), "<p>x<span>y</span>z</p>"));
  }

  /**
   * The close tag of an element renamed to a void one pops that element and
   * nothing else.  Before #450 the policy pushed nothing for it, so the close
   * tag found the nearest open element of the same input name instead and
   * ended the outer span early, leaving {@code c} outside it.
   */
  @Test
  void testCloseTagOfAnElementRenamedToAVoidOnePopsOnlyThatElement() {
    HtmlPolicyBuilder classedSpanToBr = new HtmlPolicyBuilder()
        .allowElements(
            (name, attrs) -> attrs.isEmpty() ? "span" : "br", "span")
        .allowWithoutAttributes("span")
        .allowAttributes("class").onElements("span");
    assertEquals(
        "<span>a<br class=\"x\" />bc</span>",
        apply(classedSpanToBr, "<span>a<span class=x>b</span>c</span>"));
  }

  /**
   * A factory is typically parked in a static final for the life of the JVM,
   * so nothing it holds may point back at the throwaway builder.  The value
   * policies behind {@code matching(...)} used to be anonymous classes, and
   * each one captured the {@code AttributeBuilder}, and through it the whole
   * {@code HtmlPolicyBuilder} and its intermediate maps.
   */
  @Test
  void testFactoryDoesNotRetainBuilder() {
    PolicyFactory factory = new HtmlPolicyBuilder()
        .allowElements("a", "p", "span", "img")
        .allowAttributes("href").onElements("a")
        .allowAttributes("lang").matching(Pattern.compile("[a-z]{2}"))
            .globally()
        .allowAttributes("title").matching(v -> !v.isEmpty()).globally()
        .allowAttributes("align").matching(true, "left", "right")
            .onElements("p")
        .allowAttributes("dir").matching(false, j8().setOf("ltr", "rtl"))
            .globally()
        .allowAttributes("style").globally()
        .allowUrlProtocols("https")
        .allowTextIn("span")
        .requireRelNofollowOnLinks()
        .withPreprocessor(r -> r)
        .toFactory()
        .and(new HtmlPolicyBuilder()
            .allowAttributes("id").matching(Pattern.compile("[a-z]+"))
                .onElements("p")
            .toFactory());

    assertEquals(Collections.emptyList(), buildersReachableFrom(factory));
    assertEquals(
        Collections.emptyList(),
        buildersReachableFrom(
            Sanitizers.FORMATTING.and(Sanitizers.BLOCKS).and(Sanitizers.STYLES)
                .and(Sanitizers.LINKS).and(Sanitizers.TABLES)
                .and(Sanitizers.IMAGES)));
  }

  /**
   * Walks the object graph under root and returns a field path for every
   * builder found, so a regression names the field that leaked it.
   * Descends through arrays, collections, maps, and the fields of this
   * project's classes; JDK types such as strings and patterns are leaves.
   */
  private static List<String> buildersReachableFrom(Object root) {
    List<String> found = new ArrayList<>();
    Map<Object, Boolean> seen = new IdentityHashMap<>();
    walk(root, root.getClass().getSimpleName(), seen, found);
    return found;
  }

  private static void walk(
      Object o, String path, Map<Object, Boolean> seen, List<String> found) {
    if (o == null || seen.put(o, Boolean.TRUE) != null) { return; }
    if (o instanceof HtmlPolicyBuilder
        || o instanceof HtmlPolicyBuilder.AttributeBuilder) {
      found.add(path);
      return;
    }
    Class<?> c = o.getClass();
    if (c.isArray()) {
      if (!c.getComponentType().isPrimitive()) {
        for (int i = 0, n = Array.getLength(o); i < n; ++i) {
          walk(Array.get(o, i), path + "[" + i + "]", seen, found);
        }
      }
    } else if (o instanceof Map) {
      for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
        walk(e.getKey(), path + ".key", seen, found);
        walk(e.getValue(), path + "[" + e.getKey() + "]", seen, found);
      }
    } else if (o instanceof Iterable) {
      int i = 0;
      for (Object el : (Iterable<?>) o) {
        walk(el, path + "[" + i++ + "]", seen, found);
      }
    } else if (c.getName().startsWith("org.owasp.")) {
      for (Class<?> k = c; k != null && k.getName().startsWith("org.owasp.");
           k = k.getSuperclass()) {
        for (Field f : k.getDeclaredFields()) {
          if (Modifier.isStatic(f.getModifiers())
              || f.getType().isPrimitive()) {
            continue;
          }
          f.setAccessible(true);
          Object v;
          try {
            v = f.get(o);
          } catch (IllegalAccessException ex) {
            throw new AssertionError(path + "." + f.getName(), ex);
          }
          walk(v, path + "." + f.getName(), seen, found);
        }
      }
    }
  }

  /**
   * Browsers follow {@code xlink:href} on SVG links as they follow
   * {@code href}, so it gets the same URL protocol guard: a policy that
   * allows it under {@code allowUrlProtocols} drops a javascript: URL in it
   * while keeping an allowed one.
   */
  @Test
  void testXlinkHrefIsAUrlAttribute() {
    HtmlPolicyBuilder svgLinks = new HtmlPolicyBuilder()
        .allowElements("svg", "a", "use", "image", "rect")
        .allowAttributes("xlink:href", "href").onElements("a", "use", "image")
        .allowAttributes("width", "height").onElements("rect")
        .allowUrlProtocols("http", "https");

    assertEquals(
        "<svg><rect width=\"300\" height=\"120\"></rect></svg>",
        apply(svgLinks,
              "<svg><a xlink:href=\"javascript:alert(1)\">"
              + "<rect width=\"300\" height=\"120\"/></a></svg>"));
    for (String hostile : new String[] {
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        " javascript:alert(1)",
        "java&#x09;script:alert(1)",
        "&#106;avascript:alert(1)",
        "javascript&colon;alert(1)",
        "vbscript:msgbox(1)",
        "data:text/html,<script>alert(1)</script>",
        "data:image/svg+xml,<svg onload=alert(1)>",
    }) {
      assertEquals(
          "<svg>x</svg>",
          apply(svgLinks, "<svg><a xlink:href=\"" + hostile + "\">x</a></svg>"),
          hostile);
      assertEquals(
          "<svg><use></use><image></image></svg>",
          apply(svgLinks,
                "<svg><use xlink:href=\"" + hostile + "\"/>"
                + "<image xlink:href=\"" + hostile + "\"/></svg>"),
          hostile);
    }
    assertEquals(
        "<svg><a xlink:href=\"https://example.com/\">x</a></svg>",
        apply(svgLinks,
              "<svg><a xlink:href=\"https://example.com/\">x</a></svg>"));
    assertEquals(
        "<svg><a xlink:href=\"/x\">x</a>"
        + "<use xlink:href=\"#icon\"></use>"
        + "<image xlink:href=\"http://example.com/i.png\"></image></svg>",
        apply(svgLinks,
              "<svg><a xlink:href=\"/x\">x</a><use xlink:href=\"#icon\"/>"
              + "<image xlink:href=\"http://example.com/i.png\"/></svg>"));
  }

  /**
   * The guard on {@code xlink:href} is the one every URL attribute gets, so
   * it also enforces the default guard, when no protocol is allowed, and
   * {@code allowOnlyRelativeUrls}, and it holds when the attribute is allowed
   * globally or under a matching policy.
   */
  @Test
  void testXlinkHrefGetsEveryUrlGuard() {
    String js = "<svg><a xlink:href=\"javascript:alert(1)\">x</a></svg>";
    String schemeRelative =
        "<svg><a xlink:href=\"//attacker.example/x\">x</a></svg>";
    String relative = "<svg><a xlink:href=\"x/y\">x</a></svg>";

    // The default guard: no protocol was allowed.
    assertEquals(
        "<svg>x</svg>",
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "a")
              .allowAttributes("xlink:href").onElements("a"),
              js));
    assertEquals(
        relative,
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "a")
              .allowAttributes("xlink:href").onElements("a"),
              relative));

    // Relative URLs only.
    HtmlPolicyBuilder relativeOnly = new HtmlPolicyBuilder()
        .allowElements("svg", "a")
        .allowAttributes("xlink:href").onElements("a")
        .allowStandardUrlProtocols()
        .allowOnlyRelativeUrls();
    assertEquals("<svg>x</svg>", apply(relativeOnly, js));
    assertEquals("<svg>x</svg>", apply(relativeOnly, schemeRelative));
    assertEquals(
        "<svg>x</svg>",
        apply(relativeOnly,
              "<svg><a xlink:href=\"https://example.com/\">x</a></svg>"));
    assertEquals(relative, apply(relativeOnly, relative));

    // Allowed globally.
    HtmlPolicyBuilder global = new HtmlPolicyBuilder()
        .allowElements("svg", "a")
        .allowAttributes("xlink:href").globally()
        .allowUrlProtocols("https");
    assertEquals("<svg>x</svg>", apply(global, js));
    assertEquals(
        "<svg><a xlink:href=\"https://example.com/\">x</a></svg>",
        apply(global,
              "<svg><a xlink:href=\"https://example.com/\">x</a></svg>"));

    // Allowed both globally and on the element: guarded either way.
    assertEquals(
        "<svg>x</svg>",
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "a")
              .allowAttributes("xlink:href").globally()
              .allowAttributes("xlink:href").onElements("a")
              .allowUrlProtocols("https"),
              js));

    // A matching policy does not displace the guard.
    assertEquals(
        "<svg>x</svg>",
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "a")
              .allowAttributes("xlink:href")
                  .matching(Pattern.compile(".*")).onElements("a")
              .allowUrlProtocols("https"),
              js));

    // Policies joined with and() keep it.
    PolicyFactory joined = new HtmlPolicyBuilder()
        .allowElements("svg", "a")
        .allowAttributes("xlink:href").onElements("a")
        .allowUrlProtocols("https")
        .toFactory()
        .and(new HtmlPolicyBuilder()
             .allowElements("svg", "a", "rect")
             .allowAttributes("href").onElements("a")
             .allowUrlProtocols("http")
             .toFactory());
    assertEquals("<svg>x</svg>", joined.sanitize(js));
    assertEquals(
        "<svg><a xlink:href=\"https://example.com/\">x</a></svg>",
        joined.sanitize(
            "<svg><a xlink:href=\"https://example.com/\">x</a></svg>"));
  }

  /**
   * Namespaced attribute names keep their case through the sanitizer, but a
   * browser lower-cases every attribute name, so it treats
   * {@code XLINK:HREF} as {@code xlink:href}.  A policy that allows the name
   * in any case gets the URL guard for it.
   */
  @Test
  void testUrlGuardIgnoresTheCaseOfNamespacedNames() {
    for (String name : new String[] {
        "XLINK:HREF", "xlink:HREF", "XLink:href", "xLiNk:HrEf",
    }) {
      HtmlPolicyBuilder onA = new HtmlPolicyBuilder()
          .allowElements("svg", "a")
          .allowAttributes(name).onElements("a")
          .allowUrlProtocols("https");
      HtmlPolicyBuilder global = new HtmlPolicyBuilder()
          .allowElements("svg", "a")
          .allowAttributes(name).globally()
          .allowUrlProtocols("https");
      HtmlPolicyBuilder relativeOnly = new HtmlPolicyBuilder()
          .allowElements("svg", "a")
          .allowAttributes(name).onElements("a")
          .allowStandardUrlProtocols()
          .allowOnlyRelativeUrls();
      for (HtmlPolicyBuilder b : Arrays.asList(onA, global, relativeOnly)) {
        assertEquals(
            "<svg>x</svg>",
            apply(b, "<svg><a " + name + "=\"javascript:alert(1)\">x</a></svg>"),
            name);
      }
      assertEquals(
          "<svg>x</svg>",
          apply(relativeOnly,
                "<svg><a " + name + "=\"//attacker.example/\">x</a></svg>"),
          name);
      assertEquals(
          "<svg><a " + name + "=\"https://example.com/\">x</a></svg>",
          apply(onA,
                "<svg><a " + name + "=\"https://example.com/\">x</a></svg>"),
          name);
    }
  }

  /**
   * An SVG animation rewrites the attribute its attributeName names with
   * its to, from and values, after the sanitizer has vetted those as plain
   * strings, so {@code <set attributeName="href" to="javascript:...">} turns
   * a link into script that runs on click.  The name may only be one the
   * policy allows and that needs no guard.
   */
  @Test
  void testSvgAnimationCannotTargetGuardedAttributes() {
    HtmlPolicyBuilder smil = new HtmlPolicyBuilder()
        .allowElements("svg", "a", "rect", "set", "animate")
        .allowAttributes("width", "height", "fill", "fill-opacity", "src")
            .globally()
        .allowAttributes("href", "xlink:href", "id", "style", "srcset")
            .onElements("a", "set", "animate")
        .allowAttributes("attributeName", "attributeType", "to", "from",
                         "values", "dur")
            .onElements("set", "animate")
        .allowStyling()
        .allowUrlProtocols("http", "https");
    for (String target : new String[] {
        "href", "xlink:href", "HREF", "XLINK:HREF", " href ", "style",
        "srcset", "src", "attributeName", "onclick", "foo:href",
    }) {
      assertEquals(
          "<svg><a href=\"#\"><set to=\"javascript:alert(1)\"></set>"
          + "<rect width=\"1\"></rect></a></svg>",
          apply(smil,
                "<svg><a href=\"#\"><set attributeName=\"" + target + "\""
                + " to=\"javascript:alert(1)\"/><rect width=1 /></a></svg>"),
          target);
      assertEquals(
          "<svg><a href=\"#\"><animate values=\"javascript:alert(1)\""
          + " from=\"javascript:alert(1)\"></animate></a></svg>",
          apply(smil,
                "<svg><a href=\"#\"><animate attributeName=\"" + target + "\""
                + " values=\"javascript:alert(1)\""
                + " from=\"javascript:alert(1)\"/></a></svg>"),
          target);
    }
    // An animation can target a link elsewhere by its href.
    assertEquals(
        "<svg><a id=\"t\" href=\"#\">x</a>"
        + "<set href=\"#t\" to=\"javascript:alert(1)\"></set></svg>",
        apply(smil,
              "<svg><a id=t href=\"#\">x</a>"
              + "<set href=\"#t\" attributeName=\"href\""
              + " to=\"javascript:alert(1)\"/></svg>"));

    // Attributes the policy allows unguarded can still be animated.
    String benign =
        "<svg><rect width=\"10\" fill=\"red\">"
        + "<animate attributeName=\"width\" from=\"10\" to=\"20\""
        + " dur=\"1s\"></animate>"
        + "<set attributeName=\"fill-opacity\" attributeType=\"XML\""
        + " to=\"0.5\"></set></rect></svg>";
    assertEquals(benign, apply(smil, benign));

    // fill can hold url(...), so it has a guard and cannot be animated.
    assertEquals(
        "<svg><rect fill=\"red\"><set attributeType=\"XML\" to=\"blue\">"
        + "</set></rect></svg>",
        apply(smil,
              "<svg><rect fill=\"red\"><set attributeName=\"fill\""
              + " attributeType=\"XML\" to=\"blue\"/></rect></svg>"));

    // But not attributes the policy does not allow, here opacity.
    assertEquals(
        "<svg><rect><set to=\"0\"></set></rect></svg>",
        apply(smil,
              "<svg><rect><set attributeName=\"opacity\" to=\"0\"/>"
              + "</rect></svg>"));
  }

  /**
   * The guard on attributeName holds however the policy allows it, and
   * reads every attribute allowed in the builder, but not ones only another
   * policy joined with and() allows.
   */
  @Test
  void testSvgAnimationTargetGuardIsAlwaysApplied() {
    String hostile =
        "<svg><a href=\"#\"><set attributeName=\"href\""
        + " to=\"javascript:alert(1)\"/>x</a></svg>";
    String safe =
        "<svg><a href=\"#\"><set to=\"javascript:alert(1)\"></set>x</a></svg>";

    // Globally, with no URL protocols allowed, and under a matching policy.
    assertEquals(
        safe,
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "a", "set")
              .allowAttributes("href").onElements("a")
              .allowAttributes("attributeName", "to").globally()
              .allowUrlProtocols("https"),
              hostile));
    assertEquals(
        safe,
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "a", "set")
              .allowAttributes("href").onElements("a")
              .allowAttributes("attributeName", "to").onElements("set"),
              hostile));
    assertEquals(
        safe,
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "a", "set")
              .allowAttributes("href").onElements("a")
              .allowAttributes("attributeName")
                  .matching(Pattern.compile(".*")).onElements("set")
              .allowAttributes("to").onElements("set")
              .allowUrlProtocols("https"),
              hostile));

    // Joined with a policy that allows href.
    PolicyFactory joined = new HtmlPolicyBuilder()
        .allowElements("svg", "a", "set", "rect")
        .allowAttributes("attributeName", "to").onElements("set")
        .allowAttributes("width").globally()
        .toFactory()
        .and(new HtmlPolicyBuilder()
             .allowElements("svg", "a")
             .allowAttributes("href").onElements("a")
             .allowUrlProtocols("https")
             .toFactory());
    assertEquals(safe, joined.sanitize(hostile));
    assertEquals(
        "<svg><rect width=\"1\"><set attributeName=\"width\" to=\"2\">"
        + "</set></rect></svg>",
        joined.sanitize(
            "<svg><rect width=1><set attributeName=width to=2 /></rect></svg>"));
  }

  /**
   * An animation can write any value into its target on any element, so it
   * may target only an attribute the policy keeps whatever its value and on
   * every element.
   */
  @Test
  void testSvgAnimationTargetsOnlyUnconstrainedGlobalAttributes() {
    String setsTo = "<svg><rect><set attributeName=\"%s\" to=\"v\"/></rect></svg>";
    String kept =
        "<svg><rect><set attributeName=\"%s\" to=\"v\"></set></rect></svg>";
    String dropped = "<svg><rect><set to=\"v\"></set></rect></svg>";
    Function<HtmlPolicyBuilder, HtmlPolicyBuilder> smil =
        b -> b.allowElements("svg", "rect", "a", "form", "set")
              .allowAttributes("attributeName", "to").onElements("set");

    // Allowed globally with no constraint: animatable.
    assertEquals(
        String.format(kept, "class"),
        apply(smil.apply(new HtmlPolicyBuilder()
                         .allowAttributes("class").globally()),
              String.format(setsTo, "class")));
    // Allowing it twice, or with other animation elements, changes nothing.
    assertEquals(
        "<svg><rect><animateTransform attributeName=\"transform\" by=\"v\">"
        + "</animateTransform></rect></svg>",
        apply(smil.apply(new HtmlPolicyBuilder()
                         .allowElements("animateTransform")
                         .allowAttributes("attributeName", "by")
                             .onElements("animateTransform")
                         .allowAttributes("transform").globally()
                         .allowAttributes("transform").globally()),
              "<svg><rect><animateTransform attributeName=\"transform\""
              + " by=\"v\"/></rect></svg>"));
    // Disallowed: not animatable, whether or not it was allowed before.
    assertEquals(
        dropped,
        apply(smil.apply(new HtmlPolicyBuilder()
                         .disallowAttributes("class").globally()),
              String.format(setsTo, "class")));
    assertEquals(
        dropped,
        apply(smil.apply(new HtmlPolicyBuilder()
                         .allowAttributes("class").globally()
                         .disallowAttributes("class").onElements("a")),
              String.format(setsTo, "class")));
    // Constrained by value, globally or on one element: not animatable.
    assertEquals(
        dropped,
        apply(smil.apply(new HtmlPolicyBuilder()
                         .allowAttributes("class")
                             .matching(Pattern.compile("user-[a-z]+"))
                             .globally()),
              String.format(setsTo, "class")));
    assertEquals(
        dropped,
        apply(smil.apply(new HtmlPolicyBuilder()
                         .allowAttributes("class").globally()
                         .allowAttributes("class")
                             .matching(Pattern.compile("user-[a-z]+"))
                             .onElements("a")),
              String.format(setsTo, "class")));
    // Allowed only on some elements: not animatable.
    assertEquals(
        dropped,
        apply(smil.apply(new HtmlPolicyBuilder()
                         .allowAttributes("class").onElements("rect")),
              String.format(setsTo, "class")));
    // rel and target decide a link's rels as the sanitizer sees them.
    for (String name : new String[] { "target", "rel" }) {
      assertEquals(
          "<svg><a href=\"https://example.com/\" rel=\"nofollow\">"
          + "<set to=\"_blank\"></set>x</a></svg>",
          apply(smil.apply(new HtmlPolicyBuilder()
                           .allowAttributes("href").onElements("a")
                           .allowAttributes(name).globally()
                           .allowUrlProtocols("https")
                           .requireRelNofollowOnLinks()),
                "<svg><a href=\"https://example.com/\"><set attributeName=\""
                + name + "\" to=\"_blank\"/>x</a></svg>"),
          name);
    }
  }

  /**
   * {@code imagesrcset} is the {@code srcset} of
   * {@code <link rel=preload as=image>}: it has the same syntax, and
   * browsers fetch its URLs as soon as the page loads.  It now gets the guard
   * {@code srcset} gets.  It used to get none, so a policy that allowed it
   * passed any URL in it through, whatever URL protocols it allowed.
   */
  @Test
  void testImagesrcsetGetsTheSrcsetGuard() {
    String dropped = "<link rel=\"preload\" as=\"image\" />";

    // The default guard: no protocol was allowed.
    for (String name : new String[] {
        "imagesrcset", "srcset", "ImageSrcSet", "IMAGESRCSET",
    }) {
      assertEquals(
          dropped,
          apply(new HtmlPolicyBuilder()
                .allowElements("link")
                .allowAttributes("rel", "as", "srcset", name)
                    .onElements("link"),
                "<link rel=preload as=image " + name
                + "=\"https://attacker.example/x.png\">"),
          name);
    }

    HtmlPolicyBuilder https = new HtmlPolicyBuilder()
        .allowElements("link")
        .allowAttributes("rel", "as", "imagesrcset").onElements("link")
        .allowUrlProtocols("https");
    for (String hostile : new String[] {
        "javascript:alert(1)",
        "JavaScript:alert(1) 1x",
        " javascript:alert(1) ",
        "java&#x09;script:alert(1)",
        "&#106;avascript:alert(1)",
        "javascript&colon;alert(1)",
        "data:image/svg+xml,<svg onload=alert(1)>",
        "http://attacker.example/x.png 2x",
        "//attacker.example/x.png",
    }) {
      assertEquals(
          dropped,
          apply(https,
                "<link rel=preload as=image imagesrcset=\"" + hostile + "\">"),
          hostile);
    }
    // Candidates the policy allows are kept, the others dropped.
    assertEquals(
        "<link rel=\"preload\" as=\"image\""
        + " imagesrcset=\"https://example.com/a.png 2x\" />",
        apply(https,
              "<link rel=preload as=image imagesrcset=\""
              + "javascript:alert(1) 1x, https://example.com/a.png 2x\">"));

    // Relative URLs only.
    HtmlPolicyBuilder relativeOnly = new HtmlPolicyBuilder()
        .allowElements("link")
        .allowAttributes("rel", "as", "imagesrcset").onElements("link")
        .allowStandardUrlProtocols()
        .allowOnlyRelativeUrls();
    for (String hostile : new String[] {
        "https://attacker.example/x.png",
        "//attacker.example/x.png",
        "\\\\attacker.example/x.png",
        "/\\attacker.example/x.png",
    }) {
      assertEquals(
          dropped,
          apply(relativeOnly,
                "<link rel=preload as=image imagesrcset=\"" + hostile + "\">"),
          hostile);
    }
    assertEquals(
        "<link rel=\"preload\" as=\"image\""
        + " imagesrcset=\"/a.png 1x , b.png 2x\" />",
        apply(relativeOnly,
              "<link rel=preload as=image imagesrcset=\"/a.png 1x, b.png 2x\">"));

    // Allowed globally, or under a matching policy.
    String js =
        "<link rel=preload as=image imagesrcset=\"javascript:alert(1)\">";
    assertEquals(
        dropped,
        apply(new HtmlPolicyBuilder()
              .allowElements("link")
              .allowAttributes("rel", "as").onElements("link")
              .allowAttributes("imagesrcset").globally()
              .allowUrlProtocols("https"),
              js));
    assertEquals(
        dropped,
        apply(new HtmlPolicyBuilder()
              .allowElements("link")
              .allowAttributes("rel", "as").onElements("link")
              .allowAttributes("imagesrcset")
                  .matching(Pattern.compile(".*")).onElements("link")
              .allowUrlProtocols("https"),
              js));

    // Joined with and(), the guards inside meet as they do on src: one that
    // allowed no protocol yields, and relative-only holds.
    PolicyFactory httpsFactory = https.toFactory();
    PolicyFactory yielding = new HtmlPolicyBuilder()
        .allowElements("link")
        .allowAttributes("rel", "as", "imagesrcset").onElements("link")
        .toFactory()
        .and(httpsFactory);
    String absolute = "<link rel=preload as=image"
        + " imagesrcset=\"https://example.com/a.png 1x, javascript:alert(1) 2x\">";
    assertEquals(
        "<link rel=\"preload\" as=\"image\""
        + " imagesrcset=\"https://example.com/a.png 1x\" />",
        yielding.sanitize(absolute));
    assertEquals(dropped, relativeOnly.toFactory().and(httpsFactory)
                 .sanitize(absolute));
  }

  /**
   * {@code ping}, on {@code <a>} and {@code <area>}, is a list of URLs
   * separated by spaces, and the browser sends a POST request to each when
   * the link is followed.  Each URL in it now gets the URL protocol guard,
   * as does each in {@code attributionsrc}, another such list.  They used
   * to get none, so a relative-only policy that allowed {@code ping} let a
   * click send a request anywhere.
   */
  @Test
  void testPingIsAListOfGuardedUrls() {
    HtmlPolicyBuilder relativeOnly = new HtmlPolicyBuilder()
        .allowElements("a", "img")
        .allowAttributes("href", "ping").onElements("a")
        .allowAttributes("src", "attributionsrc").onElements("img")
        .allowStandardUrlProtocols()
        .allowOnlyRelativeUrls();
    assertEquals(
        "<a href=\"/ok\">x</a>",
        apply(relativeOnly,
              "<a href=\"/ok\" ping=\"https://attacker.example/p\">x</a>"));
    assertEquals(
        "<img src=\"/i.png\" attributionsrc=\"/ok\" />",
        apply(relativeOnly,
              "<img src=\"/i.png\""
              + " attributionsrc=\"https://attacker.example/a /ok\">"));

    // Each URL is guarded on its own, wherever the browser splits the list.
    for (String sep : new String[] {
        " ", "\t", "\n", "\r", "\r\n  ", "&#9;", "&#10;", "&#13;", "&#32;",
    }) {
      assertEquals(
          "<a href=\"/ok\" ping=\"/a /b\">x</a>",
          apply(relativeOnly,
                "<a href=\"/ok\" ping=\"" + sep + "/a" + sep
                + "https://attacker.example/p" + sep + "//attacker.example/q"
                + sep + "/b" + sep + "\">x</a>"),
          sep);
    }
    // A form feed is not an XML character, so the sanitizer drops it from
    // the value before the policy sees it, and it separates nothing: what
    // is left is one relative URL, and the browser reads it the same way.
    for (String formFeed : new String[] { "\f", "&#12;" }) {
      assertEquals(
          "<a href=\"/ok\" ping=\"/ahttps://attacker.example/p\">x</a>",
          apply(relativeOnly,
                "<a href=\"/ok\" ping=\"/a" + formFeed
                + "https://attacker.example/p\">x</a>"),
          formFeed);
    }

    HtmlPolicyBuilder https = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href", "ping").onElements("a")
        .allowUrlProtocols("https");
    for (String hostile : new String[] {
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        " javascript:alert(1) ",
        "&#106;avascript:alert(1)",
        "javascript&colon;alert(1)",
        "vbscript:msgbox(1)",
        "data:text/plain,x",
        "http://attacker.example/p",
        "//attacker.example/p",
        "\\\\attacker.example/p",
        "javascript:alert(1) //attacker.example/p",
    }) {
      assertEquals(
          "<a href=\"/ok\">x</a>",
          apply(https, "<a href=\"/ok\" ping=\"" + hostile + "\">x</a>"),
          hostile);
    }
    // A list with no URL in it comes out empty rather than dropped: an
    // empty attributionsrc registers attribution with the element's own src
    // or href, which its own guard has vetted.
    for (String empty : new String[] { "", "   ", "\t\n" }) {
      assertEquals(
          "<a href=\"/ok\" ping=\"\">x</a>",
          apply(https, "<a href=\"/ok\" ping=\"" + empty + "\">x</a>"),
          empty);
    }
    assertEquals(
        "<img src=\"/i.png\" attributionsrc=\"\" />",
        apply(relativeOnly, "<img src=\"/i.png\" attributionsrc=\"\">"));
    assertEquals(
        "<img src=\"/i.png\" />",
        apply(relativeOnly,
              "<img src=\"/i.png\" attributionsrc=\""
              + "https://attacker.example/a //attacker.example/b\">"));
    // URLs the policy allows are kept, normalized as in href.
    assertEquals(
        "<a href=\"/ok\" ping=\"https://example.com/p /q%28x%29\">x</a>",
        apply(https,
              "<a href=\"/ok\" ping=\"https://example.com/p"
              + " javascript:alert(1) /q(x)\">x</a>"));

    // Allowed globally, or under a matching policy.
    String js = "<a href=\"/ok\""
        + " ping=\"javascript:alert(1) https://attacker.example/p\">x</a>";
    assertEquals(
        "<a href=\"/ok\">x</a>",
        apply(new HtmlPolicyBuilder()
              .allowElements("a")
              .allowAttributes("href", "ping").globally(),
              js));
    assertEquals(
        "<a href=\"/ok\">x</a>",
        apply(new HtmlPolicyBuilder()
              .allowElements("a")
              .allowAttributes("href").onElements("a")
              .allowAttributes("ping")
                  .matching(Pattern.compile(".*")).onElements("a")
              .allowOnlyRelativeUrls(),
              js));

    // Joined with and(), the guards inside meet as they do on href.
    PolicyFactory httpsFactory = https.toFactory();
    assertEquals(
        "<a href=\"/ok\" ping=\"https://attacker.example/p\">x</a>",
        new HtmlPolicyBuilder()
            .allowElements("a")
            .allowAttributes("href", "ping").onElements("a")
            .toFactory()
            .and(httpsFactory)
            .sanitize(js));
    assertEquals(
        "<a href=\"/ok\">x</a>",
        relativeOnly.toFactory().and(httpsFactory).sanitize(js));
  }

  /**
   * An attribute with a URL guard cannot be the target of an SVG animation,
   * which would write an unvetted value into it.  That now includes the URL
   * lists {@code ping}, {@code attributionsrc} and {@code imagesrcset}.
   */
  @Test
  void testSvgAnimationCannotTargetUrlLists() {
    HtmlPolicyBuilder smil = new HtmlPolicyBuilder()
        .allowElements("svg", "a", "set")
        .allowAttributes("href").onElements("a")
        .allowAttributes("ping", "attributionsrc", "imagesrcset").globally()
        .allowAttributes("attributeName", "to").onElements("set")
        .allowOnlyRelativeUrls();
    for (String target : new String[] {
        "ping", "attributionsrc", "imagesrcset", "PING",
    }) {
      assertEquals(
          "<svg><a href=\"#\">"
          + "<set to=\"https://attacker.example/p\"></set>x</a></svg>",
          apply(smil,
                "<svg><a href=\"#\"><set attributeName=\"" + target + "\""
                + " to=\"https://attacker.example/p\"/>x</a></svg>"),
          target);
    }
  }

  /**
   * The URL list guards walk the list once, so a list of hundreds of
   * thousands of URLs, half of them rejected, takes time linear in it.
   */
  @Test
  void testLongUrlListsAreLinear() {
    final int n = 200000;
    final PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("a", "link")
        .allowAttributes("href", "ping").onElements("a")
        .allowAttributes("rel", "as", "imagesrcset").onElements("link")
        .allowUrlProtocols("https")
        .toFactory();
    final String pings =
        "<a href=\"/ok\" ping=\"" + repeat("/a javascript:x ", n) + "\">t</a>";
    String keptPings = repeat("/a ", n);
    assertEquals(
        "<a href=\"/ok\" ping=\""
        + keptPings.substring(0, keptPings.length() - 1) + "\">t</a>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> policy.sanitize(pings)));
    final String srcset = "<link rel=preload as=image imagesrcset=\""
        + repeat("/a 1x, javascript:x 2x, ", n) + "/b\">";
    assertEquals(
        "<link rel=\"preload\" as=\"image\" imagesrcset=\""
        + repeat("/a 1x , ", n) + "/b\" />",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> policy.sanitize(srcset)));
  }

  /** The short form of the three marker properties is treated like them. */
  @Test
  void testMarkerIsTreatedLikeMarkerStart() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("svg", "path", "set")
        .allowAttributes("marker").globally()
        .allowAttributes("attributeName", "to").onElements("set")
        .allowUrlProtocols("https");
    assertEquals(
        "<svg><path></path></svg>",
        apply(b, "<svg><path marker=\"url(https://x.example/m.svg#m)\"/></svg>"));
    assertEquals(
        "<svg><path marker=\"url(&#39;#m&#39;)\"></path></svg>",
        apply(b, "<svg><path marker=\"url(#m)\"/></svg>"));
    assertEquals(
        "<svg><set to=\"url(https://x.example/m.svg#m)\"></set></svg>",
        apply(b, "<svg><set attributeName=\"marker\""
            + " to=\"url(https://x.example/m.svg#m)\"/></svg>"));
  }

  /** The SVG presentation attributes whose CSS value can hold url(...). */
  private static final String[] PRESENTATION_URL_ATTRIBUTES = {
      "fill", "stroke", "filter", "clip-path", "mask", "marker-start",
      "marker-mid", "marker-end", "cursor",
  };

  /**
   * SVG presentation attributes such as {@code fill} take CSS that can name
   * a resource with {@code url(...)}, and browsers fetch it when the page
   * loads.  Each URL in them now has to pass what a URL in {@code style}
   * does: {@code allowUrlsInStyles}, which rejects every URL by default, and
   * the URL protocol guard.  A reference into the same document, such as
   * {@code url(#gradient)}, loads nothing and is always kept.  They used to
   * get no guard, so a relative-only policy that allowed {@code fill} let a
   * page load anything.
   */
  @Test
  void testSvgPresentationAttributesGuardTheirUrls() {
    HtmlPolicyBuilder relativeOnly = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes(PRESENTATION_URL_ATTRIBUTES).onElements("rect")
        .allowStandardUrlProtocols()
        .allowOnlyRelativeUrls();
    for (String name : PRESENTATION_URL_ATTRIBUTES) {
      assertEquals(
          "<svg><rect></rect></svg>",
          apply(relativeOnly,
                "<svg><rect " + name
                + "=\"url(https://attacker.example/x.svg#p)\"/></svg>"),
          name);
      assertEquals(
          "<svg><rect " + name + "=\"url(&#39;#p&#39;)\"></rect></svg>",
          apply(relativeOnly, "<svg><rect " + name + "=\"url(#p)\"/></svg>"),
          name);
    }

    // Every spelling of url( that CSS reads as one, and URLs the guard
    // rejects in href.
    for (String hostile : new String[] {
        "url(https://attacker.example/x.svg#p)",
        "URL(https://attacker.example/x.svg#p)",
        "\\75 rl(https://attacker.example/x.svg#p)",
        "u\\72l(https://attacker.example/x.svg#p)",
        "url( 'https://attacker.example/x.svg#p' )",
        "url(&quot;https://attacker.example/x.svg#p&quot;)",
        "url(https://attacker.example/x.svg#p",
        "url(//attacker.example/x.svg#p)",
        "url(https://attacker.example/x.svg#p) red",
        "red url(https://attacker.example/x.svg#p)",
        "url(javascript:alert(1))",
        "url(java\\script:alert(1))",
        "url(&#106;avascript:alert(1))",
        "url(data:image/svg+xml,x)",
        "drop-shadow(1px 1px url(https://attacker.example/x.svg#p))",
    }) {
      assertEquals(
          "<svg><rect></rect></svg>",
          apply(relativeOnly, "<svg><rect fill=\"" + hostile + "\"/></svg>"),
          hostile);
    }

    // CSS can take a URL from a string inside a function, so a value may
    // call only the functions on an allowlist.  A value with a ; or a brace
    // cannot be one property value.
    for (String hostile : new String[] {
        "image-set('https://attacker.example/c.png' 1x), auto",
        "-webkit-image-set(url(c.png) 1x), auto",
        "src('https://attacker.example/c.png'), auto",
        "image(url(c.png)), auto",
        "var(--x, url(https://attacker.example/x.svg#p))",
        "var(--x, image-set('https://attacker.example/c.png' 1x)), auto",
        "env(x)",
        "attr(href)",
        "red; background: url(https://attacker.example/x)",
        "red { x }",
        "@import 'https://attacker.example/x'",
        // Only the kinds of token a property value needs.
        "red:blue",
        "red [a]",
        "a |= b",
        "U+0-7F",
        // The tokenizer repairs these into url(...) and another token, but
        // the browser loads nothing for them.
        "url(a red)",
        "url(&quot;x&quot; red)",
    }) {
      assertEquals(
          "<svg><rect></rect></svg>",
          apply(relativeOnly,
                "<svg><rect fill=\"" + hostile + "\" cursor=\"" + hostile
                + "\"/></svg>"),
          hostile);
    }

    // What SVG content commonly puts in them is kept, in the normalized
    // form that was vetted.
    assertEquals(
        "<svg><rect fill=\"url(&#39;#grad&#39;) red\" stroke=\"#FF0000\""
        + " filter=\"drop-shadow(1px 1px 2px red) blur(2px)\""
        + " clip-path=\"circle(50% at 50% 50%)\" mask=\"url(&#39;#m&#39;)\""
        + " marker-start=\"none\""
        + " cursor=\"url(&#39;#c&#39;) 4 4, auto\"></rect></svg>",
        apply(relativeOnly,
              "<svg><rect fill=\"url(#grad) red\" stroke=\"#FF0000\""
              + " filter=\"drop-shadow(1px 1px 2px red) blur(2px)\""
              + " clip-path=\"circle(50% at 50% 50%)\" mask=\"url(#m)\""
              + " marker-start=\"none\" cursor=\"url(#c) 4 4, auto\"/>"
              + "</svg>"));
    assertEquals(
        "<svg><rect fill=\"rgb(255 0 0 / 50%)\""
        + " stroke=\"color-mix(in srgb, red, blue)\""
        + " clip-path=\"path(&#39;M 0 0 L 10 10&#39;)\""
        + " filter=\"blur(calc((1px &#43; 2px) * 2))\"></rect></svg>",
        apply(relativeOnly,
              "<svg><rect fill=\"rgb(255 0 0 / 50%)\""
              + " stroke=\"color-mix(in srgb, red, blue)\""
              + " clip-path=\"path('M 0 0 L 10 10')\""
              + " filter=\"blur(calc((1px + 2px) * 2))\"/></svg>"));

    // Custom properties come only from the page's own CSS, and what a
    // fallback holds is vetted like the rest of the value.
    assertEquals(
        "<svg><rect fill=\"var(--icon-color)\""
        + " stroke=\"var(--icon-stroke, url(&#39;#g&#39;) red)\""
        + " clip-path=\"shape(from 0 0, line to 10 10, close)\"></rect></svg>",
        apply(relativeOnly,
              "<svg><rect fill=\"var(--icon-color)\""
              + " stroke=\"var(--icon-stroke, url(#g) red)\""
              + " clip-path=\"shape(from 0 0, line to 10 10, close)\"/>"
              + "</svg>"));

    // Other URLs need allowUrlsInStyles, as they do in style.
    String sameOrigin =
        "<svg><rect cursor=\"url(c.png) 4 4, auto\""
        + " mask=\"url('a b(c).svg#m')\"/></svg>";
    assertEquals("<svg><rect></rect></svg>", apply(relativeOnly, sameOrigin));
    HtmlPolicyBuilder relativeStyleUrls = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes(PRESENTATION_URL_ATTRIBUTES).onElements("rect")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowOnlyRelativeUrls();
    assertEquals(
        "<svg><rect cursor=\"url(&#39;c.png&#39;) 4 4, auto\""
        + " mask=\"url(&#39;a%20b%28c%29.svg#m&#39;)\"></rect></svg>",
        apply(relativeStyleUrls, sameOrigin));
    assertEquals(
        "<svg><rect></rect></svg>",
        apply(relativeStyleUrls,
              "<svg><rect fill=\"url(https://attacker.example/x.svg#p)\"/>"
              + "</svg>"));
    // The policy given to allowUrlsInStyles sees each URL, as it does in
    // style, and the protocol guard vets what it returns.
    assertEquals(
        "<svg><rect fill=\"url(&#39;/proxy?u&#61;"
        + "https://example.com/p.svg#p&#39;)\"></rect></svg>",
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "rect")
              .allowAttributes("fill").onElements("rect")
              .allowUrlsInStyles(
                  (e, a, url) ->
                      url.startsWith("https:") ? "/proxy?u=" + url : null)
              .allowOnlyRelativeUrls(),
              "<svg><rect fill=\"url(https://example.com/p.svg#p)\"/></svg>"));
    // URLs as long as those style drops are dropped, but for references
    // into the document.
    String longUrl = repeat("a", 3000);
    assertEquals(
        "<svg><rect></rect></svg>",
        apply(relativeStyleUrls,
              "<svg><rect fill=\"url(" + longUrl + ")\"/></svg>"));
    assertEquals(
        "<svg><rect fill=\"url(&#39;#ok&#39;)\"></rect></svg>",
        apply(relativeStyleUrls, "<svg><rect fill=\"url(#ok)\"/></svg>"));

    // Absolute URLs need an allowed protocol too.
    HtmlPolicyBuilder https = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes("fill").onElements("rect")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowUrlProtocols("https");
    assertEquals(
        "<svg><rect fill=\"url(&#39;https://example.com/p.svg#p&#39;)\">"
        + "</rect></svg>",
        apply(https,
              "<svg><rect fill=\"url(https://example.com/p.svg#p)\"/></svg>"));
    assertEquals(
        "<svg><rect></rect></svg>",
        apply(https,
              "<svg><rect fill=\"url(http://attacker.example/p.svg#p)\"/>"
              + "</svg>"));
  }

  /**
   * The presentation attribute guard holds however the attribute is
   * allowed, in any case, and through {@code and()}, which treats the URL
   * guards inside it as it treats those on {@code href}.
   */
  @Test
  void testSvgPresentationAttributeGuardIsAlwaysApplied() {
    String hostile =
        "<svg><rect fill=\"url(https://attacker.example/x.svg#p)\"/></svg>";
    String dropped = "<svg><rect></rect></svg>";

    // The default guard, globally, under a matching policy, in any case.
    assertEquals(
        dropped,
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "rect")
              .allowAttributes("fill").globally(),
              hostile));
    assertEquals(
        dropped,
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "rect")
              .allowAttributes("fill")
                  .matching(Pattern.compile(".*")).onElements("rect")
              .allowOnlyRelativeUrls(),
              hostile));
    assertEquals(
        dropped,
        apply(new HtmlPolicyBuilder()
              .allowElements("svg", "rect")
              .allowAttributes("FILL").onElements("rect"),
              "<svg><rect FILL=\"url(https://attacker.example/x.svg#p)\"/>"
              + "</svg>"));

    // Joined with and(): the default protocol guard yields, relative-only
    // holds, and so does a factory that allows no URLs in styles, as it does
    // for style.
    PolicyFactory httpsFills = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes("fill").onElements("rect")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowUrlProtocols("https")
        .toFactory();
    PolicyFactory defaultFills = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes("fill").onElements("rect")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .toFactory();
    PolicyFactory relativeFills = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes("fill").onElements("rect")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowOnlyRelativeUrls()
        .toFactory();
    PolicyFactory noStyleUrlFills = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes("fill").onElements("rect")
        .allowUrlProtocols("https")
        .toFactory();
    String https =
        "<svg><rect fill=\"url(https://example.com/p.svg#p)\"/></svg>";
    String kept = "<svg><rect fill=\"url(&#39;https://example.com/p.svg#p&#39;)\">"
        + "</rect></svg>";
    assertEquals(kept, defaultFills.and(httpsFills).sanitize(https));
    assertEquals(kept, httpsFills.and(defaultFills).sanitize(https));
    assertEquals(dropped, relativeFills.and(httpsFills).sanitize(https));
    assertEquals(dropped, httpsFills.and(relativeFills).sanitize(https));
    assertEquals(dropped, httpsFills.and(noStyleUrlFills).sanitize(https));
    assertEquals(dropped, noStyleUrlFills.and(httpsFills).sanitize(https));
    assertEquals(
        dropped,
        defaultFills.and(httpsFills).sanitize(
            "<svg><rect fill=\"url(javascript:alert(1))\"/></svg>"));

    // As guarded attributes, they cannot be the target of an animation.
    HtmlPolicyBuilder smil = new HtmlPolicyBuilder()
        .allowElements("svg", "rect", "set", "animate")
        .allowAttributes(PRESENTATION_URL_ATTRIBUTES).globally()
        .allowAttributes("attributeName", "to", "values").globally()
        .allowOnlyRelativeUrls();
    for (String name : PRESENTATION_URL_ATTRIBUTES) {
      assertEquals(
          "<svg><rect><set to=\"url(https://attacker.example/x.svg#p)\">"
          + "</set></rect></svg>",
          apply(smil,
                "<svg><rect><set attributeName=\"" + name + "\""
                + " to=\"url(https://attacker.example/x.svg#p)\"/></rect>"
                + "</svg>"),
          name);
    }
  }

  @Test
  void testSvgPresentationUrlsLoseTheSpacesAtTheirEnds() {
    HtmlPolicyBuilder relativeOnly = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes(PRESENTATION_URL_ATTRIBUTES).onElements("rect")
        .allowOnlyRelativeUrls();
    // Browsers drop the spaces at either end of a URL, so these refer into
    // the document, as url(#p) does.  They used to become url('%20#p%20'),
    // which is not a reference into the document, and were dropped.
    for (String spaced : new String[] {
        "url(' #p ')", "url(&quot;\t#p\\a &quot;)", "url(\t#p\t)",
        "url(\\20 #p\\9)", "url('\\c #p')",
    }) {
      assertEquals(
          "<svg><rect fill=\"url(&#39;#p&#39;)\"></rect></svg>",
          apply(relativeOnly, "<svg><rect fill=\"" + spaced + "\"/></svg>"),
          spaced);
    }
    // The URL policy sees the URL the browser would load.  It used to see a
    // relative URL beginning with %20.
    HtmlPolicyBuilder relativeStyleUrls = relativeOnly
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY);
    assertEquals(
        "<svg><rect fill=\"url(&#39;p.svg#p&#39;)\"></rect></svg>",
        apply(relativeStyleUrls, "<svg><rect fill=\"url(' p.svg#p ')\"/></svg>"));
    for (String hostile : new String[] {
        "url(' //attacker.example/x.svg#p')",
        "url(' https://attacker.example/x.svg#p ')",
        "url('\\9 https://attacker.example/x.svg#p')",
        // A URL parser deletes the tab, so this is scheme-relative too.
        "url('/\\9 /attacker.example/x.svg#p')",
        "url(' javascript:alert(1)')",
        "url('   ')",
    }) {
      assertEquals(
          "<svg><rect></rect></svg>",
          apply(relativeStyleUrls,
                "<svg><rect fill=\"" + hostile + "\"/></svg>"),
          hostile);
    }
  }

  /**
   * The presentation attribute guard walks the value's CSS tokens once, so
   * hundreds of thousands of URLs or nested functions take linear time.
   */
  @Test
  void testLongPresentationAttributeValuesAreLinear() {
    final int n = 200000;
    final PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("svg", "rect")
        .allowAttributes("cursor", "fill").onElements("rect")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowOnlyRelativeUrls()
        .toFactory();
    final String cursors = "<svg><rect cursor=\""
        + repeat("url(c.png) 1 2, ", n) + "auto\"/></svg>";
    assertEquals(
        "<svg><rect cursor=\"" + repeat("url(&#39;c.png&#39;) 1 2, ", n)
        + "auto\"></rect></svg>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> policy.sanitize(cursors)));
    final String nested = "<svg><rect fill=\"" + repeat("calc(", n) + "1"
        + repeat(")", n) + "\"/></svg>";
    assertEquals(
        "<svg><rect fill=\"" + repeat("calc(", n) + "1" + repeat(")", n)
        + "\"></rect></svg>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> policy.sanitize(nested)));
    final String rejectedLast = "<svg><rect cursor=\""
        + repeat("url(c.png), ", n)
        + "url(https://attacker.example/c.png), auto\"/></svg>";
    assertEquals(
        "<svg><rect></rect></svg>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> policy.sanitize(rejectedLast)));
  }

  private static String repeat(String s, int n) {
    StringBuilder sb = new StringBuilder(s.length() * n);
    for (int i = 0; i < n; ++i) {
      sb.append(s);
    }
    return sb.toString();
  }

  private static String apply(HtmlPolicyBuilder b) {
    return apply(b, EXAMPLE);
  }

  /** Sanitizes src with b's policy; any renderer error fails the test. */
  private static String apply(HtmlPolicyBuilder b, String src) {
    PolicyFactory factory = b.toFactory();
    StringBuilder sb = new StringBuilder();
    HtmlStreamRenderer renderer = HtmlStreamRenderer.create(
        sb, errorMessage -> fail(errorMessage));
    HtmlSanitizer.sanitize(
        src, factory.apply(renderer), factory.preprocessor());
    return sb.toString();
  }

  /** Browsers open such an SVG link in a new window. */
  @Test
  void testXlinkShowNewIsTreatedAsATarget() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "a", "set")
        .allowAttributes("href", "rel").onElements("a")
        .allowAttributes("xlink:show", "class", "attributeName", "to").globally()
        .allowUrlProtocols("https")
        .toFactory();
    String[][] cases = {
        {"xlink:show=\"new\"", " rel=\"noopener noreferrer\""},
        {"xlink:show=\" New \"", " rel=\"noopener noreferrer\""},
        {"xlink:show=\"new\" rel=\"opener\"", null},
        {"xlink:show=\"replace\"", ""},
    };
    for (String[] c : cases) {
      String a = "<svg><a href=\"https://a.example/\" " + c[0];
      assertEquals(
          c[1] == null
              ? a.replace("\"opener", "\"opener noopener noreferrer") + "></a></svg>"
              : a + c[1] + "></a></svg>",
          p.sanitize(a + "></a></svg>"), c[0]);
    }
    assertEquals(
        "<svg><set attributeName=\"class\" to=\"new\"></set>"
        + "<set to=\"new\"></set></svg>",
        p.sanitize("<svg><set attributeName=class to=new></set>"
            + "<set attributeName=xlink:show to=new></set></svg>"));
  }

  @Test
  void testEnvironmentMapOfModelIsAUrl() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("model")
        .allowAttributes("src", "environmentmap").onElements("model")
        .allowOnlyRelativeUrls()
        .toFactory();
    assertEquals(
        "<model src=\"a.usdz\"></model>",
        p.sanitize("<model src=a.usdz environmentmap=https://b.example/c.hdr>"));
    assertEquals(
        "<model environmentmap=\"c.hdr\"></model>",
        p.sanitize("<model src=//b.example/ environmentmap=c.hdr>"));
  }

  /** Browsers compare what follows the hash with map names as it is. */
  /** The renderer would leave them out, and so name another map. */
  @Test
  void testUsemapWithCharactersThatAreLeftOutIsDropped() {
    for (String name : new String[] {
             "#a\u0000b", "#a\u007fb", "#a\u0081b", "#a\ud800b", "#a\ufdd0b",
         }) {
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements("img")
          .allowAttributes("usemap")
          .matching((elementName, attributeName, value) -> name)
          .onElements("img")
          .toFactory();
      assertEquals("", p.sanitize("<img usemap=\"#x\">"));
    }
  }

  @Test
  void testUsemapKeepsTheNameOfTheMap() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("img")
        .allowAttributes("usemap").onElements("img")
        .toFactory();
    String[][] cases = {
        {"#my map(1)", "#my map(1)"},
        {" #a ", "#a"},
        {"javascript:x#a", null},
        {"a b#c", "a%20b#c"},
        // Browsers do the same to the name of the map.
        {"#a\r\nb\rc\nd", "#a\nb\nc\nd"},
    };
    for (String[] c : cases) {
      assertEquals(
          c[1] == null ? "" : "<img usemap=\"" + c[1] + "\" />",
          p.sanitize("<img usemap=\"" + c[0] + "\">"), c[0]);
    }
  }

  @Test
  void testCommasOfDataUrlsInSrcset() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("img")
        .allowAttributes("srcset").onElements("img")
        .allowUrlProtocols("data", "https")
        .toFactory();
    String[][] cases = {
        {"data:image/gif;base64,R0lG 1x , DATA:image/png,a,b 2x",
         "data:image/gif;base64,R0lG 1x , DATA:image/png,a,b 2x"},
        {"https://a.example/a,b 1x", "https://a.example/a%2cb 1x"},
        // Browsers end the first URL at this comma too.
        {"data:image/gif, b.png", "data:image/gif , b.png"},
        // And here, so 1x is the next URL.
        {"data:image/gif,a, 1x", "data:image/gif,a , 1x"},
        {"data:image/gif,a,", null},
        {"data:image/gif;base64,R0lG", "data:image/gif;base64,R0lG"},
    };
    for (String[] c : cases) {
      String out = p.sanitize("<img srcset=\"" + c[0] + "\">");
      assertEquals(
          c[1] == null ? "" : "<img srcset=\"" + c[1] + "\" />", out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }
  }
}
