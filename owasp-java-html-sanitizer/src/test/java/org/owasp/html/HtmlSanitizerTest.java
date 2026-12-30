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

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import javax.annotation.Nullable;

import java.io.StringReader;
import java.util.Collections;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import nu.validator.htmlparser.dom.HtmlDocumentBuilder;
import org.junit.jupiter.api.Test;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.xml.sax.InputSource;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.junit.jupiter.api.Assertions.fail;


class HtmlSanitizerTest {

  private static HtmlPolicyBuilder imagePolicyBuilder() {
    return new HtmlPolicyBuilder()
        .allowElements("svg", "image", "rect", "desc", "title",
            "foreignObject", "math", "mi", "mo", "mn", "ms", "mtext",
            "annotation-xml", "mglyph", "g", "template")
        .allowAttributes("href", "xlink:href", "src", "encoding").globally()
        .allowUrlProtocols("http", "https");
  }

  @Test
  void testImageAliasRequiresForeignOutputContext() throws Exception {
    PolicyFactory p = imagePolicyBuilder().toFactory();
    for (String input : new String[] {
        "<image>", "<IMAGE src=https://attacker.example/xss.js>",
        "<svg><desc><image src=https://attacker.example/xss.js></desc></svg>",
        "<svg><title><image></title></svg>",
        "<svg><foreignObject><image></foreignObject></svg>",
        "<math><mi><image></mi><mo><image></mo><mn><image></mn>"
            + "<ms><image></ms><mtext><image></mtext></math>",
        "<math><annotation-xml encoding=text/html><image></annotation-xml></math>",
        "<math><annotation-xml encoding=application/xhtml+xml>"
            + "<image></annotation-xml></math>",
        "<template><image></template>",
        "<svg><foreignObject><template><image></template></foreignObject></svg>"
    }) {
      String out = p.sanitize(input);
      assertFalse(out.contains("<image"), input + " -> " + out);
      assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"), out);
    }
    assertEquals("", p.sanitize("<image>"));
    assertEquals("", p.sanitize("<image src=https://attacker.example/xss.js>"));

    // The policy as reported: SVG image allowed, HTML img never named.
    PolicyFactory reported = new HtmlPolicyBuilder()
        .allowElements("svg", "image", "rect", "desc", "title")
        .allowAttributes("href", "xlink:href", "src").globally()
        .allowUrlProtocols("http", "https")
        .toFactory();
    assertEquals("", reported.sanitize(
        "<image src=\"https://attacker.example/xss.js\">"));
    assertEquals("", reported.sanitize("<image>"));
    assertEquals("<svg><image href=\"https://example.com/a.png\"></image></svg>",
        reported.sanitize("<svg><image href=\"https://example.com/a.png\"></image></svg>"));

    // Allowing img does not lend its identity to image's broader attributes.
    PolicyFactory separate = new HtmlPolicyBuilder().allowElements("image", "img")
        .allowWithoutAttributes("img")
        .allowAttributes("src").onElements("image")
        .allowUrlProtocols("https").toFactory();
    assertEquals("<img />", separate.sanitize(
        "<image src=https://attacker.example/xss.js><img src=https://example.com/x>"));
  }

  /**
   * Browsers that follow the older rules for select, as validator.nu does,
   * ignore an svg start in a select and end the select at some of the tags
   * after it, so an image there is an HTML img.
   */
  @Test
  void testImageInSelectIsDropped() throws Exception {
    String[] names = {
        "table", "caption", "tbody", "tr", "td", "th", "select", "option",
        "optgroup", "svg", "math", "g", "desc", "image", "input", "textarea",
    };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names)
        .allowElements((name, attrs) -> "select", "div")
        .allowWithoutAttributes("input")
        .allowAttributes("src").onElements("image").toFactory();
    String image = "<image src=/x></image>";
    for (String select : new String[] { "select", "div" }) {
      String open = "<" + select + ">";
      String close = "</" + select + ">";
      for (String input : new String[] {
          "<table><caption>" + open + "<svg><tbody>" + image,
          "<caption>" + open + "<svg><caption>" + image,
          "<table><tr><td>" + open + "<svg><td>" + image,
          "<table><tr><td>" + open + "<svg><g><tr>" + image,
          "<table><tr><td>" + open + "<math><td>" + image,
          "<table><tr><td>" + open + "<option><svg><th>" + image,
          open + "<svg><input>" + image,
          open + "<svg><textarea></textarea>" + image,
          open + "<svg>" + image + "</svg>" + close,
      }) {
        String out = p.sanitize(input);
        assertTrue(out.contains("<select>"), out);
        assertFalse(out.contains("<image"), input + " -> " + out);
        assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"), out);
      }
    }
    // An image that is not in the select stays.
    String svg = "<svg><image src=\"/x\"></image></svg>";
    assertEquals("<select><option>a</option></select>" + svg,
        p.sanitize("<select><option>a</option></select>" + svg));
    assertEquals(svg + "<select></select>", p.sanitize(svg + "<select></select>"));
    // A select in svg is an SVG element.
    assertEquals("<svg><select><image src=\"/x\"></image></select></svg>",
        p.sanitize("<svg><select>" + image + "</select></svg>"));
  }

  /**
   * Text needs allowTextIn on the name an element is renamed to if a browser
   * reads that name literally, in foreign content too: in an integration
   * point it is an HTML style, and in svg a browser applies it as well.
   */
  @Test
  void testRenamedToRawTextElementInForeignContentHoldsNoText()
      throws Exception {
    String css = "*{color:red}";
    for (String name : new String[] { "style", "script", "STYLE" }) {
      String lower = Strings.toLowerCase(name);
      HtmlPolicyBuilder b = new HtmlPolicyBuilder()
          .allowElements("svg", "math", "mi", "desc", "foreignObject", "g", "b",
              "select")
          .allowElements((n, attrs) -> name, "div", "label");
      PolicyFactory p = b.toFactory();
      PolicyFactory custom = b
          .withPostprocessor(HtmlSanitizerTest::forwardTo).toFactory();
      for (String[] around : new String[][] {
          { "", "" },
          { "<math><mi>", "</mi></math>" },
          { "<svg><desc>", "</desc></svg>" },
          { "<svg><foreignObject>", "</foreignObject></svg>" },
          { "<svg>", "</svg>" },
          { "<svg><g>", "</g></svg>" },
          { "<select><svg>", "</svg></select>" },
      }) {
        for (String input : new String[] {
            "<label>" + css + "</label>",
            "<label><b>x{}" + css + "</b></label>",
            // td, which the policy drops, and one that it keeps.
            "<label><td>" + css + "</td></label>",
            "<label><g>" + css + "</g></label>",
        }) {
          for (PolicyFactory f : new PolicyFactory[] { p, custom }) {
            String out = f.sanitize(around[0] + input + around[1]);
            assertTrue(Strings.toLowerCase(out).contains("<" + lower + ">"), out);
            assertFalse(out.contains(css), out);
          }
        }
      }
    }
    // With allowTextIn on the name the text stays.
    PolicyFactory allowed = new HtmlPolicyBuilder()
        .allowElements("math", "mi").allowTextIn("style")
        .allowElements((n, attrs) -> "style", "label").toFactory();
    assertEquals("<math><mi><style>" + css + "</style></mi></math>",
        allowed.sanitize("<math><mi><label>" + css + "</label></mi></math>"));
    // A browser may read that style as HTML, where tags are text.
    PolicyFactory inSelect = new HtmlPolicyBuilder()
        .allowElements("math", "mi", "select", "svg", "b").allowTextIn("style")
        .allowElements((n, attrs) -> "style", "label").toFactory();
    assertEquals("<math><mi><style>x</style></mi></math>",
        inSelect.sanitize("<math><mi><label><b>x</b></label></mi></math>"));
    assertEquals("<select><svg><style>x</style></svg></select>",
        inSelect.sanitize("<select><svg><label><b>x</b></label></svg></select>"));
    // The library's renderer writes these as pre, which holds text.
    for (String name : new String[] { "xmp", "listing", "plaintext" }) {
      PolicyFactory pre = new HtmlPolicyBuilder().allowElements("math", "mi")
          .allowElements((n, attrs) -> name, "label").toFactory();
      assertEquals("<math><mi><pre>x</pre></mi></math>",
          pre.sanitize("<math><mi><label>x</label></mi></math>"));
    }
  }

  @Test
  void testRealForeignImagesRemainSupported() throws Exception {
    PolicyFactory p = imagePolicyBuilder().toFactory();
    String svg = "<svg><image href=\"https://example.com/a.png\""
        + " xlink:href=\"https://example.com/b.png\"></image></svg>";
    assertEquals(svg, p.sanitize(svg));
    for (String input : new String[] {
        svg, "<svg><g><image></image></g></svg>",
        "<svg><desc><svg><image></image></svg></desc></svg>",
        "<svg><foreignObject><svg><image></image></svg></foreignObject></svg>",
        "<math><mtext><svg><image></image></svg></mtext></math>",
        "<math><mi><mglyph><image></image></mglyph></mi></math>",
        "<math><annotation-xml><image></image></annotation-xml></math>"
    }) {
      assertForeignInOutput(p, input, Arrays.asList("image"));
      assertFalse(parseAsBrowserWithNamespaces(p.sanitize(input)).contains("<img"));
    }
    // A URL guard still applies to genuine SVG images.
    assertEquals("<svg><image></image></svg>",
        p.sanitize("<svg><image href='javascript:alert(1)'></image></svg>"));
  }

  @Test
  void testImageUsesRetainedAndRenamedRoots() throws Exception {
    PolicyFactory dropped = new HtmlPolicyBuilder().allowElements("image")
        .allowAttributes("src").globally().allowUrlProtocols("https").toFactory();
    assertEquals("", dropped.sanitize("<svg><image src=https://example.com/x></svg>"));
    assertEquals("", dropped.sanitize("<math><image></math>"));
    PolicyFactory renamed = imagePolicyBuilder()
        .allowElements((name, attrs) -> "image", "custom")
        .allowElements((name, attrs) -> "div", "svg")
        .toFactory();
    String out = renamed.sanitize("<custom></custom><svg><image></image></svg>");
    assertFalse(out.contains("<image"), out);
    assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"), out);
    PolicyFactory introduced = imagePolicyBuilder()
        .allowElements((name, attrs) -> "IMAGE", "custom").toFactory();
    assertEquals("", introduced.sanitize("<custom></custom>"));
    assertForeignInOutput(introduced,
        "<svg><custom></custom></svg>", Arrays.asList("image"));
    PolicyFactory renamedToImg = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "img", "image")
        .allowWithoutAttributes("image").toFactory();
    assertEquals("<img />", renamedToImg.sanitize("<image>"));
  }

  @Test
  void testImageDirectEventsAndPreprocessor() throws Exception {
    PolicyFactory p = imagePolicyBuilder().toFactory();
    for (String parent : new String[] { "", "svg", "desc", "mi", "unknown" }) {
      StringBuilder out = new StringBuilder();
      HtmlSanitizer.Policy events = p.apply(
          HtmlStreamRenderer.create(out, Handler.DO_NOTHING));
      events.openDocument();
      if ("desc".equals(parent)) {
        events.openTag("svg", new ArrayList<String>());
      } else if ("mi".equals(parent)) {
        events.openTag("math", new ArrayList<String>());
      }
      if (!parent.isEmpty()) { events.openTag(parent, new ArrayList<String>()); }
      events.openTag("image", new ArrayList<>(Arrays.asList(
          "src", "https://attacker.example/xss.js")));
      events.closeTag("image");
      events.closeDocument();
      assertEquals("svg".equals(parent), out.toString().contains("<image"), parent);
      assertFalse(parseAsBrowserWithNamespaces(out.toString()).contains("<img"));
    }
    PolicyFactory injected = imagePolicyBuilder()
        .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
          @Override public void text(String text) {
            underlying.openTag("image", new ArrayList<>(Arrays.asList(
                "src", "https://attacker.example/xss.js")));
            underlying.closeTag("image");
          }
        }).toFactory();
    assertEquals("", injected.sanitize("inject"));
    assertForeignInOutput(injected, "<svg>inject</svg>", Arrays.asList("image"));
  }

  @Test
  void testAnnotationXmlEncodingUsesRenderedValue() throws Exception {
    PolicyFactory p = imagePolicyBuilder().toFactory();
    for (String encoding : new String[] { "text/html", "ApPlIcAtIoN/XhTmL+xMl" }) {
      for (String elided : new String[] {
          "\u0000", "\u0001", "\u007f", "\u0085", "\u009f",
          "\ufdd0", "\ufffe", "\uffff", "\ud83f\udffe", "\udbff\udfff",
          "\ud800", "\udc00"
      }) {
        String value = encoding.substring(0, 2) + elided + encoding.substring(2);
        String expected = "<math><annotation-xml encoding=\""
            + encoding.replace("+", "&#43;")
            + "\"></annotation-xml></math>";
        StringBuilder out = new StringBuilder();
        HtmlSanitizer.Policy events = p.apply(
            HtmlStreamRenderer.create(out, Handler.DO_NOTHING));
        events.openDocument();
        emitAnnotationXmlImage(events, value);
        events.closeDocument();
        assertFalse(parseAsBrowserWithNamespaces(out.toString()).contains("<img"),
            "direct events: " + out);
        assertEquals(expected, out.toString());

        // Inject after tokenization, which would already strip these code units.
        PolicyFactory injected = imagePolicyBuilder()
            .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
              @Override public void text(String text) {
                emitAnnotationXmlImage(underlying, value);
              }
            }).toFactory();
        String preprocessed = injected.sanitize("inject");
        assertFalse(parseAsBrowserWithNamespaces(preprocessed).contains("<img"),
            "preprocessor: " + preprocessed);
        assertEquals(expected, preprocessed);
      }
    }
  }

  @Test
  void testAnnotationXmlEncodingNameMatchesInAnyCase() throws Exception {
    // An ElementPolicy runs after the attribute policies and the duplicate
    // check, so it can add an encoding attribute under any case, even ahead
    // of an allowed one.  Browsers lower-case the name and keep the first.
    for (String name : new String[] { "ENCODING", "Encoding", "eNcOdInG" }) {
      PolicyFactory p = imagePolicyBuilder()
          .allowElements((elementName, attrs) -> {
            attrs.add(0, "text/html");
            attrs.add(0, name);
            return elementName;
          }, "annotation-xml")
          .toFactory();
      for (String input : new String[] {
          "<math><annotation-xml><image src=https://attacker.example/xss.js>"
              + "</image></annotation-xml></math>",
          "<math><annotation-xml encoding=text/plain>"
              + "<image src=https://attacker.example/xss.js>"
              + "</image></annotation-xml></math>"
      }) {
        String out = p.sanitize(input);
        assertFalse(out.contains("<image"), name + ": " + out);
        assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"),
            name + ": " + out);
      }
    }
  }

  @Test
  void testFontBreakoutAttributeNameMatchesInAnyCase() throws Exception {
    for (String name : new String[] { "COLOR", "Face", "SIZE" }) {
      PolicyFactory p = imagePolicyBuilder()
          .allowElements((elementName, attrs) -> {
            attrs.add(name);
            attrs.add("red");
            return elementName;
          }, "font")
          .allowElements("font")
          .toFactory();
      String out = p.sanitize("<svg><font><image src=https://example.com/x>"
          + "</image></font></svg>");
      assertFalse(out.contains("<image"), name + ": " + out);
      assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"),
          name + ": " + out);
    }
  }

  /**
   * The renderer writes xmp, listing and plaintext as pre, which ends SVG and
   * MathML content in a browser although xmp and plaintext do not.  The
   * output context has to follow the name written, or an image start after
   * one is kept as SVG and built as an HTML img.
   */
  @Test
  void testRenamedRawTextElementEndsForeignContent() throws Exception {
    String hostile = "https://attacker.example/xss.js";
    PolicyFactory[] policies = {
        // The report's policy: xmp allowed, pre and img not.
        new HtmlPolicyBuilder()
            .allowElements("svg", "image", "xmp")
            .allowAttributes("src").onElements("image")
            .allowUrlProtocols("https").toFactory(),
        imagePolicyBuilder()
            .allowElements("xmp", "listing", "plaintext").toFactory(),
        imagePolicyBuilder()
            .allowElements("xmp", "listing", "plaintext", "pre")
            .allowAttributes("id").globally().toFactory(),
        // A policy can introduce the name too.
        imagePolicyBuilder()
            .allowElements((name, attrs) -> "xmp", "rect").toFactory(),
        imagePolicyBuilder()
            .allowElements((name, attrs) -> "XMP", "rect").toFactory(),
        imagePolicyBuilder()
            .allowElements((name, attrs) -> "plaintext", "rect").toFactory(),
        // A void element renamed to xmp is opened and closed at once.
        imagePolicyBuilder()
            .allowElements((name, attrs) -> "xmp", "br").toFactory(),
        // A library decorator keeps the renderer visible.
        imagePolicyBuilder().allowElements("xmp", "listing", "plaintext")
            .withPostprocessor(r -> new HtmlStreamEventReceiverWrapper(r) { })
            .toFactory(),
        // A postprocessor that passes every event on unchanged hides the
        // renderer behind a receiver the library cannot see through.
        imagePolicyBuilder().allowElements("xmp", "listing", "plaintext")
            .withPostprocessor(HtmlSanitizerTest::forwardTo).toFactory(),
        new HtmlPolicyBuilder()
            .allowElements("svg", "image", "xmp")
            .allowAttributes("src").onElements("image")
            .allowUrlProtocols("https")
            .withPostprocessor(HtmlSanitizerTest::forwardTo).toFactory(),
    };
    String image = "<image src=" + hostile + "></image>";
    String[] inputs = {
        "<svg><xmp></xmp>" + image + "</svg>",
        "<svg><br>" + image + "</svg>",
        "<svg><xmp/>" + image + "</svg>",
        "<svg><XMP></XMP>" + image + "</svg>",
        "<svg><g><xmp></xmp><image id=x src=" + hostile + "></image></g></svg>",
        "<math><xmp></xmp>" + image + "</math>",
        "<math><mi><xmp></xmp>" + image + "</mi></math>",
        "<svg><desc><svg><xmp></xmp>" + image + "</svg></desc></svg>",
        "<svg><listing></listing>" + image + "</svg>",
        "<svg><plaintext></plaintext>" + image + "</svg>",
        "<svg><rect></rect>" + image + "</svg>",
        "<svg><rect/>" + image + "</svg>",
    };
    for (int i = 0; i < policies.length; ++i) {
      for (String input : inputs) {
        String out = policies[i].sanitize(input);
        // A change listener puts the library's reporter in the pipeline.
        assertEquals(out, policies[i].sanitize(
            input, new HtmlChangeListener<Void>() {
              @Override public void discardedTag(
                  Void context, String elementName) { }
              @Override public void discardedAttributes(
                  Void context, String tagName, String... attributeNames) { }
            }, null), "listener, policy " + i + ": " + input);
        String tree = parseAsBrowserWithNamespaces(out);
        assertFalse(tree.contains("<img"),
            "policy " + i + ": " + input + "\n" + out + "\n" + tree);
        // Each image the policy kept is one a browser builds as SVG.  Where
        // the policy drops the breakout element, the image is still SVG.
        assertEquals(count(out, "<image"),
            count(tree, "<svg:image") + count(tree, "<math:image"),
            "policy " + i + ": " + input + "\n" + out + "\n" + tree);
      }
    }

    // Events from a caller reach the same tracker, whether the policy writes
    // to the renderer or to a receiver that forwards to it.
    for (boolean forwarded : new boolean[] { false, true }) {
      StringBuilder direct = new StringBuilder();
      HtmlStreamEventReceiver renderer =
          HtmlStreamRenderer.create(direct, Handler.DO_NOTHING);
      HtmlSanitizer.Policy events = policies[0].apply(
          forwarded ? forwardTo(renderer) : renderer);
      events.openDocument();
      events.openTag("svg", new ArrayList<String>());
      events.openTag("xmp", new ArrayList<String>());
      events.closeTag("xmp");
      events.openTag("image", new ArrayList<>(Arrays.asList("src", hostile)));
      events.closeTag("image");
      events.closeTag("svg");
      events.closeDocument();
      String out = direct.toString();
      assertFalse(out.contains("<image"), forwarded + ": " + out);
      assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"),
          forwarded + ": " + out);
    }
  }

  /**
   * After a retained template the output context is unknown, and an unknown
   * context judges a template start as HTML.  Inside math it is a MathML
   * template, so an svg in it is MathML and its mtext a text integration
   * point, where image builds img.  The template's own context used to
   * start known, as under a known HTML parent, and took that image for SVG.
   */
  @Test
  void testTemplateUnderUnknownContextIsNotKnownForeignContent()
      throws Exception {
    String image = "<image src=https://attacker.example/xss.js>";
    List<PolicyFactory> policies = new ArrayList<>();
    for (String point : new String[] {
        "mtext", "mi", "mo", "mn", "ms", "annotation-xml"
    }) {
      HtmlPolicyBuilder b = new HtmlPolicyBuilder()
          .allowElements("svg", "math", "template", "image", "xmp", point)
          .allowAttributes("src").onElements("image")
          .allowAttributes("encoding").onElements("annotation-xml")
          .allowUrlProtocols("https");
      policies.add(b.toFactory());
      policies.add(b.withPostprocessor(HtmlSanitizerTest::forwardTo)
          .toFactory());
    }
    for (PolicyFactory p : policies) {
      for (String point : new String[] {
          "mtext", "mi", "mo", "mn", "ms",
          "annotation-xml encoding=text/html"
      }) {
        for (String unknown : new String[] {
            "<template></template>", "<svg><xmp></xmp>"
        }) {
          String input = unknown + "<math><template><svg><" + point + ">"
              + image;
          String out = p.sanitize(input);
          String tree = parseAsBrowserWithNamespaces(out);
          assertFalse(tree.contains("<img"), input + "\n" + out + "\n" + tree);
          assertEquals(count(out, "<image"),
              count(tree, "<svg:image") + count(tree, "<math:image"),
              input + "\n" + out + "\n" + tree);
        }
      }
    }

    // Under a known parent a template still starts a known context, and an
    // svg image in it is kept.  After an earlier template it is dropped, as
    // an svg image after a retained template is.
    PolicyFactory p = imagePolicyBuilder().toFactory();
    String svgImage = "<svg><image href=\"https://example.com/a.png\"></image></svg>";
    assertEquals("<template>" + svgImage + "</template>",
        p.sanitize("<template>" + svgImage + "</template>"));
    assertEquals("<template></template><template><svg></svg></template>",
        p.sanitize("<template></template><template>" + svgImage + "</template>"));
  }

  /**
   * Each retained template pushes an output context, and each xmp inside svg
   * for a receiver the library cannot see through asks the context about
   * two names.  Neither may cost more than a constant per tag.
   */
  @Test
  void testLongRunOfTemplatesAndRenamedRawTextIsLinear() {
    PolicyFactory p = imagePolicyBuilder().allowElements("xmp", "noscript")
        .withPostprocessor(HtmlSanitizerTest::forwardTo).toFactory();
    int n = 50_000;
    StringBuilder html = new StringBuilder("<template></template>");
    for (int i = 0; i < n; ++i) {
      html.append("<math><template><svg><mtext><image src=https://e.example/>")
          .append("</image></mtext></svg></template></math>")
          .append("<svg><xmp></xmp><image></image></svg>")
          .append("<noscript><svg><noscript></noscript></svg></noscript>")
          .append("<template><col><math><template><image></image></template>")
          .append("</math></template>");
    }
    String input = html.toString();
    String out = assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> p.sanitize(input));
    assertFalse(out.contains("<image"));
    assertTrue(out.length() < 2 * input.length());
  }

  /**
   * A browser reads the content of an HTML title, textarea, noscript (with
   * scripting on), noembed or noframes as text up to the first end tag of
   * the same name, in any case and whatever element wrote it.  An element of
   * that name kept inside one, say an svg noscript, ended it early, and what
   * followed reached the browser as HTML while the sanitizer still took it
   * for SVG, so an image there became img.
   */
  @Test
  void testTextContentElementIsNotNestedInItself() throws Exception {
    String image = "<image src=https://attacker.example/xss.js>";
    // As written, through noscript, which the lexer reads as markup.
    PolicyFactory noscript = new HtmlPolicyBuilder()
        .allowElements("noscript", "svg", "math", "image")
        .allowAttributes("src").onElements("image")
        .allowUrlProtocols("https").toFactory();
    for (String input : new String[] {
        "<noscript><svg><noscript></noscript>" + image,
        "<noscript><svg><NOSCRIPT></NOSCRIPT>" + image,
        "<noscript><svg><noscript/>" + image,
        "<noscript><math><noscript></noscript>" + image,
        "<noscript><noscript></noscript><svg>" + image,
    }) {
      String out = noscript.sanitize(input);
      assertNoTextContentElementInItself(out, input);
      assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"), out);
    }
    // Through names an element policy gives, including SVG textArea, whose
    // end tag a browser matches against textarea.
    for (String name : new String[] {
        "title", "textarea", "noembed", "noframes", "noscript"
    }) {
      PolicyFactory renamed = new HtmlPolicyBuilder()
          .allowElements("svg", "math", "g", "image", "textArea", name)
          .allowElements((n, attrs) -> name, "g")
          .allowAttributes("src").onElements("image")
          .allowUrlProtocols("https").toFactory();
      for (String input : new String[] {
          "<g><math><g></g>" + image + "</image></math></g>",
          "<g><svg><g></g>" + image + "</image></svg></g>",
          "<g><svg><textArea></textArea>" + image + "</image></svg></g>",
      }) {
        String out = renamed.sanitize(input);
        assertNoTextContentElementInItself(out, name + ": " + input);
        assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"),
            name + ": " + out);
      }
    }
    // From an event-stream caller, which can give a title children.
    StringBuilder direct = new StringBuilder();
    HtmlSanitizer.Policy events = new HtmlPolicyBuilder()
        .allowElements("title", "math", "image")
        .allowAttributes("src").onElements("image")
        .allowUrlProtocols("https").toFactory()
        .apply(HtmlStreamRenderer.create(direct, Handler.DO_NOTHING));
    events.openDocument();
    events.openTag("title", new ArrayList<String>());
    events.openTag("math", new ArrayList<String>());
    events.openTag("title", new ArrayList<String>());
    events.closeTag("title");
    events.openTag("image", new ArrayList<>(Arrays.asList(
        "src", "https://attacker.example/xss.js")));
    events.closeTag("image");
    events.closeTag("math");
    events.closeTag("title");
    events.closeDocument();
    assertNoTextContentElementInItself(direct.toString(), "events");
    assertFalse(parseAsBrowserWithNamespaces(direct.toString())
        .contains("<img"), direct.toString());

    // Outside one, and in sequence, they are kept as before.
    assertEquals("<noscript><p>x</p></noscript><noscript>y</noscript>",
        new HtmlPolicyBuilder().allowElements("noscript", "p")
            .allowTextIn("noscript").toFactory()
            .sanitize("<noscript><p>x</p></noscript><noscript>y</noscript>"));
    assertEquals("<svg><noscript></noscript></svg>",
        noscript.sanitize("<svg><noscript></noscript></svg>"));
  }

  /**
   * Fails if, in the output, an element a browser reads as text holds a
   * start tag of its own name, in any case, before its end tag.
   */
  private static void assertNoTextContentElementInItself(
      String out, String message) {
    String lower = Strings.toLowerCase(out);
    for (String name : new String[] {
        "title", "textarea", "noscript", "noembed", "noframes"
    }) {
      int start = lower.indexOf("<" + name);
      while (start >= 0) {
        int end = lower.indexOf("</" + name, start);
        int nested = lower.indexOf("<" + name, start + 1);
        assertFalse(nested >= 0 && (end < 0 || nested < end),
            name + " in " + name + ": " + message + "\n" + out);
        start = end < 0 ? -1 : lower.indexOf("<" + name, end);
      }
    }
  }

  /**
   * The first table-structure start tag in HTML template contents switches
   * the template to a table mode, where math and svg are ignored or put
   * elsewhere.  The sanitizer modeled the contents as in body, so a template
   * or desc there let an image through that a browser builds as img, as
   * Chrome does for caption or colgroup followed by svg, desc and colgroup,
   * and for col followed by math and template.  The other shapes here pin the
   * fail-closed rule: any such tag makes the template's context unknown.
   */
  @Test
  void testTableModeInTemplateIsNotKnownForeignContent() throws Exception {
    String image = "<image src=https://attacker.example/xss.js>";
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("template", "math", "svg", "desc", "mtext", "image",
            "caption", "col", "colgroup", "tbody", "thead", "tfoot", "tr",
            "td", "th")
        .allowAttributes("src").onElements("image")
        .allowUrlProtocols("https").toFactory();
    for (String part : new String[] {
        "caption", "col", "colgroup", "tbody", "thead", "tfoot", "tr", "td",
        "th"
    }) {
      for (String rest : new String[] {
          "<math><template>" + image,
          "<svg><desc><colgroup></colgroup></desc>" + image,
          "<math><mtext></mtext>" + image,
      }) {
        String input = "<template><" + part + ">" + rest;
        String out = p.sanitize(input);
        assertFalse(out.contains("<image"), input + "\n" + out);
      }
    }
    // Contents that start in body keep a known context.
    String svgImage = "<svg><image src=\"https://example.com/a.png\"></image></svg>";
    assertEquals("<template>" + svgImage + "</template>",
        p.sanitize("<template>" + svgImage + "</template>"));
  }

  /** A receiver that passes every event on, and that the library cannot see through. */
  private static HtmlStreamEventReceiver forwardTo(
      final HtmlStreamEventReceiver sink) {
    return new HtmlStreamEventReceiver() {
      @Override public void openDocument() { sink.openDocument(); }
      @Override public void closeDocument() { sink.closeDocument(); }
      @Override public void openTag(String name, List<String> attrs) {
        sink.openTag(name, attrs);
      }
      @Override public void closeTag(String name) { sink.closeTag(name); }
      @Override public void text(String text) { sink.text(text); }
    };
  }

  @Test
  void testForeignImageAroundRenamedRawTextElementIsKept() throws Exception {
    PolicyFactory p = imagePolicyBuilder()
        .allowElements("xmp", "listing", "plaintext", "pre").toFactory();
    String image = "<image src=\"https://example.com/a.png\"></image>";
    // Before the breakout, and inside a new root after it, an image is SVG.
    String out = p.sanitize("<svg>" + image + "<xmp>x</xmp>"
        + "<svg>" + image + "</svg></svg>");
    assertEquals(
        "<svg>" + image + "</svg><pre>x</pre><svg>" + image + "</svg>", out);
    assertForeignInOutput(p, "<svg>" + image + "<xmp></xmp></svg>",
        Arrays.asList("image"));
    // Outside foreign content nothing changes: xmp is still written as pre.
    assertEquals("<pre>&lt;b&gt;</pre>", p.sanitize("<xmp><b></xmp>"));
  }

  @Test
  void testCustomReceiverStillGetsThePolicyName() {
    // Only the library's renderer renames xmp; another receiver gets the
    // name the policy gave.  Whether it writes that name, which inside svg a
    // browser keeps as SVG, or passes it on to the renderer, which writes
    // pre, is unknown, so no image after it is trusted as SVG, even in a new
    // svg root, as after a retained template.  Before it nothing changes.
    PolicyFactory p = imagePolicyBuilder().allowElements("xmp").toFactory();
    List<String> opened = new ArrayList<>();
    HtmlSanitizer.sanitize(
        "<svg><image></image><xmp></xmp><image></image></svg>"
        + "<xmp></xmp><svg><image></image></svg>",
        p.apply(new HtmlStreamEventReceiver() {
          @Override public void openDocument() { }
          @Override public void closeDocument() { }
          @Override public void openTag(String name, List<String> attrs) {
            opened.add(name);
          }
          @Override public void closeTag(String name) { }
          @Override public void text(String text) { }
        }));
    assertEquals(
        Arrays.asList("svg", "image", "xmp", "xmp", "svg"), opened);
  }

  private static int count(String s, String sub) {
    int n = 0;
    for (int i = s.indexOf(sub); i >= 0; i = s.indexOf(sub, i + 1)) { ++n; }
    return n;
  }

  private static void emitAnnotationXmlImage(
      HtmlStreamEventReceiver events, String encoding) {
    events.openTag("math", new ArrayList<String>());
    events.openTag("annotation-xml", new ArrayList<>(Arrays.asList(
        "encoding", encoding)));
    events.openTag("image", new ArrayList<>(Arrays.asList(
        "src", "https://attacker.example/xss.js")));
    events.closeTag("image");
    events.closeTag("annotation-xml");
    events.closeTag("math");
  }

  @Test
  void testNonHtmlAnnotationXmlEncodingKeepsForeignImage() throws Exception {
    PolicyFactory p = imagePolicyBuilder().toFactory();
    for (String encoding : new String[] {
        "text/plain", "text/\thtml", "text/\ud83d\ude00html"
    }) {
      StringBuilder out = new StringBuilder();
      HtmlSanitizer.Policy events = p.apply(
          HtmlStreamRenderer.create(out, Handler.DO_NOTHING));
      events.openDocument();
      emitAnnotationXmlImage(events, encoding);
      events.closeDocument();
      String tree = parseAsBrowserWithNamespaces(out.toString());
      assertTrue(tree.contains("<math:image"), tree);
      assertFalse(tree.contains("<img"), tree);
    }
  }

  @Test
  void testUnknownOutputContextDoesNotRecoverAtNewSvgRoot() throws Exception {
    PolicyFactory p = imagePolicyBuilder().toFactory();
    String svg = "<svg><image></image></svg>";
    assertEquals(svg, p.sanitize(svg));
    String out = p.sanitize("<template></template>" + svg);
    assertEquals("<template></template><svg></svg>", out);
    assertFalse(parseAsBrowserWithNamespaces(out).contains("<img"), out);
  }

  @Test
  void testImageUnknownAndHostileContextsAreBounded() {
    PolicyFactory p = imagePolicyBuilder().toFactory();
    assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
      // Unknown tags are not limited by the input balancer's nesting cap.
      // Each image decision must be constant time even above this long stack.
      StringBuilder input = new StringBuilder();
      for (int i = 0; i < 100000; ++i) { input.append("<unknown><image>"); }
      assertEquals("", p.sanitize(input.toString()));
      StringBuilder out = new StringBuilder();
      HtmlSanitizer.Policy events = p.apply(
          HtmlStreamRenderer.create(out, Handler.DO_NOTHING));
      events.openDocument();
      events.openTag("svg", new ArrayList<String>());
      // Direct events can exceed the bounded foreign-context tracker.
      for (int i = 0; i < 300; ++i) { events.openTag("g", new ArrayList<String>()); }
      for (int i = 0; i < 100000; ++i) {
        events.openTag("image", new ArrayList<String>());
        events.closeTag("image");
      }
      events.closeDocument();
      assertFalse(out.toString().contains("<image"));
    });
  }

  private static String nest(String inner, int depth) {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < depth; ++i) { sb.append("<div>"); }
    sb.append(inner);
    for (int i = 0; i < depth; ++i) { sb.append("</div>"); }
    return sb.toString();
  }

  /**
   * Issue #205.  The nesting limit bounds how deep the output nests; it is not
   * a licence to delete content.  Markup nested past the limit used to come
   * out as a well-formed stack of empty elements with the author's text
   * removed from the middle, silently.  It should flatten instead.
   */
  @Test
  void testTextSurvivesPastTheNestingLimit() {
    PolicyFactory p = new HtmlPolicyBuilder().allowElements("div").toFactory();
    for (int depth : new int[] { 100, 255, 256, 257, 300, 1000 }) {
      assertTrue(
          p.sanitize(nest("MARKER", depth)).contains("MARKER"),
          "text should survive at depth " + depth);
    }
    // The output itself stays bounded; it is the text that is kept.
    String deep = p.sanitize(nest("MARKER", 1000));
    assertEquals(256, deep.split("<div>", -1).length - 1);
    assertEquals(256, deep.split("</div>", -1).length - 1);
  }

  /** The element at the 256th level is emitted and must also be closed. */
  @Test
  void testElementAtDefaultNestingLimitRoundTrips() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("div", "span", "p")
        .allowWithoutAttributes("span")
        .toFactory();
    String input = nest("<span>x</span><p>y</p>", 255);
    String out = p.sanitize(input);

    assertEquals(input, out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser(input), parseAsBrowser(out));
  }

  /**
   * Issue #205.  Text kept past the limit is still text: it is escaped on the
   * way out and cannot reintroduce markup.
   */
  @Test
  void testTextKeptPastTheNestingLimitIsEscaped() {
    PolicyFactory p = new HtmlPolicyBuilder().allowElements("div").toFactory();
    String out = p.sanitize(nest("1<2 & <img src=x onerror=alert(1)>", 300));
    assertTrue(out.contains("1&lt;2"), out);
    assertFalse(out.contains("<img"), out);
    assertFalse(out.contains("onerror"), out);
  }

  /**
   * Keeping text past the limit must not resurface content the policy would
   * have suppressed.  The policy decides to skip a script or style body when
   * it sees the start tag; a tag the balancer drops never reaches it, so the
   * balancer has to keep that content suppressed itself.
   */
  @Test
  void testSuppressedContentDoesNotResurfacePastTheNestingLimit() {
    PolicyFactory p = new HtmlPolicyBuilder().allowElements("div").toFactory();
    for (String elementName : new String[] {
        "script", "style", "noscript", "nostyle", "noembed", "noframes",
        "iframe", "object", "title" }) {
      String out = p.sanitize(
          nest("<" + elementName + ">SECRET</" + elementName + ">", 300));
      assertFalse(
          out.contains("SECRET"),
          elementName + " content should stay suppressed: " + out);
    }
    // Unbalanced input fails closed rather than open.
    assertFalse(p.sanitize(nest("<script>SECRET", 300)).contains("SECRET"));
    assertFalse(
        p.sanitize(nest("<script><script>SECRET</script></script>", 300))
            .contains("SECRET"));
    // But ordinary text outside the suppressed element still comes through.
    assertTrue(
        p.sanitize(nest("<script>S</script>VISIBLE", 300)).contains("VISIBLE"));

    // The same holds for an element the policy, rather than the fixed list,
    // says to suppress text in: the balancer has to ask the policy.
    PolicyFactory q = new HtmlPolicyBuilder()
        .allowElements("div").disallowTextIn("template").toFactory();
    String deep = nest("<template>SECRET</template>", 300);
    assertFalse(q.sanitize(deep).contains("SECRET"));
    // Also with an HtmlChangeReporter between the balancer and the policy.
    HtmlChangeListener<Object> listener = new HtmlChangeListener<Object>() {
      public void discardedTag(@Nullable Object context, String elementName) {
        // Not under test.
      }
      public void discardedAttributes(
          @Nullable Object context, String tagName, String... attributeNames) {
        // Not under test.
      }
    };
    assertFalse(q.sanitize(deep, listener, null).contains("SECRET"));
    // And the template's text still shows where nothing disallows it.
    assertTrue(p.sanitize(deep).contains("SECRET"));
  }

  /**
   * The balancer forwards tags it does not recognize without counting them
   * toward the nesting limit, so a run of them is the one way to grow the
   * policy's open-element stack without bound.  Nothing on the per-tag or
   * per-text path may walk that stack, or a few hundred kilobytes of unknown
   * tags cost seconds of CPU.  Quadratic behaviour takes minutes here; linear
   * takes a fraction of a second.
   */
  @Test
  void testLongRunOfUnknownTagsIsLinear() {
    PolicyFactory p = new HtmlPolicyBuilder().allowElements("div").toFactory();
    int n = 200_000;
    StringBuilder html = new StringBuilder("<div>");
    StringBuilder expected = new StringBuilder("<div>");
    for (int i = 0; i < n; ++i) {
      html.append("<zz>a");
      expected.append('a');
    }
    for (int i = 0; i < n; ++i) {
      html.append("</zz>");
    }
    html.append("</div>");
    expected.append("</div>");
    String input = html.toString();
    String out = assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> p.sanitize(input));
    assertEquals(expected.toString(), out);
  }

  /**
   * GHSA-3473-5gxv-83qc.  A run of unclosed svg or math tags that the policy
   * drops is not bounded by the nesting limit, so no later li start tag may
   * walk them.
   */
  @Test
  void testListItemsAfterManyDroppedForeignRootsAreLinear() {
    for (String root : new String[] { "<svg>", "<math>" }) {
      String input = repeat(root, MANY) + repeat("<li>", MANY);
      assertLinear(
          "<ul>" + repeat("<li></li>", MANY) + "</ul>",
          Sanitizers.BLOCKS, input);
      assertLinear("", Sanitizers.LINKS, input);
    }
  }

  /** The same where the policy emits one root and drops the rest. */
  @Test
  void testListItemsAfterDroppedRootsInAnEmittedRootAreLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "ul", "li").toFactory();
    assertLinear(
        "<svg><ul>" + repeat("<li></li>", MANY) + "</ul></svg>",
        p, "<svg>" + repeat("<math>", MANY) + repeat("<li>", MANY));
  }

  /**
   * Text and elements inside an emitted root look for the root they are in.
   * They may not walk the dropped roots inside it to find it.
   */
  @Test
  void testContentAfterDroppedRootsInAnEmittedRootIsLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "foreignObject", "p", "br").toFactory();
    // The unmatched end tags keep the text nodes apart.
    assertLinear(
        "<svg>" + repeat("x", MANY) + "</svg>",
        p, "<svg>" + repeat("<math>", MANY) + repeat("x</i>", MANY));
    assertLinear(
        "<svg><foreignObject>" + repeat("x<br />", MANY)
        + "</foreignObject></svg>",
        p, "<svg><foreignObject>" + repeat("<math>", MANY)
        + repeat("x<br>", MANY));
  }

  /**
   * The policy closes an emitted svg early when it writes an HTML element a
   * browser would end the svg at, so any number of them can have been emitted
   * without nesting in the output.  The text at the end may not walk them.
   */
  @Test
  void testContentAfterManyRootsClosedEarlyIsLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg")
        .allowElements((name, attrs) -> "b", "foo")
        .toFactory();
    assertLinear(
        repeat("<svg></svg><b></b>", MANY)
        + "<svg>" + repeat("x", MANY) + "</svg>",
        p, repeat("<svg><foo></foo><br>", MANY)
        + "<svg><br>" + repeat("x</q>", MANY));
  }

  /**
   * As many emitted roots as the input parser tracks, all still open, which
   * is the most work a list item can make of looking for one that is not.
   */
  @Test
  void testListItemsInsideManyOpenRoots() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "ul", "li").toFactory();
    int depth = 120;
    assertLinear(
        repeat("<svg>", depth) + "<ul>" + repeat("<li></li>", MANY) + "</ul>"
        + repeat("</svg>", depth),
        p, repeat("<svg><foreignObject>", depth) + repeat("<li>", MANY));
  }

  /**
   * The policy keeps an entry for every element it dropped, and an end tag
   * that matches none of them may not walk them all.  The table implied for
   * each row here gets a second end tag, which matches nothing.
   */
  @Test
  void testUnmatchedEndTagsAfterManyDroppedElementsAreLinear() {
    String input = repeat("<foo>", MANY) + repeat("<tr></tr><ol>", MANY);
    String expected = repeat("<ol></ol>", MANY);
    assertLinear(expected, Sanitizers.BLOCKS, input);

    // And with a change listener, which hears of each dropped element.
    int[] nDiscarded = new int[1];
    HtmlChangeListener<Object> listener = new HtmlChangeListener<Object>() {
      public void discardedTag(@Nullable Object context, String elementName) {
        if ("foo".equals(elementName)) { ++nDiscarded[0]; }
      }
      public void discardedAttributes(
          @Nullable Object context, String tagName, String... attributeNames) {
        // Not under test.
      }
    };
    assertEquals(expected, assertTimeoutPreemptively(
        Duration.ofSeconds(20),
        () -> Sanitizers.BLOCKS.sanitize(input, listener, null)));
    assertEquals(MANY, nDiscarded[0]);
  }

  /** A form start tag may not walk dropped elements to find a template. */
  @Test
  void testFormsAfterManyDroppedElementsAreLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("form", "p", "template").toFactory();
    assertLinear(
        repeat("<form></form>", MANY),
        p, repeat("<foo>", MANY) + repeat("<form></form>", MANY));
  }

  /** A list item may not walk dropped elements to find an emitted list. */
  @Test
  void testListItemsAfterManyDroppedElementsAreLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("foreignObject", "ul", "li").toFactory();
    assertLinear(
        "<foreignObject><ul>" + repeat("<li></li>", MANY)
        + "</ul></foreignObject>",
        p, "<svg><foreignObject>" + repeat("<foo>", MANY)
        + repeat("<li>", MANY));
  }

  /**
   * An end tag in foreign content can close a node that was never forwarded,
   * here because the nesting limit dropped its start.  Finding that out may
   * not walk every forwarded element.
   */
  @Test
  void testForeignEndTagsAfterManyForwardedElementsAreLinear() {
    assertLinear(
        repeat("<div>", 256) + repeat("</div>", 256),
        Sanitizers.BLOCKS,
        repeat("<foo>", MANY) + repeat("<div>", 256)
        + repeat("<svg></svg>", MANY));
  }

  /**
   * Whether an input in a table is hidden decides how a browser places it.
   * The attributes are a linked list, so the check may not read by index.
   */
  @Test
  void testManyAttributesOnInputInATableAreLinear() {
    StringBuilder html = new StringBuilder("<table><svg><foreignObject><input");
    for (int i = 0; i < MANY; ++i) {
      html.append(" a").append(i).append("=x");
    }
    assertLinear("", Sanitizers.LINKS, html.append('>').toString());
  }

  /**
   * What was dropped from literal text is found from right to left where a
   * tag cuts the text off.  A listener hears of all of it, the tag last.
   */
  @Test
  void testManyTagStartsDroppedFromLiteralTextAreLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("style").allowTextIn("style").toFactory();
    int[] nDropped = new int[1];
    HtmlChangeListener<int[]> listener = new HtmlChangeListener<int[]>() {
      @Override
      public void discardedTag(int[] count, String elementName) {
        throw new AssertionError(elementName);
      }
      @Override
      public void discardedAttributes(
          int[] count, String tagName, String... attributeNames) {
        throw new AssertionError(tagName);
      }
      @Override
      public void discardedText(
          int[] count, String elementName, String text) {
        assertEquals("style", elementName);
        assertEquals(count[0] < 2 * MANY ? "<" : "<i>", text);
        ++count[0];
      }
    };
    String html = "<style>" + repeat("<b", 2 * MANY) + "<i></style>";
    String actual = assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> p.sanitize(html, listener, nDropped));
    assertEquals("<style>" + repeat("b", 2 * MANY) + "</style>", actual);
    assertEquals(2 * MANY + 1, nDropped[0]);
  }

  /** A dropped pair of tags is reported once, with all that was in it. */
  @Test
  void testTextDroppedFromLiteralTextIsReportedInOrder() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("style").allowTextIn("style").toFactory();
    List<String> dropped = new ArrayList<>();
    String actual = p.sanitize(
        "<style>a<b<x>c<b<b</x>d<b<i></style>",
        new HtmlChangeListener<List<String>>() {
          @Override
          public void discardedTag(List<String> out, String elementName) {
            out.add("tag " + elementName);
          }
          @Override
          public void discardedAttributes(
              List<String> out, String tagName, String... attributeNames) {
            out.add("attributes of " + tagName);
          }
          @Override
          public void discardedText(
              List<String> out, String elementName, String text) {
            out.add(elementName + ": " + text);
          }
        },
        dropped);
    assertEquals("<style>abdb</style>", actual);
    assertEquals(
        Arrays.asList(
            "style: <", "style: <x>c<b<b</x>", "style: <", "style: <i>"),
        dropped);
  }

  /**
   * An element that none of the open ones can contain closes them all, inner
   * first, and what was dropped inside them stays open to later end tags.
   */
  @Test
  void testElementClosesEveryOutputElementThatCannotContainIt() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("div", "b", "td").toFactory();
    assertEquals(
        "<div>a<div>bc</div></div><td>d</td>efgh", p.sanitize(
            "<div>a<div>b<zz>c<svg><td>d</td>e</svg>f</zz>g</div>h"));
    assertEquals(
        "<div>a<b>bc</b></div><td>d</td>",
        p.sanitize("<div>a<b>b<zz>c<svg><td>d"));
  }

  /**
   * An HTML element the policy writes closes the foreign elements a browser
   * would, counting only those in the output: the dropped elements between
   * them are not among those to close.
   */
  @Test
  void testBreakoutClosesEmittedForeignElementsPastDroppedOnes() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "g", "form", "ul", "li")
        .allowElements((name, attrs) -> "b", "foo")
        .toFactory();
    assertEquals(
        "<svg><g></g></svg><b>x</b>y<form>z</form>",
        p.sanitize("<svg><zz><g><zz><foo>x</foo>y<form>z"));
    assertEquals(
        "<svg><g>w</g></svg><b>x</b>y<ul><li>z</li></ul>",
        p.sanitize("<svg><zz><g><zz>w<foo>x</foo></g>y<li>z"));
  }

  /**
   * A form whose implied table is closed around it leaves the policy's stack
   * from below the elements opened since, and what the policy knows about
   * those has to follow.
   */
  @Test
  void testElementsOpenedInsideARetiredFormStayTracked() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("form", "p", "ul", "li", "table", "tbody", "tr", "th")
        .disallowTextIn("form")
        .toFactory();
    assertEquals(
        "<table><tbody><tr><th><ul><li></li></ul></th></tr>"
        + "<tr><form></form></tr></tbody></table>"
        + "<p>ab</p><ul><li>c</li></ul>",
        p.sanitize("<th><li><tr><form><p>a<form></form>b<li>c"));
  }

  /**
   * Enough repeats that a quadratic walk of them takes far longer than
   * {@link #assertLinear} allows even on a fast machine, where a linear pass
   * takes under a second.
   */
  private static final int MANY = 300_000;

  private static void assertLinear(
      String expected, PolicyFactory policy, String input) {
    assertEquals(expected, assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> policy.sanitize(input)));
  }

  private static String repeat(String s, int n) {
    StringBuilder sb = new StringBuilder(s.length() * n);
    for (int i = 0; i < n; ++i) { sb.append(s); }
    return sb.toString();
  }

  /**
   * Issue #205.  A tag dropped for exceeding the nesting limit is discarded
   * from the input, so a listener should hear about it.  The tag balancer runs
   * upstream of the policy, and so upstream of HtmlChangeReporter, so this
   * previously went unreported and the loss was undetectable.
   */
  @Test
  void testNestingLimitReportsDiscardedTags() {
    final List<String> discarded = new ArrayList<>();
    HtmlChangeListener<Object> listener = new HtmlChangeListener<Object>() {
      public void discardedTag(@Nullable Object context, String elementName) {
        discarded.add(elementName);
      }
      public void discardedAttributes(
          @Nullable Object context, String tagName, String... attributeNames) {
        // Not under test.
      }
    };
    PolicyFactory p = new HtmlPolicyBuilder().allowElements("div").toFactory();

    String out = p.sanitize(nest("MARKER", 300), listener, null);
    assertTrue(out.contains("MARKER"));
    // 300 requested, 256 emitted, so 44 were dropped by the limit.
    assertEquals(44, discarded.size(), discarded.toString());
    for (String name : discarded) {
      assertEquals("div", name);
    }

    // Nothing to report when the input stays within the limit.
    discarded.clear();
    p.sanitize(nest("MARKER", 10), listener, null);
    assertEquals(Arrays.asList(), discarded);
  }

  @Test
  void testEmpty() {
    assertEquals("", sanitize(""));
    assertEquals("", sanitize(null));
  }

  @Test
  void testSimpleText() {
    assertEquals("hello world", sanitize("hello world"));
  }

  @Test
  void testEntities1() {
    assertEquals("&lt;hello world&gt;", sanitize("&lt;hello world&gt;"));
  }

  @Test
  void testEntities2() {
    assertEquals("<b>hello <i>world</i></b>",
                 sanitize("<b>hello <i>world</i></b>"));
  }

  @Test
  void testC1NumericReferencesAreWindows1252() {
    // "&#x85;" is an ellipsis in a browser, not the NEL control.  The
    // ellipsis is written back as a reference since its compatibility
    // decomposition is three full stops.
    assertEquals(
        "<b>a&#x2026;b</b>",
        Sanitizers.FORMATTING.sanitize("<b>a&#x85;b</b>"));
    assertEquals(
        "<b>a\u20acb</b>",
        Sanitizers.FORMATTING.sanitize("<b>a&#128;b</b>"));
    // An undefined Windows-1252 byte stays a control and is removed.
    assertEquals(
        "<b>ab</b>",
        Sanitizers.FORMATTING.sanitize("<b>a&#x81;b</b>"));
  }

  @Test
  void testUnknownTagsRemoved() {
    assertEquals("<b>hello <i>world</i></b>",
                 sanitize("<b>hello <bogus></bogus><i>world</i></b>"));
  }

  @Test
  void testUnsafeTagsRemoved() {
    assertEquals("<b>hello <i>world</i></b>",
                 sanitize("<b>hello <i>world</i>"
                          + "<script src=foo.js></script></b>"));
  }

  @Test
  void testUnsafeAttributesRemoved() {
    assertEquals(
        "<b>hello <i>world</i></b>",
        sanitize("<b>hello <i onclick=\"takeOverWorld(this)\">world</i></b>"));
  }

  @Test
  void testCruftEscaped() {
    assertEquals("<b>hello <i>world&lt;</i></b> &amp; tomorrow the universe",
                 sanitize(
                     "<b>hello <i>world<</i></b> & tomorrow the universe"));
  }

  @Test
  void testTagCruftRemoved() {
    assertEquals("<b id=\"p-foo\">hello <i>world&lt;</i></b>",
                 sanitize("<b id=\"foo\" / -->hello <i>world<</i></b>"));
  }

  @Test
  void testIdsAndClassesPrefixed() {
    assertEquals(
        "<b id=\"p-foo\" class=\"p-boo p-bar p-baz\">"
        + "hello <i>world&lt;</i></b>",
        sanitize(
            "<b id=\"foo\" class=\"boo bar baz\">hello <i>world<</i></b>"));
  }

  @Test
  void testSpecialCharsInAttributes() {
    assertEquals(
        "<b title=\"a&lt;b &amp;&amp; c&gt;b\">bar</b>",
        sanitize("<b title=\"a<b && c>b\">bar</b>"));
  }

  @Test
  void testUnclosedTags() {
    assertEquals("<div id=\"p-foo\">Bar<br />Baz</div>",
                 sanitize("<div id=\"foo\">Bar<br>Baz"));
  }

  @Test
  void testUnopenedTags() {
    assertEquals("Foo<b>Bar</b>Baz",
                 sanitize("Foo<b></select>Bar</b></b>Baz</select>"));
  }

  @Test
  void testUnsafeEndTags() {
    assertEquals(
        "",
        sanitize(
            "</meta http-equiv=\"refesh\""
            + " content=\"1;URL=http://evilgadget.com\">"));
  }

  @Test
  void testEmptyEndTags() {
    assertEquals("<input />", sanitize("<input></input>"));
  }

  @Test
  void testOnLoadStripped() {
    assertEquals(
        "<img />",
        sanitize("<img src=http://foo.com/bar ONLOAD=alert(1)>"));
  }

  @Test
  void testClosingTagParameters() {
    assertEquals(
        "<p>Hello world</p>",
        sanitize("<p>Hello world</b style=\"width:expression(alert(1))\">"));
  }

  @Test
  void testOptionalEndTags() {
    // Should not be
    //     "<ol> <li>A</li> <li>B<li>C </li></li></ol>"
    // The difference is significant because in the first, the item contains no
    // space after 'A", but in the third, the item contains 'C' and a space.
    assertEquals(
        "<ol><li>A</li><li>B</li><li>C </li></ol>",
        sanitize("<ol> <li>A</li> <li>B<li>C </ol>"));
  }

  @Test
  void testFoldingOfHtmlAndBodyTags() {
    assertEquals(
        "<p>P 1</p>",
        sanitize("<html><head><title>Foo</title></head>"
                 + "<body><p>P 1</p></body></html>"));
    assertEquals(
        "Hello",
        sanitize("<body bgcolor=\"blue\">Hello</body>"));
    assertEquals(
        "<p>Foo</p><p>One</p><p>Two</p>Three<p>Four</p>",
        sanitize(
            "<html>"
            + "<head>"
            + "<title>Blah</title>"
            + "<p>Foo</p>"
            + "</head>"
            + "<body>"
            + "<p>One"
            + "<p>Two</p>"
            + "Three"
            + "<p>Four</p>"
            + "</body>"
            + "</html>"));
  }

  @Test
  void testEmptyAndValuelessAttributes() {
    assertEquals(
        "<input checked=\"checked\" type=\"checkbox\" id=\"\" class=\"\" />",
        sanitize("<input checked type=checkbox id=\"\" class=>"));
  }

  @Test
  void testAllowedAttributes() {
    assertEquals(
            "<div __foo=\"\" __bar=\"foo\" foo-bar=\"\"></div>",
            sanitize("<div __foo __bar=\"foo\" foo-bar></div>"));
  }

  @Test
  void testSgmlShortTags() {
    // We make no attempt to correctly handle SGML short tags since they are
    // not implemented consistently across browsers, and have been removed from
    // HTML 5.
    //
    // According to http://www.w3.org/QA/2007/10/shorttags.html
    //      Shorttags - the odd side of HTML 4.01
    //      ...
    //      It uses an ill-known feature of SGML called shorthand markup, which
    //      was authorized in HTML up to HTML 4.01. But what used to be a "cool"
    //      feature for SGML experts becomes a liability in HTML, where the
    //      construct is more likely to appear as a typo than as a conscious
    //      choice.
    //
    //      All could be fine if this form typo-that-happens-to-be-legal was
    //      properly implemented in contemporary HTML user-agents. It is not.
    // Short-tag discarded, and since the input ends inside the tag, the tag
    // goes with it, as in a browser (#410).
    assertEquals("", sanitize("<p/b/"));
    assertEquals("<p></p>", sanitize("<p<b>"));  // Discard <b attribute
    assertEquals(
        // This behavior for short tags is not ideal, but it is safe.  The
        // "</>" is nothing to a browser, and nothing here (#410).
        "<p href=\"/\">first part of the text second part</p>",
        sanitize("<p<a href=\"/\">first part of the text</> second part"));
  }

  @Test
  void testNul() {
    assertEquals(
        "<a title="
        + "\"harmless  SCRIPT&#61;javascript:alert(1) ignored&#61;ignored\">"
        + "</a>",
        sanitize(
            "<A TITLE="
            + "\"harmless\0  SCRIPT=javascript:alert(1) ignored=ignored\">"
            ));
  }

  @Test
  void testDigitsInAttrNames() {
    // See bug 614 for details.
    assertEquals(
        "<div>Hello</div>",
        sanitize(
            "<div style1=\"expression(\'alert(1)\")\">Hello</div>"
            ));
  }

  @Test
  void testSupplementaryCodepointEncoding()
      {
    // &#xd87e;&#xdc1a; is not appropriate.
    // &#x2f81a; is appropriate as is the unencoded form.
    assertEquals(
        "&#x2f81a; | &#x2f81a; | &#x2f81a;",
        sanitize("&#x2F81A; | \ud87e\udc1a | &#xd87e;&#xdc1a;"));
  }

  @Test
  void testDeeplyNestedTagsDoS() {
    String sanitized = sanitize(stringRepeatedTimes("<div>", 20000));
    int n = sanitized.length() / "<div></div>".length();
    assertTrue(50 <= n && n <= 1000, "" + n);
    int middle = n * "<div>".length();
    assertEquals(sanitized.substring(0, middle),
                 stringRepeatedTimes("<div>", n));
    assertEquals(sanitized.substring(middle),
                 stringRepeatedTimes("</div>", n));
  }

  @Test
  void testInnerHTMLIE8() {
    // Apparently, in quirks mode, IE8 does a poor job producing innerHTML
    // values.  Given
    //     <div attr="``foo=bar">
    // we encode &#96; but if JavaScript does:
    //    nodeA.innerHTML = nodeB.innerHTML;
    // and nodeB contains the DIV above, then IE8 will produce
    //     <div attr=``foo=bar>
    // as the value of nodeB.innerHTML and assign it to nodeA.
    // IE8's HTML parser treats `` as a blank attribute value and foo=bar
    // becomes a separate attribute.
    // Adding a space at the end of the attribute prevents this by forcing
    // IE8 to put double quotes around the attribute when computing
    // nodeB.innerHTML.
    assertEquals(
        "<div title=\"&#96;&#96;onmouseover&#61;alert(1337) \"></div>",
        sanitize("<div title=\"``onmouseover=alert(1337)\">"));
  }

  @Test
  void testNabobsOfNegativism() {
    // Treating <noscript> as raw-text gains us nothing security-wise
    // and we don't want to push tag content outside.
    assertEquals("<noscript></noscript>",
                 sanitize("<noscript><evil></noscript>"));
    assertEquals("<noscript>I <b>&lt;3</b> Ponies</noscript>",
                 sanitize("<noscript>I <b><3</b> Ponies</noscript>"));
    assertEquals("<noscript>I <b>&lt;3</b> Ponies</noscript>",
                 sanitize("<NOSCRIPT>I <b><3</b> Ponies</noscript><evil>"));
    assertEquals("<noframes>I <b>&lt;3</b> Ponies</noframes>",
                 sanitize("<noframes>I <b><3</b> Ponies</noframes><evil>"));
    assertEquals("<noembed>I <b>&lt;3</b> Ponies</noembed>",
                 sanitize("<noembed>I <b><3</b> Ponies</noembed><evil>"));
    assertEquals("<noxss>I <b>&lt;3</b> Ponies</noxss>",
                 sanitize("<noxss>I <b><3</b> Ponies</noxss><evil>"));
    assertEquals(
        "&lt;noscript&gt;I &lt;b&gt;&lt;3&lt;/b&gt; Ponies&lt;/noscript&gt;",
        sanitize("<xmp><noscript>I <b><3</b> Ponies</noscript></xmp>"));
  }

  @Test
  void testNULs() {
    assertEquals("<b>Hello, </b>", sanitize("<b>Hello, \u0000</b>"));
    assertEquals("<b>Hello, </b>", sanitize("<b>Hello, \u0000"));
    assertEquals("",               sanitize("\u0000"));
    assertEquals("<b>Hello, </b>", sanitize("<b>Hello, &#0;</b>"));
    assertEquals("",               sanitize("&#0;"));
  }

  @Test
  void testDegenerateComments() {
    // Issue #258: a comment opened by <!-- and closed by --!> after nothing
    // but dashes must not swallow the rest of the document.
    assertEquals("<b>after</b>", sanitize("<!----!><b>after</b>"));
    assertEquals("<b>after</b>", sanitize("<!-----!><b>after</b>"));
    // <!-> is an empty bogus comment, not a directive that runs to the
    // next '>' and eats the following tag.
    assertEquals("c<b>after</b>", sanitize("<!->c<b>after</b>"));
    // Other complete empty comments.
    assertEquals("x", sanitize("<!>x"));
    assertEquals("x", sanitize("<!-->x"));
    assertEquals("x", sanitize("<!--->x"));
    // Fewer than two dashes after <!-- leave !> as comment content, so the
    // comment runs to the end of input, as it does in a browser.
    assertEquals("", sanitize("<!--!><b>after</b>"));
    assertEquals("", sanitize("<!---!><b>after</b>"));
    // Only a contiguous --> or --!> closes a comment; a lone dash followed
    // later by -> does not, so these comments also run to end of input.
    assertEquals("", sanitize("<!-- a -x-><b>after</b>"));
    assertEquals("", sanitize("<!-- a --b-><b>after</b>"));
    assertEquals("<b>after</b>", sanitize("<!-- a -x--><b>after</b>"));
  }

  @Test
  void testQMarkMeta() {
    assertEquals(
        "Hello, <b>World</b>!",
        sanitize(
            ""
            // An XML Prologue.
            // HTML5 treats it as ignorable content via the bogus comment state.
            + "<?xml version=\"1\" ?>"
            + "Hello, "
            // An XML Processing instruction.
            // HTML5 treats it as ignorable content via the bogus comment state.
            + "<?processing instruction?>"
            + "<b>World"
            // Appears in HTML copied from outlook.
            + "<?xml:namespace prefix = o ns = "
            + "\"urn:schemas-microsoft-com:office:office\" />"
            + "</b>!"));
  }

  @Test
  void testScriptInIframe() {
    assertEquals(
        "<iframe></iframe>",
        sanitize(
            "<iframe>\n"
            + "  <script>alert(Hi)</script>\n"
            + "</iframe>"));
  }

  @Test
  void testBalancingOfEmptyTags() {
    assertEquals(
        "<span style=\"color:rgb( 72 , 72 , 72 );font-family:&#39;helveticaneue&#39;\">"
        + " "
        + "my \u00A0"
        + " list of style names or a "
        + "</span>",
        sanitize(
            "<span style=\"color:rgb(72, 72, 72); font-family:helveticaneue\">"
            + " "
            + "<span>my &nbsp;</span>"
            + " list of style names or a "
            + "</span>"));
  }

  @Test
  void testDuplicateAttributes() {
    assertEquals(
        sanitize("<br id=\"foo\">"),
        sanitize("<br id=foo id=bar>"));
  }

  @Test
  void testNbsps() {
    String input =
        "test&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;bob";

    PolicyFactory policy = new HtmlPolicyBuilder()
        .toFactory();

    String got = policy.sanitize(input);
    int[] codeUnits = new int[got.length()];
    for (int i = 0, n = got.length(); i < n; ++i) {
      codeUnits[i] = got.charAt(i);
    }

    assertArrayEquals(
        new int[] {
            116, 101, 115, 116,
            160, 160, 160, 160, 160, 160, 160, 160,
            98, 111, 98,
        },
        codeUnits,
        Arrays.toString(codeUnits));
  }


  @Test
  void testIssue254SemicolonlessNamedCharactersInUrls() {
    String input = "<a href=\"/test/?param1=valueOne&param2=valueTwo\">click me</a>";
    String want = "<a href=\"/test/?param1&#61;valueOne&amp;param2&#61;valueTwo\">click me</a>";
    assertEquals(want, sanitize(input));
  }

  @Test
  void testStylingCornerCase() {
    String input = "<a style=\\006-\\000038";
    String want = "";
    assertEquals(want, sanitize(input));
  }

  /**
   * These 5 tests cover regression scenarios for CVE-2025-66021, which relates to
   * improper sanitization of HTML content involving <style> and <noscript> tags.
   * The tests ensure that HTMLSanitizer:
   *   - properly closes any opened elements,
   *   - only allows allowed elements inside <style> blocks,
   *   - prevents injection of forbidden HTML or scripts within style or noscript,
   *   - does not allow unexpected element escape or context breaking.
   */

  /**
   * Test #1:
   * Verify that unallowed elements (<div>) injected inside <style> are removed,
   * and only allowed content (CSS and allowed elements) remain.
   */
  @Test
  void testCVE202566021_1() {
    // Arrange: Attempt to inject a <div> inside <style>. Only 'style' and 'noscript' are allowed.
    String actualPayload = "<noscript><style>/* user content */.x { font-size: 12px; }<div id=\"evil\">XSS?</div></style></noscript>";
    String expectedPayload = "<noscript><style>/* user content */.x { font-size: 12px; }</style></noscript>";

    HtmlPolicyBuilder htmlPolicyBuilder = new HtmlPolicyBuilder();
    PolicyFactory policy = htmlPolicyBuilder
        .allowElements("style", "noscript")
        .allowTextIn("style")
        .toFactory();

    // Act
    String sanitized = policy.sanitize(actualPayload);

    // Assert
    assertEquals(expectedPayload, sanitized);
  }

  /**
   * Test #2:
   * Ensure that <script> tags (attempting script injection) are stripped out
   * even when they appear inside allowed <style> tags.
   */
  @Test
  void testCVE202566021_2() {
    // Arrange: Attempt to inject a <script> inside <style>. Only 'style' and 'noscript' are allowed.
    String actualPayload = "<noscript><style>/* user content */.x { font-size: 12px; }<script>alert('XSS Attack!')</script></style></noscript>";
    String expectedPayload = "<noscript><style>/* user content */.x { font-size: 12px; }</style></noscript>";

    HtmlPolicyBuilder htmlPolicyBuilder = new HtmlPolicyBuilder();
    PolicyFactory policy = htmlPolicyBuilder
        .allowElements("style", "noscript")
        .allowTextIn("style")
        .toFactory();

    // Act
    String sanitized = policy.sanitize(actualPayload);

    // Assert
    assertEquals(expectedPayload, sanitized);
  }

  /**
   * Test #3:
   * A tag inside style text is text to a browser, never markup, so even an
   * allowed element's tag goes, content and all.  It used to be copied
   * through with its attributes unvetted, which is how an event handler
   * could follow the breakout in test #7.
   */
  @Test
  void testCVE202566021_3() {
    // Arrange: <div> is allowed as an element, which buys it nothing as style text.
    String actualPayload = "<noscript><style>/* user content */.x { font-size: 12px; }<div id=\"good\">ALLOWED?</div></style></noscript>";
    String expectedPayload = "<noscript><style>/* user content */.x { font-size: 12px; }</style></noscript>";

    HtmlPolicyBuilder htmlPolicyBuilder = new HtmlPolicyBuilder();
    PolicyFactory policy = htmlPolicyBuilder
        .allowElements("style", "noscript", "div")
        .allowTextIn("style")
        .toFactory();

    // Act
    String sanitized = policy.sanitize(actualPayload);

    // Assert
    assertEquals(expectedPayload, sanitized);
  }

  /**
   * Test #4:
   * Confirm that an attempt to prematurely close <style> with </noscript>, then inject a script,
   * does not allow the injected script.  The </noscript> goes too: a browser
   * with scripting on reads noscript as raw text up to the first </noscript>
   * and parses whatever follows as markup, so no end tag may survive in
   * style text, whatever element it names.
   */
  @Test
  void testCVE202566021_4() {
    // Arrange: Try to break out of <style> and <noscript>, then add a script. Only style/noscript/p allowed.
    String actualPayload = "<noscript><style></noscript><script>alert(1)</script>";
    String expectedPayload = "<noscript><style></style></noscript>";

    HtmlPolicyBuilder htmlPolicyBuilder = new HtmlPolicyBuilder();
    PolicyFactory policy = htmlPolicyBuilder
        .allowElements("style", "noscript", "p")
        .allowTextIn("style")
        .toFactory();

    // Act
    String sanitized = policy.sanitize(actualPayload);

    // Assert
    assertEquals(expectedPayload, sanitized);
  }

  /**
   * Test #5:
   * Like Test #4, but with <p> instead of <noscript>. Ensures sanitizer emits correctly closed tags
   * and strips the injected script tag completely.  The </p> in the style
   * text goes like every other end tag there, allowed element or not.
   */
  @Test
  void testCVE202566021_5() {
    // Arrange: Try to break out of <style> through <p>, then add a script. Only style/noscript/p allowed.
    String actualPayload = "<p><style></p><script>alert(1)</script>";
    String expectedPayload = "<p><style></style></p>";

    HtmlPolicyBuilder htmlPolicyBuilder = new HtmlPolicyBuilder();
    PolicyFactory policy = htmlPolicyBuilder
        .allowElements("style", "noscript", "p")
        .allowTextIn("style")
        .toFactory();

    // Act
    String sanitized = policy.sanitize(actualPayload);

    // Assert
    assertEquals(expectedPayload, sanitized);
  }

  /**
   * Test that <script> tags with space < script> are sanitized correctly.
   */
  @Test
  void testCVE202566021_6() {
    // Arrange: Attempt to inject a <script> inside <style>. Only 'style' and 'noscript' elements are allowed.
    String actualPayload = "<noscript><style>/* user content */.x { font-size: 12px; }< script>alert('XSS Attack!')</script></style></noscript>";
    String expectedPayload = "<noscript><style>/* user content */.x { font-size: 12px; }</style></noscript>";

    HtmlPolicyBuilder htmlPolicyBuilder = new HtmlPolicyBuilder();
    PolicyFactory policy = htmlPolicyBuilder
        .allowElements("style", "noscript")
        .allowTextIn("style")
        .toFactory();

    // Act
    String sanitized = policy.sanitize(actualPayload);

    // Assert
    assertEquals(expectedPayload, sanitized);
  }

  /**
   * Test #7:
   * An allowed element's start tag inside style text used to be copied
   * through with its attributes unvetted, and an end tag was kept when its
   * element was allowed.  Together they let an event handler follow a
   * {@code </noscript>} that a browser with scripting on honours as the end
   * of the raw-text noscript.  Neither survives.
   */
  @Test
  void testCVE202566021_7AllowedElementInStyleTextKeepsNoAttributes() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("noscript", "style", "img", "b")
        .allowTextIn("style")
        .allowAttributes("src").onElements("img")
        .allowUrlProtocols("https")
        .toFactory();

    assertEquals(
        "<noscript><style></style></noscript>",
        policy.sanitize(
            "<noscript><style></noscript>"
            + "<img src=x onerror=alert(1)></style></noscript>"));
    assertEquals(
        "<noscript><style></style></noscript>",
        policy.sanitize(
            "<noscript><style></noscript>"
            + "<b onmouseover=alert(1)>x</b></style></noscript>"));
    // Outside any noscript the same tag is harmless, and treated the same.
    assertEquals(
        "<style></style>",
        policy.sanitize("<style><img src=x onerror=alert(1)></style>"));
  }

  /**
   * Test #8:
   * noframes and noembed are raw text to a browser whether or not scripting
   * is on, so they break out the same way, and every spelling of an end tag
   * a browser accepts has to go: any case, trailing whitespace, or a slash
   * before the {@code >}.
   */
  @Test
  void testCVE202566021_8EveryEndTagLeavesStyleText() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("noframes", "noembed", "style", "b")
        .allowTextIn("style")
        .toFactory();

    assertEquals(
        "<noframes><style></style></noframes>",
        policy.sanitize(
            "<noframes><style></noframes>"
            + "<b onmouseover=alert(1)>x</b></style></noframes>"));
    assertEquals(
        "<noembed><style></style></noembed>",
        policy.sanitize(
            "<noembed><style></NOEMBED ><b onclick=alert(1)>x</b>"
            + "</style></noembed>"));
    assertEquals(
        "<style>a{} b{}</style>",
        policy.sanitize("<style>a{} </noembed/></div></ b>b{}</style>"));
  }

  /**
   * Test #9:
   * iframe content is literal to the renderer too, and used to escape the
   * filter, which looked only for style and script.
   */
  @Test
  void testCVE202566021_9IframeContent() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("noscript", "iframe", "img")
        .allowTextIn("iframe")
        .allowAttributes("src").onElements("img")
        .allowUrlProtocols("https")
        .toFactory();

    assertEquals(
        "<noscript><iframe></iframe></noscript>",
        policy.sanitize(
            "<noscript><iframe></noscript>"
            + "<img src=x onerror=alert(1)></iframe></noscript>"));
  }

  /**
   * Test #10:
   * The IE-only comment element was read as raw text, but no current
   * browser reads it so: its content is markup to all of them.  It used to
   * be emitted unescaped, so a tag inside it reached the browser unvetted,
   * and a start tag with no {@code >} of its own was completed by the
   * {@code >} of the sanitizer's own end tag.  Its content is now parsed,
   * vetted and escaped like any other element's.
   */
  @Test
  void testCVE202566021_10CommentElementIsNotLiteralContent() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("comment", "img")
        .allowTextIn("comment")
        .allowAttributes("src").onElements("img")
        .allowUrlProtocols("https")
        .toFactory();

    assertEquals(
        "<comment><img src=\"x\" /></comment>",
        policy.sanitize("<comment><img src=x onerror=alert(1)></comment>"));
    assertEquals(
        "<comment>x<img src=\"x\" /></comment>",
        policy.sanitize(
            "<comment>x<img src=x onerror=alert(1)//</comment>"));
    assertEquals(
        "<comment>a &lt;b&gt; c</comment>",
        policy.sanitize("<comment>a &lt;b&gt; c</comment>"));
  }

  /**
   * Test #11:
   * Text reaches the policy in chunks whose boundaries fall anywhere, so a
   * chunk that ends in {@code <}, or holds {@code </} with no {@code >},
   * must not combine with the next chunk into an end tag.  A preprocessor
   * that delivers one character at a time is the extreme case.
   */
  @Test
  void testCVE202566021_11ChunkBoundariesCannotAssembleAnEndTag() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("noscript", "style", "img")
        .allowTextIn("style")
        .allowAttributes("src").onElements("img")
        .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
          @Override
          public void text(String text) {
            for (int i = 0, n = text.length(); i < n; ++i) {
              underlying.text(text.substring(i, i + 1));
            }
          }
        })
        .toFactory();

    assertEquals(
        "<noscript><style>/noscript>img src=x onerror=alert(1)>"
        + "</style></noscript>",
        policy.sanitize(
            "<noscript><style></noscript>"
            + "<img src=x onerror=alert(1)></style></noscript>"));
  }

  /**
   * Test #12:
   * A {@code <} that opens no tag used to carry everything up to the next
   * {@code >} through as text, and that {@code >} could belong to an end tag
   * inside the span, so {@code <</noscript>} and {@code < </noscript>} kept
   * the breakout that a bare {@code </noscript>} lost.  The original fix had
   * the same hole.  The scan now resumes right after such a {@code <}.
   */
  @Test
  void testCVE202566021_12EndTagBehindAStrayBracket() {
    PolicyFactory policy = noscriptStyleImg();

    assertEquals(
        "<noscript><style></style></noscript>",
        policy.sanitize(
            "<noscript><style><</noscript>"
            + "<<img src=x onerror=alert(1)></style></noscript>"));
    assertEquals(
        "<noscript><style>< </style></noscript>",
        policy.sanitize(
            "<noscript><style>< </noscript>"
            + "<img src=x onerror=alert(1)></style></noscript>"));
    assertEquals(
        "<noscript><style><3</style></noscript>",
        policy.sanitize(
            "<noscript><style><3</noscript>"
            + "<img src=x onerror=alert(1)></style></noscript>"));
    assertEquals(
        "<noscript><style><??></style></noscript>",
        policy.sanitize(
            "<noscript><style><?</noscript>"
            + "<img src=x onerror=alert(1)>?></style></noscript>"));
    assertEquals(
        "<noscript><style><!----></style></noscript>",
        policy.sanitize(
            "<noscript><style><!--</noscript>"
            + "<img src=x onerror=alert(1)>--></style></noscript>"));
    // The dropped tag takes a '<' just before it along: "<" + "/noscript>"
    // would otherwise be an end tag again.
    assertEquals(
        "<noscript><style>/noscript></style></noscript>",
        policy.sanitize(
            "<noscript><style><<b>/noscript></style></noscript>"));
  }

  /**
   * Test #13:
   * Once a breakout has put a browser in a markup state, a start tag left
   * without its {@code >} inside the literal text is completed by the
   * {@code >} of the sanitizer's own end tag.  A dangling {@code <} goes
   * unless HTML whitespace follows it, which starts no tag in any browser
   * state.
   */
  @Test
  void testCVE202566021_13DanglingBracketBeforeTheEndTag() {
    PolicyFactory policy = noscriptStyleImg();

    assertEquals(
        "<noscript><style>< img src=y onerror=alert(1)</style></noscript>",
        policy.sanitize(
            "<noscript><style>< </noscript>"
            + "<img src=y onerror=alert(1)</style></noscript>"));
    assertEquals(
        "<style>a { } b < c</style>",
        policy.sanitize("<style>a { } b < c</style>"));
  }

  /**
   * Test #14:
   * The lexer hands the content of a literal element over in more than one
   * chunk when a server-side script tag {@code <%...%>} sits in it, so the
   * pieces of an end tag or a start tag can arrive in different chunks, and
   * each chunk has to drop its own dangling {@code <}.
   */
  @Test
  void testCVE202566021_14ChunksSplitByServerCode() {
    assertEquals(
        "<noscript><style>/noscript>img src=x onerror=alert(1)>"
        + "</style></noscript>",
        noscriptStyleImg().sanitize(
            "<noscript><style><<<%%>/noscript><<<%%>"
            + "img src=x onerror=alert(1)></style></noscript>"));
  }

  /**
   * Test #15:
   * Text re-chunked by a preprocessor into fixed-size blocks, which can
   * split a tag anywhere, still leaves nothing in the literal text that a
   * browser could read as an end tag or as a start tag.
   */
  @Test
  void testCVE202566021_15FixedSizeRechunking() {
    for (final int size : new int[] { 1, 2, 3, 5, 7, 16 }) {
      PolicyFactory policy = new HtmlPolicyBuilder()
          .allowElements("noscript", "style", "img")
          .allowTextIn("style")
          .allowAttributes("src").onElements("img")
          .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
            @Override
            public void text(String text) {
              for (int i = 0, n = text.length(); i < n; i += size) {
                underlying.text(text.substring(i, Math.min(n, i + size)));
              }
            }
          })
          .toFactory();
      for (String html : new String[] {
              "<noscript><style><</noscript>"
              + "<<img src=x onerror=alert(1)></style></noscript>",
              "<noscript><style>< </noscript>"
              + "<img src=y onerror=alert(1)</style></noscript>",
           }) {
        String out = policy.sanitize(html);
        String styleText = out.substring(
            out.indexOf("<style>") + 7, out.indexOf("</style>"));
        assertFalse(styleText.contains("</"), size + ": " + out);
        assertFalse(
            Pattern.compile("<[a-zA-Z]").matcher(styleText).find(),
            size + ": " + out);
      }
    }
  }

  /**
   * A preprocessor can hand the balancer a name in a case the lexer would
   * not, such as {@code CusTom}.  The policy prepares its result under the
   * canonical name, so the start has to be forwarded under it too.  Forwarded
   * as written, the prepared result was never consumed, the policy was
   * applied to the tag a second time, and the next start tag threw
   * {@code IllegalStateException} out of {@code sanitize}.
   */
  @Test
  void testPreprocessorMayRecaseAnUnrecognizedTag() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("custom", "p")
        .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
          @Override
          public void openTag(String elementName, List<String> attrs) {
            underlying.openTag(recase(elementName), attrs);
          }

          @Override
          public void closeTag(String elementName) {
            underlying.closeTag(recase(elementName));
          }

          private String recase(String elementName) {
            return "custom".equals(elementName) ? "CusTom" : elementName;
          }
        })
        .toFactory();
    String out = p.sanitize("<custom><p>x</p></custom><custom>y</custom>");
    assertEquals("<custom><p>x</p></custom><custom>y</custom>", out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser(out), parseAsBrowser(p.sanitize(out)));
  }

  /**
   * Test #16:
   * The renderer itself refuses literal content holding the end tag of an
   * element that a browser reads as raw text, so a policy that never runs
   * the filter, such as one built by hand on {@code PolicyFactory.apply},
   * is covered too.
   */
  @Test
  void testCVE202566021_16RendererRefusesContainerEndTags() {
    for (String name
         : new String[] { "noscript", "NOSCRIPT", "noframes", "noembed" }) {
      StringBuilder sb = new StringBuilder();
      HtmlStreamRenderer r = HtmlStreamRenderer.create(sb, Handler.DO_NOTHING);
      r.openDocument();
      r.openTag("style", Collections.<String>emptyList());
      r.text("a{} </" + name + "><img src=x onerror=alert(1)> b{}");
      r.closeTag("style");
      r.closeDocument();
      assertEquals("<style></style>", sb.toString(), name);
    }
    // Names that only start alike are left alone.
    StringBuilder sb = new StringBuilder();
    HtmlStreamRenderer r = HtmlStreamRenderer.create(sb, Handler.DO_NOTHING);
    r.openDocument();
    r.openTag("style", Collections.<String>emptyList());
    r.text("a{} </noscripts> </no b{}");
    r.closeTag("style");
    r.closeDocument();
    assertEquals("<style>a{} </noscripts> </no b{}</style>", sb.toString());
  }

  /**
   * Test #17:
   * GHSA-vqwm-jvq2-mfwc reported the first fix incomplete.  Under the
   * reporter's policy an allowed element's tag inside style text came through
   * verbatim, so neither its attribute policy nor its URL policy ran, and a
   * {@code >} inside a quoted attribute value ended the scan for the tag
   * early.  Every tag goes now; what is left of the quoted one is text with
   * no {@code <} to start a tag.
   */
  @Test
  void testCVE202566021_17AllowedElementInStyleTextBypassesNoPolicy() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("style", "img")
        .allowAttributes("src").onElements("img")
        .allowTextIn("style")
        .toFactory();

    assertEquals(
        "<style>x{}</style>",
        policy.sanitize("<style>x{}<img src=x onerror=alert(1)>"));
    assertEquals(
        "<style>x{}</style>",
        policy.sanitize("<style>x{}<img src=javascript:alert(1)>"));
    assertEquals(
        "<style>x{}\" onerror=alert(1)></style>",
        policy.sanitize("<style>x{}<img src=\"x>\" onerror=alert(1)>"));
  }

  /**
   * Test #18:
   * The same report's script case: text kept inside a script element loses an
   * allowed element's tag too.
   */
  @Test
  void testCVE202566021_18AllowedElementInScriptTextIsRemoved() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("script", "img")
        .allowAttributes("src").onElements("img")
        .allowTextIn("script")
        .toFactory();

    assertEquals(
        "<script>1</script>",
        policy.sanitize("<script>1<img src=x onerror=alert(1)></script>"));
  }

  /** Allows noscript, style with its text, and img with src. */
  private static PolicyFactory noscriptStyleImg() {
    return new HtmlPolicyBuilder()
        .allowElements("noscript", "style", "img")
        .allowTextIn("style")
        .allowAttributes("src").onElements("img")
        .allowUrlProtocols("https")
        .toFactory();
  }

  /**
   * A chunk of literal text full of start tags with no end tags is the
   * worst case for pairing tags, since every one is searched for a match.
   * Pairing is done in one pass, so this takes a fraction of a second; a
   * search restarted from each tag takes minutes.
   */
  @Test
  void testLongRunOfUnmatchedTagsInLiteralTextIsLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("style").allowTextIn("style").toFactory();
    int n = 200_000;
    final String html = "<style>" + stringRepeatedTimes("<b>x", n) + "</style>";
    String expected = "<style>" + stringRepeatedTimes("x", n) + "</style>";

    String out = assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> p.sanitize(html));
    assertEquals(expected, out);
  }

  /** Invalid tag openings must not repeatedly rescan the same long suffix. */
  @Test
  void testLongRunOfStrayBracketsInLiteralTextIsLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("style").allowTextIn("style").toFactory();
    int n = 1_000_000;
    String brackets = stringRepeatedTimes("<", n);
    final String html = "<style>" + brackets + "></style>";

    String out = assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> p.sanitize(html));
    assertEquals(html, out);
  }

  /** Removing a tag must not turn preceding brackets into a new start tag. */
  @Test
  void testTagRemovalTakesAllAdjacentOpeningBrackets() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("style").allowTextIn("style").toFactory();

    assertEquals(
        "<style>img src=x onerror=alert(1)></style>",
        p.sanitize("<style><<<b>img src=x onerror=alert(1)></style>"));
  }

  /**
   * The worst case for the sweep that keeps a removal from leaving a tag
   * behind: a long run of what could be the start of one, ended by a tag that
   * goes.  Every {@code <} of the run goes with it, and the run is rewritten
   * once rather than closed up around each, which would be quadratic: this
   * text takes well under a second, where closing up each takes half a minute.
   */
  @Test
  void testLongRunOfUnfinishedTagsInLiteralTextIsLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("style", "svg").allowTextIn("style").toFactory();
    int n = 1_500_000;
    final String html =
        "<style>" + stringRepeatedTimes("<b", n) + "<svg></style>";

    String out = assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> p.sanitize(html));
    assertEquals("<style>" + stringRepeatedTimes("b", n) + "</style>", out);
  }

  /**
   * The other worst case for the scan: literal text where no {@code <} opens a
   * tag and the only {@code >} is at the end, so that every {@code <} is
   * looked at and none of them resolves until the last character.  The scan
   * remembers the {@code >} it found rather than looking for the same one
   * again from each {@code <}, which would be quadratic: this text takes
   * under a second, where looking again takes minutes.
   */
  @Test
  void testLiteralTextFullOfBracketsThatOpenNoTagIsLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("style").allowTextIn("style").toFactory();
    final String html =
        "<style>" + stringRepeatedTimes("a<b'", 1_000_000) + ">" + "</style>";

    String out = assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> p.sanitize(html));
    // None of it is a tag, so none of it goes.
    assertEquals(html, out);
  }

  /**
   * The filter no longer discards the rest of a chunk after a start tag with
   * no matching end tag, and keeps a {@code <} that opens no tag, so script
   * and style text with a bare comparison survives.
   */
  @Test
  void testLiteralTextKeepsWhatIsNotATag() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("script", "style")
        .allowTextIn("script", "style")
        .toFactory();

    assertEquals(
        "<script>if (a < b) x();</script>",
        policy.sanitize("<script>if (a < b) x();</script>"));
    // A '<' dangling before a letter at the end of a chunk goes: a later
    // chunk could complete it into a tag.
    assertEquals(
        "<script>if (ab) x();</script>",
        policy.sanitize("<script>if (a<b) x();</script>"));
    // "<b'; var t = 'c>" is a tag only where a browser would read "b';" as a
    // tag name, which is nowhere this text can reach one, so it stays (#470).
    assertEquals(
        "<script>var s = 'a<b'; var t = 'c>d';</script>",
        policy.sanitize("<script>var s = 'a<b'; var t = 'c>d';</script>"));
    assertEquals(
        "<style>a{}c{}</style>",
        policy.sanitize("<style>a{}<b>c{}</style>"));
    // With one, it goes with its content, as a script in a style block does.
    assertEquals(
        "<style>a{}c{}</style>",
        policy.sanitize("<style>a{}<b>x<b>y</b>z</b>c{}</style>"));
    // Not tags: a comment and an empty end tag stay; a bare bracket with no
    // '>' after it in the chunk is dangling and goes.
    assertEquals(
        "<style>a{}<!-- x --></>c3{}</style>",
        policy.sanitize("<style>a{}<!-- x --></>c<3{}</style>"));
    assertEquals(
        "<style>a{}<3>{}</style>",
        policy.sanitize("<style>a{}<3>{}</style>"));
  }

  /**
   * Issue #470.  Ordinary script and style text tripped the filter, which
   * took {@code <} plus anything up to the next {@code >} for a tag, so a
   * comparison or a loop condition lost the text between.  A tag now needs a
   * well-formed name.
   */
  @Test
  void testIssue470ComparisonOperatorsInScriptTextSurvive() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("script", "style")
        .allowTextIn("script", "style")
        .toFactory();

    for (String js : new String[] {
            "if (a < b) { x(); } if (c > d) { y(); }",
            "for(i=0;i<n;i++){a[i]=b>c;}",
            "a = b << 2 >> 1;",
            "if (x<y) { g(); } // z>w",
            "if (a<b){c();}else{d>e;}",
         }) {
      assertEquals("<script>" + js + "</script>",
                   policy.sanitize("<script>" + js + "</script>"), js);
    }
    // CSS keeps its own comparisons, and a media query's parentheses.
    assertEquals(
        "<style>@media (max-width:10px){a{}}</style>",
        policy.sanitize("<style>@media (max-width:10px){a{}}</style>"));
    // What is left: a name followed by whitespace is a tag wherever a browser
    // reads markup, so "<b ||" goes with everything up to the next '>', as
    // the "< script>" that test #6 pins does.  The filter cannot tell them
    // apart, and an end tag hiding there would break out.
    assertEquals(
        "<script>if (ad) f();</script>",
        policy.sanitize("<script>if (a<b || c>d) f();</script>"));
  }

  /**
   * Issue #470.  Relaxing what counts as a tag gives up nothing: a browser
   * reads a weird name as a tag only in a markup context, and the text of a
   * kept literal-content element never reaches one.  Anything that could end
   * such an element for a browser has a well-formed name and still goes,
   * including a name that only becomes one once the renderer elides a
   * character it cannot emit.
   */
  @Test
  void testIssue470OnlyAWellFormedNameMakesATag() {
    PolicyFactory policy = noscriptStyleImg();

    // Names a browser could act on, in every shape an element name takes.
    for (String tag : new String[] {
            "<img src=x onerror=alert(1)>", "<my-widget onmouseover=alert(1)>",
            "<svg:a onmouseover=alert(1)>", "<b2 onmouseover=alert(1)>",
            "<b_c onmouseover=alert(1)>", "<b.c onmouseover=alert(1)>",
            "< img src=x onerror=alert(1)>", "<img/src=x onerror=alert(1)>",
         }) {
      assertEquals(
          "<style>a{}b{}</style>",
          policy.sanitize("<style>a{}" + tag + "b{}</style>"), tag);
    }
    // A name that is not one stays, and is inert: a browser reads the text of
    // a style element literally, and an end tag whose name is not an element's
    // own name does not end it.
    for (String notATag : new String[] {
            "<b) onmouseover=alert(1)>", "<n;i++){a[i]=b>", "<b'x'>",
            "</b) onmouseover=alert(1)>", "</3>",
         }) {
      assertEquals(
          "<style>a{}" + notATag + "b{}</style>",
          policy.sanitize("<style>a{}" + notATag + "b{}</style>"), notATag);
    }
    // The renderer elides a NUL, a DEL and a C1 control, which would
    // otherwise join a name to what follows it, so they end a name instead.
    for (String elided : new String[] { "\u0000", "\u007f", "\u0085" }) {
      assertEquals(
          "<noscript><style></style></noscript>",
          policy.sanitize(
              "<noscript><style></noscript" + elided + ">"
              + "<img src=x onerror=alert(1)></style></noscript>"),
          "U+" + Integer.toHexString(elided.charAt(0)));
      assertEquals(
          "<style>a{}b{}</style>",
          policy.sanitize(
              "<style>a{}<img" + elided + " src=x onerror=alert(1)>b{}"
              + "</style>"));
    }
  }

  /**
   * Issue #473.  The filter kept a record per tag, so a chunk of literal text
   * full of tags cost a multiple of its own size in heap, and text that used
   * to sanitize in 160 MB needed 256 MB.  It now keeps only its output and a
   * bounded note of the start tags it has not matched, so the cost per tag is
   * what the lexer already spends on the same text.
   */
  @Test
  void testIssue473LiteralTextFilterKeepsNoRecordPerTag() {
    java.lang.management.ThreadMXBean threads
        = java.lang.management.ManagementFactory.getThreadMXBean();
    assumeTrue(threads instanceof com.sun.management.ThreadMXBean,
               "needs a JVM that counts allocation per thread");
    com.sun.management.ThreadMXBean counter
        = (com.sun.management.ThreadMXBean) threads;

    int n = 200_000;
    String html = "<style>" + stringRepeatedTimes("<b>x", n) + "</style>";
    // The same text, filtered and not: one policy keeps the text of a style
    // element and filters it, the other drops it, so the difference in what
    // they allocate is the filter's own, without the lexer's share of it.
    PolicyFactory filtering = new HtmlPolicyBuilder()
        .allowElements("style").allowTextIn("style").toFactory();
    PolicyFactory notFiltering = new HtmlPolicyBuilder()
        .allowElements("style").toFactory();
    filtering.sanitize(html);
    notFiltering.sanitize(html);  // Load the classes both use.

    long id = Thread.currentThread().getId();
    long before = counter.getThreadAllocatedBytes(id);
    filtering.sanitize(html);
    long between = counter.getThreadAllocatedBytes(id);
    notFiltering.sanitize(html);
    long after = counter.getThreadAllocatedBytes(id);

    long perTag = ((between - before) - (after - between)) / n;
    // Around 5 bytes a tag, for the output and the string it becomes; a
    // record per tag cost more than 700.
    assertTrue(perTag < 64, perTag + " bytes allocated per tag");
  }

  /**
   * Issue #473.  Pairing a start tag with its end tag keeps a dropped
   * element's content with it, which is fidelity rather than safety, so the
   * filter bounds what it remembers.  Literal text nested deeper than that
   * loses each tag on its own, and still no tag survives.
   */
  @Test
  void testIssue473LiteralTextNestedPastThePairingBoundIsStillTagFree() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("style").allowTextIn("style").toFactory();
    for (int depth : new int[] { 8, 64, 65, 100, 1000 }) {
      String html = "<style>" + stringRepeatedTimes("<b>x", depth)
          + stringRepeatedTimes("</b>", depth) + "</style>";
      String out = policy.sanitize(html);
      String body = out.substring(
          out.indexOf("<style>") + 7, out.lastIndexOf("</style>"));
      assertFalse(body.contains("<"), depth + ": " + out);
      assertFalse(body.contains(">"), depth + ": " + out);
    }
  }

  /**
   * Issue #475.  Removing a tag joins the text on either side of it, which
   * could make a {@code <!--} or a {@code -->} that the input did not have.
   * The renderer refuses the whole content of a literal element whose comment
   * delimiters do not balance, so the element came out empty.  A space goes in
   * where the join would make one.
   */
  @Test
  void testIssue475RemovingATagDoesNotSpliceACommentDelimiter() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("style", "script", "b")
        .allowTextIn("style", "script")
        .toFactory();

    assertEquals(
        "<style>a{}- ->b{}</style>",
        policy.sanitize("<style>a{}-<b>->b{}</style>"));
    assertEquals(
        "<style>a{}-- >b{}</style>",
        policy.sanitize("<style>a{}--<b>>b{}</style>"));
    assertEquals(
        "<style>a<! --x</style>",
        policy.sanitize("<style>a<!<b>--x</style>"));
    assertEquals(
        "<style>a<!- -x</style>",
        policy.sanitize("<style>a<!-<b>-x</style>"));
    // The text on either side of the join can be in different chunks, which
    // the lexer splits at server-side script tags, so the last of a chunk is
    // remembered, and a join at the end of one assumes the worst.
    assertEquals(
        "<style>a{}- ->b{}</style>",
        policy.sanitize("<style>a{}-<%%><b>->b{}</style>"));
    assertEquals(
        "<style>a{}- ->b{}</style>",
        policy.sanitize("<style>a{}-<b><%%>->b{}</style>"));
    // A delimiter the input itself holds is not the filter's to fix: the
    // renderer still refuses the content, and says so.
    assertEquals(
        "<style></style>",
        policy.sanitize("<style>a{}--><b>b{}</style>"));
  }

  /**
   * Issue #475, the other way round: a start tag dropped together with its
   * content can take a {@code -->} with it and leave an earlier {@code <!--}
   * unclosed, which costs the whole content again.  Such a pair is dropped
   * tag by tag instead, so what the comment holds stays.
   */
  @Test
  void testIssue475ADroppedPairDoesNotTakeACommentDelimiter() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("style", "script", "b")
        .allowTextIn("style", "script")
        .toFactory();

    assertEquals(
        "<script><!-- if (a > 0) {  } -->  f();</script>",
        policy.sanitize(
            "<script><!-- if (a > 0) { <b> } --> </b> f();</script>"));
    assertEquals(
        "<style><!-- a --> b </style>",
        policy.sanitize("<style><!-- a<b> --> b </b></style>"));
    // A pair whose content holds no delimiter still goes whole.
    assertEquals(
        "<style>a{}c{}</style>",
        policy.sanitize("<style>a{}<b>x - y</b>c{}</style>"));
  }

  /**
   * Removing a tag must not splice what is on either side of it into another
   * tag, nor leave the element's own end tag to finish one.  A browser reads
   * the text of a kept literal-content element literally, so none of this is
   * reachable, but the filter must not hand one a tag the text did not hold:
   * {@code <b<svg>} is a tag a browser acts on and the text after it is text,
   * while {@code <b} followed by that text is a tag with a live handler.
   */
  @Test
  void testRemovingATagDoesNotSpliceAnotherTag() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("noscript", "style", "script", "svg", "b", "img", "p")
        .allowTextIn("style", "script")
        .allowAttributes("src").onElements("img")
        .allowUrlProtocols("https")
        .toFactory();

    // The "<b" the removed tag followed goes, so the text after it cannot
    // become its attributes.
    assertEquals(
        "<style>b onmouseover=alert(1)>x</style>",
        policy.sanitize("<style><b<svg> onmouseover=alert(1)>x</style>"));
    // Every '<' of the run goes: dropping one leaves the next before a name.
    assertEquals(
        "<style>bb onmouseover=alert(1)>x</style>",
        policy.sanitize("<style><b<b<svg> onmouseover=alert(1)>x</style>"));
    // A "</" before the removed tag would have met the name after it, which
    // is the breakout the filter exists to stop.
    assertEquals(
        "<style>/noscript></style>",
        policy.sanitize("<style></<b>noscript></style>"));
    assertEquals(
        "<noscript><style>/noscript></style></noscript>",
        policy.sanitize(
            "<noscript><style></<b>noscript>"
            + "<img src=x onerror=alert(1)></style></noscript>"));
    // At the end of the text it is the element's own end tag that would
    // finish the tag, whether or not a '>' came earlier.
    assertEquals(
        "<style>a{}b</style>",
        policy.sanitize("<style>a{}<b<svg></style>"));
    assertEquals(
        "<script>x> x<3/style</script>",
        policy.sanitize("<script>x><p> x<3</style<B></script>"));
    // A start tag the text kept has a place to come back to that the sweep
    // has already been over, so its end tag cannot cut the text short.
    assertEquals(
        "<noscript><style>--bnoscript></style></noscript>",
        policy.sanitize(
            "<noscript><style>--<b<b/></><style></ b>noscript></noscript>"));
    // What opens no tag stays: "3" is no name, and no browser state starts a
    // tag at '<' and whitespace.
    assertEquals(
        "<style>a{}<3{}</style>",
        policy.sanitize("<style>a{}<3<svg>{}</style>"));
    assertEquals(
        "<style>a{}< b{}</style>",
        policy.sanitize("<style>a{}< b<svg>{}</style>"));
    // And ordinary text is untouched.
    assertEquals(
        "<style>a{}c{}</style>",
        policy.sanitize("<style>a{}<b>c{}</style>"));
    assertEquals(
        "<script>var s = 'a<b'; var t = 'c>d';</script>",
        policy.sanitize("<script>var s = 'a<b'; var t = 'c>d';</script>"));
  }

  /**
   * Issue #474.  Inside {@code svg} or {@code math} a browser parses the
   * content of every element as markup, so the renderer escapes the text of a
   * style or script element there instead of emitting it as written.  The
   * filter used to strip the tags from that text as well, which was safe but
   * lost them for no reason.
   */
  @Test
  void testIssue474LiteralTextInForeignContentIsEscapedNotStripped() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("svg", "math", "style", "script", "b")
        .allowTextIn("style", "script", "svg", "math")
        .toFactory();

    assertEquals(
        "<svg><style>a{}&lt;b&gt;x&lt;/b&gt;c{}</style></svg>",
        policy.sanitize("<svg><style>a{}<b>x</b>c{}</style></svg>"));
    assertEquals(
        "<math><script>a&lt;b&gt;c</script></math>",
        policy.sanitize("<math><script>a<b>c</script></math>"));
    // Escaped, so a breakout cannot ride along on it either.
    assertEquals(
        "<svg><style>&lt;/noscript&gt;&lt;img src&#61;x onerror&#61;alert(1)&gt;"
        + "</style></svg>",
        policy.sanitize(
            "<svg><style></noscript><img src=x onerror=alert(1)></style>"
            + "</svg>"));
    // Outside the svg the same element's text is emitted as written, so the
    // filter runs over it: the tags go and the end tag with them.
    assertEquals(
        "<svg></svg><style>a{}c{}</style>",
        policy.sanitize("<svg></svg><style>a{}<b>x</b>c{}</style>"));
    assertEquals(
        "<svg><b></b></svg><style>a{}c{}</style>",
        policy.sanitize("<svg><b></b></svg><style>a{}<b>x</b>c{}</style>"));
  }

  /**
   * Issue #474.  The filter judged the element by the name the library's own
   * renderer emits, which renames {@code xmp}, {@code listing} and
   * {@code plaintext} to {@code pre} and escapes their text.  A receiver
   * handed to {@link PolicyFactory#apply} does not rename, so it used to
   * receive the text of those elements with its tags intact, a
   * {@code </noscript>} among them, and the renderer-side check cannot run
   * for it either.  With any other receiver every element whose content the
   * lexer read as raw text is filtered.
   */
  @Test
  void testIssue474ACustomReceiverGetsRawTextWithoutTags() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("noscript", "xmp", "listing", "plaintext", "style",
                       "img")
        .allowTextIn("xmp", "listing", "plaintext", "style")
        .allowAttributes("src").onElements("img")
        .toFactory();

    for (String rawText : new String[] { "xmp", "listing", "plaintext" }) {
      String html = "<noscript><" + rawText + "></noscript>"
          + "<img src=x onerror=alert(1)></" + rawText + "></noscript>";
      final List<String> text = new ArrayList<>();
      HtmlSanitizer.sanitize(html, policy.apply(collectText(text)));
      assertEquals(Arrays.asList(""), text, rawText);

      // Through the library's renderer, which renames the element and escapes
      // its text, the tags are still there to see.  A plaintext element runs
      // to the end of the input, so its own end tag is part of its text.
      assertEquals(
          "<noscript><pre>&lt;/noscript&gt;&lt;img src&#61;x"
          + " onerror&#61;alert(1)&gt;"
          + ("plaintext".equals(rawText)
             ? "&lt;/plaintext&gt;&lt;/noscript&gt;" : "")
          + "</pre></noscript>",
          policy.sanitize(html), rawText);
    }
    // A receiver the library cannot see through gets no tags in the text of a
    // style element inside an svg either, where the renderer would escape
    // them, since it may write what it is given as it stands.
    PolicyFactory svgPolicy = new HtmlPolicyBuilder()
        .allowElements("svg", "style", "b").allowTextIn("style", "svg")
        .toFactory();
    final List<String> text = new ArrayList<>();
    HtmlSanitizer.sanitize(
        "<svg><style>a{}<b>x</b>c{}</style></svg>",
        svgPolicy.apply(collectText(text)));
    assertEquals(Arrays.asList("a{}c{}"), text);
  }

  /** A receiver that records the text events it is given. */
  private static HtmlStreamEventReceiver collectText(final List<String> text) {
    return new HtmlStreamEventReceiver() {
      public void openDocument() { /* Not under test. */ }

      public void closeDocument() { /* Not under test. */ }

      public void openTag(String elementName, List<String> attrs) {
        // Not under test.
      }

      public void closeTag(String elementName) { /* Not under test. */ }

      public void text(String t) { text.add(t); }
    };
  }

  /**
   * Listening for what a policy drops must not change what it keeps.  The
   * filter follows what the receiver escapes, and a reporter sits between the
   * policy and the renderer, so the renderer has to stay visible behind it.
   */
  @Test
  void testTheLiteralTextFilterDoesNotDependOnAListener() {
    PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements("svg", "style", "xmp", "b")
        .allowTextIn("style", "xmp", "svg")
        .toFactory();
    HtmlChangeListener<Object> ignore = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        // Not under test.
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        // Not under test.
      }
    };

    for (String html : new String[] {
            "<svg><style>a{}<b>x</b>c{}</style></svg>",
            "<style>a{}<b>x</b>c{}</style>",
            "<xmp>a<b>x</b>c</xmp>",
         }) {
      assertEquals(
          policy.sanitize(html), policy.sanitize(html, ignore, null), html);
    }
  }

  /**
   * Two tokenizer differences left over from #189 (#410).  A tag that the
   * input ends inside is dropped whole, as a browser drops it, rather than
   * opened with whatever attributes had been read; and {@code </} followed
   * by anything but a letter is a bogus comment running to the next
   * {@code >}, or text at the end of input, rather than text up to the next
   * tag.
   */
  @Test
  void testIssue410EofInTagAndBogusEndTags() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("p", "b")
        .allowAttributes("class", "x").onElements("p")
        .toFactory();

    // End of input inside a tag: the tag goes, the text before it stays.
    assertEquals("x", p.sanitize("x<p "));
    assertEquals("", p.sanitize("<p class=\">y</p>"));
    assertEquals(
        "<p>foo</p> ",
        p.sanitize("<p>foo</p> <p class=\"test\" \"=\">bar</p> <p>baz</p>"));
    // An end tag the input ends inside goes too; the balancer closes the
    // element at the end as it would have anyway.
    assertEquals("<b>x</b>", p.sanitize("<b>x</b"));
    assertEquals("<b>x</b>", p.sanitize("<b>x</b class"));

    // "</" and a non-letter.
    assertEquals("<p>z</p>", p.sanitize("<p></>z"));
    assertEquals("<p x=\"\">y</p>", p.sanitize("<p x></\"<p>y</p>"));
    assertEquals("<b>xy</b>", p.sanitize("<b>x</ b>y"));
    assertEquals("a&lt;/", p.sanitize("a</"));
  }

  /**
   * A link inside a table cell inside a link stays where it is: a browser
   * clears its active formatting elements to a marker on entering the cell,
   * so the inner {@code a} does not end the outer one.  The balancer used to
   * close back to the outer {@code a}, taking the inner table's cell, row
   * and table with it, so that table's second row landed in the outer table
   * (#333).  The parser check reads both the input and the output the way a
   * browser does and compares the trees.
   */
  @Test
  void testLinkInsideCellInsideLinkKeepsTheTableTogether() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a", "table", "tbody", "tr", "td", "th", "caption")
        .allowAttributes("href").onElements("a")
        .allowUrlProtocols("http")
        .toFactory();
    String input = "<table><tr><td><a href=\"http://b.example\">"
        + "<table><tbody>"
        + "<tr><td><a href=\"http://b.example\">11111</a></td></tr>"
        + "<tr><td><a href=\"http://b.example\">22222</a></td></tr>"
        + "</tbody></table></a></td></tr></table>";
    String out = p.sanitize(input);

    assertEquals(
        "<table><tbody><tr><td><a href=\"http://b.example\">"
        + "<table><tbody>"
        + "<tr><td><a href=\"http://b.example\">11111</a></td></tr>"
        + "<tr><td><a href=\"http://b.example\">22222</a></td></tr>"
        + "</tbody></table></a></td></tr></tbody></table>",
        out);
    assertEquals(parseAsBrowser(input), parseAsBrowser(out));

    // caption and th are markers too; a link straight inside a link is not,
    // and the second still ends the first, as in a browser.
    for (String html : new String[] {
            "<a href=\"http://u\"><table><caption><a href=\"http://v\">c"
            + "</a></caption></table></a>",
            "<a href=\"http://u\"><table><tr><th><a href=\"http://v\">h"
            + "</a></th></tr></table></a>",
            "<a href=\"http://u\">x<a href=\"http://v\">y</a>z</a>",
         }) {
      assertEquals(
          parseAsBrowser(html), parseAsBrowser(p.sanitize(html)), html);
    }
  }

  /** A formatting marker matters only when the policy keeps it in output. */
  @Test
  void testDroppedFormattingMarkersDoNotProtectNestedLinks()
      throws Exception {
    String expected = "<a href=\"u\" rel=\"nofollow\"></a>"
        + "<a href=\"v\" rel=\"nofollow\">x</a>y";
    for (String marker : new String[] {
            "applet", "caption", "marquee", "object", "td", "template", "th",
         }) {
      String input = "<a href=u><" + marker + "><a href=v>x</a></"
          + marker + ">y</a>";
      String out = Sanitizers.LINKS.sanitize(input);

      assertEquals(expected, out, marker);
      assertEquals(out, Sanitizers.LINKS.sanitize(out), marker);
      assertEquals(parseAsBrowser(expected), parseAsBrowser(out), marker);
    }
  }

  /** A marker that survives policy still permits the browser's nested links. */
  @Test
  void testKeptFormattingMarkerStillProtectsNestedLinks() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a", "marquee")
        .allowAttributes("href").onElements("a")
        .toFactory();
    String input = "<a href=u><marquee><a href=v>x</a></marquee>y</a>";
    String out = p.sanitize(input);

    assertEquals(
        "<a href=\"u\"><marquee><a href=\"v\">x</a></marquee>y</a>",
        out);
    assertEquals(parseAsBrowser(input), parseAsBrowser(out));
    assertEquals(out, p.sanitize(out));
  }

  /** Marker scope follows an element policy's output name, not its input. */
  @Test
  void testRenamedElementsDetermineFormattingMarkerScope() {
    PolicyFactory awayFromMarker = new HtmlPolicyBuilder()
        .allowElements("a", "div")
        .allowElements((name, attrs) -> "div", "marquee")
        .allowAttributes("href").onElements("a")
        .toFactory();
    String renamedAway = awayFromMarker.sanitize(
        "<a href=u><marquee><a href=v>x</a></marquee>y</a>");
    assertEquals(
        "<a href=\"u\"><div></div></a><a href=\"v\">x</a>y",
        renamedAway);
    assertEquals(renamedAway, awayFromMarker.sanitize(renamedAway));

    PolicyFactory intoMarker = new HtmlPolicyBuilder()
        .allowElements("a", "marquee")
        .allowElements((name, attrs) -> "marquee", "div")
        .allowAttributes("href").onElements("a")
        .toFactory();
    String renamedInto = intoMarker.sanitize(
        "<a href=u><div><a href=v>x</a></div>y</a>");
    assertEquals(
        "<a href=\"u\"><marquee><a href=\"v\">x</a></marquee>y</a>",
        renamedInto);
    assertEquals(renamedInto, intoMarker.sanitize(renamedInto));
  }

  /**
   * A browser puts content that cannot go inside a table in front of the
   * table and keeps the table open, so that the next row pops the content
   * and carries on in the same table (#342).  The output cannot put anything
   * in front of a tag already written, so the table is closed there, the
   * content written after it, and the table written again for its rows.
   * The content used to stay open until the end of the document, taking the
   * rows and everything after the table with it.  A browser now reads the
   * output as it reads the input, but for the empty table in front.
   */
  @Test
  void testContentPushedOutOfATableIsClosedWhenTheTableResumes()
      throws Exception {
    PolicyFactory p = tablePolicy();
    String input = "<table><div>x<tr><td>y</td></tr></div></table>tail";
    String out = p.sanitize(input);

    assertEquals(
        "<table></table><div>x</div>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>tail",
        out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser("<table></table>" + input), parseAsBrowser(out));
  }

  /**
   * The shape reported in #342: the table had rows before the content and
   * attributes of its own.  The rows before stay in the first table, and the
   * table written again for the rows after has no attributes, as a formatting
   * element written again after being closed has none.
   */
  @Test
  void testRowsAfterPushedOutContentContinueInANewTable() throws Exception {
    PolicyFactory p = tablePolicy();
    String input = "<table class=t><tbody><tr><td>a</td></tr>"
        + "<div class=d>x<tr><td>y</td></tr></div></table>tail";
    String out = p.sanitize(input);

    assertEquals(
        "<table class=\"t\"><tbody><tr><td>a</td></tr></tbody></table>"
        + "<div class=\"d\">x</div>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>tail",
        out);
    assertEquals(out, p.sanitize(out));
  }

  /**
   * Content pushed out of a table nests as usual until a part of the table
   * arrives, which closes all of it.  End tags for that content arriving
   * later find nothing to close, as in a browser, and the text after them
   * is pushed out as well.  A browser puts that text in front of the table;
   * the output, written in order, can only put it after.
   */
  @Test
  void testPushedOutContentNestsUntilATablePartArrives() {
    PolicyFactory p = tablePolicy();
    String input = "<table><div><p>x<span>s<tr><td>y</td></tr></span>t</div>u"
        + "</table>v";
    String out = p.sanitize(input);

    assertEquals(
        "<table></table><div><p>x<span>s</span></p></div>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>tuv",
        out);
    assertEquals(out, p.sanitize(out));
  }

  /**
   * A browser keeps the table open below the content it pushed out, so an
   * end tag for an element enclosing the table is ignored meanwhile, and the
   * text after it lands in the pushed-out content.  The balancer used to
   * close the table and let the end tag through.
   */
  @Test
  void testEndTagBelowAPushedOutTableIsIgnoredWhileItIsOpen()
      throws Exception {
    PolicyFactory p = tablePolicy();
    String input = "<div><table><span>x</div>y</table>z";
    String out = p.sanitize(input);

    assertEquals("<div><table></table><span>xy</span>z</div>", out);
    assertEquals(out, p.sanitize(out));
    assertEquals(
        parseAsBrowser("<div><table></table><span>xy</span>z</div>"),
        parseAsBrowser(out));
  }

  /**
   * The table's own end tag ends the content pushed out of it.  A browser
   * has the content in front of the table and the text after both; the
   * output has the same nodes with the table first.
   */
  @Test
  void testTableEndTagEndsPushedOutContent() {
    PolicyFactory p = tablePolicy();
    String out = p.sanitize("<table><div>x</table>tail");

    assertEquals("<table></table><div>x</div>tail", out);
    assertEquals(out, p.sanitize(out));
  }

  /**
   * A table arriving inside pushed-out content pops the open table in a
   * browser and takes its place, rather than nesting in the content; and
   * with tables pushed out at two levels, a row returns to the nearest.
   */
  @Test
  void testTableInsidePushedOutContentReplacesTheOpenTable()
      throws Exception {
    PolicyFactory p = tablePolicy();
    String input = "<table><div>x<table><tr><td>y</td></tr></table>tail";
    String out = p.sanitize(input);
    assertEquals(
        "<table></table><div>x</div>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>tail",
        out);
    assertEquals(out, p.sanitize(out));

    String nested = "<table><div>x<table><span>y<tr><td>z</td></tr></table>"
        + "</div>w</table>v";
    out = p.sanitize(nested);
    assertEquals(
        "<table></table><div>x</div><table></table><span>y</span>"
        + "<table><tbody><tr><td>z</td></tr></tbody></table>wv",
        out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser("<table></table>" + nested), parseAsBrowser(out));
  }

  /** Every part of a table brings the pushed-out table back. */
  @Test
  void testEveryTablePartReturnsToThePushedOutTable() throws Exception {
    PolicyFactory p = tablePolicy();
    String[][] cases = {
        { "<caption>c</caption>", "<caption>c</caption>" },
        { "<thead><tr><th>h</th></tr></thead>", "<thead><tr><th>h</th></tr></thead>" },
        { "<tbody><tr><td>y</td></tr></tbody>", "<tbody><tr><td>y</td></tr></tbody>" },
        { "<tr><td>y</td></tr>", "<tbody><tr><td>y</td></tr></tbody>" },
        { "<td>y</td>", "<tbody><tr><td>y</td></tr></tbody>" },
        { "<th>h</th>", "<tbody><tr><th>h</th></tr></tbody>" },
    };
    for (String[] c : cases) {
      String input = "<table><div>x" + c[0] + "</table>";
      String out = p.sanitize(input);
      assertEquals(
          "<table></table><div>x</div><table>" + c[1] + "</table>", out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(
          parseAsBrowser("<table></table>" + input), parseAsBrowser(out), c[0]);
    }
  }

  /**
   * Table-part names in SVG and MathML stay in foreign content.  Treating
   * them as HTML used to close the foreign ancestors and move the elements
   * into the pushed-out table.  At an HTML integration point the same names
   * do use HTML rules and still return to the table.
   */
  @Test
  void testForeignTablePartsDoNotReturnToAPushedOutTable() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "b", "caption", "colgroup", "table", "thead", "tbody",
            "tr", "td", "div", "svg", "g", "textArea", "foreignObject",
            "math", "mrow", "mtext")
        .toFactory();
    String input = "<table><svg><g><tr><td>s</td></tr>"
        + "<textArea><tr><td>t</td></tr></textArea></g></svg>"
        + "<math><mrow><tr><td>m</td></tr></mrow></math>"
        + "<tr><td>h</td></tr></table>tail";
    String out = p.sanitize(input);

    assertEquals(
        "<table></table><svg><g><tr><td>s</td></tr>"
        + "<textArea><tr><td>t</td></tr></textArea></g></svg>"
        + "<math><mrow><tr><td>m</td></tr></mrow></math>"
        + "<table><tbody><tr><td>h</td></tr></tbody></table>tail",
        out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser("<table></table>" + input), parseAsBrowser(out));

    for (String[] integrationPoint : new String[][] {
            { "<svg><foreignObject>", "</foreignObject></svg>" },
            { "<math><mtext>", "</mtext></math>" },
         }) {
      input = "<table><div>" + integrationPoint[0]
          + "<tr><td>i</td></tr>" + integrationPoint[1]
          + "<tr><td>h</td></tr></table>tail";
      out = p.sanitize(input);
      assertEquals(out, p.sanitize(out), integrationPoint[0]);
      assertEquals(
          parseAsBrowser("<table></table>" + input), parseAsBrowser(out),
          integrationPoint[0]);
    }

    // An emitted HTML breakout leaves the rendered foreign root before the
    // table is written again.  Its later end tag must not close that table in
    // the policy's stack and strand the following section outside it.
    input = "<table><svg><b><thead></svg>"
        + "<tbody><tr><td>y</td></tr></table>tail";
    out = p.sanitize(input);
    assertEquals(
        "<table></table><svg><b></b></svg>"
        + "<table><thead></thead><tbody><tr><td><b>y</b></td></tr>"
        + "</tbody></table><b>tail</b>",
        out);
    assertEquals(out, p.sanitize(out));

    // A stray table end tag cannot lose foreign context and send a later
    // table part back into the pushed-out table.
    String foreign = "<table><svg><colgroup></thead>"
        + "<caption>c</caption></colgroup></svg>"
        + "<tr><td>y</td></tr></table>tail";
    out = p.sanitize(foreign);
    assertEquals(out, p.sanitize(out));
    assertEquals(
        parseAsBrowser("<table></table>" + foreign), parseAsBrowser(out));
  }

  /** Raw-text and RCDATA elements stay bounded by a pushed-out run. */
  @Test
  void testLiteralContentInPushedOutTableContent() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "table", "tbody", "tr", "td", "div", "span", "style",
            "script", "textarea", "noscript")
        .allowTextIn("style", "script", "noscript")
        .toFactory();
    String input = "<table><textarea>&lt;tr&gt;</textarea><div>"
        + "<style>x{}</style><script>x()</script>"
        + "<noscript><span>n</span></noscript></div>"
        + "<tr><td>y</td></tr></table>tail";
    String out = p.sanitize(input);

    assertEquals(
        "<table></table><textarea>&lt;tr&gt;</textarea><div>"
        + "<style>x{}</style><script>x()</script>"
        + "<noscript>n</noscript></div>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>tail",
        out);
    assertEquals(out, p.sanitize(out));
  }

  /**
   * A policy may drop or rename the attribute-free table written when table
   * content resumes.  A renamed synthetic table and its row structure cannot
   * safely be emitted, but allowed cell text still survives.  This includes
   * replacements with table, void, select, raw-text and foreign parsing rules.
   */
  @Test
  void testTableStructureIsSuppressedUnderRenamedReopenedTable() {
    String input = "<table class=t><div>x<tr><td>"
        + "a&lt;/script&gt;&lt;svg onload=x&gt;b"
        + "</td></tr></table>tail";
    String[] replacements = {
        "", "div", "tbody", "tr", "td", "caption", "colgroup", "col",
        "br", "select", "option", "script", "style", "textarea",
        "noscript", "xmp", "plaintext", "iframe", "svg", "math",
    };
    HtmlChangeListener<Object> ignore = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        // Output is under test, notifications are not.
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        // Output is under test, notifications are not.
      }
    };
    for (String c : replacements) {
      final String replacement = c.isEmpty() ? null : c;
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(
              (elementName, attrs) -> attrs.isEmpty()
                  ? replacement : elementName,
              "table")
          .allowElements("tbody", "tr", "td", "div")
          .allowAttributes("class").onElements("table")
          .allowTextIn("table")
          .toFactory();
      String out = p.sanitize(input);

      assertEquals(
          "<table class=\"t\"></table><div>x</div>"
              + "a&lt;/script&gt;&lt;svg onload&#61;x&gt;btail",
          out, c);
      assertEquals(out, p.sanitize(out), c);
      assertEquals(out, p.sanitize(input, ignore, null), c);
    }
  }

  /**
   * A link pushed out of a table is closed when the table resumes, and is
   * not written again around another link or inside one: nested links do
   * not survive a browser's parse.  Nor is it written again after that
   * link: a browser drops the earlier link from its list of active
   * formatting elements when the next one starts, so the text after the
   * second link is plain, as it is here.  Text is pushed out likewise, and
   * needs nothing closed.
   */
  @Test
  void testPushedOutLinkIsNotResumedAroundAnotherLink() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "a")
        .allowAttributes("href").onElements("a")
        .allowWithoutAttributes("a")
        .toFactory();
    String input =
        "<table><a href=u>x<tr><td><a href=v>y</a>z</td></tr></table>w";
    String out = p.sanitize(input);

    assertEquals(
        "<table></table><a href=\"u\">x</a>"
        + "<table><tbody><tr><td><a href=\"v\">y</a>z</td></tr></tbody>"
        + "</table>w",
        out);
    assertEquals(out, p.sanitize(out));
    assertEquals(
        "<table></table>x<table><tbody><tr><td>y</td></tr></tbody></table>",
        p.sanitize("<table>x<tr><td>y</td></tr></table>"));
  }

  /**
   * A browser looks for the table to return to within table scope only, so
   * a table or row inside a {@code template} in the pushed-out content
   * stays in the template, and the pushed-out table waits for a part
   * arriving outside it.
   */
  @Test
  void testReturnToAPushedOutTableStopsAtATableScopeBoundary() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "div", "template")
        .toFactory();
    String out = p.sanitize(
        "<table><div><template><table><tr><td>y</td></tr></table></template>"
        + "z</div>w<tr><td>v</td></tr></table>u");

    assertEquals(
        "<table></table><div><template>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table></template>z</div>w"
        + "<table><tbody><tr><td>v</td></tr></tbody></table>u",
        out);
    assertEquals(out, p.sanitize(out));
  }

  /**
   * Content is judged by what holds the table it was pushed out of, since
   * that is where a browser puts it.  An element that cannot hold the
   * content closes instead of nesting it: a heading inside a heading does
   * not survive a browser's parse, so the output would read back as a
   * different tree.
   */
  @Test
  void testPushedOutContentIsJudgedByWhatHoldsTheTable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "h1", "button")
        .toFactory();
    String heading = p.sanitize(
        "<h1><table><tr><td>a</td></tr><h1>b</h1></table>");
    assertEquals(
        "<h1><table><tbody><tr><td>a</td></tr></tbody></table></h1>"
        + "<h1>b</h1>",
        heading);
    assertEquals(heading, p.sanitize(heading));

    String button = p.sanitize(
        "<button><table><tr><td>a</td></tr><button>b</button></table>");
    assertEquals(
        "<button><table><tbody><tr><td>a</td></tr></tbody></table></button>"
        + "<button>b</button>",
        button);
    assertEquals(button, p.sanitize(button));
  }

  /**
   * And it gets the elements a browser would imply around it there: an
   * option needs its select whether or not a table was pushed out of the
   * way, which the tables never leave to chance, since the sanitizer does
   * not know what the output will be embedded in.
   */
  @Test
  void testContentBesideAPushedOutTableStillGetsItsImpliedWrapper() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "select", "option")
        .toFactory();
    String out = p.sanitize("<table>x<option>o</option></table>z");

    assertEquals("<table></table>x<select><option>o</option></select>z", out);
    assertEquals(out, p.sanitize(out));
  }

  /**
   * Text that follows a pushed-out table reaches the output even where the
   * element holding the table cannot hold text: that element closes, as it
   * would for text arriving anywhere else, rather than the text going into
   * it and being dropped.  The row after a column closes the colgroup and
   * continues in the existing table (#483), and {@code tail} survives.
   */
  @Test
  void testTextAfterAPushedOutTableSurvivesAContainerThatCannotHoldIt() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "colgroup", "col", "tbody", "tr", "td")
        .toFactory();
    String out = p.sanitize("<table><col><tr><td>a</td></tr>tail</table>");

    assertEquals(
        "<table><colgroup><col /></colgroup>"
        + "<tbody><tr><td>a</td></tr></tbody></table>tail",
        out);
    assertEquals(out, p.sanitize(out));
  }

  /**
   * A cell returning to a pushed-out table lands in the table, not in a
   * fresh one: the row group it arrives in cannot hold a cell without a row
   * between, and the path to that row runs through a table, so the row group
   * goes and the table takes the cell.
   */
  @Test
  void testACellReturningToAPushedOutSectionDoesNotOpenANewTable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "thead", "tfoot", "tbody", "tr", "td", "th")
        .toFactory();
    String head = p.sanitize("<table><thead>x<td>y</td></table>tail");
    assertEquals(
        "<table><thead></thead></table>x"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>tail",
        head);
    assertEquals(head, p.sanitize(head));

    String foot = p.sanitize("<table><tfoot>x<th>h</th></table>tail");
    assertEquals(
        "<table><tfoot></tfoot></table>x"
        + "<table><tbody><tr><th>h</th></tr></tbody></table>tail",
        foot);
    assertEquals(foot, p.sanitize(foot));
  }

  /**
   * The rule that a link is not written again around or inside another link
   * is not about tables: an end tag that closes the element a link was
   * misnested in queues the link for resumption, and resuming it around the
   * next link used to produce nested links, which a browser's parse
   * unnests, so the output read back as a different tree.
   */
  @Test
  void testLinkIsNotResumedAroundAnotherLinkWithoutATable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("div", "p", "a")
        .allowAttributes("href").onElements("a")
        .allowUrlProtocols("http")
        .allowWithoutAttributes("a")
        .toFactory();
    String out = p.sanitize(
        "<div><a href=http://u>x</div><a href=http://v>y");
    assertEquals(
        "<div><a href=\"http://u\">x</a></div><a href=\"http://v\">y</a>",
        out);
    assertEquals(out, p.sanitize(out));

    String nested = p.sanitize(
        "<div><a href=http://u>x<p><a href=http://v>y</a></p></a>");
    assertEquals(
        "<div><a href=\"http://u\">x<p></p></a>"
        + "<a href=\"http://v\">y</a></div>",
        nested);
    assertEquals(nested, p.sanitize(nested));
  }

  /** Pushed-out content is bounded by the nesting limit like any other. */
  @Test
  void testPushedOutContentRespectsTheNestingLimit() {
    PolicyFactory p = tablePolicy();
    StringBuilder sb = new StringBuilder("<table>");
    for (int i = 0; i < 300; ++i) { sb.append("<div>"); }
    sb.append("<tr><td>y</td></tr></table>z");
    String out = p.sanitize(sb.toString());
    assertTrue(
        out.endsWith("</div><table><tbody><tr><td>y</td></tr></tbody></table>z"),
        out.substring(out.length() - 80));
    assertEquals(out, p.sanitize(out));
  }

  /**
   * A table arriving beside a pushed-out table replaces it, so a long run
   * of them leaves nothing behind: the stack stays flat however many there
   * are, where the content used to nest one run inside the next.
   */
  @Test
  void testRepeatedPushOutAndReturnDoesNotAccumulate() {
    PolicyFactory p = tablePolicy();
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 300; ++i) { sb.append("<table><div>"); }
    sb.append("<tr><td>y</td></tr></table>z");
    String out = p.sanitize(sb.toString());

    StringBuilder expected = new StringBuilder();
    for (int i = 0; i < 300; ++i) { expected.append("<table></table><div></div>"); }
    expected.setLength(expected.length() - "<table></table><div></div>".length());
    expected.append("<table></table><div></div>")
        .append("<table><tbody><tr><td>y</td></tr></tbody></table>z");
    assertEquals(expected.toString(), out);
    assertEquals(out, p.sanitize(out));
  }

  /** Issue #484: a form inserted by the table modes is popped at once. */
  @Test
  void testFormStartIsPoppedInTableModes() throws Exception {
    PolicyFactory p = formTablePolicy();
    String[][] cases = {
        {
          "<table><form><tr><td>y</td></tr></table>",
          "<table><form></form><tbody><tr><td>y</td></tr></tbody></table>",
        },
        {
          "<table><thead><form><tr><td>y</td></tr></thead></table>",
          "<table><thead><form></form><tr><td>y</td></tr></thead></table>",
        },
        {
          "<table><tbody><form><tr><td>y</td></tr></tbody></table>",
          "<table><tbody><form></form><tr><td>y</td></tr></tbody></table>",
        },
        {
          "<table><tfoot><form><tr><td>y</td></tr></tfoot></table>",
          "<table><tfoot><form></form><tr><td>y</td></tr></tfoot></table>",
        },
        {
          "<table><tr><form><td>y</td></tr></table>",
          "<table><tbody><tr><form></form><td>y</td></tr></tbody></table>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(out), c[0]);
    }
  }

  /** The reported text and row are not children of the table-mode form. */
  @Test
  void testTableFormDoesNotContainFollowingContent() throws Exception {
    PolicyFactory p = formTablePolicy();
    String input = "<table><form id=f>x<tr><td>y</td></tr></table>tail";
    String out = p.sanitize(input);

    assertEquals(
        "<table><form id=\"f\"></form></table>x"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>tail",
        out);
    assertEquals(out, p.sanitize(out));
    // A browser foster-parents "x" in front of the table it arrives in.  The
    // sanitizer serializes content pushed out of a table after the table it
    // was pushed out of, as it has for text since #481, so the browser's tree
    // of the output is not the tree of the input: the table is split around
    // "x".  What must agree is that the form has no children and that nothing
    // is lost or reordered.
    assertEquals(
        "<table>\n"
        + "  <form id=f>\n"
        + "\"x\"\n"
        + "<table>\n"
        + "  <tbody>\n"
        + "    <tr>\n"
        + "      <td>\n"
        + "        \"y\"\n"
        + "\"tail\"\n",
        parseAsBrowser(out));
    assertEquals(textOf(parseAsBrowser(input)), textOf(parseAsBrowser(out)));

    HtmlChangeListener<Object> ignore = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        // Output through the reporter decorator is under test.
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        // Output through the reporter decorator is under test.
      }
    };
    assertEquals(out, p.sanitize(input, ignore, null));
  }

  /** Cells and captions use in-body form nesting; templates bound the scope. */
  @Test
  void testFormsInCellsCaptionsAndTemplates() throws Exception {
    PolicyFactory p = formTablePolicy();
    String[][] cases = {
        {
          "<table><tr><td><form>x</form>y</td></tr></table>",
          "<table><tbody><tr><td><form>x</form>y</td></tr></tbody></table>",
        },
        {
          "<table><caption><form>x</form>y</caption></table>",
          "<table><caption><form>x</form>y</caption></table>",
        },
        {
          "<template><form>x</form></template>",
          "<template><form>x</form></template>",
        },
        {
          "<template><table><form><tr><td>y</td></tr></table></template>",
          "<template><table><form></form><tbody><tr><td>y</td></tr></tbody>"
          + "</table></template>",
        },
        {
          "<table><template><form>x</form></template>"
          + "<tr><td>y</td></tr></table>",
          "<table><template><form>x</form></template>"
          + "<tbody><tr><td>y</td></tr></tbody></table>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(out), c[0]);
    }
  }

  /** The input form pointer stays set until an input end tag clears it. */
  @Test
  void testTableFormsKeepBrowserFormPointerSemantics() throws Exception {
    PolicyFactory p = formTablePolicy();
    String[][] cases = {
        {
          "<table><form id=a><form id=b><tr><td>y</td></tr></table>",
          "<table><form id=\"a\"></form><tbody><tr><td>y</td></tr></tbody>"
          + "</table>",
        },
        {
          "<table><form id=a></form><form id=b><tr><td>y</td></tr></table>",
          "<table><form id=\"a\"></form><form id=\"b\"></form>"
          + "<tbody><tr><td>y</td></tr></tbody></table>",
        },
        {
          "<table><form id=a></table><form id=b>x",
          "<table><form id=\"a\"></form></table>x",
        },
        {
          "<form id=a><table><form id=b><tr><td>y</td></tr></table>"
          + "<form id=c>x",
          "<form id=\"a\"><table><tbody><tr><td>y</td></tr></tbody></table>"
          + "x</form>",
        },
        {
          "<table><form id=a><template></template><form id=b>"
          + "<tr><td>y</td></tr></table>",
          "<table><form id=\"a\"></form><template></template>"
          + "<tbody><tr><td>y</td></tr></tbody></table>",
        },
        {
          "<table><form id=a><template></template></form><form id=b>"
          + "<tr><td>y</td></tr></table>",
          "<table><form id=\"a\"></form><template></template>"
          + "<form id=\"b\"></form>"
          + "<tbody><tr><td>y</td></tr></tbody></table>",
        },
      };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(out), c[0]);
    }
  }

  /**
   * An input form end tag that table scope keeps from its form clears the
   * browser's form pointer and leaves the form open.  The output must not do
   * the same: the form's own end tag would then be ignored, and the form
   * would take in whatever the page has after the sanitized output.
   */
  @Test
  void testFormDoesNotTakeInWhatFollowsTheOutput() throws Exception {
    PolicyFactory p = formTablePolicy();
    String[][] cases = {
        {
          "<form id=a><table><tr><td></form></td></tr></table></form>",
          "<form id=\"a\"><table><tbody><tr><td></td></tr></tbody></table>"
          + "</form>",
        },
        {
          "<form id=a><table></form><form id=b>"
          + "<tr><td>y</td></tr></table>",
          "<form id=\"a\"><table>"
          + "<tbody><tr><td>y</td></tr></tbody></table></form>",
        },
        {
          "<form id=a><table></form></table><div><form id=b>x",
          "<form id=\"a\"><table></table><div></div></form>"
          + "<form id=\"b\">x</form>",
        },
        {
          "<form id=a><table><tr><td></form><form id=b>x</form>y</table>",
          "<form id=\"a\"><table><tbody><tr><td></td></tr></tbody></table>"
          + "</form><form id=\"b\">x</form>y",
        },
        {
          "<form id=a><table><caption></form>x</caption></table>",
          "<form id=\"a\"><table><caption>x</caption></table></form>",
        },
        {
          "<math><mtext><form id=a><table><tr><td></form></td></tr></table>"
          + "</form></mtext></math>",
          "<math><mtext><form id=\"a\"><table><tbody><tr><td></td></tr>"
          + "</tbody></table></form></mtext></math>",
        },
        {
          "<svg><foreignObject><form id=a><table><tr><td></form></table>",
          "<svg><foreignObject><form id=\"a\"><table><tbody><tr><td></td>"
          + "</tr></tbody></table></form></foreignObject></svg>",
        },
        // The end tag of an SVG or MathML form that an HTML start tag popped
        // acts on the HTML form around it, so that form is dropped.
        {
          "<svg><foreignObject><form><svg><foreignObject><svg><form><div>"
          + "</div></form></svg></foreignObject></svg></form>",
          "<svg><foreignObject><form><svg><foreignObject><svg><div></div>"
          + "</svg></foreignObject></svg></form></foreignObject></svg>",
        },
        {
          "<form><table><tr><td><math><form><b>x",
          "<form><table><tbody><tr><td><math><b>x</b></math></td></tr>"
          + "</tbody></table></form>",
        },
        // And that of an SVG template on the HTML template around it, which
        // exposes the form outside to the next form end tag.
        {
          "<form><table><tr><td><template><form><svg><template><div></div>"
          + "</template></svg></form></template></table></form>",
          "<form><table><tbody><tr><td><template><form><svg><div></div>"
          + "</svg></form></template></td></tr></tbody></table></form>",
        },
        // The start tag need not pop the form itself: here the late end tag
        // of the inner svg closes the outer one, with the form in it.
        {
          "<form><table><tr><td><svg><form><foreignObject><svg><div>x</div>"
          + "</svg></foreignObject></form></svg></td></tr></table></form>",
          "<form><table><tbody><tr><td><svg><foreignObject><svg>"
          + "<div>x</div></svg></foreignObject></svg></td></tr></tbody>"
          + "</table></form>",
        },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      if (c[1].contains("<template")) {
        // The test parser clears the form pointer inside a template, which
        // browsers do not, so only the text above is checked.
        continue;
      }
      assertNothingAfterTheOutputIsTakenIn(c[1], c[0]);
    }
  }

  /**
   * A table part that pops an object, applet or marquee leaves its marker on
   * a browser's list of formatting elements, which then keeps a link or bold
   * before it from ending.
   */
  @Test
  void testTablePartsDoNotStrandAFormattingMarker() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "form", "template", "a", "b", "object", "marquee", "table",
            "tbody", "tr", "td", "caption", "colgroup")
        .allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols()
        .toFactory();
    PolicyFactory noTable = new HtmlPolicyBuilder()
        .allowElements("form", "template", "b", "caption", "object", "tr")
        .toFactory();
    PolicyFactory renamed = new HtmlPolicyBuilder()
        .allowElements("form", "b", "table", "td", "applet")
        .allowElements((name, attrs) -> "applet", "tr")
        .toFactory();
    PolicyFactory foreign = new HtmlPolicyBuilder()
        .allowElements("svg", "template", "p", "col", "table", "b")
        .toFactory();
    Object[][] cases = {
        {
          p,
          "<template><colgroup></colgroup><a href=\"https://e.com/\"><object>"
          + "<colgroup></colgroup></object></a></template>",
          "<template><colgroup></colgroup><a href=\"https://e.com/\"><object>"
          + "</object></a></template>",
        },
        {
          p,
          "<form><b><template><caption></caption><b><marquee><table><caption>"
          + "</caption></table></marquee></b></template></b></form>",
          "<form><b><template><caption></caption><b><marquee></marquee></b>"
          + "</template></b></form>",
        },
        {
          noTable,
          "<form><template><b><template><caption><object><tr></template>"
          + "</template>",
          "<form><template><b><template><caption><object></object></caption>"
          + "</template></b></template></form>",
        },
        {
          renamed,
          "<form><b><applet><b><td>",
          "<form><b><applet><b><table><applet></applet></table></b></applet>"
          + "</b></form>",
        },
        // A marker that nothing can strand stays.
        {
          p,
          "<b><object><table><caption>x</caption></table></object></b>",
          "<b><object><table><caption>x</caption></table></object></b>",
        },
        {
          p,
          "<template><b><object>x</object></b></template>",
          "<template><b><object>x</object></b></template>",
        },
        // Nor does a template go where no form or formatting is open.
        {
          foreign,
          "<template></template><svg><template><p><template><col></template>",
          "<template></template><svg><template><p><template><col />"
          + "</template></p></template></svg>",
        },
    };
    for (Object[] c : cases) {
      String input = (String) c[1];
      assertEquals(c[2], ((PolicyFactory) c[0]).sanitize(input), input);
    }
  }

  /**
   * An SVG or MathML end tag that a browser reads under HTML rules can close
   * the HTML cell or template around it, with what is open in there.
   */
  @Test
  void testForeignEndTagsDoNotStrandAFormattingMarkerOrAForm() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "a", "applet", "caption", "col", "colgroup", "desc", "form", "i",
            "marquee", "math", "noframes", "object", "p", "svg", "table",
            "tbody", "td", "template", "tr")
        .allowTextIn("object", "svg", "td")
        .allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols()
        .toFactory();
    String a = "<a href=\"https://e.com/\">";
    String cell = "<table><tbody><tr><td>";
    String endCell = "</td></tr></tbody></table>";
    String svgCell = "<svg><td><p></p></td></svg>";
    // The p ends the SVG cell, whose end tag would close the HTML cell.
    String svgCellOut = "<svg><td></td><p></p></svg>";
    String[][] cases = {
        // The template closes early, and two nested forms follow it there.
        {
          "<template><colgroup></colgroup><svg><template><p></template></svg>"
          + "<form><table><td><form>",
          "<template><colgroup></colgroup><svg><p></p></svg><form>" + cell
          + "<form></form>" + endCell + "</form></template>",
        },
        // The end tag of an SVG cell closed the cell that the table is in.
        {
          "<table><td><table><td>" + svgCell + a + "<object><table>",
          cell + cell + svgCellOut + a + "<object></object></a>" + endCell
          + endCell,
        },
        {
          "<table><td>" + a + "<marquee><table><td>" + svgCell + "<table>",
          cell + a + "<marquee>" + cell + "<svg><p></p></svg><table></table>"
          + endCell + "</marquee></a>" + endCell,
        },
        // The text pushed out of the table does not bring the table back.
        {
          a + "<table><td>" + svgCell + "<object><table>x<tr>",
          a + cell + svgCellOut + "<object>x</object>" + endCell + "</a>",
        },
        // A browser reads the table in the noframes as text.
        {
          "<table><td>" + a + "<table><td>" + svgCell
          + "<noframes><table></table></noframes><object><object><table>",
          cell + a + cell + svgCellOut
          + "<noframes><table></table></noframes>"
          + "<object><object></object></object>" + endCell + "</a>" + endCell,
        },
        // A col is left out in what the output has as a MathML template.
        {
          "<table><td><table><td><math><template><i></i><col>" + a
          + "<object><table>",
          cell + cell + "<math><template></template><i></i>" + a
          + "<object></object></a></math>" + endCell + endCell,
        },
        // Such an end tag pops the object between the two cells.
        {
          "<table><td>" + a + "<table><td><object><svg><td><p>",
          cell + a + cell + "<object><svg><p></p></svg></object>" + endCell
          + "</a>" + endCell,
        },
        {
          "<table><td>" + a + "<table><td><object><svg><tr><table>",
          cell + a + cell + "<object><svg><table></table></svg></object>"
          + endCell + "</a>" + endCell,
        },
        {
          a + "<table><caption><marquee><svg><caption><p>",
          a + "<table><caption><marquee><svg><p></p></svg></marquee>"
          + "</caption></table></a>",
        },
        {
          a + "<table><td><applet><math><tr><p>",
          a + cell + "<applet><math><p></p></math></applet>" + endCell
          + "</a>",
        },
        {
          "<template></template>" + a
          + "<table><caption><marquee><svg><template><caption><p>",
          "<template></template>" + a
          + "<table><caption><marquee><svg><p></p></svg></marquee></caption>"
          + "</table></a>",
        },
        {
          "<svg><desc>" + a + "<table><td><marquee><svg><template><p></p><col>",
          "<svg><desc>" + a + cell + "<marquee><svg><p></p><table><colgroup>"
          + "<col /></colgroup></table></svg></marquee>" + endCell
          + "</a></desc></svg>",
        },
        // An SVG cell with no object around it stays.
        {
          "<svg><td>x</td></svg>",
          "<svg><td>x</td></svg>",
        },
        // As does a table in an object in a link, where nothing before it
        // puts the nesting in doubt.
        {
          "<svg><p></p></svg><table><td>" + a + "<object><table><td>x",
          "<svg><p></p></svg>" + cell + a + "<object>" + cell + "x" + endCell
          + "</object></a>" + endCell,
        },
        // Something that was dropped puts nothing in doubt.
        {
          a + "<object><template>x</template><table><td>y",
          a + "<object>x" + cell + "y" + endCell + "</object></a>",
        },
        // After a template, also a closed one, no table goes in an object.
        {
          "<template></template><table><td><object><table><td>x<td>y",
          "<template></template>" + cell + "<object>xy</object>" + endCell,
        },
        // The page may have a link around the output, so it takes none in it.
        {
          "<table><td><object><svg><td><p></p></td></svg>",
          cell + "<object><svg><p></p></svg></object>" + endCell,
        },
        // And an object in a template, with its text.
        {
          "<template><p></p></template><template><marquee></marquee>"
          + "<object>x</object></template>",
          "<template><p></p></template><template><marquee></marquee>"
          + "<object>x</object></template>",
        },
    };
    for (String[] c : cases) {
      assertEquals(c[1], p.sanitize(c[0]), c[0]);
    }

    // A policy that drops the template leaves the col in the cell, so one
    // that allows no more than links, a marquee and tables is enough.
    PolicyFactory tables = new HtmlPolicyBuilder()
        .allowElements(
            "a", "caption", "col", "marquee", "table", "tbody", "td", "tr")
        .allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols()
        .toFactory();
    String[][] tableCases = {
        {
          a + "<table><td><marquee><template><col></template>",
          a + cell + "<marquee></marquee>" + endCell + "</a>",
        },
        {
          "<table><td><template><col></template>" + a + "<marquee><table>",
          cell + a + "<marquee><table></table></marquee></a>" + endCell,
        },
        {
          a + "<marquee><table><td>x",
          a + "<marquee>" + cell + "x" + endCell + "</marquee></a>",
        },
    };
    for (String[] c : tableCases) {
      assertEquals(c[1], tables.sanitize(c[0]), c[0]);
    }

    // The text of a dropped cell is subject to the rule for the object.
    PolicyFactory noText = new HtmlPolicyBuilder()
        .allowElements("object", "p", "table", "tbody", "td", "template", "tr")
        .disallowTextIn("object")
        .toFactory();
    assertEquals(
        "<template></template><object><p>y</p></object>",
        noText.sanitize(
            "<template></template><object><table><td>x<td><p>y</p>"));

    // A policy that makes math of a row group leaves a cell in no HTML table.
    PolicyFactory renamed = new HtmlPolicyBuilder()
        .allowElements(
            "a", "caption", "desc", "marquee", "object", "svg", "table", "td",
            "tr")
        .allowElements((name, attrs) -> "math", "tbody")
        .allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols()
        .toFactory();
    assertEquals(
        "<object>" + a + "<table><caption><svg><desc><marquee><table><math>"
        + "</math></table><table></table></marquee></desc></svg></caption>"
        + "</table></a></object>",
        renamed.sanitize(
            "<object>" + a + "<caption><svg><desc><marquee><table><td>"
            + "<table>"));
  }

  /** Whether tables may nest is judged anew for each document. */
  @Test
  void testTableDoubtsEndWithTheDocument() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "template", "object", "table", "tbody", "tr", "td")
        .allowWithoutAttributes("object")
        .toFactory();
    StringBuilder sb = new StringBuilder();
    HtmlSanitizer.Policy policy = p.apply(
        HtmlStreamRenderer.create(sb, Handler.DO_NOTHING));
    HtmlSanitizer.sanitize("<template></template>", policy);
    assertEquals("<template></template>", sb.toString());
    sb.setLength(0);
    HtmlSanitizer.sanitize("<object><table><tr><td>x</table></object>", policy);
    assertEquals(
        "<object><table><tbody><tr><td>x</td></tr></tbody></table></object>",
        sb.toString());
  }

  /** A header cell holds a table as a data cell does. */
  @Test
  void testTableInObjectInHeaderCellIsKept() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("object", "table", "tr", "th")
        .allowWithoutAttributes("object")
        .toFactory();
    assertEquals(
        "<table><tr><th>x<object><table></table></object></th></tr></table>",
        p.sanitize("<th>x<object><table>"));
  }

  /**
   * In a template an element policy made, the browser's context is unknown.
   * With an svg open there or around it, a form in a form, and a template
   * inside formatting, are dropped and their content is kept.
   */
  @Test
  void testFormsAndTemplatesInUnknownTemplatesAreDropped() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("form", "svg", "desc", "b")
        .allowElements((name, attrs) -> "template", "section")
        .toFactory();
    assertEquals(
        "<template><form><svg>x</svg></form></template>",
        p.sanitize("<section><form><svg><form>x"));
    assertEquals(
        "<b><svg><desc><template>xyz</template></desc></svg></b>",
        p.sanitize(
            "<b><svg><desc><section>x<section>y</section>z</section></desc>"
            + "</svg></b>"));
  }

  /**
   * The policy keeps an index of the open output elements of each kind that
   * start tags are judged by.  Each has to agree with the stack of open
   * elements whenever a start tag or text is written.
   */
  @Test
  void testIndexesOfOpenOutputElementsAgreeWithTheStack() throws Exception {
    String[] names = {
        "form", "form", "table", "table", "tr", "td", "th", "caption",
        "object", "marquee", "b", "a", "div", "p", "select", "option", "svg",
        "math", "desc", "mtext", "template", "section", "unknown",
    };
    PolicyFactory[] factories = new PolicyFactory[2];
    for (int i = 0; i < 2; ++i) {
      HtmlPolicyBuilder b = new HtmlPolicyBuilder()
          .allowElements(names)
          .allowWithoutAttributes("a", "object")
          .allowElements(
              (name, attrs) -> name.equals("section") ? "template" : null,
              "section", "unknown");
      // The policy then tracks where the text of a dropped form lands, and
      // takes entries out of the middle of the stack.
      if (i == 1) { b.disallowTextIn("form"); }
      factories[i] = b.toFactory();
    }
    Random rnd = new Random(20261224L);
    int[] checks = new int[1];
    for (int run = 0; run < 20000; ++run) {
      StringBuilder input = new StringBuilder();
      if (run % 4 == 1) { input.append("<form><table>"); }
      for (int i = 0, n = 4 + rnd.nextInt(16); i < n; ++i) {
        String name = names[rnd.nextInt(names.length)];
        int kind = rnd.nextInt(10);
        input.append(kind < 6 ? "<" + name + ">"
            : kind < 8 ? "</" + name + ">" : "x");
      }
      input.append("x");
      ElementAndAttributePolicyBasedSanitizerPolicy[] policy =
          new ElementAndAttributePolicyBasedSanitizerPolicy[1];
      HtmlStreamEventReceiver out = new HtmlStreamEventReceiverWrapper(
          HtmlStreamRenderer.create(new StringBuilder(), Handler.DO_NOTHING)) {
        @Override
        public void openTag(String elementName, List<String> attrs) {
          super.openTag(elementName, attrs);
          assertIndexesAgree(policy[0], input.toString());
          ++checks[0];
        }

        @Override
        public void text(String text) {
          super.text(text);
          assertIndexesAgree(policy[0], input.toString());
          ++checks[0];
        }
      };
      policy[0] = (ElementAndAttributePolicyBasedSanitizerPolicy)
          factories[run % 2].apply(out);
      HtmlSanitizer.sanitize(input.toString(), policy[0]);
    }
    assertTrue(checks[0] > 50000, "" + checks[0]);
  }

  private static void assertIndexesAgree(
      ElementAndAttributePolicyBasedSanitizerPolicy policy, String input) {
    List<?> stack = (List<?>) fieldOf(policy, "openElementStack");
    FlagVector foreign =
        (FlagVector) fieldOf(policy, "outputElementInForeignContent");
    List<String> tableParts = Arrays.asList(
        "caption", "col", "colgroup", "table", "tbody", "td", "tfoot", "th",
        "thead", "tr");
    List<String> markers = Arrays.asList("applet", "marquee", "object");
    String[] indexes = {
        "emittedOutputEntries", "tablePartOutputEntries",
        "markerOutputEntries", "foreignRootOutputEntries",
        "formattingOutputEntries", "formOutputEntries",
        "templateOutputEntries", "htmlTemplateOutputEntries",
        "htmlSelectOutputEntries", "tableScopeOutputEntries",
        "formScopeOutputEntries",
    };
    IntVector[] expected = new IntVector[indexes.length];
    for (int k = 0; k < expected.length; ++k) { expected[k] = new IntVector(); }
    for (int i = 1; i < stack.size(); i += 2) {
      String name = (String) stack.get(i);
      if (name == null) { continue; }
      boolean isForeign = foreign.get(i / 2);
      boolean[] in = {
          true, tableParts.contains(name), markers.contains(name),
          name.equals("svg") || name.equals("math"),
          name.equals("a") || name.equals("b"), name.equals("form"),
          name.equals("template"), name.equals("template") && !isForeign,
          name.equals("select") && !isForeign,
          name.equals("table") || name.equals("caption")
              || name.equals("select") || name.equals("td")
              || name.equals("template") || name.equals("th"),
          isForeign || markers.contains(name) || name.equals("caption")
              || name.equals("html") || name.equals("select")
              || name.equals("table") || name.equals("td")
              || name.equals("template") || name.equals("th"),
      };
      for (int k = 0; k < in.length; ++k) {
        if (in[k]) { expected[k].add(i); }
      }
    }
    for (int k = 0; k < indexes.length; ++k) {
      assertEquals(
          expected[k].toString(), fieldOf(policy, indexes[k]).toString(),
          indexes[k] + " of " + stack + " for " + input);
    }
  }

  private static Object fieldOf(Object o, String name) {
    try {
      Field f = o.getClass().getDeclaredField(name);
      f.setAccessible(true);
      return f.get(o);
    } catch (ReflectiveOperationException ex) {
      throw new AssertionError(name, ex);
    }
  }

  /** The checks for a stranded marker stay linear in the input. */
  @Test
  void testManyTablePartsAroundMarkersAreLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "a", "b", "caption", "col", "object", "p", "svg", "table",
            "tbody", "td", "template", "tr")
        .allowWithoutAttributes("a")
        .toFactory();
    int n = 100000;
    String[] units = {
        "<object>",
        "<table><td><object>",
        "<object><svg><td>",
        "<object><svg><td><p></p></td></svg></object>",
        "<template><col><b><object><col>",
        "<svg><template><p></template></svg>",
        "<foo><object><tr>",
        "<svg><td></td></svg>",
        "<template></template>",
    };
    String[] prefixes = {
        "", "<template><col><svg><b>",
        // As many open elements as the output may have.
        "<b><template></template>" + repeat("<p><object>", 120),
    };
    for (String prefix : prefixes) {
      for (String unit : units) {
        String input = prefix + repeat(unit, n);
        String out = assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> p.sanitize(input), prefix + unit);
        assertTrue(out.length() <= 6 * input.length(), prefix + unit);
      }
    }
  }

  /** Random nestings of forms, tables and foreign content end where they end. */
  @Test
  void testRandomFormsDoNotTakeInWhatFollowsTheOutput() throws Exception {
    PolicyFactory p = formTablePolicy();
    String[] names = {
        "form", "form", "form", "table", "caption", "tr", "td", "div", "b",
        "svg", "g", "foreignObject", "math", "mrow", "mtext",
    };
    long seed = Long.getLong("junit.seed", System.currentTimeMillis());
    Random rnd = new Random(seed);
    for (int run = 0; run < 20000; ++run) {
      StringBuilder html = new StringBuilder("<form>");
      for (int i = 2 + rnd.nextInt(9); --i >= 0;) {
        html.append(rnd.nextInt(5) < 3 ? "<" : "</")
            .append(names[rnd.nextInt(names.length)]).append('>');
      }
      String input = html.toString();
      assertNothingAfterTheOutputIsTakenIn(
          p.sanitize(input), input + " with -Djunit.seed=" + seed);
    }
  }

  /** Dropping SVG forms inside an HTML form stays linear in the input. */
  @Test
  void testManyForeignFormsInsideAFormAreLinear() {
    PolicyFactory p = formTablePolicy();
    int n = 100000;
    String[] units = {
        "<svg><form><div></div></form></svg>",
        "<svg><form><div>",
        "<table><tr><td></form><form>",
        "<foo><svg><form><b>",
    };
    for (String unit : units) {
      String input = "<form>" + repeat(unit, n);
      String out = assertTimeoutPreemptively(
          Duration.ofSeconds(20), () -> p.sanitize(input), unit);
      assertTrue(out.length() <= 4 * input.length(), unit);
    }
  }

  private static final Pattern TAG = Pattern.compile("<(/?)([a-zA-Z0-9]+)");

  /** Whether a table is open around an svg or math that has a table in it. */
  private static boolean hasTableInForeignContentInTable(String balanced) {
    List<String> open = new ArrayList<>();
    Matcher m = TAG.matcher(balanced);
    while (m.find()) {
      String name = m.group(2);
      if (!m.group(1).isEmpty()) {
        open.remove(open.size() - 1);
        continue;
      }
      if ("table".equals(name)) {
        int root = Math.max(open.lastIndexOf("svg"), open.lastIndexOf("math"));
        int table = open.indexOf("table");
        if (table >= 0 && table < root) { return true; }
      }
      open.add(name);
    }
    return false;
  }

  @Test
  void testTableInForeignContentInTableIsNested() {
    assertTrue(hasTableInForeignContentInTable(
        "<table><tr><td><svg><desc><table></table></desc></svg></td></tr>"
        + "</table>"));
    assertFalse(hasTableInForeignContentInTable(
        "<form><table></table><svg></svg><table></table></form>"));
  }

  /**
   * Asserts that an element which a page has after {@code output} is a child
   * of the page's body and not of anything in the output, whether or not the
   * page puts the output in an element of its own.
   */
  private static void assertNothingAfterTheOutputIsTakenIn(
      String output, String message) throws Exception {
    // After a table in an SVG or MathML integration point the test parser
    // loses track of a cell around the root, which browsers do not, and then
    // ignores the end tags that follow.
    if (hasTableInForeignContentInTable(output)) { return; }
    for (String wrapper : new String[] { "", "div", "span" }) {
      String open = wrapper.isEmpty() ? "" : "<" + wrapper + ">";
      String close = wrapper.isEmpty() ? "" : "</" + wrapper + ">";
      Node fragment = new HtmlDocumentBuilder().parseFragment(
          new InputSource(new StringReader(
              open + output + close + "<hr>")), "body");
      Node last = fragment.getLastChild();
      assertTrue(
          last != null && "hr".equals(last.getLocalName()),
          message + " in <" + wrapper + "> gave " + output);
    }
  }

  /**
   * A table part in a container that the policy turned into a list can imply
   * an item which has to close again.  Preparing for the part must not start
   * over each time, whatever the depth.
   */
  @Test
  void testImpliedElementsInAListFromThePolicyTerminate() {
    String[][] cases = {
        // The element renamed to a list, what li is renamed to, the input.
        { "template", "li", "<template><g><col>" },
        { "template", "li", "<template><foreignObject><col>" },
        { "template", "li", "<template><math><h1><col>" },
        { "a", "li", "<template><a><col>" },
        { "a", "li", "<noscript><a><col>" },
        { "noscript", "table", "<noscript><tbody>" },
        { "noscript", "table", "<noscript><colgroup>" },
        { "template", "table", "<template><tfoot>" },
        { "template", "tbody", "<template><tr>" },
        { "noscript", "tr", "<noscript><td>" },
        { "tr", "tr", "<td><td>" },
        { "tr", "tr", "<tr><th>" },
    };
    for (String[] c : cases) {
      for (String list : new String[] { "ul", "ol" }) {
        for (boolean allowItems : new boolean[] { false, true }) {
          HtmlPolicyBuilder b = new HtmlPolicyBuilder()
              .allowElements("g", "foreignObject", "math", "h1")
              .allowElements((name, attrs) -> list, c[0])
              .allowWithoutAttributes("a");
          if (allowItems || !"li".equals(c[1])) {
            b.allowElements((name, attrs) -> c[1], "li");
          }
          PolicyFactory p = b.toFactory();
          String message = Arrays.toString(c) + " " + list + " " + allowItems;
          String out = p.sanitize(c[2]);
          assertTrue(out.length() < 200, message + " gave " + out);
          if (allowItems || "ol".equals(list)) { continue; }
          // And again and again, in time linear in the input.
          String many = repeat(c[2], 20000);
          String outMany = assertTimeoutPreemptively(
              Duration.ofSeconds(20), () -> p.sanitize(many), message);
          assertTrue(outMany.length() < 40 * many.length(), message);
        }
      }
    }
  }

  /** The same at the nesting limit, where the item may not open at all. */
  @Test
  void testImpliedElementsAtTheNestingLimitTerminate() {
    String[] containers = { "template", "noframes", "noscript", "div" };
    String[] parts = {
        "caption", "colgroup", "col", "thead", "tbody", "tfoot", "tr", "td",
        "li", "option", "select", "table",
    };
    for (String list : new String[] { "ul", "ol", "select", "table" }) {
      for (String container : containers) {
        for (boolean allowItems : new boolean[] { false, true }) {
          HtmlPolicyBuilder b = new HtmlPolicyBuilder()
              .allowElements("span")
              .allowWithoutAttributes("span")
              .allowElements((name, attrs) -> list, container);
          if (allowItems) { b.allowElements("li"); }
          PolicyFactory p = b.toFactory();
          for (int depth = 252; depth <= 257; ++depth) {
            for (String part : parts) {
              String html = repeat("<span>", depth)
                  + "<" + container + "><" + part + ">x";
              String out = p.sanitize(html);
              assertTrue(
                  out.length() <= 3 * html.length() + 100,
                  list + " " + container + " " + depth + " " + part);
              // The content of a noframes or noscript that cannot open goes
              // with it.
              boolean dropped = depth >= 256 && container.startsWith("no");
              assertEquals(
                  !dropped, out.contains("x"),
                  list + " " + container + " " + depth + " " + part);
            }
          }
        }
      }
    }
  }

  /**
   * A form the nesting limit drops is not in the output, so it must not
   * latch the form pointer: the output parser's pointer stays null, and a
   * later form is inserted.  The pointer used to stay set, which silently
   * discarded every form for the rest of the document.
   */
  @Test
  void testFormDroppedAtNestingLimitDoesNotLatchThePointer() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("form", "div")
        .allowWithoutAttributes("form", "div")
        .toFactory();
    // At depth 255 the form fits, sets the pointer as a browser would, and
    // the later form is ignored for it.  From 256 on the form is dropped at
    // the limit, so the pointer stays clear and the later form is kept.
    String fits = p.sanitize(
        stringRepeatedTimes("<div>", 255) + "<form>a"
        + stringRepeatedTimes("</div>", 255) + "<form>b</form>");
    assertEquals(
        stringRepeatedTimes("<div>", 255) + "<form>a</form>"
        + stringRepeatedTimes("</div>", 255) + "b",
        fits);
    assertEquals(fits, p.sanitize(fits));
    for (int depth : new int[] { 256, 300 }) {
      String out = p.sanitize(
          stringRepeatedTimes("<div>", depth) + "<form>a"
          + stringRepeatedTimes("</div>", depth) + "<form>b</form>");
      assertEquals(
          stringRepeatedTimes("<div>", 256) + "a"
          + stringRepeatedTimes("</div>", 256) + "<form>b</form>",
          out, "depth " + depth);
      assertEquals(out, p.sanitize(out), "depth " + depth);
    }
  }

  /**
   * A stray table end tag inside SVG makes the input tracker give up on the
   * namespace.  The forms that follow are still SVG elements, which a browser
   * inserts without consulting the form pointer, so they are all kept, as
   * they are when the output is parsed.  Applying the HTML rule dropped the
   * second form and merged its text into the first.
   */
  @Test
  void testForeignFormsAfterUnknownContextAreNotDroppedByThePointer()
      throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "form", "b")
        .allowWithoutAttributes("svg", "form", "b")
        .toFactory();
    String[][] cases = {
        {
          "<svg></tr><form><form>",
          "<svg><form></form><form></form></svg>",
        },
        {
          "<svg></tr><form><b></b><form>x</form></form>",
          "<svg><form></form><b></b><form>x</form></svg>",
        },
        // Once the foreign root is closed the output is HTML again, and the
        // pointer rule applies: the second form is ignored.
        {
          "<svg></tr></svg><form><form>x",
          "<svg></svg><form>x</form>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(
          parseAsBrowser(out), parseAsBrowser(p.sanitize(out)), c[0]);
    }
  }

  /**
   * A form in an HTML integration point sets the pointer under HTML rules.
   * If the tracker then gives up, its end tag arrives while the output is
   * still inside the foreign root, and judging the end tag by the output
   * alone called it foreign, left the pointer set, and dropped every form
   * after it.  The end tag closes the form its start was judged by.
   */
  @Test
  void testFormEndInIntegrationPointClearsThePointerWhenTrackerIsUnknown()
      throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "foreignObject", "form", "div")
        .allowWithoutAttributes("svg", "foreignObject", "form", "div")
        .toFactory();
    String[][] cases = {
        {
          "<svg><foreignObject><form>a</tr></form></foreignObject></svg>"
          + "<form>b</form>",
          "<svg><foreignObject><form>a</form></foreignObject></svg>"
          + "<form>b</form>",
        },
        {
          "<svg><foreignObject><form>a</tr></form></foreignObject></svg>"
          + "<div><form>b</form></div>",
          "<svg><foreignObject><form>a</form></foreignObject></svg>"
          + "<div><form>b</form></div>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(
          parseAsBrowser(out), parseAsBrowser(p.sanitize(out)), c[0]);
    }
  }

  /** A form end inside template contents does not clear an outer pointer. */
  @Test
  void testFormEndInsideTemplateDoesNotClearOuterPointer() {
    PolicyFactory p = formTablePolicy();
    String input = "<table><form id=a><template></form></template><form id=b>"
        + "<tr><td>y</td></tr></table>";
    String out = p.sanitize(input);

    assertEquals(
        "<table><form id=\"a\"></form><template></template>"
        + "<tbody><tr><td>y</td></tr></tbody></table>",
        out);
    assertEquals(out, p.sanitize(out));
    // validator.nu 1.4 does not model template contents closely enough for
    // this form-pointer comparison; the current tree-construction rule keeps
    // the outer pointer set because the end tag is inside template contents.
  }

  /** A form in content foster-parented out of a table is also popped at once. */
  @Test
  void testFormInPushedOutTableContentIsPopped() throws Exception {
    PolicyFactory p = formTablePolicy();
    String input = "<table><div><form>x<tr><td>y</td></tr></table>tail";
    String out = p.sanitize(input);

    assertEquals(
        "<table></table><div><form></form>x</div>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>tail",
        out);
    assertEquals(out, p.sanitize(out));
    assertEquals(
        parseAsBrowser("<table></table>" + input), parseAsBrowser(out));
  }

  /** A pushed-out table cannot leave its outer output form pointer stale. */
  @Test
  void testLaterFormAfterPushedOutTableIsIdempotent() {
    PolicyFactory p = formTablePolicy();
    String[][] cases = {
        {
          "<form id=a><table><div></form></table><div><form id=b>x",
          "<form id=\"a\"><table></table><div></div><div></div></form>"
          + "<form id=\"b\">x</form>",
        },
        {
          "<form id=a><strong><table><div></form></table>"
          + "<div><form id=b>x",
          "<form id=\"a\"><strong><table></table><div></div><div></div>"
          + "</strong></form><form id=\"b\"><strong>x</strong></form>",
        },
        {
          "<form id=a><a><table><div></form></table><div><form id=b>x",
          "<form id=\"a\"><table></table><div></div><div></div></form>"
          + "<form id=\"b\">x</form>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }

  }

  /**
   * Dropping an empty table-mode form does not leave a policy stack entry.
   * The text around it is pushed out of the table as a browser foster-parents
   * it, and none of it is lost.
   */
  @Test
  void testDroppedTableModeForm() throws Exception {
    PolicyFactory p = tableFormReplacementPolicy(null);
    String[][] cases = {
        {
          "<table><form>F<tr><td>R</td></tr></table>T",
          "<table></table>F<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "<table><tbody><form>F<tr><td>R</td></tr></tbody></table>T",
          "<table><tbody></tbody></table>F"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "<table><tr><form>F<td>R</td></tr></table>T",
          "<table><tbody><tr></tr></tbody></table>F"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "<table><div>P<form>F<tr><td>R</td></tr></table>T",
          "<table></table><div>PF</div>"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "<template><table><form>F<tr><td>R</td></tr></table></template>T",
          "<template><table></table>F"
          + "<table><tbody><tr><td>R</td></tr></tbody></table></template>T",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(
          textOf(parseAsBrowser(c[0])), textOf(parseAsBrowser(out)), c[0]);
    }
  }

  /** Table-mode detection follows the table and template policy emitted. */
  @Test
  void testTableModeFormUsesEmittedTableContext() {
    PolicyFactory droppedTable = new HtmlPolicyBuilder()
        .allowElements("tbody", "form")
        .toFactory();
    String noTable = droppedTable.sanitize(
        "<table><tbody><form></form></table><form>x");
    assertEquals("<tbody><form></form></tbody><form>x</form>", noTable);
    assertEquals(noTable, droppedTable.sanitize(noTable));

    PolicyFactory droppedTemplate = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "form")
        .toFactory();
    String noTemplate = droppedTemplate.sanitize(
        "<table><template><form>x");
    // The dropped template changes the insertion mode, so the table is
    // closed for the content after the form; that content is kept.
    assertEquals("<table><form></form></table>x", noTemplate);
    assertEquals(noTemplate, droppedTemplate.sanitize(noTemplate));
  }

  /**
   * Text after a table-mode form is foster-parented out of the table, and a
   * table part the policy dropped between them does not change that.  When
   * the output table is closed for it, the text lands beside the table; it
   * used to be judged as if still inside the table and silently dropped.
   * The same held for text in a dropped caption or cell of a kept table.
   */
  @Test
  void testTextAfterRetiredOutputTableIsKept() throws Exception {
    PolicyFactory tableAndForm = new HtmlPolicyBuilder()
        .allowElements("table", "form").toFactory();
    String[][] tableAndFormCases = {
        { "<tbody><form>B", "<table><form></form></table>B" },
        { "<tbody><form>B</form>C", "<table><form></form></table>BC" },
        { "<tr><form>B", "<table><form></form></table>B" },
        { "<table><tbody><form>B</form>C", "<table><form></form></table>BC" },
    };
    for (String[] c : tableAndFormCases) {
      assertRoundTripAndBalanced(tableAndForm, c[0], c[1]);
    }
    PolicyFactory tableOnly = new HtmlPolicyBuilder()
        .allowElements("table").toFactory();
    String[][] tableOnlyCases = {
        { "<table><caption>E", "<table></table>E" },
        { "<td>E", "<table></table>E" },
        { "<caption>E", "<table></table>E" },
    };
    for (String[] c : tableOnlyCases) {
      assertRoundTripAndBalanced(tableOnly, c[0], c[1]);
    }
    PolicyFactory tableAndList = new HtmlPolicyBuilder()
        .allowElements("table", "ul", "li").toFactory();
    assertRoundTripAndBalanced(
        tableAndList, "<ul><caption>E", "<ul><li></li></ul><table></table>E");
  }

  /**
   * A row group or row the policy drops does not change the table insertion
   * mode: the output parser implies it again.  The in-table form rule used
   * to retire the output table for any such mismatch, so a form in a row
   * whose tbody was dropped split the table in two, with the cells before
   * and after it in different tables.  Only a dropped boundary that changes
   * the mode, such as a template, still retires the table.
   */
  @Test
  void testTableModeFormWithDroppedRowGroupKeepsOneTable() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td", "form")
        .allowAttributes("id").onElements("form")
        .toFactory();
    String[][] browserAgrees = {
        {
          "<table><tr><form id=f><td>c</td></tr></table>",
          "<table><tr><form id=\"f\"></form><td>c</td></tr></table>",
        },
        {
          "<table><tr><td>a</td><form id=f><td>b</td></tr></table>",
          "<table><tr><td>a</td><form id=\"f\"></form><td>b</td></tr></table>",
        },
    };
    for (String[] c : browserAgrees) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(out), c[0]);
    }
    // With the form directly in the dropped tbody, the output parser implies
    // the tbody only at the row, so the form becomes a child of the table
    // rather than of the row group.  The table is still one table, as on
    // main; the output is compared with its own reparse.
    String input =
        "<table><tbody><form id=f><tr><td>c</td></tr></tbody></table>";
    String out = p.sanitize(input);
    assertEquals(
        "<table><form id=\"f\"></form><tr><td>c</td></tr></table>", out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser(out), parseAsBrowser(p.sanitize(out)));
  }

  /**
   * A dropped thead or tfoot is not what the output parser implies again: it
   * implies a tbody in its place, and a policy that keeps tbody emits one on
   * the next pass.  So the table is still retired for the form there, as it
   * is for a dropped template, and the output is a fixed point.
   */
  @Test
  void testTableModeFormWithDroppedHeaderGroupStillRetiresTheTable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "form")
        .allowWithoutAttributes("table", "tbody", "tr", "td", "form")
        .toFactory();
    String[][] cases = {
        {
          "<table><thead><form><tr><td>x",
          "<table><form></form></table>"
          + "<table><tbody><tr><td>x</td></tr></tbody></table>",
        },
        {
          "<table><tfoot><form><tr><td>x",
          "<table><form></form></table>"
          + "<table><tbody><tr><td>x</td></tr></tbody></table>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }
  }

  /** Content after a form cannot remain in a policy-produced output table. */
  @Test
  void testFormInPolicyProducedTableIsRoundTripStable() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "table", "template")
        .allowElements(
            "form", "table", "tbody", "tr", "td", "div", "strong")
        .allowTextIn("form", "td", "div", "strong")
        .toFactory();
    String[][] cases = {
        {
          "<template><form>x",
          "<table><form></form></table>x",
        },
        {
          "<form><table></form></table><template><form>x",
          "<form><table></table><table></table>x</form>",
        },
        {
          "<template><form></form><tbody><tr><td>x</td></tr></tbody>",
          "<table><form></form></table>"
          + "<table><tbody><tr><td>x</td></tr></tbody></table>",
        },
        {
          "<template><form></form><table><tr><td>x</td></tr></table>",
          "<table><form></form></table>"
          + "<table><tbody><tr><td>x</td></tr></tbody></table>",
        },
        {
          "<template><form></form><form>x</form>",
          "<table><form></form></table><form>x</form>",
        },
        {
          "<template><form></form><strong>x</strong>",
          "<table><form></form></table><strong>x</strong>",
        },
        {
          "<form><table><div></form><template><form>x</form></template>"
          + "<div><form>y</form></div></table>",
          "<form><table></table><div>x<div>y</div></div></form>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      String again = p.sanitize(out);
      assertEquals(out, again, c[0]);
      assertEquals(parseAsBrowser(out), parseAsBrowser(again), c[0]);
    }
  }

  /** Foreign input names renamed to an HTML table use its output form rules. */
  @Test
  void testFormInForeignElementRenamedToTableIsRoundTripStable() {
    String[][] cases = {
        { "svg", "<svg><form>x", "<table><form></form></table>x" },
        { "math", "<math><form>x", "<table><form></form></table>x" },
        {
          "foreignObject", "<svg><foreignObject><form>x",
          "<svg></svg><table><form></form></table>x",
        },
        {
          "g", "<svg><g><form>x",
          "<svg></svg><table><form></form></table>x",
        },
        {
          "textArea", "<svg><textArea><form>x",
          "<svg></svg><table><form></form></table>x",
        },
    };
    for (String[] c : cases) {
      HtmlPolicyBuilder b = new HtmlPolicyBuilder()
          .allowElements((name, attrs) -> "table", c[0])
          .allowElements("form", "table")
          .allowTextIn("form");
      if (!"svg".equals(c[0])) { b.allowElements("svg"); }
      PolicyFactory p = b.toFactory();
      String out = p.sanitize(c[1]);
      assertEquals(c[2], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }

    PolicyFactory mappedSvg = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "table", "svg")
        .allowElements(
            "form", "table", "template", "foreignObject", "g", "textArea")
        .allowTextIn("form")
        .toFactory();
    String[][] nestedSvgCases = {
        {
          "<svg><foreignObject><form>x",
          "<table></table><foreignObject><form>x</form></foreignObject>",
        },
        {
          "<svg><g><form>x",
          "<table></table><g><form>x</form></g>",
        },
        {
          "<svg><textArea><form>x",
          "<table></table><textArea><form>x</form></textArea>",
        },
        {
          "<template><svg><form>x",
          "<template><form>x</form></template>",
        },
    };
    for (String[] c : nestedSvgCases) {
      String out = mappedSvg.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, mappedSvg.sanitize(out), c[0]);
    }

    PolicyFactory suppressMappedDescendantText = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "table", "svg")
        .allowElements("form", "table", "foreignObject")
        .allowTextIn("form")
        .disallowTextIn("foreignObject")
        .toFactory();
    String suppressedInput =
        "<svg><foreignObject><form>x</form>after</foreignObject>tail";
    String suppressed = suppressMappedDescendantText.sanitize(suppressedInput);
    assertEquals(
        "<table></table><foreignObject><form>x</form></foreignObject>tail",
        suppressed);
    assertEquals(
        suppressed, suppressMappedDescendantText.sanitize(suppressed));

    PolicyFactory mappedMath = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "table", "math")
        .allowElements("form", "table", "template", "mrow", "mtext")
        .allowTextIn("form")
        .toFactory();
    String[][] nestedMathCases = {
        {
          "<math><mrow><form>x",
          "<table></table><mrow><form>x</form></mrow>",
        },
        {
          "<math><mtext><form>x",
          "<table></table><mtext><form>x</form></mtext>",
        },
        {
          "<template><math><form>x",
          "<template><form>x</form></template>",
        },
    };
    for (String[] c : nestedMathCases) {
      String out = mappedMath.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, mappedMath.sanitize(out), c[0]);
    }
  }

  /** A foreign form beside a pushed-out table keeps its text. */
  @Test
  void testForeignFormDoesNotUsePushedOutHtmlTableRules() throws Exception {
    PolicyFactory p = formTablePolicy();
    String input = "<table><svg><form>x</form></svg>"
        + "<tr><td>y</td></tr></table>";
    String out = p.sanitize(input);

    assertEquals(
        "<table></table><svg><form>x</form></svg>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>",
        out);
    assertEquals(out, p.sanitize(out));
    assertEquals(
        parseAsBrowser("<table></table>" + input), parseAsBrowser(out));
  }

  /** A form introduced by policy can make a later table form start ignored. */
  @Test
  void testPolicyProducedFormPointerBlocksTableForm() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "form", "div")
        .allowElements(
            "form", "table", "strong", "template", "svg", "g", "math",
            "mrow")
        .allowTextIn("form", "div", "strong")
        .toFactory();
    String[][] cases = {
        {
          "<div><table><form>x",
          "<form><table></table>x</form>",
        },
        {
          "<div><table><strong><form>x",
          "<form><table></table><strong>x</strong></form>",
        },
        {
          "<table><div><form>x",
          "<table></table><form>x</form>",
        },
        {
          "<form><table></form></table><div><form>x",
          "<form><table></table></form><form>x</form>",
        },
        {
          "<form><table></form></table><div><table><form>x",
          "<form><table></table><table></table>x</form>",
        },
        {
          "<form><table><div></form></table>"
          + "<template><div><table><strong><form>x",
          "<form><table></table><template><form><table></table>"
          + "<strong><form></form>x</strong></form></template></form>",
        },
        {
          "<form><table></form></table><svg><g><div><form>x",
          "<form><table></table><svg><g>x</g></svg></form>",
        },
        {
          "<form><table></form></table><math><mrow><div><form>x",
          "<form><table></table><math><mrow>x</mrow></math></form>",
        },
        {
          "<form><table><div></form></table><svg><g><div><form>x",
          "<form><table></table><svg><g>x</g></svg></form>",
        },
        {
          "<form><table><div></form></table><math><mrow><div><form>x",
          "<form><table></table><math><mrow>x</mrow></math></form>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }

    HtmlChangeListener<Object> ignore = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        // Output through the reporter decorator is under test.
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        // Output through the reporter decorator is under test.
      }
    };
    assertEquals(cases[1][1], p.sanitize(cases[1][0], ignore, null));
  }

  /** Policy-produced form starts obey output pointer and namespace rules. */
  @Test
  void testPolicyProducedFormStartUsesOutputContext() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "form", "div")
        .allowElements("form", "template", "svg")
        .allowTextIn("form", "div")
        .toFactory();
    String[][] cases = {
        { "<form><div>x", "<form>x</form>" },
        {
          "<template><form><div>x",
          "<template><form><form>x</form></form></template>",
        },
        {
          "<svg><form><div>x",
          "<svg><form><form>x</form></form></svg>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }
  }

  /** A form ends at its end tag where the policy drops the table in it. */
  @Test
  void testFormPointerResetRequiresEmittedTable() {
    PolicyFactory droppedTable = new HtmlPolicyBuilder()
        .allowElements("form")
        .allowTextIn("form")
        .toFactory();
    String dropped = droppedTable.sanitize(
        "<form><table></form></table>x");
    assertEquals("<form>x</form>", dropped);
    assertEquals(dropped, droppedTable.sanitize(dropped));

    PolicyFactory renamedTable = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "div", "table")
        .allowElements("form", "div")
        .allowTextIn("form")
        .toFactory();
    String renamed = renamedTable.sanitize(
        "<form><table></form></table>x");
    assertEquals("<form><div></div>x</form>", renamed);
    assertEquals(renamed, renamedTable.sanitize(renamed));
  }

  /** A later emitted form retires a pointer that no output table could clear. */
  @Test
  void testDeferredFormPointerRetirementFollowsPolicyOutput() {
    String input = "<form><table></form></table><div>q<form>x";

    PolicyFactory droppedTable = new HtmlPolicyBuilder()
        .allowElements("form", "div")
        .allowTextIn("form", "div")
        .toFactory();
    String dropped = droppedTable.sanitize(input);
    assertEquals("<form><div>q</div></form><form>x</form>", dropped);
    assertEquals(dropped, droppedTable.sanitize(dropped));

    PolicyFactory renamedTable = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "div", "table")
        .allowElements("form", "div")
        .allowTextIn("form", "div")
        .toFactory();
    String renamed = renamedTable.sanitize(input);
    assertEquals(
        "<form><div></div><div>q</div></form><form>x</form>", renamed);
    assertEquals(renamed, renamedTable.sanitize(renamed));
  }

  /** A dropped or renamed later form does not shorten the outer form. */
  @Test
  void testDeferredFormPointerRetirementRequiresOutputForm() {
    String input = "<form id=a><table></form></table>"
        + "<div>q<form id=b>x";

    PolicyFactory droppedForm = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> hasId(attrs, "b") ? null : name, "form")
        .allowElements("div")
        .allowAttributes("id").onElements("form", "div")
        .allowTextIn("form", "div")
        .toFactory();
    String dropped = droppedForm.sanitize(input);
    assertEquals("<form id=\"a\"><div>qx</div></form>", dropped);
    assertEquals(dropped, droppedForm.sanitize(dropped));

    PolicyFactory renamedForm = new HtmlPolicyBuilder()
        .allowElements(
            (name, attrs) -> hasId(attrs, "b") ? "div" : name, "form")
        .allowElements("div")
        .allowAttributes("id").onElements("form", "div")
        .allowTextIn("form", "div")
        .toFactory();
    String renamed = renamedForm.sanitize(input);
    assertEquals(
        "<form id=\"a\"><div>q<div id=\"b\">x</div></div></form>",
        renamed);
    assertEquals(renamed, renamedForm.sanitize(renamed));
  }

  /** Dropping an input template makes its form ordinary in the output. */
  @Test
  void testDroppedTemplateDoesNotHideOutputFormPointer() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("form", "table", "div")
        .allowTextIn("form", "div")
        .toFactory();
    String input = "<form><table></form></table>"
        + "<template><form>x</form></template>"
        + "<div><form>y</form></div>";
    String out = p.sanitize(input);

    assertEquals(
        "<form><table></table></form>"
        + "<form>x</form><div><form>y</form></div>",
        out);
    assertEquals(out, p.sanitize(out));
  }

  /** A renamed table-mode form is closed under its emitted output name. */
  @Test
  void testRenamedTableModeFormIsEmpty() {
    HtmlChangeListener<Object> ignore = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        // Output through the reporter decorator is under test.
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        // Output through the reporter decorator is under test.
      }
    };
    String[][] cases = {
        {
          "style", "<table><form>F<tr><td>R</td></tr></table>T",
          "<table><style></style></table>F"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "div", "<table><div>P<form>F<tr><td>R</td></tr></table>T",
          "<table></table><div>P<div></div>F</div>"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "textarea", "<table><div>P<form>F<tr><td>R</td></tr></table>T",
          "<table></table><div>P<textarea></textarea>F</div>"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "svg", "<table><div>P<form>F<tr><td>R</td></tr></table>T",
          "<table></table><div>P<svg></svg>F</div>"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "math", "<table><div>P<form>F<tr><td>R</td></tr></table>T",
          "<table></table><div>P<math></math>F</div>"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "tbody", "<table><form>F<tr><td>R</td></tr></table>T",
          "<table><tbody></tbody></table>F"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
        {
          "tr", "<table><tbody><form>F<tr><td>R</td></tr></tbody></table>T",
          "<table><tbody><tr></tr></tbody></table>F"
          + "<table><tbody><tr><td>R</td></tr></tbody></table>T",
        },
    };
    for (String[] c : cases) {
      PolicyFactory p = tableFormReplacementPolicy(c[0]);
      String out = p.sanitize(c[1]);
      assertEquals(c[2], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
      assertEquals(out, p.sanitize(c[1], ignore, null), c[0]);
    }
  }

  /** Literal and foreign content after a table form remains separate from it. */
  @Test
  void testTableFormBeforeLiteralAndForeignContent() {
    PolicyFactory p = formTablePolicy();
    String literal = "<table><form><style>x{}</style><script>f()</script>"
        + "<textarea>&lt;b&gt;</textarea><noscript><b>n</b></noscript>"
        + "<tr><td>y</td></tr></table>";
    String literalOut = p.sanitize(literal);
    assertEquals(
        "<table><form></form><style>x{}</style><script>f()</script></table>"
        + "<textarea>&lt;b&gt;</textarea><noscript><b>n</b></noscript>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>",
        literalOut);
    assertEquals(literalOut, p.sanitize(literalOut));

    String foreign = "<table><form><svg><g>s</g></svg>"
        + "<math><mrow>m</mrow></math><tr><td>y</td></tr></table>";
    String foreignOut = p.sanitize(foreign);
    assertEquals(
        "<table><form></form></table><svg><g>s</g></svg>"
        + "<math><mrow>m</mrow></math>"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>",
        foreignOut);
    assertEquals(foreignOut, p.sanitize(foreignOut));
  }

  /** The balanced policy event stream contains an empty form. */
  @Test
  void testTableFormOpenAndCloseEventsAreBalanced() {
    final List<String> events = new ArrayList<>();
    HtmlSanitizer.Policy recorder = new HtmlSanitizer.Policy() {
      public void openDocument() { events.add("openDocument"); }
      public void closeDocument() { events.add("closeDocument"); }
      public void openTag(String elementName, List<String> attrs) {
        events.add("open " + elementName + " " + attrs);
      }
      public void closeTag(String elementName) {
        events.add("close " + elementName);
      }
      public void text(String text) { events.add("text " + text); }
    };

    HtmlSanitizer.sanitize(
        "<table><form id=f><tr><td>y</td></tr></table>", recorder);

    assertEquals(
        Arrays.asList(
            "openDocument", "open table []", "open form [id, f]", "close form",
            "open tbody []", "open tr []", "open td []", "text y", "close td",
            "close tr", "close tbody", "close table", "closeDocument"),
        events);
  }

  /** Ending a form inside its table is balanced through the reporter. */
  @Test
  void testFormEndedInsideItsTableGivesBalancedEvents() {
    StringBuilder html = new StringBuilder();
    final int[] counts = new int[2];
    HtmlStreamEventReceiver renderer = HtmlStreamRenderer.create(
        html, x -> fail("Unexpected renderer error: " + x));
    HtmlStreamEventReceiver counter = new HtmlStreamEventReceiverWrapper(
        renderer) {
      @Override
      public void openTag(String elementName, List<String> attrs) {
        super.openTag(elementName, attrs);
        if (!HtmlTextEscapingMode.isVoidElement(elementName)) { ++counts[0]; }
      }

      @Override
      public void closeTag(String elementName) {
        super.closeTag(elementName);
        ++counts[1];
      }
    };
    HtmlChangeListener<Object> ignore = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        // Output through the reporter decorator is under test.
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        // Output through the reporter decorator is under test.
      }
    };
    HtmlSanitizer.Policy policy = formTablePolicy().apply(
        counter, ignore, null);

    HtmlSanitizer.sanitize(
        "<form id=a><table></form><form id=b>"
        + "<tr><td>y</td></tr></table>",
        policy);

    assertEquals(
        "<form id=\"a\"><table>"
        + "<tbody><tr><td>y</td></tr></tbody></table></form>",
        html.toString());
    assertEquals(counts[0], counts[1]);
  }

  /**
   * An HTML table renamed to a foreign select cannot safely preserve its
   * table-shaped contents.  Keep the renamed element, but fail closed for the
   * subtree so a second browser parse cannot rearrange it.
   */
  @Test
  void testForeignSelectRenamedFromTableHasStableEmptyContents()
      throws Exception {
    PolicyFactory p = tableMutationPolicy(
        "table", "select", "table", "select");
    String[][] cases = {
        {
          "<svg><table><td><option><tr></option> ",
          "<svg><select></select></svg>",
        },
        {
          "<svg><table><td><select><div></div><tr><i><tr>",
          "<svg><select></select></svg>",
        },
        {
          "<svg><table><td><tbody><b><caption><th></caption><option>",
          "<svg><select></select></svg>",
        },
        {
          "<svg><table><td><style>a{b:c}</style><script>alert(1)</script>"
          + "<textarea>&lt;b&gt;</textarea><noscript><b>x</b></noscript>"
          + "<textArea>y</textArea></table></svg>",
          "<svg><select></select></svg>",
        },
        {
          "<svg><table><tr><td>a</td></tr></table><g>kept</g>"
          + "<table><caption>b</caption></table></svg>",
          "<svg><select></select><g>kept</g><select></select></svg>",
        },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
  }

  /** A literal replacement closes before a part of its implied table returns. */
  @Test
  void testImpliedTableRenamedToLiteralDoesNotCaptureDeferredTablePart()
      throws Exception {
    String input = "<tfoot><form><svg><th><table><caption>";
    for (String literal : new String[] { "style", "script", "iframe" }) {
      PolicyFactory p = tableMutationPolicy(
          "table", literal, "table", literal);
      assertRoundTripAndBalanced(
          p, input, "<" + literal + "></" + literal + ">");
    }
  }

  /** An explicit literal table owner must not hide a later orphan option. */
  @Test
  void testExplicitTableRenamedToLiteralStillPreparesFollowingTablePart()
      throws Exception {
    PolicyFactory p = tableMutationPolicy(
        "table", "style", "table", "style");
    assertRoundTripAndBalanced(
        p,
        "<table><colgroup><option>",
        "<style></style><select><option></option></select>");
  }

  /** Retained template contents have their own foreign-content context. */
  @Test
  void testForeignSelectRenamedFromTableInsideRetainedTemplateIsStable()
      throws Exception {
    PolicyFactory p = tableMutationPolicy(
        "table", "select", "table", "select");
    String[][] cases = {
        {
          "<template><svg><table><style>x{}</style>"
          + "<script>alert(1)</script><textarea>&lt;b&gt;</textarea>"
          + "<noscript><b>x</b></noscript><b>after</b></table></svg>"
          + "</template><i>tail</i>",
          "<template><svg><select></select></svg></template><i>tail</i>",
        },
        {
          "<template><math><mtext><svg><table><style>x{}</style></table>"
          + "</svg></mtext></math></template><i>tail</i>",
          "<template><math><mtext><svg><select></select></svg></mtext>"
          + "</math></template><i>tail</i>",
        },
        {
          "<template><svg><foreignObject><template><svg><table>"
          + "<noscript><b>x</b></noscript><b>first</b></table></svg>"
          + "</template><svg><table><b>second</b></table></svg>"
          + "</foreignObject></svg></template><i>tail</i>",
          "<template><svg><foreignObject><template><svg><select></select>"
          + "</svg></template><svg><select></select></svg></foreignObject>"
          + "</svg></template><i>tail</i>",
        },
        {
          "<template><svg><textArea><svg><table><textarea>x</textarea>"
          + "<b>after</b></table></svg></textArea></svg></template>"
          + "<i>tail</i>",
          "<template><svg><textArea><svg><select></select></svg></textArea>"
          + "</svg></template><i>tail</i>",
        },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
  }

  /** A policy close can clear the form pointer below a synthetic table. */
  @Test
  void testPolicyCloseReconcilesTheMatchingFormPointer() throws Exception {
    PolicyFactory p = tableMutationPolicy("svg", "div", "p", "table");
    assertRoundTripAndBalanced(
        p,
        "<form><thead></form><form>;"
        + "<foreignObject></form><form></foreignObject><col>",
        "<form><table><thead></thead></table>;"
        + "<foreignObject></foreignObject></form><form></form>"
        + "<table><colgroup><col /></colgroup></table>");
  }

  /** A policy-produced template cannot leak an implied table from a select. */
  @Test
  void testImpliedTableEscapingSelectStaysSuppressedThroughPolicyRename()
      throws Exception {
    PolicyFactory p = tableMutationPolicy(
        "table", "template", "template", "div");
    assertRoundTripAndBalanced(
        p, "<select><strong><col>",
        "<select><strong></strong></select>");
  }

  /** A dropped implied item cannot hide a table pushed past a retired select. */
  @Test
  void testDroppedImpliedListItemDoesNotOutliveForeignSelect()
      throws Exception {
    PolicyFactory p = tableMutationPolicy("div", "svg", "svg", null);
    String oldOutput =
        "<select><mtext><table><tbody><tr></tr></tbody></table>"
        + "<math><select><bar>;<b></b></bar></select></math>"
        + "<table><tbody><tr></tr></tbody></table></mtext></select>";
    String stableOutput =
        "<select><mtext><table><tbody><tr></tr></tbody></table>"
        + "<math></math></mtext></select><bar>;<b></b></bar>"
        + "<table><tbody><tr></tr></tbody></table>";
    assertRoundTripAndBalanced(
        p,
        "<select><mtext><tr><math><select><bar>;<b><tr>",
        stableOutput);
    assertEquals(
        parseAsBrowserWithNamespaces(oldOutput),
        parseAsBrowserWithNamespaces(stableOutput));
  }

  /** A table section cannot be pushed out after losing its owning table. */
  @Test
  void testOrphanTableSectionIsClosedInsteadOfPushedOut() throws Exception {
    PolicyFactory p = tableMutationPolicy(
        "template", "div", "foo", "foo");
    assertRoundTripAndBalanced(
        p,
        "<tr><math><template><foreignObject><em><thead>"
        + "</foreignObject>><tr>",
        "<table><tbody><tr></tr></tbody></table><math></math><div>&gt;"
        + "<table><tbody><tr></tr></tbody></table></div>");
  }

  /** An implied wrapper under a policy-produced select must not recurse. */
  @Test
  void testImpliedWrapperUnderMappedSelectDoesNotRecurse() throws Exception {
    // Input select is allowed so the policy accepts its own emitted names.
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "select", "table")
        .allowElements("select", "form", "noscript")
        .toFactory();
    assertRoundTripAndBalanced(
        p, "<table><form><noscript></form><form><col>",
        "<select><form><noscript></noscript></form><form></form></select>");

    // The same shape recursed with the table mapped to a list.  A list can
    // hold a form only through an item on the next pass, so that pass is
    // checked for balance rather than for exact idempotence.
    for (String list : new String[] { "ul", "ol" }) {
      PolicyFactory q = new HtmlPolicyBuilder()
          .allowElements((name, attrs) -> list, "table")
          .allowElements(list, "li", "form", "noscript")
          .toFactory();
      String input = "<table><form><noscript></form><form><col>";
      String out = q.sanitize(input);
      assertEquals(
          "<" + list + "><form><noscript></noscript></form><form></form>"
          + "<li></li></" + list + ">",
          out, list);
      assertBalancedPolicyEvents(q, input);
      assertBalancedPolicyEvents(q, out);
      assertBalancedPolicyEvents(q, q.sanitize(out));
    }
  }

  /** A foreign end tag must not close an older HTML element of its name. */
  @Test
  void testForeignEndTagDoesNotReachOlderHtmlAncestor() throws Exception {
    String[] names = { "noscript", "td", "svg", "tr", "table", "tbody" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names)
        .allowTextIn("noscript").toFactory();
    // A browser drops the raw td and tr, which are outside any table, so the
    // output is compared with its own reparse only.  The svg noscript is
    // dropped, not kept: with scripting on, a browser reads the outer
    // noscript as text up to the first </noscript>, which would be the inner
    // one's (see testTextContentElementIsNotNestedInItself).  Its logical
    // entry is still what the foreign end tag closes.
    assertRoundTripAndBalanced(
        p, "<noscript><td><svg><noscript></svg><tr>",
        "<noscript><table><tbody><tr><td><svg></svg>"
        + "</td></tr><tr></tr></tbody></table></noscript>");

    // Content after the foreign close belongs to the outer noscript, and its
    // end tag still finds that element.
    String input = "<noscript><svg><noscript></svg>x</noscript>y";
    String expected = "<noscript><svg></svg>x</noscript>y";
    assertRoundTripAndBalanced(p, input, expected);
    // The browser tree differs from the input's by the dropped svg noscript
    // alone, and x stays in the outer noscript.
    assertEquals(parseAsBrowser(input).replace("    <noscript>\n", ""),
        parseAsBrowser(expected));
  }

  /** A wrapper the policy already closed cannot alias an older wrapper. */
  @Test
  void testPolicyClosedSyntheticWrapperDoesNotAliasOlderWrapper()
      throws Exception {
    String[] names = { "select", "textArea", "foreignObject", "form", "table" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    // A browser reads the mixed-case name outside SVG as an HTML textarea and
    // its contents as text, so the output is compared with its own reparse.
    assertRoundTripAndBalanced(
        p, "<select><textArea><select><foreignObject><form></textArea><table>",
        "<select></select><textArea><select><foreignObject><form></form>"
        + "</foreignObject></select></textArea><table></table>");
  }

  /**
   * A foreign end tag pops nodes by identity.  A node the nesting limit
   * dropped or the policy already closed matches nothing, so it cannot reach
   * an older element with the same local name.
   */
  @Test
  void testForeignEndTagClosesPoppedElementsByIdentity() throws Exception {
    String[] names = {
        "svg", "g", "path", "noscript", "select", "foreignObject", "td",
        "textArea",
    };
    PolicyFactory keep = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names)
        .allowTextIn("noscript").toFactory();
    String[][] browserAgrees = {
        {
          "<svg><noscript><noscript>x</noscript>y</noscript>z</svg>w",
          "<svg><noscript><noscript>x</noscript>y</noscript>z</svg>w",
        },
        {
          "<svg><noscript><g><noscript></g></noscript><path></path></svg>",
          "<svg><noscript><g><noscript></noscript></g></noscript>"
          + "<path></path></svg>",
        },
        // Table parts forwarded directly into foreign output have no entry
        // on the balancer's stack, so their end tags are forwarded for them.
        {
          "<svg><td><noscript></td>x</svg>",
          "<svg><td><noscript></noscript></td>x</svg>",
        },
        {
          "<svg><textArea><noscript></textArea>x</svg>",
          "<svg><textArea><noscript></noscript></textArea>x</svg>",
        },
    };
    for (String[] c : browserAgrees) {
      assertRoundTripAndBalanced(keep, c[0], c[1]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }

    // The policy closes the inner mapped select at </g>.  That entry must not
    // be mistaken for the outer one, which </noscript> then closes, so the
    // path follows the outer select instead of nesting inside it.
    PolicyFactory renamed = new HtmlPolicyBuilder()
        .allowElements("svg", "select", "foreignObject", "path")
        .allowElements((name, attrs) -> "select", "noscript")
        .allowElements((name, attrs) -> "foreignObject", "g")
        .allowWithoutAttributes(
            "svg", "select", "foreignObject", "path", "noscript", "g")
        .toFactory();
    assertRoundTripAndBalanced(
        renamed,
        "<svg><noscript><g><noscript></g></noscript><path></path></svg>",
        "<svg><select><foreignObject><select></select></foreignObject>"
        + "</select><path></path></svg>");
  }

  /**
   * An unrecognized end tag closes the policy's stack down to its target.
   * The balancer mirrors exactly the entries closed there, so no stale entry
   * can later close an older element with the same name, and formatting
   * closed that way resumes as a browser reconstructs it.
   */
  @Test
  void testUnrecognizedEndTagMirrorsPolicyStack() throws Exception {
    String[] names = { "foo", "b", "i", "template" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    String[][] browserAgrees = {
        { "<foo><b>x</foo>y", "<foo><b>x</b></foo><b>y</b>" },
        { "<b><foo><b>x</foo>y</b>z", "<b><foo><b>x</b></foo><b>y</b>z</b>" },
        {
          "<foo><i><b>x</foo>y",
          "<foo><i><b>x</b></i></foo><i><b>y</b></i>",
        },
    };
    for (String[] c : browserAgrees) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }
    // Formatting inside template contents does not resume outside them.  A
    // browser ignores this end tag at the template boundary, so the output
    // is compared with its own reparse only.
    assertRoundTripAndBalanced(
        p, "<foo><template><b>x</foo>y",
        "<foo><template><b>x</b></template></foo>y");
  }

  /**
   * A long run of unrecognized tags the policy drops must not make each later
   * end tag rescan every one of them.  They are indexed by name, so finding
   * the element an end tag closes takes constant time however many are open,
   * and the run is linear in the input.  The old scan took 5 seconds for
   * 32,000 repeats and quadrupled per doubling; both runs below are well over
   * a minute on it.
   * <p>
   * Each case keeps a control suffix, so a regression that emitted nothing at
   * all, or that let the run exhaust the nesting limit, fails here instead of
   * passing with an empty result.
   */
  @Test
  void testRunOfUnrecognizedTagsIsLinear() {
    PolicyFactory p = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING)
        .and(Sanitizers.LINKS).and(Sanitizers.TABLES);
    final String tail = "<p>kept <b>text</b></p>";
    for (String unit : new String[] { "<foo></div>", "<x-y></b>" }) {
      final String html = stringRepeatedTimes(unit, 100_000) + tail;
      assertEquals(
          tail,
          assertTimeoutPreemptively(
              Duration.ofSeconds(20), () -> p.sanitize(html)),
          unit);
    }
  }

  /**
   * Nothing is emitted for an unknown tag the policy drops, so it nests
   * nothing and must not consume the output nesting budget.  Counting them
   * made a run of such tags strip the rest of the document: pasted word
   * processor markup opens a run of {@code o:p} elements, and 256 of them
   * silently deleted everything that followed.
   */
  @Test
  void testDroppedUnknownTagsDoNotConsumeTheNestingLimit() {
    PolicyFactory p = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING)
        .and(Sanitizers.LINKS).and(Sanitizers.TABLES);
    String tail = "<p>Hello <b>world</b></p>";
    for (int n : new int[] { 255, 256, 300, 1000 }) {
      assertEquals(
          tail, p.sanitize(stringRepeatedTimes("<o:p>", n) + tail),
          n + " dropped unknown tags");
    }
    assertEquals(
        "<p>para</p><a href=\"http://x/\" rel=\"nofollow\">link</a>"
        + "<table><tbody><tr><td>c</td></tr></tbody></table>",
        p.sanitize(
            stringRepeatedTimes("<my-widget>", 256)
            + "<p>para</p><a href=\"http://x/\">link</a>"
            + "<table><tr><td>c"));
    // The elements the policy keeps are still bounded by the limit.
    String deep = p.sanitize(stringRepeatedTimes("<div>", 300) + "x");
    int divs = 0;
    for (int i = deep.indexOf("<div>"); i >= 0;
         i = deep.indexOf("<div>", i + 1)) {
      ++divs;
    }
    assertEquals(256, divs, "kept elements are still bounded");
  }

  /**
   * An SVG or MathML root that HTML rules insert is put where it arrives,
   * except in a table insertion mode, where a browser foster-parents it.
   * The containment metadata has no entry for it, and consulting it anyway
   * implied a list item around a root in a list, and around one in a select
   * a list item that the next pass wrapped in a list again, without end.
   */
  @Test
  void testForeignRootIsNotWrappedOutsideTableModes() throws Exception {
    String[] names = {
        "ul", "li", "select", "option", "svg", "math", "mi", "table", "tbody",
        "tr", "td", "colgroup", "col", "b",
    };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    String[][] browserAgrees = {
        { "<ul><svg></svg></ul>", "<ul><svg></svg></ul>" },
        { "<ul><math></math></ul>", "<ul><math></math></ul>" },
        {
          "<ul><li><math><mi>x</mi></math></li></ul>",
          "<ul><li><math><mi>x</mi></math></li></ul>",
        },
        { "<b>x<svg>y</svg></b>", "<b>x<svg>y</svg></b>" },
    };
    for (String[] c : browserAgrees) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }
    // In a table mode the root is foster-parented in front of the table,
    // popping an open column group first.  Content pushed out of a table is
    // serialized after the table it was pushed out of, as for text since
    // #481, so these compare the output with its own reparse only.
    String[][] fosterParented = {
        {
          "<table><svg>x</svg><tr><td>y",
          "<table></table><svg>x</svg>"
          + "<table><tbody><tr><td>y</td></tr></tbody></table>",
        },
        {
          "<table><colgroup><svg>x</svg><tr><td>y",
          "<table><colgroup></colgroup></table><svg>x</svg>"
          + "<table><tbody><tr><td>y</td></tr></tbody></table>",
        },
        {
          "<table><tr><svg>x</svg><td>y",
          "<table><tbody><tr></tr></tbody></table><svg>x</svg>"
          + "<table><tbody><tr><td>y</td></tr></tbody></table>",
        },
    };
    for (String[] c : fosterParented) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    // A browser drops an svg inside a select, so these too are compared with
    // their own reparse only; the point is that they no longer grow.
    assertRoundTripAndBalanced(
        p, "<select><svg>", "<select><svg></svg></select>");
    assertRoundTripAndBalanced(
        p, "<select><math>", "<select><math></math></select>");
  }

  /**
   * After an HTML breakout pops a nested foreign root, its end tag reaches
   * the outer foreign root, as in a browser, rather than the nearest element
   * that happens to share its name.
   */
  @Test
  void testForeignEndTagAfterBreakoutReachesOuterRoot() throws Exception {
    String[] names = { "svg", "foreignObject", "i", "b" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    String input =
        "<svg><foreignObject><svg><i></i></svg><b>x</b></foreignObject></svg>y";
    String expected =
        "<svg><foreignObject><svg><i></i></svg></foreignObject></svg><b>x</b>y";
    assertRoundTripAndBalanced(p, input, expected);
    assertEquals(parseAsBrowser(input), parseAsBrowser(expected));
  }

  /**
   * Formatting closed by the end tag of an integration point stays queued
   * while content is inserted under SVG or MathML rules, where a browser
   * neither reconstructs it nor keeps a formatting start tag inside the
   * foreign root, and resumes where HTML content is inserted again.
   */
  @Test
  void testFormattingIsNotResumedInForeignContent() throws Exception {
    String[] names = {
        "svg", "desc", "foreignObject", "g", "math", "mtext", "mrow", "b",
        "i", "p",
    };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    // validator.nu closes desc and mtext on their end tags, which is the
    // tree these expectations follow; a browser treating them as special
    // ignores the end tag instead, and neither ever resumes the formatting
    // inside the foreign root.
    String[][] cases = {
        {
          "<svg><desc><b>x</desc><g>z</g></svg>w",
          "<svg><desc><b>x</b></desc><g>z</g></svg><b>w</b>",
        },
        {
          "<math><mtext><i>x</mtext><mrow>z</mrow></math>w",
          "<math><mtext><i>x</i></mtext><mrow>z</mrow></math><i>w</i>",
        },
        {
          "<svg><desc><b>x</desc><foreignObject>y</foreignObject></svg>",
          "<svg><desc><b>x</b></desc><foreignObject><b>y</b></foreignObject>"
          + "</svg>",
        },
        // A tag that breaks out of foreign content is inserted after the
        // browser pops the foreign nodes, so the formatting resumes for the
        // text inside it rather than in front of it.
        {
          "<svg><desc><b>x</desc><p>z</p></svg>",
          "<svg><desc><b>x</b></desc><p><b>z</b></p></svg>",
        },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }
  }

  private static void assertRoundTripAndBalanced(
      PolicyFactory p, String input, String expected) throws Exception {
    String out = p.sanitize(input);
    assertEquals(expected, out, input);
    String again = p.sanitize(out);
    assertEquals(out, again, input);
    assertEquals(parseAsBrowser(out), parseAsBrowser(again), input);

    HtmlChangeListener<Object> ignore = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        // Output through the reporter decorator is under test.
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        // Output through the reporter decorator is under test.
      }
    };
    assertEquals(out, p.sanitize(input, ignore, null), input);
    assertBalancedPolicyEvents(p, input);
    assertBalancedPolicyEvents(p, out);
  }

  private static void assertBalancedPolicyEvents(
      PolicyFactory p, String input) {
    final List<String> open = new ArrayList<>();
    final int[] counts = new int[2];
    HtmlStreamEventReceiver checked = new HtmlStreamEventReceiver() {
      public void openDocument() {
        assertTrue(open.isEmpty());
      }

      public void closeDocument() {
        assertTrue(open.isEmpty(), "unclosed elements " + open);
        assertEquals(counts[0], counts[1]);
      }

      public void openTag(String elementName, List<String> attrs) {
        String canonName = HtmlLexer.canonicalElementName(elementName);
        if (!HtmlTextEscapingMode.isVoidElement(canonName)) {
          open.add(canonName);
          ++counts[0];
        }
      }

      public void closeTag(String elementName) {
        String canonName = HtmlLexer.canonicalElementName(elementName);
        assertFalse(open.isEmpty(), "unmatched close " + canonName);
        assertEquals(
            open.remove(open.size() - 1), canonName, "close order");
        ++counts[1];
      }

      public void text(String text) {
        // Only event balance is under test.
      }
    };
    HtmlSanitizer.sanitize(input, p.apply(checked));
  }

  private static PolicyFactory tableMutationPolicy(
      String firstInput, final @Nullable String firstOutput,
      String secondInput, final @Nullable String secondOutput) {
    String[] all = {
        "table", "caption", "colgroup", "col", "thead", "tbody", "tfoot",
        "tr", "td", "th", "form", "template", "div", "p", "span", "b",
        "strong", "i", "select", "option", "svg", "g", "foreignObject",
        "textArea", "math", "mrow", "mtext", "style", "script",
        "textarea", "noscript", "title", "xmp", "iframe", "foo", "bar",
    };
    List<String> unchanged = new ArrayList<>(Arrays.asList(all));
    unchanged.remove(firstInput);
    if (!secondInput.equals(firstInput)) { unchanged.remove(secondInput); }
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements(unchanged.toArray(new String[unchanged.size()]))
        .allowElements((name, attrs) -> firstOutput, firstInput);
    if (!secondInput.equals(firstInput)) {
      b.allowElements((name, attrs) -> secondOutput, secondInput);
    }
    return b.allowTextIn(
            "form", "td", "th", "div", "p", "span", "b", "strong", "i",
            "style", "script", "textarea", "noscript", "title", "xmp",
            "iframe")
        .allowWithoutAttributes(all)
        .toFactory();
  }

  private static PolicyFactory formTablePolicy() {
    return new HtmlPolicyBuilder()
        .allowElements(
            "table", "caption", "thead", "tbody", "tfoot", "tr", "td", "th",
            "form", "div", "template", "style", "script", "textarea",
            "noscript", "b", "strong", "a", "svg", "g", "foreignObject",
            "math", "mrow", "mtext")
        .allowAttributes("id").onElements("form")
        .allowTextIn("style", "script", "noscript")
        .toFactory();
  }

  private static boolean hasId(List<String> attrs, String value) {
    for (int i = 0; i + 1 < attrs.size(); i += 2) {
      if ("id".equals(attrs.get(i)) && value.equals(attrs.get(i + 1))) {
        return true;
      }
    }
    return false;
  }

  private static PolicyFactory tableFormReplacementPolicy(
      @Nullable final String replacement) {
    return new HtmlPolicyBuilder()
        .allowElements((elementName, attrs) -> replacement, "form")
        .allowElements(
            "table", "caption", "thead", "tbody", "tfoot", "tr", "td", "th",
            "div", "template", "style", "script", "textarea", "noscript",
            "svg", "math")
        .allowTextIn("form", "style", "script", "noscript")
        .toFactory();
  }

  private static PolicyFactory tablePolicy() {
    return new HtmlPolicyBuilder()
        .allowElements(
            "table", "caption", "thead", "tbody", "tfoot", "tr", "td", "th",
            "div", "p", "span")
        .allowAttributes("class").onElements("table", "div")
        .allowWithoutAttributes("span")
        .toFactory();
  }

  /** Issue #483: table parts clear back to the table before implying tags. */
  @Test
  void testTablePartsInsideCellContentReturnToTheOpenTable() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "caption", "colgroup", "col", "thead", "tbody",
            "tfoot", "tr", "td", "th", "div", "b")
        .toFactory();
    String prefix = "<table><tr><td><div><b>x";
    String closedCell = "<table><tbody><tr><td><div><b>x</b></div></td>";
    String[][] cases = {
        { "<tr><td>y</td></tr></table>",
          closedCell + "</tr><tr><td>y</td></tr></tbody></table>" },
        { "<td>y</td></tr></table>",
          closedCell + "<td>y</td></tr></tbody></table>" },
        { "<th>y</th></tr></table>",
          closedCell + "<th>y</th></tr></tbody></table>" },
        { "<caption>y</caption></table>",
          closedCell + "</tr></tbody><caption>y</caption></table>" },
        { "<col></table>",
          closedCell + "</tr></tbody><colgroup><col /></colgroup></table>" },
        { "<colgroup><col></colgroup></table>",
          closedCell + "</tr></tbody><colgroup><col /></colgroup></table>" },
        { "<thead><tr><td>y</td></tr></thead></table>",
          closedCell + "</tr></tbody><thead><tr><td>y</td></tr></thead></table>" },
        { "<tbody><tr><td>y</td></tr></tbody></table>",
          closedCell + "</tr></tbody><tbody><tr><td>y</td></tr></tbody></table>" },
        { "<tfoot><tr><td>y</td></tr></tfoot></table>",
          closedCell + "</tr></tbody><tfoot><tr><td>y</td></tr></tfoot></table>" },
    };
    for (String[] c : cases) {
      String input = prefix + c[0];
      String out = p.sanitize(input);
      assertEquals(c[1], out, input);
      assertEquals(out, p.sanitize(out), input);
      assertEquals(parseAsBrowser(input), parseAsBrowser(out), input);
    }
  }

  @Test
  void testRowAfterColumnUsesTheExistingTable() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "colgroup", "col", "tbody", "tr", "td")
        .toFactory();
    String input = "<table><col><tr><td>y</td></tr></table>";
    String out = p.sanitize(input);
    assertEquals(
        "<table><colgroup><col /></colgroup>"
        + "<tbody><tr><td>y</td></tr></tbody></table>", out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser(input), parseAsBrowser(out));
  }

  /** An explicit table in a cell stays nested, and owns its later rows. */
  @Test
  void testTablePartReturnsToTheNearestNestedTable() throws Exception {
    PolicyFactory p = tablePolicy();
    String input = "<table><tr><td><table><tr><td><div>x"
        + "<tr><td>y</td></tr></table>z</td></tr></table>";
    String out = p.sanitize(input);
    assertEquals(
        "<table><tbody><tr><td><table><tbody><tr><td><div>x</div></td></tr>"
        + "<tr><td>y</td></tr></tbody></table>z</td></tr></tbody></table>", out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser(input), parseAsBrowser(out));
  }

  /** The existing orphan-part wrapper must obey the containment of p. */
  @Test
  void testImpliedTableClosesParagraphBeforeItsPartsOpen() throws Exception {
    PolicyFactory p = tablePolicy();
    String out = p.sanitize("<div><p>x<tr><td>y</td></tr>");
    String expected = "<div><p>x</p><table><tbody><tr><td>y</td></tr>"
        + "</tbody></table></div>";
    assertEquals(expected, out);
    assertEquals(out, p.sanitize(out));
    assertEquals(parseAsBrowser(expected), parseAsBrowser(out));

    // The balancer still supplies the wrapper needed when an orphan part is
    // embedded in an unknown context; the explicit table is the equivalent
    // browser input, since a body parser drops the bare tr and td tags.
    assertEquals(out, p.sanitize("<div><p>x<table><tr><td>y</td></tr>"));
  }

  /** Balancing never exempts table parts or their implied tags from policy. */
  @Test
  void testMisnestedTablePartsStillApplyElementAndAttributePolicies() {
    PolicyFactory p = tablePolicy();
    String out = p.sanitize(
        "<table onclick=blocked><tr><td><div data-denied=blocked>x"
        + "<tr onclick=blocked><td>y<script>blocked</script></table>");
    assertEquals(
        "<table><tbody><tr><td><div>x</div></td></tr>"
        + "<tr><td>y</td></tr></tbody></table>", out);
    assertEquals(out, p.sanitize(out));

    PolicyFactory textOnly = new HtmlPolicyBuilder().allowElements("p")
        .toFactory();
    String text = textOnly.sanitize("<p>x<tr onclick=blocked><td>y</td></tr>");
    assertEquals("<p>x</p>y", text);
    assertEquals(text, textOnly.sanitize(text));
  }

  /** A logical table omitted by policy does not establish output context. */
  @Test
  void testTableContextReturnStopsAtDroppedTable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("tbody", "tr", "td", "div")
        .toFactory();
    String input = "<table><tr><td><table><tr><td><div>x"
        + "<tr><td>y</table>z</table>";
    String out = p.sanitize(input);

    assertEquals(
        "<tbody><tr><td><tbody><tr><td><div>x"
        + "<tbody><tr><td>y</td></tr></tbody>z</div></td></tr></tbody>"
        + "</td></tr></tbody>",
        out);
    assertEquals(out, p.sanitize(out));
  }

  /** A template bounds table scope and its end tag closes all its content. */
  @Test
  void testTemplateEndsThroughItsTableStructure() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("template", "table", "tbody", "tr", "td", "div", "b")
        .toFactory();
    String[][] cases = {
        { "<template><tr><td>y</td></tr></template>z",
          "<template><table><tbody><tr><td>y</td></tr></tbody></table>"
          + "</template>z" },
        { "<template><table><tr><td><b>y</template>z",
          "<template><table><tbody><tr><td><b>y</b></td></tr></tbody>"
          + "</table></template>z" },
        { "<template><div><b>x</div></template>y",
          "<template><div><b>x</b></div></template>y" },
        { "<template><template><tr><td>x</template>y</template>z",
          "<template><template><table><tbody><tr><td>x</td></tr></tbody>"
          + "</table></template>y</template>z" },
        { "<table><tr><td><template><tr><td>x</template>y<tr><td>z</table>w",
          "<table><tbody><tr><td><template><table><tbody><tr><td>x</td></tr>"
          + "</tbody></table></template>y</td></tr><tr><td>z</td></tr>"
          + "</tbody></table>w" },
        { "<table><div><template><tr><td>x</template>y<tr><td>z</table>w",
          "<table></table><div><template><table><tbody><tr><td>x</td></tr>"
          + "</tbody></table></template>y</div><table><tbody><tr><td>z</td>"
          + "</tr></tbody></table>w" },
        { "<table><tr><td>x</template>y</td></tr></table>z",
          "<table><tbody><tr><td>xy</td></tr></tbody></table>z" },
        { "<template><noscript>x</template>y</noscript>z",
          "<template>z</template>" },
        { "<template><noembed>x</template>y</noembed>z",
          "<template>z</template>" },
        { "<template><noframes>x</template>y</noframes>z",
          "<template>z</template>" },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }
  }

  /** Foreign table names remain foreign; integration points use HTML rules. */
  @Test
  void testTablePartsInForeignCellContentKeepTheirContext() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "svg", "math",
            "foreignObject", "mtext")
        .toFactory();
    for (String[] names : new String[][] {
        { "svg", "foreignObject" }, { "math", "mtext" },
    }) {
      String foreign = "<" + names[0] + "><tr><td>x</td></tr></" + names[0] + ">";
      String input = "<table><tr><td>" + foreign + "<tr><td>y</table>";
      String out = p.sanitize(input);
      assertEquals("<table><tbody><tr><td>" + foreign
          + "</td></tr><tr><td>y</td></tr></tbody></table>", out);
      assertEquals(out, p.sanitize(out));
      assertEquals(parseAsBrowser(input), parseAsBrowser(out));

      input = "<table><tr><td><" + names[0] + "><" + names[1]
          + "><tr><td>x</table>";
      out = p.sanitize(input);
      assertEquals("<table><tbody><tr><td><" + names[0] + "><" + names[1]
          + "></" + names[1] + "></" + names[0]
          + "></td></tr><tr><td>x</td></tr></tbody></table>", out);
      assertEquals(out, p.sanitize(out));
      assertEquals(parseAsBrowser(input), parseAsBrowser(out));
    }
  }

  /** The tree a browser builds from html, one node per line. */
  /**
   * The text of a browser tree from {@link #parseAsBrowser}, in document
   * order with the markup removed: what a reader sees, whatever the elements
   * around it became.
   */
  private static String textOf(String browserTree) {
    StringBuilder sb = new StringBuilder();
    for (String line : browserTree.split("\n")) {
      String node = line.trim();
      if (node.length() >= 2 && node.startsWith("\"") && node.endsWith("\"")) {
        sb.append(node, 1, node.length() - 1);
      }
    }
    return sb.toString();
  }

  private static String parseAsBrowser(String html) throws Exception {
    Node fragment = new HtmlDocumentBuilder().parseFragment(
        new InputSource(new StringReader(html)), "body");
    StringBuilder sb = new StringBuilder();
    appendTree(fragment, "", sb);
    return sb.toString();
  }

  private static void appendTree(Node node, String indent, StringBuilder sb) {
    appendTree(node, indent, sb, false);
  }

  /**
   * As {@link #parseAsBrowser}, but naming an SVG or MathML element with its
   * namespace, {@code svg:a} or {@code math:mi}, so that a tree comparison
   * checks the namespace a browser gives each element and not just its name.
   */
  private static String parseAsBrowserWithNamespaces(String html)
      throws Exception {
    Node fragment = new HtmlDocumentBuilder().parseFragment(
        new InputSource(new StringReader(html)), "body");
    StringBuilder sb = new StringBuilder();
    appendTree(fragment, "", sb, true);
    return sb.toString();
  }

  /**
   * Asserts that every element named in {@code foreignNames} is an SVG or
   * MathML element, and never an HTML one, in the browser tree of the
   * sanitized {@code input}.
   */
  private static void assertForeignInOutput(
      PolicyFactory p, String input, Iterable<String> foreignNames)
      throws Exception {
    String tree = parseAsBrowserWithNamespaces(p.sanitize(input));
    for (String name : foreignNames) {
      assertTrue(
          tree.contains("<svg:" + name + ">") || tree.contains("<math:" + name + ">")
          || tree.contains("<svg:" + name + " ")
          || tree.contains("<math:" + name + " "),
          name + " not foreign in\n" + tree);
      assertFalse(
          tree.contains("<" + name + ">") || tree.contains("<" + name + " "),
          name + " HTML in\n" + tree);
    }
  }

  /**
   * The name of the parent of the first {@code name} element in the browser
   * tree of {@code html}, or "" when it is a child of the fragment.
   */
  private static String browserParentOf(String html, String name)
      throws Exception {
    String[] lines = parseAsBrowser(html).split("\n");
    for (int i = 0; i < lines.length; ++i) {
      String line = lines[i];
      int indent = line.length() - line.replaceAll("^ +", "").length();
      if (!line.trim().equals("<" + name + ">")) { continue; }
      for (int j = i; --j >= 0;) {
        String above = lines[j];
        int aboveIndent =
            above.length() - above.replaceAll("^ +", "").length();
        if (aboveIndent == indent - 2 && above.trim().startsWith("<")) {
          return above.trim().replaceAll("^<([a-zA-Z0-9:-]+).*$", "$1");
        }
      }
      return "";
    }
    return null;
  }

  /** The element names in {@code html}, except the list and root names. */
  private static List<String> foreignNamesIn(String html) {
    List<String> names = new ArrayList<String>();
    java.util.regex.Matcher m = Pattern.compile("<([a-zA-Z]+)").matcher(html);
    while (m.find()) {
      String name = m.group(1).toLowerCase(java.util.Locale.ROOT);
      if (!name.equals("ul") && !name.equals("li") && !name.equals("svg")
          && !name.equals("math") && !names.contains(name)) {
        names.add(name);
      }
    }
    return names;
  }

  private static void appendTree(
      Node node, String indent, StringBuilder sb, boolean namespaces) {
    switch (node.getNodeType()) {
      case Node.ELEMENT_NODE:
        String name = node.getNodeName();
        if (namespaces) {
          String ns = node.getNamespaceURI();
          if ("http://www.w3.org/2000/svg".equals(ns)) {
            name = "svg:" + name;
          } else if ("http://www.w3.org/1998/Math/MathML".equals(ns)) {
            name = "math:" + name;
          }
        }
        sb.append(indent).append('<').append(name);
        NamedNodeMap attrs = node.getAttributes();
        for (int i = 0, n = attrs.getLength(); i < n; ++i) {
          Node attr = attrs.item(i);
          sb.append(' ').append(attr.getNodeName())
              .append('=').append(attr.getNodeValue());
        }
        sb.append(">\n");
        indent += "  ";
        break;
      case Node.TEXT_NODE:
        sb.append(indent).append('"').append(node.getNodeValue())
            .append("\"\n");
        break;
      default:
        break;
    }
    for (Node child = node.getFirstChild(); child != null;
         child = child.getNextSibling()) {
      appendTree(child, indent, sb, namespaces);
    }
  }

  @Test
  void testIssue189StrayQuoteInTag() {
    // A quote that does not directly follow an attribute name and '=' is part
    // of an attribute name in the WHATWG tokenizer, so it must not pair with
    // a later quote and swallow the rest of the document.
    assertEquals(
        "<p>foo</p> <p class=\"p-test\">bar</p> <p>baz</p>",
        sanitize("<p>foo</p> <p class=\"test\" \"=\"\">bar</p> <p>baz</p>"));
    assertEquals(
        "<p class=\"p-test\">bar</p> <p>baz</p>",
        sanitize("<p class=\"test\" \">bar</p> <p>baz</p>"));
    assertEquals("<p>b&#34;&gt;c</p>", sanitize("<p \"a>b\">c</p>"));
    assertEquals("<p class=\"p-x\">y</p>", sanitize("<p class=\"x\"=\">y</p>"));
    assertEquals("<p>y</p>", sanitize("<p =\"x\">y</p>"));
    assertEquals("<p>y</p>", sanitize("<p / \"x\">y</p>"));
    assertEquals("<p class=\"p-x\">y</p>", sanitize("<p class=\"x\"/=\">y</p>"));
    assertEquals("<p>y</p>", sanitize("<p title/=\">y</p>"));
    // Here the second quote does follow '=', so it begins a value that never
    // closes; browsers hit EOF inside the tag and drop everything from it on,
    // and so does the sanitizer (#410).
    assertEquals(
        "<p>foo</p> ",
        sanitize("<p>foo</p> <p class=\"test\" \"=\">bar</p> <p>baz</p>"));
  }

  /**
   * Issue #122.  Browsers honor the self-closing flag on {@code <svg/>} and
   * {@code <math/>}, and on most start tags inside them, where
   * {@code <path/>} is a complete, empty element.  The sanitizer discarded
   * the flag, so each self-closing path nested inside the one before it and
   * the end of the SVG closed them all at once.
   */
  @Test
  void testSelfClosingTagsInForeignContent() {
    PolicyFactory p = foreignContentPolicy();
    // The markup from the issue.
    assertEquals(
        "<svg width=\"24\" height=\"24\" viewBox=\"0 0 24 24\">\n"
        + "    <path id=\"bounds\" opacity=\"0\" d=\"M0 0h24v24H0z\"></path>\n"
        + "    <path d=\"M2 2\"></path>\n"
        + "    <path d=\"M3 3\"></path>\n"
        + "</svg>",
        p.sanitize(
            "<svg width=\"24\" height=\"24\" viewBox=\"0 0 24 24\">\n"
            + "    <path id=\"bounds\" opacity=\"0\" d=\"M0 0h24v24H0z\"/>\n"
            + "    <path d=\"M2 2\"/>\n"
            + "    <path d=\"M3 3\"/>\n"
            + "</svg>"));
    // What follows a self-closing tag is a sibling, not content.
    assertEquals(
        "<svg><path d=\"M0 0\"></path>text<path d=\"M1 1\"></path></svg>",
        p.sanitize("<svg><path d=\"M0 0\"/>text<path d=\"M1 1\"/></svg>"));
    assertEquals(
        "<svg><g><path d=\"M0 0\"></path><rect></rect></g>"
        + "<path d=\"M1 1\"></path></svg>",
        p.sanitize(
            "<svg><g><path d=\"M0 0\"/><rect/></g><path d=\"M1 1\"/></svg>"));
    // Names that keep their case are foreign content too, and SVG's
    // textArea is not HTML's textarea.
    assertEquals(
        "<svg><clipPath></clipPath><g></g>x</svg>",
        p.sanitize("<svg><clipPath/><g/>x</svg>"));
    assertEquals(
        "<svg><textArea></textArea>x</svg>",
        p.sanitize("<svg><textArea/>x</svg>"));
    assertEquals(
        "<math><mi></mi>x<mrow></mrow>y</math>",
        p.sanitize("<math><mi/>x<mrow/>y</math>"));
    // The flag is honored on <svg/> and <math/> themselves, anywhere.
    assertEquals("<svg></svg>x", p.sanitize("<svg/>x"));
    assertEquals("<svg></svg>x", p.sanitize("<SVG/>x"));
    assertEquals("<math></math>x", p.sanitize("<math/>x"));
    assertEquals(
        "<svg><svg></svg><path d=\"M0 0\"></path></svg>",
        p.sanitize("<svg><svg/><path d=\"M0 0\"/></svg>"));
    // Only a solidus right before the '>' sets the flag.
    assertEquals(
        "<svg><path d=\"M0\"></path>x</svg>",
        p.sanitize("<svg><path d=M0 />x</svg>"));
    assertEquals(
        "<svg><path d=\"M0/&gt;\"></path>x</svg>",
        p.sanitize("<svg><path d=\"M0/>\"/>x</svg>"));
    // In an unquoted value the solidus is part of the value.
    assertEquals(
        "<svg><path d=\"M0/\">x</path></svg>",
        p.sanitize("<svg><path d=M0/>x</svg>"));
    assertEquals(
        "<svg><path d=\"/\">x</path></svg>",
        p.sanitize("<svg><path d=/>x</svg>"));
    assertEquals(
        "<svg><path>x</path></svg>", p.sanitize("<svg><path / >x</svg>"));
  }

  /**
   * Issue #122.  In HTML content the self-closing flag means nothing on a
   * non-void element, so outside {@code <svg>} and {@code <math>} nothing
   * changes: {@code <path/>} still opens an element that only an end tag
   * closes.
   */
  @Test
  void testSelfClosingTagsOutsideForeignContent() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<path d=\"M0 0\">x</path>", p.sanitize("<path d=\"M0 0\"/>x"));
    assertEquals("<p>x</p>", p.sanitize("<p/>x"));
    // Foreign content ends with the element that started it.
    assertEquals(
        "<svg></svg><path d=\"M0 0\">x</path>",
        p.sanitize("<svg></svg><path d=\"M0 0\"/>x"));
    assertEquals(
        "<svg><path></path></svg><path d=\"M0 0\">x</path>",
        p.sanitize("<svg><path/></svg><path d=\"M0 0\"/>x"));
  }

  /**
   * Issue #122.  Browsers process the start tags that break out of foreign
   * content as HTML, where the flag is ignored again; a void element is
   * empty with or without it.
   */
  @Test
  void testSelfClosingTagsThatBreakOutOfForeignContent() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals("<svg><div>x</div></svg>", p.sanitize("<svg><div/>x</svg>"));
    assertEquals("<svg><p>x</p></svg>", p.sanitize("<svg><p/>x</svg>"));
    // <font> breaks out only with a color, face or size attribute.
    assertEquals(
        "<svg><font color=\"red\">x</font></svg>",
        p.sanitize("<svg><font color=\"red\"/>x</svg>"));
    assertEquals(
        "<svg><font></font>x</svg>", p.sanitize("<svg><font/>x</svg>"));
    assertEquals("<svg><br />x</svg>", p.sanitize("<svg><br/>x</svg>"));
  }

  /** Issue #457.  Start tags at integration points use the HTML rules. */
  @Test
  void testSelfClosingTagsAtHtmlIntegrationPoints() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<svg><foreignObject><path>x</path></foreignObject></svg>",
        p.sanitize("<svg><foreignObject><path/>x</foreignObject></svg>"));
    assertEquals(
        "<svg><desc><path>x</path></desc></svg>",
        p.sanitize("<svg><desc><path/>x</desc></svg>"));
    assertEquals(
        "<math><mi><path>x</path></mi></math>",
        p.sanitize("<math><mi><path/>x</mi></math>"));
    assertEquals(
        "<math><annotation-xml encoding=\"text/html\"><path>x</path>"
        + "</annotation-xml></math>",
        p.sanitize(
            "<math><annotation-xml encoding=text/html><path/>x"
            + "</annotation-xml></math>"));
    assertEquals(
        "<math><mi><mglyph></mglyph>x</mi></math>",
        p.sanitize("<math><mi><mglyph/>x</mi></math>"));
    // A dropped object remains open under HTML rules, so its fallback text
    // stays suppressed.
    assertEquals(
        "<svg><foreignObject></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><object/>hidden</foreignObject></svg>"));
  }

  /** Issue #457.  A breakout token ends the surrounding foreign context. */
  @Test
  void testForeignContentBreakoutUpdatesFollowingContext() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<svg><p><path>x</path></p></svg>",
        p.sanitize("<svg><p/><path/>x</svg>"));
    assertEquals(
        "<svg><p>x</p></svg>",
        p.sanitize("<svg><p/>x<object/>hidden</svg>"));
    assertEquals(
        "<svg><font color=\"red\"><path>x</path></font></svg>",
        p.sanitize("<svg><font color=red /><path/>x</svg>"));
    assertEquals(
        "<svg><path>x</path></svg>",
        p.sanitize("<svg></p><path/>x</svg>"));
  }

  /** Issue #457.  Foreign end tags match against the open-element stack. */
  @Test
  void testForeignContentEndTagsUpdateTheMatchingContext() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<math><mi></mi>x</math>",
        p.sanitize("<math></svg><mi/>x</math>"));
    assertEquals(
        "<svg><math></math></svg><path>x</path>",
        p.sanitize("<svg><math></svg><path/>x"));
    assertEquals(
        "<math><svg></svg></math><path>x</path>",
        p.sanitize("<math><svg></math><path/>x"));
    assertEquals(
        "<svg><math></math><path></path>x</svg>",
        p.sanitize("<svg><math></math><path/>x</svg>"));
    assertEquals(
        "<svg><math></math></svg>",
        p.sanitize("<svg><math></svg><object/>hidden"));
    // The end tag of an HTML element that is open below a foreign element
    // closes both, and puts the parser back under the HTML rules.
    assertEquals(
        "<math><mi><div><svg></svg></div><path>x</path></mi></math>",
        p.sanitize(
            "<math><mi><div><svg></div><path/>x</svg></div></mi></math>"));
  }

  /**
   * Issue #457.  An end tag that names none of the open foreign elements
   * may close an HTML ancestor of the foreign root, which is not tracked.
   * The context is then unknown and the sanitizer falls back to the HTML
   * rules, unless the browser would ignore the tag.
   */
  @Test
  void testEndTagsOfHtmlAncestorsEndForeignContent() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<div><svg></svg></div>",
        p.sanitize("<div><svg></div><object/>hidden"));
    assertEquals(
        "<div><svg><path></path></svg></div>",
        p.sanitize("<div><svg><path></div><object/>hidden"));
    assertEquals(
        "<p><svg></svg></p>",
        p.sanitize("<p><svg></p><object/>hidden"));
    assertEquals(
        "<div><svg><path></path></svg></div><path>x</path>",
        p.sanitize("<div><svg><path></div><path/>x"));
    // An integration point is in the special category and stops the search
    // for the named element, so the tag is ignored and the content of the
    // integration point stays under the HTML rules.
    assertEquals(
        "<div><svg><foreignObject></foreignObject></svg></div>",
        p.sanitize("<div><svg><foreignObject></div><object/>hidden"));
    assertEquals(
        "<div><math><mi></mi></math></div>",
        p.sanitize("<div><math><mi></div><object/>hidden"));
    // The path is still empty and closes at once.  Where the tag balancer
    // then puts it is its own concern.
    assertEquals(
        "<div><svg><foreignObject><div><svg></svg></div></foreignObject>"
        + "<path></path>x</svg></div>",
        p.sanitize(
            "<div><svg><foreignObject><div><svg></foreignObject>"
            + "<path/>x"));
    // No HTML element is named svg or math, so a stray foreign end tag is
    // ignored rather than taken as closing an ancestor.
    assertEquals(
        "<div><math><mi></mi>x</math></div>",
        p.sanitize("<div><math></svg><mi/>x</math></div>"));
    // A stray end tag that names nothing open is ignored by browsers, and
    // the self-closing flag is still honored after it.  The sanitizer does
    // not know that nothing below the svg matched, so it errs toward the
    // HTML rules, where the flag is ignored and the path holds the text.
    assertEquals(
        "<svg><path>x</path></svg>",
        p.sanitize("<svg></foo><path/>x</svg>"));
  }

  /**
   * Issue #457.  HTML raw-text and RCDATA modes do not apply to self-closing
   * foreign elements that happen to have the same names.
   */
  @Test
  void testSelfClosingForeignLiteralContentNames() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<svg><title></title>x</svg><p>after</p>",
        p.sanitize("<svg><title/>x</svg><p>after</p>"));
    assertEquals(
        "<svg><style></style>x</svg><p>after</p>",
        p.sanitize("<svg><style/>x</svg><p>after</p>"));
    assertEquals(
        "<svg><textarea></textarea>x</svg>",
        p.sanitize("<svg><textarea/>x</textarea></svg>"));
    assertEquals(
        "<math><textarea></textarea>x</math><p>after</p>",
        p.sanitize("<math><textarea/>x</math><p>after</p>"));
    // The dropped script closes before ordinary text, so that text survives.
    assertEquals(
        "<svg>visible</svg><p>after</p>",
        p.sanitize("<svg><script/>visible</svg><p>after</p>"));
    assertEquals(
        "<svg>visible</svg><p>after</p>",
        p.sanitize("<svg><plaintext/>visible</svg><p>after</p>"));
    // At an HTML integration point, the same name really is RCDATA and a
    // solidus does not close it.
    assertEquals(
        "<svg><foreignObject><title>x</title></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><title/>x</title></foreignObject></svg>"));
  }

  /**
   * Issue #122.  A self-closing tag is still subject to the policy, and what
   * follows one is still text or markup that the policy sees, so the flag
   * cannot smuggle anything past either.
   */
  @Test
  void testSelfClosingTagsInForeignContentAreStillSanitized() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<svg><path></path>x</svg>",
        p.sanitize("<svg><path onload=\"alert(1)\"/>x</svg>"));
    // The solidus does not end this tag, so what follows it is an attribute.
    assertEquals(
        "<svg><path>x</path></svg>",
        p.sanitize("<svg><path/onload=alert(1)>x</svg>"));
    assertEquals(
        "<svg>x</svg>",
        p.sanitize("<svg><a href=\"javascript:alert(1)\"/>x</svg>"));
    assertEquals(
        "<svg><a href=\"http://example.com/\"></a>x</svg>",
        p.sanitize("<svg><a href=\"http://example.com/\"/>x</svg>"));
    assertEquals(
        "<svg><g></g></svg>",
        p.sanitize("<svg><g/><img src=x onerror=alert(1)></svg>"));
    assertEquals(
        "<svg><foreignObject></foreignObject><div>x</div></svg>",
        p.sanitize("<svg><foreignObject/><div>x</div></svg>"));
    // A self-closing foreign RCDATA element closes before the next tag.
    assertEquals(
        "<svg><title></title></svg>",
        p.sanitize("<svg><title/><img src=x onerror=alert(1)></title></svg>"));
    assertEquals(
        "<svg><style></style></svg>",
        p.sanitize("<svg><style/><script>alert(1)</script></style></svg>"));
    // Text after a dropped element that closed itself is shown, as in a
    // browser, where that element is empty.
    assertEquals("<svg>x</svg>", p.sanitize("<svg><noscript/>x</svg>"));
    // Self-closing elements are siblings, so they never reach the nesting
    // limit.
    StringBuilder sb = new StringBuilder("<svg>");
    for (int i = 0; i < 300; ++i) { sb.append("<g/>"); }
    sb.append("x</svg>");
    String out = p.sanitize(sb.toString());
    assertEquals(300, out.split("<g></g>", -1).length - 1);
    assertTrue(out.endsWith("x</svg>"));
  }

  /** Issue #122.  The events a policy sees for a self-closing tag. */
  @Test
  void testSelfClosingTagEvents() {
    final List<String> events = new ArrayList<>();
    HtmlSanitizer.Policy recorder = new HtmlSanitizer.Policy() {
      public void openDocument() { events.add("openDocument"); }
      public void closeDocument() { events.add("closeDocument"); }
      public void openTag(String elementName, List<String> attrs) {
        events.add("openTag " + elementName + " " + attrs);
      }
      public void closeTag(String elementName) {
        events.add("closeTag " + elementName);
      }
      public void text(String text) { events.add("text " + text); }
    };
    HtmlSanitizer.sanitize(
        "<svg><path d=\"M0 0\"/>x</svg><path/>y", recorder);
    // The self-closing flag is honored in SVG, so the first path closes at
    // once.  HTML ignores it, so the second path stays open around the text
    // and is closed only with everything else at the end of the document.
    assertEquals(
        Arrays.asList(
            "openDocument",
            "openTag svg []",
            "openTag path [d, M0 0]",
            "closeTag path",
            "text x",
            "closeTag svg",
            "openTag path []",
            "text y",
            "closeTag path",
            "closeDocument"),
        events);
  }

  /**
   * Issue #461.  Browsers process the end tags of table structure with
   * table scope, which no integration point bounds, so they can close the
   * foreign content around a cell along with the cell.
   */
  @Test
  void testTableScopeEndTagsEndForeignContent() {
    PolicyFactory p = foreignContentPolicy();
    for (String endTag
         : new String[] { "</table>", "</tbody>", "</tr>", "</td>" }) {
      assertEquals(
          "<svg><foreignObject><svg></svg></foreignObject></svg>",
          p.sanitize(
              "<table><tbody><tr><td><svg><foreignObject><svg>" + endTag
              + "<object/>hidden"),
          endTag);
    }
    assertEquals(
        "<svg><foreignObject><svg></svg></foreignObject></svg>",
        p.sanitize(
            "<table><caption><svg><foreignObject><svg></caption>"
            + "<object/>hidden"));
    assertEquals(
        "<svg><desc><svg></svg></desc></svg>",
        p.sanitize("<table><tr><td><svg><desc><svg></table><object/>hidden"));
    assertEquals(
        "<math><mi><svg></svg></mi></math>",
        p.sanitize("<table><tr><td><math><mi><svg></table><object/>hidden"));
    assertEquals(
        "<math><annotation-xml encoding=\"text/html\"><svg></svg>"
        + "</annotation-xml></math>",
        p.sanitize(
            "<table><tr><td><math><annotation-xml encoding=text/html><svg>"
            + "</table><object/>hidden"));
    // This table began below the tracked foreign root, so the context stays
    // unknown after the end tag.
    assertEquals(
        "<svg><foreignObject><svg></svg></foreignObject></svg>"
        + "<svg><path>x</path></svg>",
        p.sanitize(
            "<table><tr><td><svg><foreignObject><svg></table><svg><path/>x"));
    // Table structure inside an integration point follows the inherited
    // table insertion mode, including implied elements and cell closing.
    assertEquals(
        "<svg><foreignObject><svg></svg></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><table><tr><td><svg></tbody>"
            + "<object/>hidden"));
    assertEquals(
        "<svg><foreignObject><svg>hidden</svg></foreignObject></svg>",
        p.sanitize("<svg><foreignObject><select><svg><object/>hidden"));
    // An end tag searched in the default or list-item scope stops at the
    // integration point, so a browser ignores it and the dropped element
    // still closes itself in foreign content.
    assertEquals(
        "<svg><foreignObject><svg></svg></foreignObject></svg>shown",
        p.sanitize(
            "<ul><li><svg><foreignObject><svg></li><object/>shown"));
  }

  /** Issue #461.  HTML start-tag rules can remove tracked stack entries. */
  @Test
  void testHtmlStartTagsUpdateForeignContentContext() {
    PolicyFactory p = foreignContentPolicy();
    String[] inputs = {
        // image is rewritten to the void img element.
        "<svg><foreignObject><image><math></svg><object/>hidden",
        // command and isindex are ordinary elements in the current parser,
        // despite legacy serialization tables classifying them as void.
        "<svg><foreignObject><command><math></math></foreignObject>"
        + "<object/>hidden",
        "<svg><foreignObject><isindex><math></math></foreignObject>"
        + "<object/>hidden",
        // A block start closes p in button scope.
        "<svg><foreignObject><p><div></div><math></svg><object/>hidden",
        "<svg><foreignObject><p><hr><math></svg><object/>hidden",
        // A heading start pops a heading current node.
        "<svg><foreignObject><h2><h1></h1><math></svg><object/>hidden",
        // A second button pops the first button and everything above it.
        "<svg><foreignObject><button><div><button></button></div>"
        + "<math></svg><object/>hidden",
        // Duplicate formatting elements invoke the adoption agency rules.
        "<svg><foreignObject><a><div><a></a></div><math></svg>"
        + "<object/>hidden",
        "<svg><foreignObject><nobr><div><nobr></nobr></div><math></svg>"
        + "<object/>hidden",
        // A non-formatting end tag can strand b in the active formatting
        // list, from which a later start tag reconstructs it.
        "<svg><foreignObject><div><b></div><math></math>"
        + "</foreignObject><object/>hidden",
        // An adoption-agency end tag removes only its own formatting entry;
        // other formatting elements it pops can still be reconstructed.
        "<svg><foreignObject><b><i></b><math></math></foreignObject>"
        + "<object/>hidden",
        // A duplicate form is ignored while the form pointer is non-null.
        "<svg><foreignObject><form><div><form></form></div><math></svg>"
        + "<object/>hidden",
        // A form start closes p before inserting the form.
        "<svg><foreignObject><p><form></form><math></svg><object/>hidden",
        // A form end generates implied end tags before removing the form.
        "<svg><foreignObject><form><option></form><image><math></svg>"
        + "<object/>hidden",
        // New list and description items close an earlier item.
        "<svg><foreignObject><li><div><li></li></div><math></svg>"
        + "<object/>hidden",
        "<svg><foreignObject><dd><div><dt></dt></div><math></svg>"
        + "<object/>hidden",
        // A second option closes the current option even without a select.
        "<svg><foreignObject><option><option></option><math></svg>"
        + "<object/>hidden",
        // input pops a select that is in scope under the current rules.
        "<svg><foreignObject><select><input><math></svg><object/>hidden",
        // In table mode a form is inserted and immediately popped.
        "<table><svg><foreignObject><form><math></svg><object/>hidden",
    };
    for (String input : inputs) {
      String output = p.sanitize(input);
      assertFalse(output.contains("hidden"), input + " -> " + output);
    }
    // bgsound is still inserted and immediately popped by the tree builder,
    // even though it is absent from the sanitizer's legacy void table.
    assertEquals(
        "<svg><foreignObject><math></math></foreignObject>hidden</svg>",
        p.sanitize(
            "<svg><foreignObject><bgsound><math></math></foreignObject>"
            + "<object/>hidden"));
  }

  /** Issue #461.  {@code </form>} has a different effect in a template. */
  @Test
  void testFormEndTagInTemplatePopsThroughForm() {
    assertEquals(
        "<form><svg></svg></form>",
        foreignContentPolicy().sanitize(
            "<body><template><form><svg></form><object/>hidden"));
  }

  /** Well-formed HTML islands do not poison later foreign-content tracking. */
  @Test
  void testForeignContentContextRecoversAfterHtmlIsland() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<svg><path></path><rect></rect></svg>"
        + "<svg><path></path></svg>",
        p.sanitize(
            "<table><tr><td><svg><path/><rect/></svg></td></tr></table>"
            + "<svg><path/></svg>"));
    assertEquals(
        "<svg><foreignObject></foreignObject></svg>"
        + "<svg><path></path><rect></rect></svg>",
        p.sanitize(
            "<svg><foreignObject><table></table></foreignObject></svg>"
            + "<svg><path/><rect/></svg>"));
    assertEquals(
        "<svg><foreignObject></foreignObject></svg>"
        + "<svg><title></title><path></path></svg><p>after</p>",
        p.sanitize(
            "<svg><foreignObject><select></select></foreignObject></svg>"
            + "<svg><title/><path/></svg><p>after</p>"));
  }

  /**
   * Issue #461.  Under the HTML rules an end tag search stops at an element
   * in the special category, so the elements above it stay open, and the
   * end tag of the integration point holding them is ignored while they do.
   */
  @Test
  void testSpecialElementsBlockHtmlEndTagsInForeignContent() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<svg><foreignObject><cite><div></div></cite></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><cite><div></cite></foreignObject>"
            + "<object/>hidden"));
    assertEquals(
        "<math><mi><cite><div></div></cite></mi></math>",
        p.sanitize("<math><mi><cite><div></cite></mi><object/>hidden"));
    // A td start tag is ignored in body, but the div it seems to hold is
    // still special.
    assertEquals(
        "<svg><foreignObject><div></div></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><td><div></td></foreignObject>"
            + "<object/>hidden"));
    // Without a special element in the way the end tags match, the
    // integration point closes, and the flag is honored again.
    assertEquals(
        "<svg><foreignObject><cite><kbd></kbd></cite></foreignObject>"
        + "<path></path>x</svg>",
        p.sanitize(
            "<svg><foreignObject><cite><kbd></cite></foreignObject>"
            + "<path/>x"));
    // Any h1 through h6 end tag closes an open heading.
    assertEquals(
        "<svg><foreignObject><h2><svg></svg></h2></foreignObject></svg>",
        p.sanitize("<svg><foreignObject><h2><svg></h1><object/>hidden"));
    // </form> removes the form without closing what it holds.
    assertEquals(
        "<svg><foreignObject><form><cite></cite></form></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><form><cite></form></foreignObject>"
            + "<object/>hidden"));
    assertEquals(
        "<svg><foreignObject><form><svg></svg></form>shown</foreignObject>"
        + "</svg>",
        p.sanitize(
            "<svg><foreignObject><form><svg></form><object/>shown"));
    // The adoption agency algorithm rebuilds the stack around a special
    // element and drops the foreign nodes above it.
    assertEquals(
        "<svg><foreignObject><b><div><svg></svg></div></b></foreignObject>"
        + "</svg>",
        p.sanitize(
            "<svg><foreignObject><b><div><svg></b></foreignObject>"
            + "<object/>hidden"));
    // When a special element blocks the end tag, the foreign element above
    // it is still the current node, where the flag is honored.
    assertEquals(
        "<svg><foreignObject><cite><div><svg></svg></div></cite>shown"
        + "</foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><cite><div><svg></cite><object/>shown"));
  }

  /**
   * Issue #461.  After a stray end tag the tracker cannot tell whether the
   * browser left the foreign content, and the next svg start tag inside
   * MathML is a MathML element whose foreignObject is not an integration
   * point, so the tracker stays unknown rather than starting over.
   */
  @Test
  void testStrayEndTagLeavesForeignContentContextUnknown() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<math><mrow><svg><foreignObject></foreignObject></svg></mrow>"
        + "<div></div></math>",
        p.sanitize(
            "<math><mrow></foo><svg><foreignObject><div></div>"
            + "</foreignObject><object/>hidden"));
    assertEquals(
        "<svg><g></g></svg><svg><path>x</path></svg>",
        p.sanitize("<svg><g></foo></g></svg><svg><path/>x</svg>"));
    // A self-closing root is still empty in every context.
    assertEquals(
        "<svg><g></g></svg><svg></svg>x",
        p.sanitize("<svg><g></foo></g></svg><svg/>x"));
  }

  /**
   * Issue #461.  More start-tag rules that change the tracked stack, and
   * those whose outcome the sanitizer cannot know.
   */
  @Test
  void testMoreHtmlStartTagRulesInForeignContentContext() {
    PolicyFactory p = foreignContentPolicy();
    // xmp closes a p in button scope, as pre and listing do.
    assertEquals(
        "<svg><foreignObject><p></p><math></math></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><p><xmp></xmp><math></svg><object/>hidden"));
    assertEquals(
        "<svg><foreignObject><p></p></foreignObject></svg>"
        + "<svg><path></path></svg>",
        p.sanitize(
            "<svg><foreignObject><p><xmp></xmp></foreignObject></svg>"
            + "<svg><path/></p></foreignObject><object/>hidden"));
    // Whether a table start closes an open p depends on the quirks mode of
    // the document that embeds the output, so the context fails closed.
    assertEquals(
        "<svg><foreignObject><p></p></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><p><table></table></foreignObject>"
            + "<object/>hidden"));
    // The tokenizer keeps only the first of duplicate attributes, so this
    // input is not hidden: in table mode it still pops the open select.
    assertEquals(
        "<svg><foreignObject></foreignObject></svg>",
        p.sanitize(
            "<table><svg><foreignObject><select><input type=text type=hidden>"
            + "</foreignObject></svg></select></foreignObject>"
            + "<object/>hidden"));
    // A table inside a cell's foreign content is tracked exactly and hands
    // the cell's in-body rules back when it closes.
    assertEquals(
        "<svg><foreignObject></foreignObject></svg>",
        p.sanitize(
            "<table><tr><td><svg><foreignObject><table></table>"
            + "<object/>hidden"));
    // A self-closing root closes itself even where the tracker gives up.
    assertEquals(
        "<svg><foreignObject><svg></svg>x</foreignObject></svg>",
        p.sanitize("<svg><foreignObject><table><svg/>x"));
  }

  /**
   * Issue #461.  The specification puts search in the special category but
   * Chrome does not, so an end-tag or list-item walk that reaches one has
   * no single right answer, and the context fails closed.
   */
  @Test
  void testSearchElementCategoryIsNotReliedOn() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "<svg><foreignObject><cite></cite></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><cite><search><span></cite></foreignObject>"
            + "</svg></span></search></cite></foreignObject><object/>hidden"));
    assertEquals(
        "<svg><foreignObject></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><li><search><li></li></foreignObject></svg>"
            + "</search></li></foreignObject><object/>hidden"));
  }

  /**
   * Issue #461.  Like {@code search}, {@code dialog} is in the special
   * category of the WHATWG parsing algorithm but not in Chrome's special-node
   * set, so a walk that reaches an open {@code dialog} has no single right
   * answer across browsers and the context must fail closed.  Without this a
   * following {@code <object/>} was honored as self-closing, exposing text
   * that a spec-compliant parser keeps inside the HTML {@code object}.
   */
  @Test
  void testDialogElementCategoryIsNotReliedOn() {
    PolicyFactory p = foreignContentPolicy();
    // "Any other end tag" (</cite>) walks past the open dialog.
    assertEquals(
        "<svg><foreignObject><cite></cite></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><cite><dialog></cite></foreignObject>"
            + "<object/>hidden"));
    // A list-item start (<li>) walks past the open dialog.
    assertEquals(
        "<svg><foreignObject></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><li><dialog><li></li></foreignObject>"
            + "<object/>hidden"));
    // The adoption agency's furthest-block search (</b>) reaches the dialog.
    assertEquals(
        "<svg><foreignObject><b><svg></svg></b></foreignObject></svg>",
        p.sanitize(
            "<svg><foreignObject><b><dialog><svg></b></foreignObject>"
            + "<object/>hidden"));
  }

  /**
   * Issue #461.  The insertion mode inherited from an untracked table
   * depends on which cell, caption or section is open, and browsers ignore
   * the end tags that name something else.
   */
  @Test
  void testUntrackedTableEndTagsMustNameTheOpenPart() {
    PolicyFactory p = foreignContentPolicy();
    String svgForm
        = "<svg><foreignObject><form></foreignObject><object/>hidden";
    // Inside a cell or caption the in-body rules insert the form, which
    // stays open and keeps the object's fallback text hidden.
    String hidden = "<svg><foreignObject><form></form></foreignObject></svg>";
    for (String context : new String[] {
             "<table><tr><th></td>", "<table><tr><td></th>",
             "<table><thead><tr><td></tbody>", "<table><tr><td></tfoot>",
             "<table><tr><td></caption>", "<table><caption></tr>",
             "<table><caption></tbody>", "<table><caption></td>",
             "<table><caption>", "<table><tr><td><table></table>",
             "<table><tr><td><table><tr><td></table>",
             "<table><tr><td><table><tr><td></td></tr></table>" }) {
      assertEquals(hidden, p.sanitize(context + svgForm), context);
    }
    // Back in the table modes the form is inserted and popped at once, so
    // the foreignObject closes and the object is foreign.
    String shown
        = "<svg><foreignObject><form></form></foreignObject>hidden</svg>";
    for (String context : new String[] {
             "<table><tr><td></td>", "<table><tr><td></tr>",
             "<table><thead><tr><td></thead>", "<table><caption></caption>",
             "<table><tr><td><table></table></td>",
             "<table><tr><td><table><tr><td></td></tr></table></td>" }) {
      assertEquals(shown, p.sanitize(context + svgForm), context);
    }
    // Table structure inside a caption closes the caption and everything
    // above it, which the tracker does not follow.
    assertEquals(
        "<svg><foreignObject></foreignObject></svg>",
        p.sanitize(
            "<table><caption><svg><foreignObject><td></foreignObject>"
            + "<object/>hidden"));
  }

  /** Well-formed nested tables and captions do not poison later SVG. */
  @Test
  void testForeignContentContextRecoversAfterNestedTables() {
    PolicyFactory p = foreignContentPolicy();
    assertEquals(
        "x<svg><path></path><rect></rect></svg>",
        p.sanitize(
            "<table><tr><td><table><tr><td>x</td></tr></table></td></tr>"
            + "</table><svg><path/><rect/></svg>"));
    assertEquals(
        "x<svg><path></path><rect></rect></svg>",
        p.sanitize(
            "<table><caption>x</caption></table><svg><path/><rect/></svg>"));
    assertEquals(
        "<svg><path></path><rect></rect></svg>",
        p.sanitize(
            "<table><caption><table></table></caption></table>"
            + "<svg><path/><rect/></svg>"));
  }

  /**
   * Issue #461.  The modeled transitions are followed exactly rather than
   * by failing closed: a self-closing tag is still honored in later SVG.
   */
  @Test
  void testModeledTransitionsKeepHonoringSelfClosingTags() {
    PolicyFactory p = foreignContentPolicy();
    String[] inputs = {
        "<svg><foreignObject><p><div></div><math></svg><svg><path/>x",
        "<svg><foreignObject><h2><h1></h1><math></svg><svg><path/>x",
        "<svg><foreignObject><button><div><button></button></div><math>"
        + "</svg><svg><path/>x",
        "<svg><foreignObject><form><div><form></form></div><math></svg>"
        + "<svg><path/>x",
        "<svg><foreignObject><li><div><li></li></div><math></svg>"
        + "<svg><path/>x",
        "<svg><foreignObject><dd><div><dt></dt></div><math></svg>"
        + "<svg><path/>x",
        "<svg><foreignObject><option><option></option><math></svg>"
        + "<svg><path/>x",
        "<svg><foreignObject><select><input><math></svg><svg><path/>x",
        "<svg><foreignObject><p><hr><math></svg><svg><path/>x",
        "<svg><foreignObject><p><xmp></xmp><math></svg><svg><path/>x",
        "<svg><foreignObject><image><math></svg><svg><path/>x",
        "<svg><foreignObject><form><option></form><image><math></svg>"
        + "<svg><path/>x",
        "<svg><foreignObject><h2><svg></h1><svg><path/>x",
        "<svg><foreignObject><form><cite></form></foreignObject>"
        + "<svg><path/>x",
        "<svg><foreignObject><cite><div></cite></foreignObject>"
        + "<svg><path/>x",
        "<table><svg><foreignObject><form><math></svg><svg><path/>x",
        "<table><tr><th></td><svg><foreignObject><form></foreignObject>"
        + "</svg><svg><path/>x",
        "<table><tr><td><table><tr><td>x</td></tr></table></td></tr></table>"
        + "<svg><foreignObject><form></foreignObject></svg><svg><path/>x",
    };
    for (String input : inputs) {
      String output = p.sanitize(input);
      assertTrue(output.contains("<path></path>x"), input + " -> " + output);
    }
  }

  /** The bounded context tracker falls back to suppressing dropped content. */
  @Test
  void testDeepForeignContentContextFailsClosed() {
    PolicyFactory p = foreignContentPolicy();
    StringBuilder html = new StringBuilder("<svg>");
    for (int i = 0; i < 300; ++i) { html.append("<g>"); }
    html.append("<object/>hidden");
    String out = p.sanitize(html.toString());
    assertFalse(out.contains("hidden"), out);
  }

  private static PolicyFactory foreignContentPolicy() {
    return new HtmlPolicyBuilder()
        .allowElements(
            "svg", "math", "path", "g", "rect", "clipPath", "foreignObject",
            "desc", "annotation-xml", "textArea", "textarea", "mi", "mrow",
            "mglyph", "a", "div", "p", "font", "br", "style", "title",
            "cite", "kbd", "b", "h2", "form")
        .allowAttributes("width", "height", "viewBox").onElements("svg")
        .allowAttributes("id", "opacity", "d").onElements("path")
        .allowAttributes("href").onElements("a")
        .allowAttributes("color").onElements("font")
        .allowAttributes("encoding").onElements("annotation-xml")
        .allowWithoutAttributes("font")
        .allowStandardUrlProtocols()
        .toFactory();
  }

  private static String sanitize(@Nullable String html) {
    StringBuilder sb = new StringBuilder();
    HtmlStreamRenderer renderer = HtmlStreamRenderer.create(
        sb, errorMessage -> fail(errorMessage));

    HtmlSanitizer.Policy policy = new HtmlPolicyBuilder()
        // Allow these tags.
       .allowElements(
           "a", "b", "br", "div", "i", "iframe", "img", "input", "li",
           "ol", "p", "span", "ul", "noscript", "noframes", "noembed", "noxss")
       // And these attributes.
       .allowAttributes(
           "dir", "checked", "class", "href", "id", "target", "title", "type",
               "__foo", "__bar", "foo-bar")
       .globally()
       // Cleanup IDs and CLASSes and prefix them with p- to move to a separate
       // name-space.
       .allowAttributes("id", "class")
       .matching(
           (elementName, attributeName, value) ->
               value.replaceAll("(?:^|\\s)([a-zA-Z])", " p-$1")
                   .replaceAll("\\s+", " ")
                   .trim())
       .globally()
       .allowStyling()
       // Don't throw out useless <img> and <input> elements to ease debugging.
       .allowWithoutAttributes("img", "input")
       .build(renderer);

    HtmlSanitizer.sanitize(html, policy);

    return sb.toString();
  }

  private static String stringRepeatedTimes(String s, int n) {
    StringBuilder sb = new StringBuilder(s.length() * n);
    for (int nToAppend = n; --nToAppend >= 0;) {
      sb.append(s);
    }
    return sb.toString();
  }

  /**
   * A select the policy drops leaves no list item behind.  The option's
   * container in the output was judged to be the body, and the containment
   * metadata answers an option there with an implied select, which the same
   * policy drops again.  Preparing that select under the dropped one also
   * implied a synthetic list item, which was emitted and held everything up
   * to the enclosing block: an ordinary dropdown under
   * {@code Sanitizers.BLOCKS} came out as {@code <li>x<p>y</p></li>} and grew
   * a {@code <ul>} on the next pass.
   */
  @Test
  void testDroppedSelectDoesNotImplyAListItem() throws Exception {
    PolicyFactory blocks = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING);
    String[][] cases = {
        { "<select><option>x</option></select>", "x" },
        { "<select><option>x</option><option>y</option></select>", "xy" },
        { "<select><option>x</option></select><p>y</p><p>z</p>",
          "x<p>y</p><p>z</p>" },
        { "<p>a</p><select><option>x</option></select><p>y</p>",
          "<p>a</p>x<p>y</p>" },
        { "<form><select><option>x</option></select></form><p>y</p>",
          "x<p>y</p>" },
        { "<select><option>x</select><p>y</p>", "x<p>y</p>" },
        { "<select><option></option></select><p>y</p>", "<p>y</p>" },
        { "<select><option>x</option></select><h1>y</h1><ul><li>z</li></ul>",
          "x<h1>y</h1><ul><li>z</li></ul>" },
        { "<select name=s onchange=alert(1)><option value=1>One</option>"
          + "<option value=2>Two</option></select><b>after</b>",
          "OneTwo<b>after</b>" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(blocks, c[0], c[1]);
    }
    // Nothing changes for a select the policy keeps, or one nested in a
    // container the policy keeps.
    PolicyFactory selects = new HtmlPolicyBuilder()
        .allowElements("select", "option", "p", "div").toFactory();
    assertRoundTripAndBalanced(
        selects, "<select><option>x</option></select><p>y</p>",
        "<select><option>x</option></select><p>y</p>");
    assertRoundTripAndBalanced(
        blocks, "<div><select><option>x</option></select></div><p>y</p>",
        "<div>x</div><p>y</p>");
    // An option the policy keeps under a dropped select is emitted where
    // the select was, with no implied wrapper around it.
    PolicyFactory options = new HtmlPolicyBuilder()
        .allowElements("option", "p").toFactory();
    assertEquals(
        "<option>x</option><p>y</p>",
        options.sanitize("<select><option>x</option></select><p>y</p>"));
  }

  /**
   * Item 5 of #492.  The containment metadata answers content a select
   * cannot hold with a list item, so that it nests inside the select the way
   * a browser nests its text.  No browser creates that item.  A policy that
   * allowed li emitted it: {@code <select>x</select>} came out as
   * {@code <select><li>x</li></select>}, the next pass wrapped the li in a
   * ul, the one after that wrapped the ul in a li, and so on until the
   * nesting limit truncated the document.  The emitted li also bounded the
   * select end tag's scope search, so text after {@code </select>} landed
   * inside the select.  The item now stays on the balancer's stack and is
   * never sent.
   */
  @Test
  void testSelectContentDoesNotGrowAListLevelPerPass() throws Exception {
    String[] names = {
        "select", "option", "optgroup", "svg", "math", "foreignObject",
        "table", "tbody", "tr", "td", "ul", "li", "div", "b" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    // Each output is a fixed point and parses to the tree a browser builds
    // from the input.
    String[][] faithful = {
        // The reproductions from the issue.
        { "<select><svg>x</svg></select>", "<select><svg>x</svg></select>" },
        { "<select><math>x</math></select>",
          "<select><math>x</math></select>" },
        { "<select><table><svg>x</svg>",
          "<select><table></table><svg>x</svg></select>" },
        // The growth needs no foreign root: bare text, and any element the
        // select cannot hold, took the same wrappers.
        { "<select>x</select>", "<select>x</select>" },
        { "<select><li>x", "<select><ul><li>x</li></ul></select>" },
        { "<select><ul><li>x", "<select><ul><li>x</li></ul></select>" },
        { "<select><div>x</div></select>", "<select><div>x</div></select>" },
        { "<select><td>x",
          "<select><table><tbody><tr><td>x</td></tr></tbody></table>"
          + "</select>" },
        // An option or optgroup around the root, or beside it.
        { "<select><option><svg>x</svg></option></select>",
          "<select><option><svg>x</svg></option></select>" },
        { "<select><optgroup><svg>x</svg></optgroup></select>",
          "<select><optgroup><svg>x</svg></optgroup></select>" },
        { "<select><optgroup><svg>x</svg></optgroup><option>y</option>"
          + "</select>",
          "<select><optgroup><svg>x</svg></optgroup><option>y</option>"
          + "</select>" },
        { "<select><svg>x</svg><option>y</option></select>",
          "<select><svg>x</svg><option>y</option></select>" },
        { "<select><option>a</option>x<option>b</option></select>",
          "<select><option>a</option>x<option>b</option></select>" },
        // An integration point, a cell around the select, and a nested
        // select, which a browser reads as the end of the first.
        { "<select><svg><foreignObject>x</foreignObject></svg></select>",
          "<select><svg><foreignObject>x</foreignObject></svg></select>" },
        { "<table><tr><td><select>x</select></td></tr></table>",
          "<table><tbody><tr><td><select>x</select></td></tr></tbody>"
          + "</table>" },
        { "<select><select>x", "<select></select>x" },
        // Text before and after the root, and after the select: the emitted
        // item hid the select from its end tag, so the b landed inside it.
        { "<select>a<svg>x</svg>b</select>",
          "<select>a<svg>x</svg>b</select>" },
        { "a<select>x</select>b", "a<select>x</select>b" },
        { "<ul><li><select>x</select></li><li>y</li></ul>",
          "<ul><li><select>x</select></li><li>y</li></ul>" },
    };
    for (String[] c : faithful) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }
    // A free list item after the select gets the list it gets anywhere
    // else, and the output is a fixed point.
    assertRoundTripAndBalanced(
        p, "<select>x</select><li>y",
        "<select>x</select><ul><li>y</li></ul>");

    // Hostile content in those positions is still removed, and what is kept
    // stays where a browser puts it: the output parses as the input with
    // its payload taken out.
    String[][] hostile = {
        { "<select><li onclick=alert(1)><img src=x onerror=alert(1)>y",
          "<select><ul><li>y</li></ul></select>", "<select><li>y" },
        { "<select><li><a href=javascript:alert(1)>y</a>",
          "<select><ul><li>y</li></ul></select>", "<select><li>y" },
        { "<select><table><svg onload=alert(1)>x</svg>",
          "<select><table></table><svg>x</svg></select>",
          "<select><table><svg>x</svg>" },
        { "a<select>x</select><b onmouseover=alert(1)>b</b>",
          "a<select>x</select><b>b</b>", "a<select>x</select><b>b</b>" },
    };
    for (String[] c : hostile) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertFalse(c[1].contains("alert"), c[1]);
      assertEquals(parseAsBrowser(c[2]), parseAsBrowser(c[1]), c[0]);
    }
    // With the item emitted, the select end tag was lost and the script
    // body came out as text inside the select.
    String script = "<select>x</select><script>alert(1)</script>y";
    assertRoundTripAndBalanced(p, script, "<select>x</select>y");
    assertEquals(
        parseAsBrowser("<select>x</select>y"),
        parseAsBrowser(p.sanitize(script)));

    // The prepackaged policies drop the select and leave its text where the
    // select was.  {@code Sanitizers.BLOCKS} emitted a bare li there and
    // wrapped it in a ul on the next pass.
    PolicyFactory blocks = Sanitizers.BLOCKS.and(Sanitizers.TABLES);
    String[][] dropped = {
        { "<select>x</select>", "x" },
        { "<p>a</p><select>x</select><p>b</p>", "<p>a</p>x<p>b</p>" },
        { "<select><svg>x</svg></select><p>y</p>", "x<p>y</p>" },
        { "<select><table><svg>x</svg>", "<table></table>x" },
        { "<ul><li><select>x</select></li><li>y</li></ul>",
          "<ul><li>x</li><li>y</li></ul>" },
    };
    for (String[] c : dropped) {
      assertRoundTripAndBalanced(blocks, c[0], c[1]);
    }

    // The item is never sent, so a policy without li has nothing to report.
    final List<String> discarded = new ArrayList<>();
    HtmlChangeListener<Object> listener = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        discarded.add(elementName);
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        discarded.add(tagName);
      }
    };
    PolicyFactory selects = new HtmlPolicyBuilder()
        .allowElements("select", "svg").toFactory();
    assertEquals(
        "<select><svg>x</svg></select>",
        selects.sanitize("<select><svg>x</svg></select>", listener, null));
    assertEquals(new ArrayList<String>(), discarded);
  }

  /**
   * Residuals from #494 under policies that keep {@code li} but drop its
   * usual wrappers.  A dropped inferred list must not capture later text or
   * a following select after its emitted item.  An inferred item inside an
   * output select is just as browser-invisible as the select's synthetic
   * item.  Neither may hide the select's end tag.  Finally, a kept option
   * below a dropped nested select must close the option open in the output,
   * and a dropped list after a closed select must not nest its inferred item
   * in the item that held the select.
   */
  @Test
  void testDroppedListAndSelectContextsAreStable() throws Exception {
    PolicyFactory liOnly = new HtmlPolicyBuilder()
        .allowElements("li").toFactory();
    PolicyFactory liOption = new HtmlPolicyBuilder()
        .allowElements("li", "option").toFactory();
    PolicyFactory liSelect = new HtmlPolicyBuilder()
        .allowElements("li", "select").toFactory();
    String droppedSelect =
        "<ul><li onclick=alert(1)></li></ul><select>"
        + "<img src=x onerror=alert(1)>tail</select>";
    assertRoundTripAndBalanced(
        liOnly, droppedSelect, "<li></li>tail");
    assertRoundTripAndBalanced(
        liOption, droppedSelect, "<li></li>tail");
    assertRoundTripAndBalanced(
        liOption, "<select><option>one<select><option>two",
        "<option>one</option><option>two</option>");
    assertRoundTripAndBalanced(
        liSelect, "<form><li onclick=alert(1)></form><select>"
            + "<img src=x onerror=alert(1)>tail</select>",
        "<li></li><select>tail</select>");
    assertRoundTripAndBalanced(
        liSelect, "<select>x<ul><img src=x onerror=alert(1)>tail",
        "<select>xtail</select>");
    assertRoundTripAndBalanced(
        liSelect, "<select><li></li></select>tail",
        "<select><li></li></select>tail");
    assertRoundTripAndBalanced(
        liSelect, "<ol><select></select><ul>tail",
        "<li><select></select></li>tail");
  }

  /**
   * The eight residual flags recorded for #499 reduce to an inferred list
   * whose emitted item closes while the inferred wrapper produces no output.
   * Later text, option or select output must not become that list's next item
   * only when the output is sanitized again.
   */
  @Test
  void testDroppedTemplateListResidualsAreStable() throws Exception {
    PolicyFactory liOnly = new HtmlPolicyBuilder()
        .allowElements("li").toFactory();
    PolicyFactory liOption = new HtmlPolicyBuilder()
        .allowElements("li", "option").toFactory();
    PolicyFactory liSelect = new HtmlPolicyBuilder()
        .allowElements("li", "select").toFactory();
    String droppedTemplateColumn =
        "<template><col><ol><br><table><option>"
        + "<img src=x onerror=alert(1)>tail";
    assertRoundTripAndBalanced(
        liOnly, droppedTemplateColumn, "<li></li>tail");
    assertRoundTripAndBalanced(
        liOption, droppedTemplateColumn,
        "<li></li><option>tail</option>");
    assertRoundTripAndBalanced(
        liSelect, droppedTemplateColumn,
        "<li></li><select>tail</select>");
    assertRoundTripAndBalanced(
        liOnly,
        "<svg><li onclick=alert(1)></svg><template>"
            + "<img src=x onerror=alert(1)>tail",
        "<li></li>tail");
  }

  /**
   * A nested item start has already ended the output item for a browser.
   * When the list around that nested item has no output, keeping its logical
   * context lets later text acquire its own item too.  Retiring the list
   * instead moved the text outside any item when the first output was parsed,
   * so its tree changed on the next sanitization.
   */
  @Test
  void testDroppedNestedListKeepsBrowserItemContext() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "p").toFactory();
    String input =
        "<li onclick=alert(1)><ol><tbody></li>"
        + "<img src=x onerror=alert(1)>&amp;";
    String out = p.sanitize(input);
    String again = p.sanitize(out);
    assertEquals(parseAsBrowser(out), parseAsBrowser(again));
    assertTrue(out.contains("&amp;"));
    assertFalse(out.contains("alert") || out.contains("<img"));
    assertBalancedPolicyEvents(p, input);
    assertBalancedPolicyEvents(p, out);
  }

  /**
   * Input, keygen and textarea starts make a browser leave its in-select
   * insertion mode; another select start closes the open select and is
   * ignored.  The serialized output has to retire the same select before the
   * policy judges later text.  Otherwise an allowed select admits text that a
   * browser reparses directly in an ancestor where the policy disallows it.
   */
  @Test
  void testSelectExitStartsRestoreTheBrowserTextGate() throws Exception {
    String[] names = {
        "table", "tbody", "tr", "td", "th", "foo", "select", "option",
        "optgroup",
        "input", "keygen", "textarea", "hr", "button", "b", "svg", "math",
    };
    PolicyFactory noTextInFoo = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names)
        .disallowTextIn("foo").toFactory();
    String[][] blocked = {
        // The minimized issue reproduction includes the free option wrapper.
        { "<th><FOO><option><input>hidden",
          "<table><tbody><tr><th><foo><select><option></option></select>"
          + "<input /></foo></th></tr></tbody></table>" },
        { "<foo><select><input>hidden",
          "<foo><select></select><input /></foo>" },
        { "<foo><select><keygen>hidden",
          "<foo><select></select><keygen /></foo>" },
        { "<foo><select><textarea>hidden",
          "<foo><select></select><textarea></textarea></foo>" },
        { "<foo><select><select>hidden",
          "<foo><select></select></foo>" },
        // A browser ignores these roots in select mode.  They do not make the
        // following input foreign, even though a lexical tracker sees them.
        { "<foo><select><svg><input>hidden",
          "<foo><select><svg></svg></select><input /></foo>" },
        { "<foo><select><math><input>hidden",
          "<foo><select><math></math></select><input /></foo>" },
        // A real descendant after the exit owns and admits its own text.
        { "<foo><select><option>safe<input>hidden<b>shown</b>hidden",
          "<foo><select><option>safe</option></select><input />"
          + "<b>shown</b></foo>" },
        // A template or table ignored in select mode establishes no output
        // container; retained descendants still precede the exit.
        { "<foo><select><template><b>safe</b><input>hidden",
          "<foo><select><b>safe</b></select><input /></foo>" },
        { "<foo><select><table><input>hidden",
          "<foo><select><table></table></select><input /></foo>" },
        // A table pushed in front of foreign-looking select content remains
        // available to reopen after the select exit.
        { "<foo><select><mtext><tr><math><input>hidden<b>shown</b><tr>",
          "<foo><select><table><tbody><tr></tr></tbody></table>"
          + "<math></math></select><input /><b>shown</b>"
          + "<table><tbody><tr></tr></tbody></table></foo>" },
        // A select implied only for containment must neither retire a real
        // output select nor hide that select from its explicit end tag.
        { "<foo><select><option><optgroup><input>hidden",
          "<foo><select><option><optgroup></optgroup></option></select>"
          + "<input /></foo>" },
        { "<foo><select><select><option><input>hidden",
          "<foo><select></select><select><option></option></select>"
          + "<input /></foo>" },
        { "<foo><select><table><optgroup><tbody><input>hidden",
          "<foo><select><table></table><optgroup></optgroup></select>"
          + "<table><tbody></tbody></table><input /></foo>" },
        // Synthetic table context inside the select is gone after the exit;
        // a later table part gets a new, stable implied table.
        { "<foo><select><td><input><tr>",
          "<foo><select><table><tbody><tr><td></td></tr></tbody></table>"
          + "</select><input /><table><tbody><tr></tr></tbody></table>"
          + "</foo>" },
        // A select retired while table context is pushed out must not hide
        // the implied select around a later option in a cell.
        { "<foo><select><tr><option><td><option>shown",
          "<foo><select><table><tbody><tr></tr></tbody></table>"
          + "<option></option></select><table><tbody><tr><td><select>"
          + "<option>shown</option></select></td></tr></tbody></table></foo>" },
        // Outputless containment entries between an option and its implied
        // select are not element metadata and must not be indexed as such.
        { "<foo><option><optgroup><option>",
          "<foo><select><option><optgroup><option></option></optgroup>"
          + "</option></select></foo>" },
        // These starts stay in select mode, so their text remains in select.
        { "<foo><select><hr>kept",
          "<foo><select><hr />kept</select></foo>" },
        { "<foo><select><button>kept",
          "<foo><select><button>kept</button></select></foo>" },
    };
    for (String[] c : blocked) {
      assertRoundTripAndBalanced(noTextInFoo, c[0], c[1]);
    }
    assertEquals(
        "safeshown",
        textOf(parseAsBrowser(noTextInFoo.sanitize(blocked[7][0]))));

    PolicyFactory textInFoo = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    String[][] retained = {
        { "<foo><select><option>safe<input>tail",
          "<foo><select><option>safe</option></select><input />tail</foo>" },
        { "<foo><select><option>safe<select>tail",
          "<foo><select><option>safe</option></select>tail</foo>" },
    };
    for (String[] c : retained) {
      assertRoundTripAndBalanced(textInFoo, c[0], c[1]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }

    // A retained HTML template bounds the select's scope.  An exit-looking
    // start inside it belongs to the template and must not retire the select
    // below it or restore foo's text gate around the template's contents.
    String[] templateNames = {
        "foo", "select", "template", "option",
        "input", "keygen", "textarea", "u",
    };
    PolicyFactory keptTemplate = new HtmlPolicyBuilder()
        .allowElements(templateNames).allowWithoutAttributes(templateNames)
        .disallowTextIn("foo").toFactory();
    String[][] scopedByTemplate = {
        { "<foo><select><template><input>shown</template></select>hidden",
          "<foo><select><template><input />shown</template></select></foo>" },
        { "<foo><select><template><keygen>shown</template></select>hidden",
          "<foo><select><template><keygen />shown</template></select></foo>" },
        { "<foo><select><template><textarea>shown</textarea></template>"
          + "</select>hidden",
          "<foo><select><template><textarea></textarea>shown</template>"
          + "</select></foo>" },
        { "<foo><select><template><select><option>shown</option></select>"
          + "</template></select>hidden",
          "<foo><select><template><select><option>shown</option></select>"
          + "</template></select></foo>" },
        // The nested select start is ignored after closing the outer one; it
        // cannot hide the surrounding option from the option that follows.
        { "<foo><template><option><select><select><option>",
          "<foo><template><option><select></select></option>"
          + "<option></option></template></foo>" },
        // The outer select is likewise out of scope when containment implies
        // an inner select for an option below another template descendant.
        { "<foo><select><template><u><option>shown",
          "<foo><select><template><u><select><option>shown</option>"
          + "</select></u></template></select></foo>" },
    };
    for (String[] c : scopedByTemplate) {
      assertRoundTripAndBalanced(keptTemplate, c[0], c[1]);
    }

    // Table and MathML-looking starts are ignored by an output parser in
    // select mode, so the later option still closes the earlier option.
    PolicyFactory ignoredSelectStarts = new HtmlPolicyBuilder()
        .allowElements("foo", "select", "option", "math", "mtext", "table")
        .allowWithoutAttributes(
            "foo", "select", "option", "math", "mtext", "table")
        .disallowTextIn("foo").toFactory();
    assertRoundTripAndBalanced(
        ignoredSelectStarts,
        "<foo><option><math><mtext><mtext><table><option>",
        "<foo><select><option><math><mtext><mtext><table></table>"
        + "</mtext></mtext></math></option><option></option></select>"
        + "</foo>");

    // The output name decides.  A custom element mapped to input exits the
    // select; an input mapped to a div is ignored there like any other child.
    PolicyFactory mappedToInput = new HtmlPolicyBuilder()
        .allowElements("foo", "select", "option", "input", "b")
        .allowElements((name, attrs) -> "input", "bar")
        .allowWithoutAttributes("bar", "input")
        .disallowTextIn("foo").toFactory();
    assertRoundTripAndBalanced(
        mappedToInput,
        "<foo><select><option>safe<bar>hidden</bar><b>shown</b>hidden",
        "<foo><select><option>safe</option></select><input />"
        + "<b>shown</b></foo>");
    PolicyFactory mappedFromInput = new HtmlPolicyBuilder()
        .allowElements("foo", "select", "option", "div", "b")
        .allowElements((name, attrs) -> "div", "input")
        .allowWithoutAttributes("input")
        .disallowTextIn("foo").toFactory();
    assertRoundTripAndBalanced(
        mappedFromInput,
        "<foo><select><option>safe<input>kept<b>shown</b></select>",
        "<foo><select><option>safe<div></div>kept<b>shown</b></option>"
        + "</select></foo>");
  }

  /**
   * The synthetic item nests nothing in the output, so it does not consume
   * the nesting budget.  Counting it made the second pass over
   * {@code <select><li>x</li></select>} near the limit drop the li the first
   * pass had emitted: the explicit ul of the second pass implied the item,
   * where the li of the first pass had implied only the ul.
   */
  @Test
  void testSelectContentAtTheNestingLimitRoundTrips() throws Exception {
    String[] names = { "div", "select", "svg", "ul", "li", "b" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    String[] inners = {
        "<select>x</select>", "<select><svg>x</svg></select>",
        "<select><li>x</li></select>", "<select><ul><li>x</li></ul></select>",
        "<select><b>x</b></select>", "<select><div>x</div></select>",
        "<select><b>x</b></select>y",
    };
    for (String inner : inners) {
      for (int depth : new int[] { 252, 253, 254, 255, 256 }) {
        String label = inner + " at depth " + depth;
        String input = nest(inner, depth);
        String out = p.sanitize(input);
        String again = p.sanitize(out);
        assertEquals(out, again, label);
        assertEquals(parseAsBrowser(out), parseAsBrowser(again), label);
        assertTrue(out.contains("x"), label);
        if (depth <= 254) {
          // Everything fits, or only the li of a list the browser ignores
          // inside a select is dropped, so the output reads as the input.
          assertEquals(parseAsBrowser(input), parseAsBrowser(out), label);
        }
      }
    }
    // The li at the 256th level is emitted; one level deeper it is not, and
    // the text flattens into the list.  Both read back the same.
    assertEquals(
        nest("<select><ul><li>x</li></ul></select>", 253),
        p.sanitize(nest("<select><li>x</li></select>", 253)));
    assertEquals(
        nest("<select><ul></ul>x</select>", 254),
        p.sanitize(nest("<select><li>x</li></select>", 254)));
    // With the select itself at the limit, its item still holds the content
    // the child would have held, and the select is not closed for it.  The
    // limit check that refused the item here moved the text out of the
    // select while bare text stayed in.
    assertEquals(
        nest("<select>x</select>y", 255),
        p.sanitize(nest("<select><b>x</b></select>y", 255)));
    assertEquals(
        nest("<select>x</select>", 255),
        p.sanitize(nest("<select><div>x</div></select>", 255)));
  }

  /**
   * Item 9 of #492.  The containment metadata's select around a free option
   * or optgroup, and its list around a free list item, apply under any
   * container that is not one of the few that hold the element directly.
   * Those few were kept as a bit set only as long as its highest member,
   * and an ancestor past its end was read as one of them, so an option
   * under a span, a th or a ul, and a list item under a var, got no wrapper.
   * Under a ul the list's own item was implied instead, and the next pass,
   * seeing the option in that item, added the select: not a fixed point.
   * The table parts' wrappers keep the old reading, since the balancer
   * returns a part to a table in scope first and its handling of parts in
   * dropped tables was built on it.
   */
  @Test
  void testFreeWrappersApplyUnderEveryOtherContainer() throws Exception {
    String[] names = {
        "ul", "ol", "li", "select", "option", "optgroup", "table", "tbody",
        "tr", "td", "th", "span", "u", "var", "video", "tt", "div", "p", "b" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    String[][] cases = {
        // Containers whose element index is past the wrapper's set.
        { "<ul><option>x", "<ul><li><select><option>x</option></select></li></ul>" },
        { "<ul><optgroup>x",
          "<ul><li><select><optgroup>x</optgroup></select></li></ul>" },
        { "<span><option>x", "<span><select><option>x</option></select></span>" },
        { "<u><optgroup>x", "<u><select><optgroup>x</optgroup></select></u>" },
        { "<var><li>x", "<var><ul><li>x</li></ul></var>" },
        { "<video><li>x", "<video><ul><li>x</li></ul></video>" },
        { "<table><th><option>x",
          "<table><tbody><tr><th><select><option>x</option></select></th></tr>"
          + "</tbody></table>" },
        { "<table><td>x<option>y",
          "<table><tbody><tr><td>x<select><option>y</option></select></td>"
          + "</tr></tbody></table>" },
        { "<ul><li>x</li><option>y",
          "<ul><li>x</li><li><select><option>y</option></select></li></ul>" },
        // Containers before it, and the containers that hold the element
        // directly, are as they were.
        { "<div><option>x", "<div><select><option>x</option></select></div>" },
        { "<u><li>x", "<u><ul><li>x</li></ul></u>" },
        { "<ul><li>x", "<ul><li>x</li></ul>" },
        { "<select><option>x", "<select><option>x</option></select>" },
        { "<select><optgroup><option>x",
          "<select><optgroup><option>x</option></optgroup></select>" },
        { "<table><tr><td>x",
          "<table><tbody><tr><td>x</td></tr></tbody></table>" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    // The issue's shape: the option's cell is dropped by the policy, and
    // an optgroup beside it, or in the cell's place, gets its select too.
    PolicyFactory noTable = new HtmlPolicyBuilder()
        .allowElements("select", "option", "optgroup", "p", "b", "div", "ul",
            "li")
        .allowWithoutAttributes("select", "option", "optgroup", "p", "b",
            "div", "ul", "li")
        .toFactory();
    String[][] dropped = {
        { "<table><th><option>tail", "<select><option>tail</option></select>" },
        { "<table><th><optgroup>tail",
          "<select><optgroup>tail</optgroup></select>" },
        { "<table><tr><td><optgroup>a</optgroup><option>b",
          "<select><optgroup>a</optgroup><option>b</option></select>" },
        { "<td><optgroup>tail", "<select><optgroup>tail</optgroup></select>" },
        { "<table><td><ul><optgroup>x",
          "<ul><li><select><optgroup>x</optgroup></select></li></ul>" },
    };
    for (String[] c : dropped) {
      assertRoundTripAndBalanced(noTable, c[0], c[1]);
    }
    // With the table kept and only the cell dropped, the option's select
    // lands where a browser foster-parents one written in a row: before the
    // table, not inside the row.
    PolicyFactory noCell = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "select", "option",
            "optgroup")
        .allowWithoutAttributes("table", "tbody", "tr", "td", "select",
            "option", "optgroup")
        .toFactory();
    String[][] droppedCell = {
        { "<table><th><option>tail",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><option>tail</option></select>" },
        { "<table><th><optgroup>tail",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><optgroup>tail</optgroup></select>" },
        { "<table><caption><option>tail",
          "<table></table><select><option>tail</option></select>" },
        { "<table><td><table><th><option>tail",
          "<table><tbody><tr><td><table><tbody><tr></tr></tbody></table>"
          + "<select><option>tail</option></select></td></tr></tbody></table>" },
        // The balancer closes a table it pushes content out of, as it does
        // for text, so the cell after the option opens a new one.
        { "<table><th><option>a</option></th><td>b",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><option>a</option></select>"
          + "<table><tbody><tr><td>b</td></tr></tbody></table>" },
        // The dropped cell still closes what it holds at its end tag: text
        // after it is not the option's.
        { "<table><th><option>a</th>b",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><option>a</option></select>b" },
        // Dropped elements between the cell and the option, of any name,
        // change nothing: the output's row is what holds the option.
        { "<table><th><p><option>a</p></th>b",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><option>a</option></select>b" },
        { "<table><th><b><i><optgroup>a",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><optgroup>a</optgroup></select>" },
        { "<table><th><template><option>a",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><option>a</option></select>" },
    };
    for (String[] c : droppedCell) {
      assertRoundTripAndBalanced(noCell, c[0], c[1]);
      // The select is not in table structure in the output's browser tree.
      String parent = browserParentOf(noCell.sanitize(c[0]), "select");
      assertTrue(
          "".equals(parent) || "td".equals(parent), c[0] + " -> " + parent);
    }
    // A kept element around the table holds the select; a kept formatting
    // element inside the dropped cell is pushed out with it; a row holding
    // the option directly is closed and the next row opens a new table.
    String[] names3 = {
        "table", "tbody", "tr", "td", "select", "option", "div", "b" };
    PolicyFactory noCellDiv = new HtmlPolicyBuilder()
        .allowElements(names3).allowWithoutAttributes(names3).toFactory();
    String[][] around = {
        { "<div><table><th><option>x",
          "<div><table><tbody><tr></tr></tbody></table>"
          + "<select><option>x</option></select></div>" },
        { "<table><th><b><option>x</b>y</th>z",
          "<table><tbody><tr></tr></tbody></table>"
          + "<b><select><option>x</option></select></b>yz" },
        { "<table><tr><option>x</option></tr><tr><td>y",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><option>x</option></select>"
          + "<table><tbody><tr><td>y</td></tr></tbody></table>" },
    };
    for (String[] c : around) {
      assertRoundTripAndBalanced(noCellDiv, c[0], c[1]);
    }
    assertEquals(
        "div", browserParentOf(noCellDiv.sanitize("<div><table><th><option>x"),
        "select"));
    // Hostile content around the wrapper is still removed, with the link
    // allowed so that its URL is what the policy judges.
    PolicyFactory withLinks = p.and(new HtmlPolicyBuilder()
        .allowElements("a").allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols().allowWithoutAttributes("a")
        .toFactory());
    assertRoundTripAndBalanced(
        withLinks,
        "<span><option onmouseover=alert(1)>x</option>"
        + "<a href=javascript:alert(1)>y</a><a href=https://e/>z</a></span>",
        "<span><select><option>x</option><a>y</a>"
        + "<a href=\"https://e/\">z</a></select></span>");
    String[][] hostile = {
        { "<span><option onmouseover=alert(1)>x</option>"
          + "<a href=javascript:alert(1)>y</a></span>",
          "<span><select><option>x</option>y</select></span>" },
        { "<var><li onclick=alert(1)><img src=x onerror=alert(1)>x",
          "<var><ul><li>x</li></ul></var>" },
        { "<table><th><option>x</option></th></tr></table>"
          + "<script>alert(1)</script>y",
          "<table><tbody><tr><th><select><option>x</option></select></th>"
          + "</tr></tbody></table>y" },
        // The style inside an option is text there, as CVE-2021-42575 requires,
        // with or without the select around it.
        { "<u><option>x<style>*{}</style>y",
          "<u><select><option>x*{}y</option></select></u>" },
    };
    for (String[] c : hostile) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertFalse(p.sanitize(c[0]).contains("alert"), c[0]);
    }
  }

  /**
   * Items 9 and 2 of #492.  A template holds an option directly, as a
   * browser's does, so no select is implied for one there.  A template the
   * policy dropped or renamed establishes none in the output, though: the
   * option is judged where the template was, or in what it became, and gets
   * its select there; inside table structure the select is pushed out of the
   * table, as a browser foster-parents one written in a row.
   */
  @Test
  void testOptionUnderDroppedTemplateGetsItsSelect() throws Exception {
    String[] names = {
        "u", "table", "tbody", "tr", "td", "select", "option", "optgroup" };
    PolicyFactory noTemplate = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    String[][] dropped = {
        { "<u><template><option>x", "<u><select><option>x</option></select></u>" },
        { "<u><template><optgroup>x",
          "<u><select><optgroup>x</optgroup></select></u>" },
        { "<table><template><option>x",
          "<table></table><select><option>x</option></select>" },
        { "<table><tr><template><option>x",
          "<table><tbody><tr></tr></tbody></table>"
          + "<select><option>x</option></select>" },
        { "<table><td><template><option>x",
          "<table><tbody><tr><td><select><option>x</option></select></td></tr>"
          + "</tbody></table>" },
        { "<table><template><option>a</option></template><tr><td>b",
          "<table></table><select><option>a</option></select>"
          + "<table><tbody><tr><td>b</td></tr></tbody></table>" },
        // Hostile content in the option's place is still removed.  The
        // script inside the option is text there, as CVE-2021-42575 requires
        // of a literal-content element in a select, with or without the
        // template.
        { "<u><template><option onclick=alert(1)>x<script>alert(1)</script>y",
          "<u><select><option>xalert(1)y</option></select></u>" },
        { "<table><template><option>x<img src=x onerror=alert(1)>",
          "<table></table><select><option>x</option></select>" },
    };
    for (String[] c : dropped) {
      assertRoundTripAndBalanced(noTemplate, c[0], c[1]);
      String out = noTemplate.sanitize(c[0]);
      assertFalse(
          out.contains("<script") || out.contains("onclick")
          || out.contains("onerror") || out.contains("<img"),
          out);
      String parent = browserParentOf(out, "select");
      assertTrue(
          "".equals(parent) || "td".equals(parent) || "u".equals(parent),
          c[0] + " -> " + parent);
    }
    // A template the policy renames is the option's container in the
    // output, and holds no option directly; renamed into table structure it
    // cannot hold the select either, which is pushed out of it.
    PolicyFactory renamed = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names)
        .allowElements(
            new ElementPolicy() {
              public String apply(String elementName, List<String> attrs) {
                return "u";
              }
            },
            "template")
        .toFactory();
    assertRoundTripAndBalanced(
        renamed, "<u><template><option>x",
        "<u><u><select><option>x</option></select></u></u>");
    PolicyFactory renamedToTable = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names)
        .allowElements(
            new ElementPolicy() {
              public String apply(String elementName, List<String> attrs) {
                return "table";
              }
            },
            "template")
        .toFactory();
    assertRoundTripAndBalanced(
        renamedToTable, "<u><template><option>x",
        "<u><table></table><select><option>x</option></select></u>");
    // With the cell dropped as well, the select is pushed out of the table
    // that remains.
    PolicyFactory noCellNoTemplate = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "select", "option")
        .allowWithoutAttributes("table", "tbody", "tr", "select", "option")
        .toFactory();
    assertRoundTripAndBalanced(
        noCellNoTemplate, "<table><td><template><option>x",
        "<table><tbody><tr></tr></tbody></table>"
        + "<select><option>x</option></select>");
    // Under a select, the template sits above the select's own logical
    // list item, which has no output; the option's judgment stops there.
    String[][] inSelect = {
        { "<select><template><option>x",
          "<select><template><option>x</option></template></select>" },
        { "<select><optgroup><template><option>x",
          "<select><optgroup><template><option>x</option></template>"
          + "</optgroup></select>" },
    };
    PolicyFactory pOnly = new HtmlPolicyBuilder().allowElements("p")
        .toFactory();
    PolicyFactory selectOnly = new HtmlPolicyBuilder()
        .allowElements("select", "option").toFactory();
    for (String[] c : inSelect) {
      assertRoundTripAndBalanced(pOnly, c[0], "x");
      assertRoundTripAndBalanced(
          selectOnly, c[0], "<select><option>x</option></select>");
      assertRoundTripAndBalanced(
          Sanitizers.BLOCKS.and(Sanitizers.TABLES), c[0], "x");
    }
    // A template the policy keeps still holds the option directly.
    PolicyFactory withTemplate = new HtmlPolicyBuilder()
        .allowElements("u", "template", "select", "option")
        .toFactory();
    assertRoundTripAndBalanced(
        withTemplate, "<u><template><option>x",
        "<u><template><option>x</option></template></u>");
  }

  /**
   * Item 8 of #492.  A browser's list item start tag closes an open list
   * item before it inserts the new one, walking down its stack past the
   * formatting elements open inside that item, so the two items are
   * siblings and the formatting is reconstructed inside the second.  The
   * containment metadata answered the open formatting element with a fresh
   * list inside it instead, and each item after the first nested one level
   * deeper.  The walk stops at the elements the parsing algorithm calls
   * special, other than {@code address}, {@code div} and {@code p}.
   */
  @Test
  void testListItemStartClosesTheOpenItemThroughFormatting() throws Exception {
    String[] names = {
        "ul", "ol", "li", "b", "i", "a", "span", "div", "p", "h1", "form",
        "table", "tbody", "tr", "td", "template" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names)
        .allowAttributes("href").onElements("a").allowStandardUrlProtocols()
        .toFactory();
    // Each output parses to the browser tree of its input.
    String[][] faithful = {
        { "<ul><li><b>x<li>y",
          "<ul><li><b>x</b></li><li><b>y</b></li></ul>" },
        { "<ul><li><b><i>x<li>y",
          "<ul><li><b><i>x</i></b></li><li><b><i>y</i></b></li></ul>" },
        { "<ul><li><b>x<li>y<li>z",
          "<ul><li><b>x</b></li><li><b>y</b></li><li><b>z</b></li></ul>" },
        { "<ol><li><b>x<li>y</b>z",
          "<ol><li><b>x</b></li><li><b>y</b>z</li></ol>" },
        // The rule steps over address, div and p, and over anything that is
        // not special at all.
        { "<ul><li><div>d<li>y",
          "<ul><li><div>d</div></li><li>y</li></ul>" },
        { "<ul><li><p>p<li>y", "<ul><li><p>p</p></li><li>y</li></ul>" },
        { "<ul><li><span>s<li>y",
          "<ul><li><span>s</span></li><li>y</li></ul>" },
        { "<ul><li><b>x<div>d<li>y",
          "<ul><li><b>x<div>d</div></b></li><li><b>y</b></li></ul>" },
        // Formatting the input closed is not resumed, and an item with none
        // open was already closed by the containment rules.
        { "<ul><li><b>x</b><li>y", "<ul><li><b>x</b></li><li>y</li></ul>" },
        { "<ul><li>x<li>y", "<ul><li>x</li><li>y</li></ul>" },
        // A list inside the item is special, so the walk stops there and the
        // new item goes into that list, as it does in a browser.
        { "<ul><li><b>x<ul><li>y",
          "<ul><li><b>x<ul><li>y</li></ul></b></li></ul>" },
    };
    for (String[] c : faithful) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }
    // Hostile content around the item is still removed.  The tree is the
    // input's but for the attributes the policy dropped, so a link resumed
    // inside the new item carries no URL, as a resumed element carries none
    // anywhere else.
    String[][] hostile = {
        { "<ul><li><a href=javascript:alert(1)>x<li>y",
          "<ul><li><a>x</a></li><li><a>y</a></li></ul>" },
        { "<ul><li><b onmouseover=alert(1)>x<li>y",
          "<ul><li><b>x</b></li><li><b>y</b></li></ul>" },
        { "<ul><li><a href=\"https://e/\">x<li>y",
          "<ul><li><a href=\"https://e/\">x</a></li><li><a>y</a></li></ul>" },
    };
    for (String[] c : hostile) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertFalse(p.sanitize(c[0]).contains("alert"), c[0]);
    }
    // A script between the items is text the policy removes, and the item
    // still closes.
    assertRoundTripAndBalanced(
        p, "<ul><li><b>x<li><script>alert(1)</script>y",
        "<ul><li><b>x</b></li><li><b>y</b></li></ul>");
    // An element the parsing algorithm calls special, other than the three
    // the rule steps over, stops the walk: the item stays open and the new
    // one goes inside it, where a browser puts it too.  A browser needs no
    // list around an item, and this receiver never emits one without.
    String[][] barriers = {
        { "<ul><li><h1>h<li>y",
          "<ul><li><h1>h<ul><li>y</li></ul></h1></li></ul>" },
        { "<ul><li><form>f<li>y",
          "<ul><li><form>f<ul><li>y</li></ul></form></li></ul>" },
        { "<ul><li><template><li>y",
          "<ul><li><template><ul><li>y</li></ul></template></li></ul>" },
    };
    for (String[] c : barriers) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    // A table this receiver closed in the output to put the item in front
    // of it bounds nothing a browser reading that output can see, so the
    // item closes.  A browser reading the input keeps the item open and
    // foster-parents the new one into it; the output would not say so.
    assertRoundTripAndBalanced(
        p, "<ul><li><b>x<table><li>y",
        "<ul><li><b>x<table></table></b></li><li><b>y</b></li></ul>");
    // Formatting is not reconstructed inside an element whose content the
    // lexer reads as text: a browser reconstructs it around that element,
    // and a tag written inside it would come out as its text.  It resumes
    // for the text that follows the element, as a browser reconstructs it
    // there.
    String[] rawNames = {
        "ul", "li", "em", "span", "textarea", "style", "x-y", "textArea" };
    PolicyFactory raw = new HtmlPolicyBuilder()
        .allowElements(rawNames).allowWithoutAttributes(rawNames)
        .allowTextIn("style", "textarea").toFactory();
    String[][] rawText = {
        { "<span><li><em>x<li><textarea>tail",
          "<span><ul><li><em>x</em></li><li><textarea>tail</textarea></li>"
          + "</ul></span>" },
        { "<span><li><em>x<li><style>tail",
          "<span><ul><li><em>x</em></li><li><style>tail</style></li></ul>"
          + "</span>" },
        // and again for the text that follows it, as a browser does.
        { "<span><li><em>x<li><textarea>tail</textarea>after",
          "<span><ul><li><em>x</em></li><li><textarea>tail</textarea>"
          + "<em>after</em></li></ul></span>" },
        // One forwarded under a name this receiver does not recognize, an
        // SVG-cased textArea, has no entry on the stack, and a browser
        // reading the output lowercases it and reads its content as text,
        // so nothing is resumed inside it, at any depth.
        { "<span><li><em>x<li><textArea>tail",
          "<span><ul><li><em>x</em></li><li><textArea>tail</textArea></li>"
          + "</ul></span>" },
        { "<span><li><em>x<li><x-y><textArea>tail",
          "<span><ul><li><em>x</em></li><li><x-y><textArea>tail</textArea>"
          + "</x-y></li></ul></span>" },
        { "<span><li><em>x<li><textArea><x-y>tail",
          "<span><ul><li><em>x</em></li><li><textArea><x-y>tail</x-y>"
          + "</textArea></li></ul></span>" },
        // Hostile content in that text stays text: the element the lexer
        // read as raw text is written back with its content escaped.
        { "<span><li><em>x<li><textarea>&lt;/textarea&gt;&lt;img src=x "
          + "onerror=alert(1)&gt;",
          "<span><ul><li><em>x</em></li><li><textarea>&lt;/textarea&gt;"
          + "&lt;img src&#61;x onerror&#61;alert(1)&gt;</textarea></li></ul>"
          + "</span>" },
        { "<span><li><em>x<li><style>&lt;/style&gt;&lt;script&gt;alert(1)"
          + "&lt;/script&gt;",
          "<span><ul><li><em>x</em></li><li><style>&lt;/style&gt;&lt;script"
          + "&gt;alert(1)&lt;/script&gt;</style></li></ul></span>" },
    };
    for (String[] c : rawText) {
      assertRoundTripAndBalanced(raw, c[0], c[1]);
      String out = raw.sanitize(c[0]);
      assertFalse(out.contains("<img") || out.contains("<script"), out);
    }
    // The elements a browser reads as text are siblings of the formatting
    // it reconstructs, so with the list written out the output parses to
    // the input's tree.
    assertRoundTripAndBalanced(
        raw, "<ul><li><em>x<li><textarea>tail</textarea>after",
        "<ul><li><em>x</em></li><li><textarea>tail</textarea>"
        + "<em>after</em></li></ul>");
    assertEquals(
        parseAsBrowser("<ul><li><em>x<li><textarea>tail</textarea>after"),
        parseAsBrowser(
            "<ul><li><em>x</em></li><li><textarea>tail</textarea>"
            + "<em>after</em></li></ul>"));
    // Formatting is reconstructed only where it needs no wrapper implied
    // under the container: after the items close, a list holds the style
    // directly, as a browser puts it there with no formatting around it.
    String[] listRaw = { "ul", "ol", "li", "b", "style", "script" };
    PolicyFactory listRawPolicy = new HtmlPolicyBuilder()
        .allowElements(listRaw).allowWithoutAttributes(listRaw)
        .allowTextIn("style", "script").toFactory();
    String[][] bareList = {
        { "<ul><li><b>x<li>y</li><style>s</style>",
          "<ul><li><b>x</b></li><li><b>y</b></li><style>s</style></ul>" },
        { "<ol><li><b>x<li>y</li><script>t</script>",
          "<ol><li><b>x</b></li><li><b>y</b></li><script>t</script></ol>" },
    };
    for (String[] c : bareList) {
      assertRoundTripAndBalanced(listRawPolicy, c[0], c[1]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }
    // One list item after another over the same open formatting element
    // keeps at most three of a name, as a browser's Noah's Ark clause
    // does, so the output stays a constant factor of the input.
    StringBuilder manyItems = new StringBuilder("<ul>");
    for (int i = 0; i < 400; ++i) { manyItems.append("<li><b>"); }
    String amplified = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING)
        .sanitize(manyItems.toString());
    assertTrue(
        amplified.length() < manyItems.length() * 8,
        "" + amplified.length() + " from " + manyItems.length());
    // An element the policy dropped bounds nothing in the output, so the
    // item closes there as it does on the output's own next pass.
    PolicyFactory itemsOnly = new HtmlPolicyBuilder()
        .allowElements("li", "div", "b").allowWithoutAttributes("li", "div", "b")
        .toFactory();
    assertRoundTripAndBalanced(
        itemsOnly, "<li><div><h1><li>", "<li><div></div></li><li></li>");
    assertRoundTripAndBalanced(
        itemsOnly, "<li><div><template><li>", "<li><div></div></li><li></li>");
    // A name the specification calls special but Chrome does not is not a
    // barrier here either, as testDialogElementCategoryIsNotReliedOn says.
    String[] dialogNames = { "ul", "li", "dialog", "b" };
    PolicyFactory dialogs = new HtmlPolicyBuilder()
        .allowElements(dialogNames).allowWithoutAttributes(dialogNames)
        .toFactory();
    assertRoundTripAndBalanced(
        dialogs, "<ul><li><dialog>d<li>y",
        "<ul><li><dialog>d</dialog></li><li>y</li></ul>");
    assertEquals(
        parseAsBrowser("<ul><li><dialog>d<li>y"),
        parseAsBrowser("<ul><li><dialog>d</dialog></li><li>y</li></ul>"));
    // The item a select keeps for content it cannot hold is none of the
    // input's, so an item written in a select is unaffected.
    String[] selectNames = { "select", "option", "ul", "li" };
    PolicyFactory selects = new HtmlPolicyBuilder()
        .allowElements(selectNames).allowWithoutAttributes(selectNames)
        .toFactory();
    assertRoundTripAndBalanced(
        selects, "<select>x<li>y", "<select>x</select><ul><li>y</li></ul>");
    assertRoundTripAndBalanced(
        selects, "<select><option>x<li>y",
        "<select><option>x<ul><li>y</li></ul></option></select>");
    // The issue's shape, and an item whose formatting the policy drops.
    PolicyFactory blocksFormatting =
        Sanitizers.BLOCKS.and(Sanitizers.FORMATTING);
    assertRoundTripAndBalanced(
        blocksFormatting, "<math><b>x</math><li>y<li>z",
        "<b>x</b><ul><li><b>y</b></li><li><b>z</b></li></ul>");
    assertRoundTripAndBalanced(
        blocksFormatting, "<ul><li><b>x<li>y</li></ul>after",
        "<ul><li><b>x</b></li><li><b>y</b></li></ul><b>after</b>");
    assertRoundTripAndBalanced(
        Sanitizers.BLOCKS, "<ul><li><b>x<li>y<li>z",
        "<ul><li>x</li><li>y</li><li>z</li></ul>");
  }

  /** The item-start walk keeps the output contexts that make it a fixed point. */
  @Test
  void testListItemStartKeepsSelectAndForeignOutputContexts() throws Exception {
    PolicyFactory droppedSelect = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "script")
        .allowWithoutAttributes("ul", "li", "script")
        .allowTextIn("script")
        .toFactory();
    assertRoundTripAndBalanced(
        droppedSelect,
        "<li><optgroup><li><script><hr>",
        "<ul><li><ul><li><script></script>&lt;hr&gt;</li></ul></li></ul>");

    // A breakout start has already popped the input's SVG root, but closing
    // the output item across that still-open root would turn foreign PCDATA
    // into HTML raw text.  Keep the stable foreign path, where hostile tags
    // remain escaped text rather than live markup.
    PolicyFactory foreignRaw = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "u", "label", "svg", "script", "style")
        .allowWithoutAttributes(
            "ul", "li", "u", "label", "svg", "script", "style")
        .allowTextIn("script", "style")
        .toFactory();
    String hostile =
        "<li><u><Svg><li><script></col><img src=x onerror=alert(1)></script>";
    String escaped =
        "<ul><li><u><svg><ul><li><script>&lt;/col&gt;&lt;img src&#61;x "
        + "onerror&#61;alert(1)&gt;</script></li></ul></svg></u></li></ul>";
    assertRoundTripAndBalanced(foreignRaw, hostile, escaped);
    assertFalse(foreignRaw.sanitize(hostile).contains("<img"));
    assertRoundTripAndBalanced(
        foreignRaw,
        "<li><label><svg><li><svg></svg><style></ul>",
        "<ul><li><label><svg><ul><li><svg></svg><style>&lt;/ul&gt;</style>"
        + "</li></ul></svg></label></li></ul>");

    // An open option does not keep an item open, so a browser closes the item.
    PolicyFactory itemsAndOptions = new HtmlPolicyBuilder()
        .allowElements("li", "option")
        .allowWithoutAttributes("li", "option")
        .toFactory();
    assertRoundTripAndBalanced(
        itemsAndOptions,
        "<ul><option></select><strong><textArea><li>",
        "<li><option></option></li><li></li>");
  }

  /**
   * Item 2 of #492.  A template holds a caption or column group directly,
   * so the containment metadata implies no table for one there.  A template
   * the policy dropped establishes no template in the output, though: the
   * caption landed where the template was, as an orphan that a browser
   * drops, and the next pass gave it its table.  Parts under a dropped
   * template are now judged where the template was.  The prepackaged
   * policies drop the template and, being allowed no `table` they did not
   * emit before, the output narrows to what the second pass already gave.
   */
  @Test
  void testTablePartUnderDroppedTemplateGetsItsTable() throws Exception {
    String[][] tables = {
        { "<template><ul><math><caption>TEXT",
          "<table><caption>TEXT</caption></table>" },
        { "<template><ul><svg><caption>TEXT",
          "<table><caption>TEXT</caption></table>" },
        { "<template><ul><math><colgroup>TEXT",
          "<table><colgroup></colgroup></table>TEXT" },
        { "<template><caption>TEXT", "<table><caption>TEXT</caption></table>" },
        { "<template><caption>TEXT</caption></template>after",
          "<table><caption>TEXT</caption></table>after" },
        { "<div><template><caption>TEXT",
          "<table><caption>TEXT</caption></table>" },
        // A cell already got its table there.
        { "<template><ul><math><td>TEXT",
          "<table><tbody><tr><td>TEXT</td></tr></tbody></table>" },
        // Hostile content in the caption's place is still removed.
        { "<template><caption><script>alert(1)</script>TEXT",
          "<table><caption>TEXT</caption></table>" },
        { "<template><ul><math><caption onclick=alert(1)>TEXT"
          + "<img src=x onerror=alert(1)>",
          "<table><caption>TEXT</caption></table>" },
    };
    for (String[] c : tables) {
      assertRoundTripAndBalanced(Sanitizers.TABLES, c[0], c[1]);
    }
    // A dropped template bounds no table scope in the output: a part under
    // it inside an open table returns to that table, closing a column
    // group, or comes out beside the table it was written in.
    String[][] inTable = {
        { "<table><colgroup><template><caption>x",
          "<table><colgroup></colgroup></table>"
          + "<table><caption>x</caption></table>" },
        // A col is held directly by a template too.
        { "<template><col>x", "<table><colgroup><col /></colgroup></table>x" },
        { "<template><ul><math><col>x",
          "<table><colgroup><col /></colgroup></table>x" },
        { "<template><colgroup onclick=alert(1)><col onclick=alert(1)>"
          + "<script>alert(1)</script>x",
          "<table><colgroup><col /></colgroup></table>x" },
    };
    for (String[] c : inTable) {
      assertRoundTripAndBalanced(Sanitizers.TABLES, c[0], c[1]);
      assertFalse(
          Sanitizers.TABLES.sanitize(c[0]).contains("alert"), c[0]);
    }
    // Text the policy disallows in the template is not the caption's, so
    // the caption a template holds keeps its own, as it does without one.
    PolicyFactory noTemplateText = new HtmlPolicyBuilder()
        .allowElements("table", "caption", "colgroup", "col")
        .disallowTextIn("template").toFactory();
    assertEquals(
        noTemplateText.sanitize("<caption>TEXT</caption>"),
        noTemplateText.sanitize("<template><caption>TEXT</caption></template>"));
    assertRoundTripAndBalanced(
        noTemplateText, "<template><caption>TEXT</caption></template>",
        "<table><caption>TEXT</caption></table>");
    // In a cell the part would end the cell, which may be one of the page, so
    // it is left out.  Its text stays.
    for (String part : new String[] {"caption", "colgroup", "col"}) {
      for (String cell : new String[] {"td", "th"}) {
        assertRoundTripAndBalanced(
            Sanitizers.TABLES,
            "<table><tr><" + cell + ">a<template><" + part + ">b</template>c",
            "<table><tbody><tr><" + cell + ">abc</" + cell
            + "></tr></tbody></table>");
      }
    }
    // In a section it stays in the table, and the next pass moves it.
    String inSection = "<table><tbody><template><colgroup>x";
    assertEquals(
        Sanitizers.TABLES.sanitize(inSection.replace("<template>", "")),
        Sanitizers.TABLES.sanitize(Sanitizers.TABLES.sanitize(inSection)));
    // The template's place is judged in the output: under a container the
    // policy drops, the caption gets its table there.  A formatting
    // element the policy keeps is the container in the output, and a
    // browser drops a caption written in one, so that shape is left as it
    // was, non-idempotent here as on its own.
    assertRoundTripAndBalanced(
        Sanitizers.TABLES, "<u><template><caption>TEXT",
        "<table><caption>TEXT</caption></table>");
    assertRoundTripAndBalanced(
        Sanitizers.TABLES, "<u><template><colgroup>TEXT",
        "<table><colgroup></colgroup></table>TEXT");
    // A policy that drops the caption itself still gets the part's table,
    // as it does for a bare caption without the template.
    PolicyFactory noCaption = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td", "u").toFactory();
    assertEquals(
        noCaption.sanitize("<caption>x"),
        noCaption.sanitize("<template><caption>x"));
    assertRoundTripAndBalanced(
        noCaption, "<template><caption>x", "<table></table>x");
    // With the list kept, the caption's table stands beside the list, as it
    // does for <ul><caption> without the template.
    assertRoundTripAndBalanced(
        Sanitizers.BLOCKS.and(Sanitizers.TABLES),
        "<template><ul><math><caption>TEXT",
        "<ul><li></li></ul><table><caption>TEXT</caption></table>");
    // A template the policy keeps still holds the caption directly, as a
    // browser does.
    PolicyFactory withTemplate = new HtmlPolicyBuilder()
        .allowElements("table", "caption", "colgroup", "template")
        .toFactory();
    assertRoundTripAndBalanced(
        withTemplate, "<template><caption>TEXT</caption></template>",
        "<template><caption>TEXT</caption></template>");
    assertEquals(
        parseAsBrowser("<template><caption>TEXT</caption></template>"),
        parseAsBrowser(
            withTemplate.sanitize("<template><caption>TEXT</caption></template>")));
  }

  /**
   * Item 1 of #492.  The list item the containment metadata implies for a
   * list's content landed inside a forwarded SVG or MathML root: the root
   * has no entry on the balancer's stack, so the text or foreign child inside
   * it was judged against the list below.  An li is a breakout name, so a
   * browser popped the root at the item and read the SVG textarea or a that
   * followed as an HTML element.  Content a browser inserts into a foreign
   * node, or into an integration point inside the root, is now neither
   * wrapped nor closed for by the HTML entries below the root.  The policy
   * also judges an element the output parser inserts as SVG or MathML as
   * one, so the text of a foreign tbody no longer depends on that item's
   * gate.
   */
  @Test
  void testForeignRootContentDoesNotGetTheListsImpliedItem()
      throws Exception {
    String[] names = {
        "ul", "ol", "li", "svg", "math", "textarea", "a", "mi", "mtext",
        "table", "tbody", "tr", "td", "b", "p", "div", "span",
        "foreignObject", "desc", "path", "select" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    // Each is its own output and parses to the tree a browser builds from
    // it, namespaces included.
    String[] faithful = {
        // The reproductions from the issue.
        "<ul><svg><textarea>x</textarea></svg></ul>",
        "<ul><svg><a>x</a></svg></ul>",
        "<ul><math><mi>x</mi></math></ul>",
        "<ul><svg><tbody>D</tbody></svg></ul>",
        // Text in the root itself, in an ordered list, after an item, in a
        // nested block, and in an integration point, with HTML inside it.
        "<ul><svg>x</svg></ul>",
        "<ul><math>x</math></ul>",
        "<ol><svg><textarea>x</textarea></svg></ol>",
        "<ul><li>a</li><svg><textarea>x</textarea></svg></ul>",
        "<div><ul><svg><textarea>x</textarea></svg></ul></div>",
        "<ul><svg><desc>x</desc></svg></ul>",
        "<ul><svg><foreignObject>x</foreignObject></svg></ul>",
        "<ul><svg><foreignObject><li>x</li></foreignObject></svg></ul>",
        "<ul><svg><foreignObject><p>a</p><div>b</div></foreignObject></svg>"
        + "</ul>",
        "<ol><math><mtext>x</mtext></math></ol>",
        "<ul><math><mi>x</mi>y</math></ul>",
        // Foreign children with HTML names, and text after one.
        "<ul><svg><a>x</a>y</svg></ul>",
        "<ul><svg><tr><td>x</td></tr></svg></ul>",
        "<ul><svg><select>x</select></svg></ul>",
        // Other HTML containers below the root: a paragraph, a link, a
        // cell, a select.
        "<p><svg><a>x</a></svg>y</p>",
        "<a><svg><a>x</a></svg></a>",
        "<table><tbody><tr><td>a<svg>x</svg>b</td></tr></tbody></table>",
        "<select><svg>x</svg></select>",
    };
    for (String c : faithful) {
      // Unchanged, so the output's browser tree is the input's, namespaces
      // included; the foreign children are pinned as foreign below.
      assertRoundTripAndBalanced(p, c, c);
    }
    assertForeignInOutput(
        p, "<ul><svg><textarea>x</textarea><a>y</a></svg></ul>",
        Arrays.asList("textarea", "a"));
    assertForeignInOutput(
        p, "<ul><math><mi>x</mi><mtext>y</mtext></math></ul>",
        Arrays.asList("mi", "mtext"));
    assertForeignInOutput(
        p, "<ul><svg><tr><td>x</td></tr></svg></ul>", Arrays.asList("tr", "td"));
    // Unclosed forms reach the same outputs, with the input's tree.
    String[][] unclosed = {
        { "<ul><svg><tbody>D", "<ul><svg><tbody>D</tbody></svg></ul>" },
        { "<svg><tbody>D", "<svg><tbody>D</tbody></svg>" },
        { "<ul><svg><foreignObject><p>a<div>b",
          "<ul><svg><foreignObject><p>a</p><div>b</div></foreignObject></svg>"
          + "</ul>" },
    };
    for (String[] c : unclosed) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertEquals(
          parseAsBrowserWithNamespaces(c[0]),
          parseAsBrowserWithNamespaces(c[1]), c[0]);
    }
    // Text after the root is the list's own content and gets the list's
    // item, as any text written directly in a list does.
    assertRoundTripAndBalanced(
        p, "<ul><svg>x</svg>y</ul>", "<ul><svg>x</svg><li>y</li></ul>");
    assertRoundTripAndBalanced(
        p, "<ul><svg><tbody>D</tbody>E</svg>F</ul>",
        "<ul><svg><tbody>D</tbody>E</svg><li>F</li></ul>");

    // Hostile content in those positions is still removed, and what is kept
    // stays in the namespace a browser gives it.
    String[][] hostile = {
        { "<ul><svg><a href=javascript:alert(1)>x</a></svg></ul>",
          "<ul><svg><a>x</a></svg></ul>" },
        { "<ul><svg onload=alert(1)><a>x</a></svg></ul>",
          "<ul><svg><a>x</a></svg></ul>" },
        { "<ul><math><mi onclick=alert(1)>x</mi></math></ul>",
          "<ul><math><mi>x</mi></math></ul>" },
        { "<ul><svg><foreignObject><iframe src=javascript:alert(1)></iframe>"
          + "x</foreignObject></svg></ul>",
          "<ul><svg><foreignObject>x</foreignObject></svg></ul>" },
        // A browser reads the SVG textarea's content as markup and the lexer
        // as text; escaped, it stays text either way.
        { "<ul><svg><textarea><b onmouseover=alert(1)>x</b></textarea></svg>"
          + "</ul>",
          "<ul><svg><textarea>&lt;b onmouseover&#61;alert(1)&gt;x&lt;/b&gt;"
          + "</textarea></svg></ul>" },
    };
    for (String[] c : hostile) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertFalse(p.sanitize(c[0]).contains("alert(1)>"), c[0]);
    }
    // A breakout inside the root is the list's content again: a browser pops
    // the root at the img, and the text after it gets the list's item as
    // text written in the list does.
    assertRoundTripAndBalanced(
        p, "<ul><svg><a>x</a><img src=x onerror=alert(1)>y</svg></ul>",
        "<ul><svg><a>x</a><li>y</li></svg></ul>");

    // The gate: a tbody the output parser inserts as an SVG element holds
    // text like any other foreign element, the author's disallowTextIn still
    // wins, an HTML table part still holds none, and style keeps its bar
    // wherever it is written.
    PolicyFactory noTbodyText = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names)
        .disallowTextIn("tbody").toFactory();
    assertEquals(
        "<svg><tbody></tbody></svg>", noTbodyText.sanitize("<svg><tbody>D"));
    assertEquals(
        "<ul><svg><tbody></tbody></svg></ul>",
        noTbodyText.sanitize("<ul><svg><tbody>D"));
    assertEquals(
        "<table><tbody></tbody></table>D", p.sanitize("<table><tbody>D"));
    String[] withStyle = { "ul", "li", "svg", "style" };
    PolicyFactory style = new HtmlPolicyBuilder()
        .allowElements(withStyle).allowWithoutAttributes(withStyle)
        .toFactory();
    assertEquals(
        "<svg><style></style></svg>",
        style.sanitize("<svg><style>*{color:red}</style>"));
    assertEquals(
        "<ul><svg><style></style></svg></ul>",
        style.sanitize("<ul><svg><style>*{}</style></svg></ul>"));
    // A dropped foreign tbody leaves its text in the root.  A dropped root
    // leaves the content in the list, where the item applies.
    String[] noTbody = { "ul", "li", "svg", "b" };
    PolicyFactory dropTbody = new HtmlPolicyBuilder()
        .allowElements(noTbody).allowWithoutAttributes(noTbody).toFactory();
    assertRoundTripAndBalanced(
        dropTbody, "<ul><svg><tbody>D", "<ul><svg>D</svg></ul>");
    String[] noSvg = { "ul", "li", "a", "textarea" };
    PolicyFactory dropSvg = new HtmlPolicyBuilder()
        .allowElements(noSvg).allowWithoutAttributes(noSvg).toFactory();
    assertRoundTripAndBalanced(
        dropSvg, "<ul><svg><textarea>x</textarea></svg></ul>",
        "<ul><li><textarea>x</textarea></li></ul>");
    assertRoundTripAndBalanced(
        dropSvg, "<ul><svg>x</svg></ul>", "<ul><li>x</li></ul>");
    // Nothing is implied, so a policy without li has nothing to report.
    final List<String> discarded = new ArrayList<>();
    HtmlChangeListener<Object> listener = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        discarded.add(elementName);
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        discarded.add(tagName);
      }
    };
    PolicyFactory ulSvg = new HtmlPolicyBuilder()
        .allowElements("ul", "svg", "textarea").toFactory();
    assertEquals(
        "<ul><svg><textarea>x</textarea></svg></ul>",
        ulSvg.sanitize(
            "<ul><svg><textarea>x</textarea></svg></ul>", listener, null));
    assertEquals(new ArrayList<String>(), discarded);
  }

  /**
   * The root is a boundary only while the output parser is still inside it.
   * A breakout element with a stack entry pops the root in both parsers, so
   * what follows it is HTML flow again and a link below the root is still
   * ended by a new link; a link inside an integration point, on the other
   * hand, is out of the outer link's scope, as it is for a browser's
   * adoption agency algorithm, and the formatting element around it is not
   * closed and reopened.  After a breakout out of an inner root only, the
   * next root out is the boundary.
   */
  @Test
  void testForeignRootBoundaryFollowsBreakouts() throws Exception {
    String[] names = {
        "a", "svg", "div", "p", "span", "b", "li", "ul", "foreignObject",
        "math", "option", "select" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names)
        .allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols().toFactory();
    // A breakout, then a link: the outer link ends, as on main.
    String[][] breakouts = {
        { "<a href=\"https://good/\"><svg><div>x<a href=\"https://evil/\">"
          + "click</a></div></svg></a>",
          "<a href=\"https://good/\"><svg><div>x</div></svg></a>"
          + "<a href=\"https://evil/\">click</a>" },
        { "<a href=\"https://good/\"><svg><p>x<a href=\"https://evil/\">"
          + "click</a></p></svg></a>",
          "<a href=\"https://good/\"><svg><p>x</p></svg></a>"
          + "<a href=\"https://evil/\">click</a>" },
        { "<a href=\"https://good/\"><svg><span>x<a href=\"https://evil/\">"
          + "click</a></span></svg></a>",
          "<a href=\"https://good/\"><svg><span>x</span></svg></a>"
          + "<a href=\"https://evil/\">click</a>" },
        { "<a href=\"https://good/\"><svg><b>x<a href=\"https://evil/\">"
          + "click</a></b></svg></a>",
          "<a href=\"https://good/\"><svg><b>x</b></svg></a>"
          + "<b><a href=\"https://evil/\">click</a></b>" },
        { "<p><svg><div>x", "<p><svg></svg></p><div>x</div>" },
    };
    for (String[] c : breakouts) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    // Inside an integration point, and after a breakout out of an inner
    // root only: the output parses to the input's tree.
    String[] faithful = {
        "<a><svg><foreignObject><b>x<a>y</a></b></foreignObject></svg></a>",
        "<a><svg><foreignObject><p>x<a>y</a></p></foreignObject></svg></a>",
        "<ul><svg><foreignObject><p>a<svg></svg></p><div>b</div>"
        + "</foreignObject></svg></ul>",
    };
    for (String c : faithful) {
      assertRoundTripAndBalanced(p, c, c);
    }
    assertRoundTripAndBalanced(
        p, "<ul><svg><foreignObject><p>a<svg><div>b",
        "<ul><svg><foreignObject><p>a<svg></svg></p><div>b</div>"
        + "</foreignObject></svg></ul>");
    assertEquals(
        parseAsBrowserWithNamespaces("<ul><svg><foreignObject><p>a<svg><div>b"),
        parseAsBrowserWithNamespaces(
            p.sanitize("<ul><svg><foreignObject><p>a<svg><div>b")));
    // A breakout directly in a nested root inside an integration point lands
    // at the integration point, inside the outer root, with no item from
    // the list below.
    String[] nested = {
        "<ul><svg><foreignObject><svg><div>b</div></svg></foreignObject>"
        + "</svg></ul>",
        "<ul><svg><foreignObject><b>x</b><svg><div>y</div></svg>"
        + "</foreignObject></svg></ul>",
    };
    for (String c : nested) {
      assertRoundTripAndBalanced(p, c, c);
    }
    // An option that is a foreign element gets no select: an SVG option is
    // not an HTML option.  One inside HTML at an integration point does,
    // and the list below the root implies nothing for it.
    String[][] options = {
        { "<svg><option>x</option></svg>", "<svg><option>x</option></svg>" },
        { "<ul><svg><option>x</option></svg></ul>",
          "<ul><svg><option>x</option></svg></ul>" },
        { "<ul><svg><foreignObject><b><option>x",
          "<ul><svg><foreignObject><b><select><option>x</option></select></b>"
          + "</foreignObject></svg></ul>" },
    };
    for (String[] c : options) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    assertForeignInOutput(
        p, "<ul><svg><option>x</option></svg></ul>", Arrays.asList("option"));
    assertTrue(
        parseAsBrowserWithNamespaces(
            p.sanitize("<ul><svg><foreignObject><b><option>x"))
        .contains("<select>"));
  }

  /**
   * A table part at an integration point that the policy dropped is HTML in
   * the input, where a browser ignores it, but its output would sit directly
   * in the foreign root.  An implied HTML table there would break out of the
   * root in the output parser and turn every following SVG or MathML sibling
   * into HTML.  The part is forwarded as the foreign element the output
   * parser makes of it instead.
   */
  @Test
  void testTablePartUnderDroppedIntegrationPointStaysForeign()
      throws Exception {
    String[] names = {
        "svg", "math", "tbody", "table", "a", "textarea", "tr", "td",
        "mtext", "ul", "li" };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    String[][] cases = {
        { "<svg><foreignObject><tbody></tbody></foreignObject><a>x</a>"
          + "<textarea>&lt;b&gt;y&lt;/b&gt;</textarea></svg>",
          "<svg><tbody></tbody><a>x</a><textarea>&lt;b&gt;y&lt;/b&gt;"
          + "</textarea></svg>" },
        { "<math><mi><tbody>x</tbody></mi><mtext>y</mtext></math>",
          "<math><tbody>x</tbody><mtext>y</mtext></math>" },
        { "<svg><foreignObject><tr><td>x</td></tr></foreignObject><a>y</a>"
          + "</svg>",
          "<svg><tr><td>x</td></tr><a>y</a></svg>" },
        { "<ul><svg><foreignObject><tbody>D</tbody></foreignObject></svg>"
          + "</ul>",
          "<ul><svg><tbody>D</tbody></svg></ul>" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      // The part and its siblings are foreign in the output's browser tree.
      assertForeignInOutput(p, c[0], foreignNamesIn(c[1]));
    }
    // The part's stray end tag does not lose the input parser its context,
    // so a foreign sibling under a list still gets no list item; an HTML
    // element between the dropped integration point and the part changes
    // nothing, since the output decides; and a hostile sibling stays text.
    String[] names2 = {
        "ul", "li", "svg", "tbody", "tr", "td", "a", "textarea", "section",
        "label" };
    PolicyFactory q = new HtmlPolicyBuilder()
        .allowElements(names2).allowWithoutAttributes(names2).toFactory();
    String[][] siblings = {
        { "<ul><svg><foreignObject><tbody>x</tbody></foreignObject><a>y</a>"
          + "</svg></ul>",
          "<ul><svg><tbody>x</tbody><a>y</a></svg></ul>" },
        { "<ul><svg><foreignObject><tr><td>x</td></tr></foreignObject>"
          + "<textarea>&lt;b&gt;z&lt;/b&gt;</textarea></svg></ul>",
          "<ul><svg><tr><td>x</td></tr><textarea>&lt;b&gt;z&lt;/b&gt;"
          + "</textarea></svg></ul>" },
        { "<svg><foreignObject><section><tbody>x</tbody></section>"
          + "</foreignObject><a>y</a></svg>",
          "<svg><section><tbody>x</tbody></section><a>y</a></svg>" },
        { "<svg><foreignObject><label><tr><td>x</td></tr></label>"
          + "</foreignObject><a>y</a></svg>",
          "<svg><label><tr><td>x</td></tr></label><a>y</a></svg>" },
        { "<ul><svg><foreignObject><tbody></tbody></foreignObject>"
          + "<textarea>&lt;img src=x onerror=alert(1)&gt;</textarea></svg></ul>",
          "<ul><svg><tbody></tbody><textarea>&lt;img src&#61;x onerror&#61;"
          + "alert(1)&gt;</textarea></svg></ul>" },
        // An HTML-named element at the dropped integration point is foreign
        // in the output, so it gets no list item either, and neither does
        // one inside a forwarded part.
        { "<ul><svg><foreignObject><textarea>x</textarea></foreignObject>"
          + "<a>y</a></svg></ul>",
          "<ul><svg><textarea>x</textarea><a>y</a></svg></ul>" },
        { "<ul><svg><foreignObject><tbody><a>y</a></tbody></foreignObject>"
          + "</svg></ul>",
          "<ul><svg><tbody><a>y</a></tbody></svg></ul>" },
        // The forwarded part's end tag pops an outer foreign node of the
        // same name through the integration point, as a browser's foreign
        // end-tag algorithm does, so the sibling after it is outside both.
        { "<svg><tbody><foreignObject><tbody>x</tbody><a>y</a></foreignObject>"
          + "</svg>",
          "<svg><tbody><tbody>x</tbody></tbody><a>y</a></svg>" },
    };
    for (String[] c : siblings) {
      assertRoundTripAndBalanced(q, c[0], c[1]);
      assertForeignInOutput(q, c[0], foreignNamesIn(c[1]));
      assertFalse(q.sanitize(c[0]).contains("<img"), c[0]);
    }
    // An option there is a foreign option: no select, and a fixed point.
    PolicyFactory r = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "svg", "tbody", "option", "select")
        .allowWithoutAttributes("ul", "li", "svg", "tbody", "option", "select")
        .toFactory();
    assertRoundTripAndBalanced(
        r,
        "<ul><svg><foreignObject><tbody><option>x</option></tbody>"
        + "</foreignObject></svg></ul>",
        "<ul><svg><tbody><option>x</option></tbody></svg></ul>");
    assertForeignInOutput(
        r, "<ul><svg><foreignObject><tbody><option>x</option></tbody>"
        + "</foreignObject></svg></ul>",
        Arrays.asList("tbody", "option"));
  }

  /**
   * The text gate's relaxation for foreign elements reaches exactly the
   * HTML names whose default is no text because a browser foster-parents
   * text out of them: the table parts.  A void name holds no text anywhere,
   * a breakout such as table is HTML in the output, and a literal-content
   * name keeps its bar.  Enumerated from the containment metadata so that
   * regenerating the tables cannot widen it unnoticed.
   */
  @Test
  void testOnlyTablePartsKeepTextAsForeignElements() {
    HtmlElementTables tables = HtmlElementTables.get();
    List<String> relaxed = new ArrayList<>();
    for (int i = 0, n = tables.nElementTypes(); i < n; ++i) {
      if (tables.canContainPlainText(i)) { continue; }
      String name = tables.canonNameForIndex(i);
      for (String root : new String[] { "svg", "math" }) {
        PolicyFactory p = new HtmlPolicyBuilder()
            .allowElements(root, name).allowWithoutAttributes(root, name)
            .toFactory();
        String out = p.sanitize(
            "<" + root + "><" + name + ">D</" + name + "></" + root + ">");
        if (out.startsWith("<" + root + "><" + name + ">D")) {
          relaxed.add(root + ":" + name);
        }
      }
    }
    assertEquals(
        Arrays.asList(
            "svg:colgroup", "math:colgroup", "svg:tbody", "math:tbody",
            "svg:tfoot", "math:tfoot", "svg:thead", "math:thead",
            "svg:tr", "math:tr"),
        relaxed);
  }

  /**
   * A foreign root that HTML rules foster-parent out of a table is dropped
   * or renamed by the policy, and holds an element the policy keeps but this
   * receiver does not recognize.  That child was judged a foreign breakout
   * beside the pushed-out table and suppressed with everything in it, though
   * with no foreign root in the output there is nothing to break out of: it
   * is ordinary HTML beside the table, like its siblings, and lands where a
   * browser puts the root.
   */
  @Test
  void testChildrenOfADroppedForeignRootBesideATableAreKept()
      throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "table", "tbody", "tfoot", "tr", "td", "colgroup", "col",
            "o:p", "foo", "b", "div")
        .toFactory();
    String before = "<table><tbody><tr></tr></tbody></table>";
    String after = "<table><tbody><tr><td>y</td></tr></tbody></table>";
    String[][] cases = {
        { "<table><tr><svg><o:p>x</o:p></svg><td>y",
          before + "<o:p>x</o:p>" + after },
        { "<table><tr><math><foo>x</foo></math><td>y",
          before + "<foo>x</foo>" + after },
        { "<table><tr><svg><g><foo>x</foo></g></svg><td>y",
          before + "<foo>x</foo>" + after },
        { "<table><tr><svg><foo>x</foo></svg><b>q</b><td>y",
          before + "<foo>x</foo><b>q</b>" + after },
        { "<table><tr><svg><foo><b>x</b></foo></svg><td>y",
          before + "<foo><b>x</b></foo>" + after },
        { "<table><tr><svg><foo>x", before + "<foo>x</foo>" },
        { "<table><svg><o:p>tail", "<table></table><o:p>tail</o:p>" },
        { "<table><tfoot><svg><o:p>tail</o:p></svg><tr><td>y",
          "<table><tfoot></tfoot></table><o:p>tail</o:p>"
          + "<table><tfoot><tr><td>y</td></tr></tfoot></table>" },
        { "<table><tr><svg><o:p onclick=alert(1)>x</o:p></svg><td>y",
          before + "<o:p>x</o:p>" + after },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    // The same when the root is renamed to an HTML element.
    PolicyFactory renamed = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "o:p", "div")
        .allowElements((name, attrs) -> "div", "svg")
        .toFactory();
    assertRoundTripAndBalanced(
        renamed, "<table><tr><svg><o:p>x</o:p></svg><td>y",
        before + "<div><o:p>x</o:p></div>" + after);
    // A root the policy keeps still carries its children with it.
    PolicyFactory kept = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "svg", "foo", "b")
        .toFactory();
    assertRoundTripAndBalanced(
        kept, "<table><tr><svg><foo>x</foo></svg><td>y",
        before + "<svg><foo>x</foo></svg>" + after);
  }

  /**
   * A table the policy drops inside an SVG or MathML integration point has
   * its rows and cells suppressed, since a browser reading the output drops
   * them there, but their text still goes where the browser puts it.  The
   * policy's fail-closed rule for text in a suppressed table part, meant for
   * the renderer's lexical SVG nesting left open after an emitted breakout,
   * also fired inside an integration point, where the root is still on the
   * browser's stack and HTML rules apply, and deleted the cell text.
   */
  @Test
  void testCellTextOfADroppedTableInAnIntegrationPointIsKept()
      throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "foreignObject", "desc", "math", "mtext",
            "form", "tbody", "tr", "td", "p", "b", "div")
        .toFactory();
    String[][] cases = {
        { "<svg><foreignObject><table><form><tr><td>y</td></tr></table>",
          "<svg><foreignObject><form>y</form></foreignObject></svg>" },
        { "<svg><foreignObject><table><form>y<tr><td>z",
          "<svg><foreignObject><form>yz</form></foreignObject></svg>" },
        { "<svg><foreignObject><table><tbody><form><tr><td>y",
          "<svg><foreignObject><form>y</form></foreignObject></svg>" },
        { "<svg><foreignObject><table><tr><form><td>y</td></tr></table>z",
          "<svg><foreignObject><form>yz</form></foreignObject></svg>" },
        { "<svg><desc><table><form><tr><td>y",
          "<svg><desc><form>y</form></desc></svg>" },
        { "<math><mtext><table><form><tr><td>y</td></tr></table>",
          "<math><mtext><form>y</form></mtext></math>" },
        { "<svg><foreignObject><table><form><tr><td>y</td></tr></table>"
          + "</foreignObject></svg><p>after</p>",
          "<svg><foreignObject><form>y</form></foreignObject></svg>"
          + "<p>after</p>" },
        { "<svg><foreignObject><table><form action=x onsubmit=alert(1)>"
          + "<tr><td><p>para</p></td></tr></table>",
          "<svg><foreignObject><form><p>para</p></form></foreignObject>"
          + "</svg>" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    // Outside an integration point the parts themselves survive, as before.
    assertRoundTripAndBalanced(
        p, "<div><table><form><tr><td>y</td></tr></table>",
        "<div><form><tbody><tr><td>y</td></tr></tbody></form></div>");
    // A table the policy keeps is unchanged: the form is inserted and
    // popped in the table, as a browser does, and the cell keeps its text.
    PolicyFactory tables = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "foreignObject", "table", "form", "tbody", "tr", "td")
        .toFactory();
    String input = "<svg><foreignObject><table><form><tr><td>y</td></tr>"
        + "</table>";
    String out = "<svg><foreignObject><table><form></form><tbody><tr><td>y"
        + "</td></tr></tbody></table></foreignObject></svg>";
    assertRoundTripAndBalanced(tables, input, out);
    assertEquals(parseAsBrowser(input), parseAsBrowser(out), input);
  }

  /** An ignored second form must not make text after a dropped table vanish. */
  @Test
  void testTextAfterDroppedTableWithIgnoredSecondFormIsKept()
      throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "foreignObject", "math", "mtext", "form", "tr", "td",
            "p", "b")
        .allowAttributes("id").onElements("form")
        .toFactory();
    String[][] cases = {
        {
          "<svg><foreignObject><table><form id=a><tr><form id=r>"
          + "<td>y</td></tr></table>z",
          "<svg><foreignObject><form id=\"a\">yz</form>"
          + "</foreignObject></svg>",
        },
        {
          "<math><mtext><table><form id=a><tr><form id=r>"
          + "<td>y</td></tr></table>z",
          "<math><mtext><form id=\"a\">yz</form></mtext></math>",
        },
        {
          "<svg><foreignObject><table><form id=a><tr><form id=r></form>"
          + "<td>y</td></tr></table>z",
          "<svg><foreignObject><form id=\"a\"></form>yz"
          + "</foreignObject></svg>",
        },
        {
          "<svg><foreignObject><table><form id=a onsubmit=alert(1)>"
          + "<tr><form id=r onclick=alert(1)><td>"
          + "<p onclick=alert(1)>y<img src=x onerror=alert(1)></p>"
          + "</td></tr></table>z<script>alert(1)</script>",
          "<svg><foreignObject><form id=\"a\"><p>y</p>z</form>"
          + "</foreignObject></svg>",
        },
        {
          "<svg><foreignObject><table><form id=a><tr><form id=r>"
          + "<td><b>y</b></td></tr></table>z",
          "<svg><foreignObject><form id=\"a\"><b>y</b>z</form>"
          + "</foreignObject></svg>",
        },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertFalse(p.sanitize(c[0]).contains("alert"), c[0]);
    }
  }

  /** An ignored form must not expose parts of the table that contains it. */
  @Test
  void testIgnoredSecondFormDoesNotExposeDroppedTableParts()
      throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "foreignObject", "desc", "math", "mtext", "form",
            "tbody", "tr", "td", "p", "b", "div")
        .disallowTextIn("form")
        .toFactory();
    String[][] cases = {
        {
          "<svg><foreignObject><table><form><table></form><form><thead>"
          + "<tr><td>tail</td></tr></thead></table>z",
          "<svg><foreignObject><form></form></foreignObject></svg>",
        },
        {
          "<table><template><form><p><math><label><caption><mtext>"
          + "<form><mtext><td>tail",
          "<form><p><math><mtext><mtext>tail</mtext></mtext></math>"
          + "</p></form>",
        },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
  }

  /**
   * Formatting closed by a foreign or unrecognized end tag resumes around
   * later content, as a browser reconstructs it.  It was resumed for a tag
   * the resumed element cannot hold directly: for a list item the element
   * went inside the list implied for the item and a second list was implied
   * inside it, so {@code <math><b>x</math><li>y</li>} became
   * {@code <b>x</b><ul><b><ul><li>y</li></ul></b></ul>} under
   * {@code Sanitizers.BLOCKS} and grew another item on the next pass.  An
   * element that would need a wrapper implied inside it now stays queued for
   * the content inside the tag, where a browser reconstructs it.
   */
  @Test
  void testFormattingIsNotResumedAroundAWrapperImpliedForTheNextTag()
      throws Exception {
    PolicyFactory blocks = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING);
    String[][] published = {
        { "<math><b>x</math><li>y</li>", "<b>x</b><ul><li><b>y</b></li></ul>" },
        { "<math><b>x</math><li>y</li><li>z</li>",
          "<b>x</b><ul><li><b>y</b></li><li><b>z</b></li></ul>" },
        { "<math><i><b>x</math><li>y",
          "<i><b>x</b></i><ul><li><i><b>y</b></i></li></ul>" },
        { "<math><b onclick=alert(1)>x</math><li onclick=alert(1)>y",
          "<b>x</b><ul><li><b>y</b></li></ul>" },
        // The same rule for a list item that closes the item before it,
        // which was not a fixed point before either.
        { "<ol><li><b>x</li><li>y</li></ol>",
          "<ol><li><b>x</b></li><li><b>y</b></li></ol>" },
    };
    for (String[] c : published) {
      assertRoundTripAndBalanced(blocks, c[0], c[1]);
    }
    assertEquals(
        parseAsBrowser("<ol><li><b>x</li><li>y</li></ol>"),
        parseAsBrowser(blocks.sanitize("<ol><li><b>x</li><li>y</li></ol>")));
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "math", "foo", "b", "i", "ul", "li", "dt", "p",
            "select", "option", "hr", "table", "tbody", "tr", "td")
        .toFactory();
    String[][] cases = {
        { "<svg><b></svg><li>x", "<svg><b></b></svg><ul><li><b>x</b></li></ul>" },
        { "<foo><b>x</foo><li>y", "<foo><b>x</b></foo><ul><li><b>y</b></li></ul>" },
        { "<ul><li><b>x</li><li>y", "<ul><li><b>x</b></li><li><b>y</b></li></ul>" },
        { "<foo><b>x</foo><option>y",
          "<foo><b>x</b></foo><select><option><b>y</b></option></select>" },
        { "<foo><b>x</foo><td>y",
          "<foo><b>x</b></foo>"
          + "<table><tbody><tr><td><b>y</b></td></tr></tbody></table>" },
        // An element that holds the tag directly still resumes around it.
        { "<foo><b>x</foo><p>y</p>z", "<foo><b>x</b></foo><b><p>y</p>z</b>" },
        { "<foo><b>x</foo><dt>y", "<foo><b>x</b></foo><b><dt>y</dt></b>" },
        { "<foo><b><i>x</foo>y<hr>z",
          "<foo><b><i>x</i></b></foo><b><i>y<hr />z</i></b>" },
        // Nothing to resume once the formatting element closed itself.
        { "<b><foo>x</foo></b><li>y", "<b><foo>x</foo></b><ul><li>y</li></ul>" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    for (String input : new String[] {
        "<ul><li><b>x</li><li>y", "<foo><b><i>x</foo>y<hr>z" }) {
      assertEquals(parseAsBrowser(input), parseAsBrowser(p.sanitize(input)));
    }
  }

  /**
   * The policy keeps a logical entry for every element it drops, including
   * unknown tags, and that stack is not bounded by the nesting limit.  Its
   * check of whether a form start is in a table scope walked the whole stack
   * from the top, and the balancer asks it for every recognized start tag,
   * so a run of unclosed unknown tags followed by ordinary markup was
   * quadratic: 128,000 {@code <foo>} then 128,000 {@code <li>} took twelve
   * seconds where main takes 42 ms.  The names that decide the check are now
   * indexed, so the walk is bounded by the emitted depth.  Both cases below
   * exceed the timeout several times over on the old scan.
   */
  @Test
  void testRecognizedTagsAfterARunOfUnrecognizedTagsAreLinear()
      throws Exception {
    PolicyFactory p = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING)
        .and(Sanitizers.LINKS).and(Sanitizers.TABLES);
    final int n = 200_000;
    final String unknowns = stringRepeatedTimes("<foo>", n);
    final String items = unknowns + stringRepeatedTimes("<li>", n);
    assertEquals(
        "<ul>" + stringRepeatedTimes("<li></li>", n) + "</ul>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> p.sanitize(items)),
        "list items after unknown tags");
    final String options = stringRepeatedTimes("<my-widget>", n)
        + stringRepeatedTimes("<option>x</option>", n);
    assertEquals(
        stringRepeatedTimes("x", n),
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> p.sanitize(options)),
        "options after unknown tags");
    PolicyFactory inputPolicy = new HtmlPolicyBuilder()
        .allowElements("input").allowWithoutAttributes("input").toFactory();
    final String inputs = unknowns + stringRepeatedTimes("<input>", n);
    assertEquals(
        stringRepeatedTimes("<input />", n),
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> inputPolicy.sanitize(inputs)),
        "select-exit starts after unknown tags");
    // The scope check itself still answers as before, across a run of
    // dropped unknown tags: a form directly in a table is popped at once,
    // one inside a cell is an ordinary container.
    PolicyFactory forms = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "form", "select",
            "option")
        .toFactory();
    assertRoundTripAndBalanced(
        forms,
        stringRepeatedTimes("<foo>", 300) + "<table><form>x<tr><td>y",
        "<table><form></form></table>x"
        + "<table><tbody><tr><td>y</td></tr></tbody></table>");
    assertRoundTripAndBalanced(
        forms,
        stringRepeatedTimes("<foo>", 300)
        + "<table><tr><td><select><form>x</form></select></td></tr></table>",
        "<table><tbody><tr><td><select><form>x</form></select></td></tr>"
        + "</tbody></table>");
  }

  /**
   * Item 3 of #492.  A form written in a table the balancer implied is
   * inserted and popped by that table's rules, but a browser reading the
   * input sees no table and leaves the form open.  When the table is closed
   * to put later text beside it, the form's text policy must therefore stay
   * in force until an effective form end tag.
   */
  @Test
  void testRetiredImpliedTableFormKeepsItsTextPolicy()
      throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "form")
        .disallowTextIn("form")
        .toFactory();
    String tableAndEmptyForm =
        "<table><tbody><form></form></tbody></table>";
    String[][] cases = {
        { "<tbody><form>B", tableAndEmptyForm },
        { "<tr><form>B",
          "<table><tbody><tr><form></form></tr></tbody></table>" },
        { "<colgroup><form>B", "<table><form></form></table>" },
        { "<thead><form>B", "<table><form></form></table>" },
        { "<tfoot><form>B", "<table><form></form></table>" },
        { "<caption><form>B", "<table><form></form></table>" },
        { "<th><form>B",
          "<table><tbody><tr><form></form></tr></tbody></table>" },
        { "<td><form>B",
          "<table><tbody><tr><td><form></form></td></tr></tbody></table>" },
        // A descendant the policy drops does not hide the form's gate.
        { "<tbody><form><p>B", tableAndEmptyForm },
        { "<tbody><form><my-widget>B", tableAndEmptyForm },
        // The form end restores the gate outside it; a stray row-group end
        // does not end the form a browser opened without a table.
        { "<tbody><form>B</form>C", tableAndEmptyForm + "C" },
        { "<tbody><form>B</tbody>C", tableAndEmptyForm },
        // Tags, attributes, raw-text bodies and encoded markup cannot use
        // the retired output context to surface hostile text or markup.
        { "<tbody><form action=javascript:alert(1) onsubmit=alert(2)>"
          + "B<script>alert(3)</script><img src=x onerror=alert(4)>"
          + "&lt;img src=x onerror=alert(5)&gt;",
          tableAndEmptyForm },
        // A table the author supplied is a negative control: a browser pops
        // the form there too, so the foster-parented text is not form text.
        { "<table><tbody><form>B", tableAndEmptyForm + "B" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
      assertFalse(p.sanitize(c[0]).contains("alert"), c[0]);
    }

    // disallowTextIn applies to a named input element even when the policy
    // drops that element itself.
    PolicyFactory droppedForm = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td")
        .disallowTextIn("form")
        .toFactory();
    assertRoundTripAndBalanced(
        droppedForm, "<tbody><form>B",
        "<table><tbody></tbody></table>");
    assertRoundTripAndBalanced(
        droppedForm, "<tbody><form>B</form>C",
        "<table><tbody></tbody></table>C");

    final List<String> discarded = new ArrayList<>();
    HtmlChangeListener<Object> listener = new HtmlChangeListener<Object>() {
      public void discardedTag(Object context, String elementName) {
        discarded.add(elementName);
      }

      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {
        // Not under test.
      }
    };
    assertEquals(tableAndEmptyForm, p.sanitize("<tbody><form>B", listener, null));
    assertEquals(Arrays.asList(), discarded);
  }

  /** Kept descendants and template contents retain their own text policy. */
  @Test
  void testRetiredImpliedTableFormUsesTheNearestOutputTextPolicy()
      throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "table", "tbody", "tr", "td", "form", "template", "b",
            "div", "p", "select", "option", "object", "svg")
        .disallowTextIn("form")
        .toFactory();
    String prefix = "<table><tbody><form></form></tbody></table>";
    String[][] cases = {
        { "<tbody><form><b>B</b>C", prefix + "<b>B</b>" },
        { "<tbody><form>B<b>x</b></form>C", prefix + "<b>x</b>C" },
        { "<tbody><form>B<b>x</form>y</b>C", prefix + "<b>xy</b>C" },
        // A retained template has a separate contents document: its text is
        // not direct text in the outer form, while C is.
        { "<tbody><form><template><b>B</b></template>C",
          "<table><tbody><form></form><template><b>B</b></template>"
          + "</tbody></table>" },
        { "<tbody><form><template><form>B</form>C</template>D",
          "<table><tbody><form></form><template><form></form>C</template>"
          + "</tbody></table>" },
        // An effective end tag may remove the form from the middle of the
        // logical policy stack without closing a retained descendant.
        { "<tbody><form><b>B</form>C</b>D", prefix + "<b>BC</b>D" },
        { "<tbody><form>B<svg></form></svg>D", prefix + "<svg></svg>D" },
        // A form end behind a real table or cell scope boundary is ignored;
        // later direct text therefore remains governed by the form.
        { "<tbody><form>A<table></form>B</table>C",
          prefix + "<table></table>" },
        { "<tbody><form>A<table><tr><td></form>B</td></tr></table>C",
          prefix + "<table><tbody><tr><td>B</td></tr></tbody></table>" },
        { "<tbody><form>A<my-widget><object></form>B</object>C",
          prefix + "<object>B</object>" },
        // Formatting around the implied table is still the nearest retained
        // output context for its text.  Its end exposes the form's gate for C.
        { "<b><tbody><form>B</b>C", "<b>" + prefix + "B</b>" },
        // In select and template modes the input form does not establish this
        // retired context, so their text is not removed by the form's rule.
        { "<select><tbody><form>B</select>C",
          "<select>" + prefix + "BC</select>" },
        { "<template><tbody><form>B</template>C",
          "<template>" + prefix + "B</template>C" },
        // Closing the real input ancestor ends the logical form too; the
        // later text must not stay behind a latched policy gate.
        { "<div><tbody><form>B</div>C</div>D",
          "<div>" + prefix + "</div>CD" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }

    PolicyFactory droppedTemplate = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "form")
        .disallowTextIn("form")
        .toFactory();
    assertRoundTripAndBalanced(
        droppedTemplate, "<tbody><form><template>B</template>C", prefix);

    PolicyFactory textAllowed = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "form")
        .toFactory();
    assertRoundTripAndBalanced(
        textAllowed, "<tbody><form>B", prefix + "B");

    PolicyFactory droppedAncestor = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "form", "b")
        .disallowTextIn("form")
        .toFactory();
    assertRoundTripAndBalanced(
        droppedAncestor, "<b><div><tbody><form>A</div>B</b>C",
        "<b>" + prefix + "AB</b>C");
    assertRoundTripAndBalanced(
        droppedAncestor, "<select><tbody><form>B</select>C",
        prefix + "BC");
    // The parser-context check is not a text gate: an explicit select end or
    // a select-exit start makes the following form effective again.
    assertRoundTripAndBalanced(
        droppedAncestor, "<select><tbody></select><form>B</form>C",
        prefix + "C");
    assertRoundTripAndBalanced(
        droppedAncestor, "<select><tbody><input><form>B</form>C",
        "<table><tbody></tbody></table><form></form>C");
    assertRoundTripAndBalanced(
        droppedAncestor, "<select><tbody><select><form>B</form>C",
        "<table><tbody></tbody></table><form></form>C");
    assertRoundTripAndBalanced(
        droppedAncestor, "<template><tbody><form>B</template>C",
        prefix + "BC");
  }

  /** The retired form's ordinary stack gate makes each text run constant-time. */
  @Test
  void testRetiredImpliedTableFormTextIsLinear() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "form")
        .disallowTextIn("form")
        .toFactory();
    final int n = 600_000;
    String input = "<tbody><form>B" + stringRepeatedTimes("<zz>t", n);
    assertEquals(
        "<table><tbody><form></form></tbody></table>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> p.sanitize(input)));
  }

  /**
   * A table part that produces no browser node, whether the policy suppresses
   * it or it is serialized outside a physical table, sends its text to the
   * nearest real output element.  Text the policy disallows there stays out.
   * The part's own explicit gate still applies, and a table renamed to a
   * container that holds text keeps the text of its suppressed cells.
   */
  @Test
  void testTablePartTextFollowsTheGateOfWhereItLands()
      throws Exception {
    HtmlPolicyBuilder base = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "foreignObject", "desc", "math", "mtext",
            "form", "tbody", "tr", "td", "p", "b", "div");
    PolicyFactory noTextInForms = base.disallowTextIn("form").toFactory();
    String issueInput =
        "<ul><mtext><option><Svg></select><FORM><td>hidden";
    String[][] cases = {
        { issueInput,
          "<mtext><svg></svg><form><tbody><tr><td></td></tr></tbody>"
          + "</form></mtext>" },
        { "<form><td>hidden",
          "<form><tbody><tr><td></td></tr></tbody></form>" },
        { "<form><td><b>shown</b>hidden",
          "<form><tbody><tr><td><b>shown</b></td></tr></tbody></form>" },
        // A foreign element with the same local name is a real container.
        { "<form><svg><tbody>shown</tbody></svg>hidden",
          "<form><svg><tbody>shown</tbody></svg></form>" },
        { "<svg><foreignObject><table><form><tr><td>y",
          "<svg><foreignObject><form></form></foreignObject></svg>" },
        { "<svg><foreignObject><table><form><tr><td><p>y</p>z",
          "<svg><foreignObject><form><p>y</p></form></foreignObject></svg>" },
        { "<math><mtext><table><form><tr><td>y</td></tr></table>",
          "<math><mtext><form></form></mtext></math>" },
        { "<svg><foreignObject><table><form><tr><td><b>y</b>",
          "<svg><foreignObject><form><b>y</b></form></foreignObject></svg>" },
        // These tags are serialized, but a browser ignores them without a
        // physical table, so their text lands directly in the form.
        { "<div><table><form><tr><td>y",
          "<div><form><tbody><tr><td></td></tr></tbody></form></div>" },
        { "<form>y<b>z</b></form>", "<form><b>z</b></form>" },
        // Reduced probe cases: bare table parts must not move later text on a
        // second pass, whether its fixed point is outside the parts or in a
        // standalone HTML integration point.
        { "<th>tail", "<tbody><tr></tr></tbody>tail" },
        { "<tr><hr><foreignObject>tail",
          "<tbody><tr></tr></tbody><foreignObject>tail</foreignObject>" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(noTextInForms, c[0], c[1]);
    }
    assertEquals("", textOf(parseAsBrowser(noTextInForms.sanitize(issueInput))));
    assertEquals(
        "shown",
        textOf(parseAsBrowser(
            noTextInForms.sanitize("<form><td><b>shown</b>hidden"))));
    // So is a cell when the output has a physical table for it.
    PolicyFactory physicalTable = new HtmlPolicyBuilder()
        .allowElements("form", "table", "tbody", "tr", "td")
        .disallowTextIn("form").toFactory();
    assertRoundTripAndBalanced(
        physicalTable,
        "<form><table><td>shown</td></table>hidden",
        "<form><table><tbody><tr><td>shown</td></tr></tbody></table></form>");
    PolicyFactory renamed = new HtmlPolicyBuilder()
        .allowElements("form", "tbody", "tr", "td", "div")
        .allowElements((name, attrs) -> "div", "table")
        .allowAttributes("id").onElements("form")
        .toFactory();
    assertRoundTripAndBalanced(
        renamed, "<table><form id=a></form><tr><td>y</td></tr></table>",
        "<div><form id=\"a\"></form>y</div>");
    // A part that writes no tag still applies its own gate, as on main: the
    // author disallowed text in cells, and the text is in one in the input.
    PolicyFactory noTextInCells = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "foreignObject", "form", "tbody", "tr", "td", "div")
        .disallowTextIn("td").toFactory();
    assertRoundTripAndBalanced(
        noTextInCells, "<svg><foreignObject><table><form><tr><td>y",
        "<svg><foreignObject><form></form></foreignObject></svg>");
    assertRoundTripAndBalanced(
        noTextInCells, "<div><table><form><tr><td>y",
        "<div><form><tbody><tr><td></td></tr></tbody></form></div>");
    assertRoundTripAndBalanced(
        noTextInCells, "<template><form><tbody><form>tail",
        "<form><tbody></tbody>tail</form>");

    PolicyFactory renamedPart = new HtmlPolicyBuilder()
        .allowElements("div")
        .allowElements((name, attrs) -> "div", "td")
        .toFactory();
    assertRoundTripAndBalanced(
        renamedPart, "<td>shown", "<div>shown</div>");
  }

  /**
   * A formatting element closed with an earlier container is queued to
   * resume around later content, as a browser reconstructs its active
   * formatting elements.  A browser also drops such an element from that list
   * when its own end tag arrives, and drops a link when the next link starts,
   * so neither is reconstructed afterwards; the queue now forgets them too.
   * Before, {@code <math><b>x</math></b><li>y</li>} bolded {@code y} and
   * {@code <foo><a href=x>x</foo><li><a href=y>y</a>z} linked {@code z}.
   */
  @Test
  void testQueuedFormattingIsForgottenByItsEndTagOrByANewLink()
      throws Exception {
    PolicyFactory blocks = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING);
    assertRoundTripAndBalanced(
        blocks, "<math><b>x</math></b><li>y</li>",
        "<b>x</b><ul><li>y</li></ul>");
    assertRoundTripAndBalanced(
        blocks, "<math><b>x</math><li>y</li></b>z",
        "<b>x</b><ul><li><b>y</b></li><li>z</li></ul>");
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("foo", "b", "i", "div", "p", "ul", "li", "a")
        .allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols()
        .toFactory();
    String[][] cases = {
        { "<foo><b>x</foo></b>y", "<foo><b>x</b></foo>y" },
        { "<div><b>x</div></b><p>y</p>", "<div><b>x</b></div><p>y</p>" },
        { "<foo><a href=x>x</foo><li><a href=y>y</a>z",
          "<foo><a href=\"x\">x</a></foo><ul><li><a href=\"y\">y</a>z</li>"
          + "</ul>" },
        // An end tag for another element leaves the queue alone.
        { "<foo><b>x</foo></i>y", "<foo><b>x</b></foo><b>y</b>" },
    };
    for (String[] c : cases) {
      assertRoundTripAndBalanced(p, c[0], c[1]);
    }
    for (String input : new String[] {
        "<foo><b>x</foo></b>y", "<div><b>x</div></b><p>y</p>" }) {
      assertEquals(parseAsBrowser(input), parseAsBrowser(p.sanitize(input)),
          input);
    }
  }

  /** Each cell used to open a table, tbody and row inside the one before. */
  @Test
  void testTablePartsEmittedAsTablesDoNotNestInEachOther() {
    String[] parts = {"table", "tbody", "thead", "tr", "td"};
    String[] repeated = {"<td>x", "<tr>x", "<tbody><td>x", "<table><tr>x"};
    for (String from : parts) {
      for (String to : parts) {
        if (from.equals(to)) { continue; }
        PolicyFactory p = new HtmlPolicyBuilder()
            .allowElements(parts)
            .allowElements((name, attrs) -> to, from)
            .toFactory();
        for (String s : repeated) {
          String html = repeat(s, 400);
          int length = p.sanitize(html).length();
          assertTrue(
              length < 15 * html.length(),
              from + " as " + to + ": " + s + " " + length);
        }
      }
    }
  }

  @Test
  void testPreprocessorMayPassAListOfFixedSize() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href", "target").onElements("a")
        .allowStandardUrlProtocols()
        .requireRelNofollowOnLinks()
        .withPreprocessor(r -> new HtmlStreamEventReceiverWrapper(r) {
          @Override
          public void openTag(String elementName, List<String> attrs) {
            super.openTag(
                elementName,
                Collections.unmodifiableList(new ArrayList<>(attrs)));
          }
        })
        .toFactory();
    assertEquals("x", p.sanitize("<a href=javascript:x>x</a>"));
    assertEquals(
        "<a href=\"/y\" rel=\"nofollow\">x</a>",
        p.sanitize("<a href=/y onclick=z>x</a>"));
  }

  /** The policy can be used without the parser and the tag balancer. */
  @Test
  void testCallerOfAPolicyMayPassAListOfFixedSize() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href").onElements("a")
        .allowStandardUrlProtocols()
        .toFactory();
    HtmlChangeListener<Object> listener = new HtmlChangeListener<Object>() {
      @Override
      public void discardedTag(Object context, String elementName) {}
      @Override
      public void discardedAttributes(
          Object context, String tagName, String... attributeNames) {}
    };
    for (int i = 0; i < 2; ++i) {
      StringBuilder out = new StringBuilder();
      HtmlStreamEventReceiver renderer =
          HtmlStreamRenderer.create(out, Handler.DO_NOTHING);
      HtmlStreamEventReceiver policy = i == 0
          ? p.apply(renderer) : p.apply(renderer, listener, "context");
      policy.openDocument();
      policy.openTag("a", Arrays.asList("href", "javascript:x"));
      policy.text("x");
      policy.closeTag("a");
      policy.openTag(
          "a",
          Collections.unmodifiableList(
              Arrays.asList("href", "/y", "onclick", "z")));
      policy.text("y");
      policy.closeTag("a");
      policy.closeDocument();
      assertEquals("x<a href=\"/y\">y</a>", out.toString());
    }
  }

  private static final PolicyFactory BR_POLICY = new HtmlPolicyBuilder()
      .allowElements(
          "a", "b", "br", "div", "p", "ul", "li", "table", "tbody", "tr", "td",
          "select", "option", "svg", "g", "desc", "foreignObject", "math", "mi",
          "mrow", "annotation-xml")
      .allowAttributes("class", "encoding").globally()
      .toFactory();

  /** A browser reads the end tag as a start tag without attributes. */
  @Test
  void testBrEndTagIsALineBreak() throws Exception {
    String[][] cases = {
        { "a</br>b", "a<br />b" },
        { "a</BR>b", "a<br />b" },
        { "a</br >b", "a<br />b" },
        { "a</br/>b", "a<br />b" },
        { "a</br class=x title='>'>b", "a<br />b" },
        { "<b class=x>a</br>b</b>", "<b class=\"x\">a<br />b</b>" },
        { "a<br></br>b", "a<br /><br />b" },
        { "a<br class=x></br>b", "a<br class=\"x\" /><br />b" },
        // Not tags, or not br.
        { "a</br", "a" }, { "a</br class='x>b", "a" },
        { "a</ br>b", "ab" }, { "a</bra>b", "ab" },
    };
    for (String[] c : cases) {
      assertEquals(c[1], BR_POLICY.sanitize(c[0]), c[0]);
      assertEquals(parseAsBrowser(c[0]), parseAsBrowser(c[1]), c[0]);
    }
    assertEquals(
        "ab", new HtmlPolicyBuilder().toFactory().sanitize("a</br>b"));
  }

  /**
   * Wherever it stands, the end tag does what the start tag does.  In SVG and
   * MathML both end the foreign content first.
   */
  @Test
  void testBrEndTagIsLikeTheStartTagEverywhere() throws Exception {
    String[] contexts = {
        "<p>a@b</p>c", "<ul>@<li>a@b</ul>", "<div>@</div>@", "@@",
        "<b><p>a</b>@b", "<a class=x>a<div>@</a>b",
        "<table>@<tr>@<td>a@b</td>@</tr></table>@",
        "<svg>@a</svg>b", "<svg><g>@<g>a</g></g></svg>b",
        "<svg><foreignObject><p>b@</p></foreignObject><g/></svg>c",
        "<math>@a</math>b", "<math><mrow>@c</mrow></math>",
        "<math><annotation-xml>@</annotation-xml></math>",
        "<svg>@<g/>a<style><b>x</b></style>",
    };
    for (String context : contexts) {
      String start = context.replace("@", "<br>");
      String end = context.replace("@", "</br>");
      assertEquals(BR_POLICY.sanitize(start), BR_POLICY.sanitize(end), end);
      assertEquals(
          parseAsBrowserWithNamespaces(start),
          parseAsBrowserWithNamespaces(end), end);
    }
    // Right inside an integration point nothing ends.  The parser used here
    // is older than that rule for end tags.
    for (String context : new String[] {
        "<svg><desc>a@b</desc><g/></svg>c",
        "<svg><foreignObject>a@<p>b@</foreignObject><g/></svg>c",
        "<svg><foreignObject><svg><g>@</g></svg></foreignObject><g/></svg>",
        "<math><mrow><mi>a@b</mi>@c</mrow></math>",
        "<math><annotation-xml encoding=text/html>a@b</annotation-xml></math>",
        }) {
      String start = context.replace("@", "<br>");
      String end = context.replace("@", "</br>");
      assertEquals(BR_POLICY.sanitize(start), BR_POLICY.sanitize(end), end);
    }
    for (String input : new String[] {
        "<svg><g></br>a</g></svg>", "<math><mrow></br>a</mrow></math>" }) {
      assertEquals(
          parseAsBrowserWithNamespaces(input),
          parseAsBrowserWithNamespaces(BR_POLICY.sanitize(input)), input);
    }

    long seed = Long.getLong("junit.seed", System.currentTimeMillis());
    Random rnd = new Random(seed);
    String[] parts = {
        "@", "@", "@", "a", "<p>", "</p>", "<b>", "</b>", "<div>", "</div>",
        "<ul>", "<li>", "</ul>", "<table>", "<tr>", "<td>", "</table>",
        "<select>", "<option>", "</select>", "<svg>", "<g>", "<g/>", "</g>",
        "<desc>", "<foreignObject>", "</foreignObject>", "</svg>", "<math>",
        "<mi>", "</mi>", "</math>", "<style><g></style>",
        "<title><p></title>", "<script></script>" };
    for (int run = 0; run < 20000; ++run) {
      StringBuilder start = new StringBuilder();
      StringBuilder end = new StringBuilder();
      for (int i = 2 + rnd.nextInt(12); --i >= 0;) {
        String part = parts[rnd.nextInt(parts.length)];
        start.append(part.equals("@") ? "<br>" : part);
        end.append(part.equals("@") ? "</br>" : part);
      }
      assertEquals(
          BR_POLICY.sanitize(start.toString()),
          BR_POLICY.sanitize(end.toString()), end + " seed " + seed);
    }
  }

  /** Policies may edit the list they get, and each tag has its own. */
  @Test
  void testBrEndTagHandsOutAMutableAttributeList() {
    List<List<String>> lists = new ArrayList<>();
    StringBuilder events = new StringBuilder();
    HtmlSanitizer.sanitize(
        "<br id=1></br id=2></br><br id=3>",
        new HtmlPolicyBuilder().allowElements("br").build(
            HtmlStreamRenderer.create(new StringBuilder(), Handler.DO_NOTHING)),
        r -> new HtmlStreamEventReceiverWrapper(r) {
          @Override
          public void openTag(String elementName, List<String> attrs) {
            events.append('<').append(elementName).append(attrs).append('>');
            attrs.add("class");
            attrs.add("x");
            attrs.remove(0);
            attrs.add(0, "title");
            for (List<String> list : lists) { assertFalse(list == attrs); }
            if (events.indexOf("[]") >= 0) { lists.add(attrs); }
            super.openTag(elementName, new ArrayList<>(attrs));
          }

          @Override
          public void closeTag(String elementName) {
            events.append("</").append(elementName).append('>');
            super.closeTag(elementName);
          }
        });
    assertEquals("<br[id, 1]><br[]><br[]><br[id, 3]>", events.toString());

    PolicyFactory adds = new HtmlPolicyBuilder()
        .allowElements(
            (elementName, attrs) -> {
              attrs.add("class");
              attrs.add("x");
              return elementName;
            }, "br")
        .toFactory();
    assertEquals(
        "<br class=\"x\" /><br class=\"x\" />", adds.sanitize("</br></br>"));
  }

  @Test
  void testManyBrEndTagsInLinearTime() {
    final int n = 300000;
    String out = assertTimeoutPreemptively(
        Duration.ofSeconds(20),
        () -> BR_POLICY.sanitize(repeat("</br>", n)));
    assertTrue(repeat("<br />", n).equals(out));
    out = assertTimeoutPreemptively(
        Duration.ofSeconds(20),
        () -> BR_POLICY.sanitize(repeat("<svg></br>", n)));
    assertTrue(BR_POLICY.sanitize(repeat("<svg><br>", n)).equals(out));
  }

  /** A space ends an unquoted value, whatever name comes after it. */
  @Test
  void testUnquotedAttributeValueEndsAtSpace() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a", "img", "iframe", "p")
        .allowAttributes("href", "src", "title", "class", "allowfullscreen")
        .globally().allowStandardUrlProtocols().toFactory();
    String[][] cases = {
        { "<img src=/a.png alt>", "<img src=\"/a.png\" />" },
        { "<a href=/x download>x</a>", "<a href=\"/x\">x</a>" },
        { "<iframe src=/x\nallowfullscreen></iframe>",
          "<iframe src=\"/x\" allowfullscreen=\"allowfullscreen\"></iframe>" },
        { "<p title=foo bar>x</p>", "<p title=\"foo\">x</p>" },
        { "<p title=foo bar class=c>x</p>",
          "<p title=\"foo\" class=\"c\">x</p>" },
        { "<p title=foo bar baz = d class=c>x</p>",
          "<p title=\"foo\" class=\"c\">x</p>" },
        { "<p title=a/b'c\"d class=c>x</p>",
          "<p title=\"a/b&#39;c&#34;d\" class=\"c\">x</p>" },
        // The space before a value is not part of it.
        { "<p title= foo class=c>x</p>",
          "<p title=\"foo\" class=\"c\">x</p>" },
        { "<a href=javascript: alert(1)>x</a>", "x" },
        { "<a title=x onclick=alert(1) href=/x onfocus>x</a>",
          "<a title=\"x\" href=\"/x\">x</a>" },
        { "<p title=foo onclick>x</p>", "<p title=\"foo\">x</p>" },
    };
    for (String[] c : cases) { assertEquals(c[1], p.sanitize(c[0]), c[0]); }

    // Linear, and no name is lost.
    int n = 1 << 17;
    StringBuilder many = new StringBuilder("<p title=x");
    for (int i = 0; i < n; ++i) { many.append(" y"); }
    String input = many.append(" class=c>x</p>").toString();
    assertEquals("<p title=\"x\" class=\"c\">x</p>",
        assertTimeoutPreemptively(Duration.ofSeconds(20),
            () -> p.sanitize(input)));
  }

  /** A bare attribute is empty, unless its presence is all that counts. */
  @Test
  void testAttributeWithoutValue() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a", "img", "input", "video", "div")
        .allowWithoutAttributes("a", "img", "input")
        .allowAttributes(
            "href", "src", "alt", "download", "title", "target", "checked",
            "disabled", "controls", "open", "style", "contenteditable",
            "data-open", "webkit-playsinline", "switch").globally()
        .allowStandardUrlProtocols().toFactory();
    String[][] cases = {
        { "<img src=/a.png alt>", "<img src=\"/a.png\" alt=\"\" />" },
        { "<img ALT src=\"/a.png\"/>", "<img alt=\"\" src=\"/a.png\" />" },
        { "<a href=/x download>x</a>",
          "<a href=\"/x\" download=\"\">x</a>" },
        { "<a href>x</a>", "<a href=\"\">x</a>" },
        { "<div data-open contenteditable title=t>x</div>",
          "<div data-open=\"\" contenteditable=\"\" title=\"t\">x</div>" },
        { "<div style>x</div>", "<div>x</div>" },
        { "<input checked DISABLED>",
          "<input checked=\"checked\" disabled=\"disabled\" />" },
        { "<input disabled=\"\">", "<input disabled=\"\" />" },
        { "<video controls></video>",
          "<video controls=\"controls\"></video>" },
        { "<video webkit-playsinline></video>",
          "<video webkit-playsinline=\"webkit-playsinline\"></video>" },
        { "<input switch>", "<input switch=\"switch\" />" },
        { "<div onclick>x</div>", "<div>x</div>" },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }
  }

  @Test
  void testSelectBoundsTheSearchForAParagraph() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("p", "foreignObject", "span", "li", "div")
        .allowWithoutAttributes("span")
        .allowElements((elementName, attrs) -> "select", "ul")
        .toFactory();
    String start = "<p><foreignObject><span><select>";
    String end = "</select></span></foreignObject></p>";
    assertEquals(
        start + "<li>x</li>" + end,
        p.sanitize("<p><foreignObject><span><ul><li>x"));
    assertEquals(
        start + "<li><div>y</div></li>" + end,
        p.sanitize("<p><foreignObject><span><ul><div>y"));
  }

  @Test
  void testHtmlTagInATableInADroppedCell() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td").toFactory();
    String cells = "<table><tbody><tr><td>a</td></tr></tbody></table>"
        + "<table><tbody><tr><td>f</td></tr></tbody></table>";
    assertEquals(
        "<table><tbody><tr></tr></tbody></table><table></table>" + cells,
        p.sanitize(
            "<table><tr><th><table><html><tr><td>a</td></tr></table></th>"
            + "<td>f</td></tr></table>"));
    assertEquals(
        "<table></table><table></table>" + cells,
        p.sanitize(
            "<table><caption><table><html><tr><td>a</td></tr></table></caption>"
            + "<tr><td>f</td></tr></table>"));
  }

  @Test
  void testTextStaysHiddenWhereAListGoesBesideATable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td", "b", "div").toFactory();
    PolicyFactory noHeaders = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td", "b", "div")
        .disallowTextIn("th").toFactory();
    for (String item : new String[] {
        "<li>a</li>", "<ul>a</ul>", "<ol>a</ol>", "<option>a</option>" }) {
      for (String hides : new String[] {"noscript", "object"}) {
        assertEquals(
            "<table><tr></tr></table>c<table><tr><td>d</td></tr></table>z",
            p.sanitize(
                "<table><tr><th><" + hides + ">" + item + "b</" + hides
                + ">c</th><td>d</td></tr></table>z"));
      }
      assertEquals(
          "<table><tr></tr></table><table><tr><td>d</td></tr></table>z",
          noHeaders.sanitize(
              "<table><tr><th>" + item + "b</th><td>d</td></tr></table>z"));
      assertEquals(
          "<table><tr></tr></table>ab<table><tr><td>d</td></tr></table>z",
          p.sanitize(
              "<table><tr><th>" + item + "b</th><td>d</td></tr></table>z"));
      for (String hides : new String[] {"math", "svg", "x-y"}) {
        assertEquals(
            "<table><tr></tr></table>c<table><tr><td>d</td></tr></table>z",
            new HtmlPolicyBuilder().allowElements("table", "tr", "td")
                .disallowTextIn(hides).toFactory().sanitize(
                    "<table><tr><th><" + hides + ">" + item + "b</" + hides
                    + ">c</th><td>d</td></tr></table>z"));
      }
      assertEquals(
          "<table><tr></tr></table><table><tr><td>d</td></tr></table>z",
          new HtmlPolicyBuilder().allowElements("table", "tr", "td")
              .disallowTextIn("table").toFactory().sanitize(
                  "<table><tr><th>" + item + "b</th><td>d</td></tr></table>z"));
    }
  }

  private static void assertPolicy(
      HtmlPolicyBuilder policy, String expected, String html) {
    assertEquals(expected, policy.toFactory().sanitize(html), html);
  }

  /** The end tag of an element that a table part closed ends no outer one. */
  @Test
  void testEndTagOfAnElementThatATablePartClosed() {
    String[] ends = {
        "<object><object><tr><td>k</td></tr></object>q</object>z",
        "<object><object><tr><td>k</td></tr></noscript></object>q</object>z",
        "<object><object><tr><td></noscript><object><tr></object>q</object>q"
            + "</object>z",
    };
    for (String html : ends) {
      String out = Sanitizers.TABLES.sanitize(html);
      assertFalse(out.contains("q"), html + " => " + out);
    }
    assertEquals(
        "<table><tbody><tr></tr></tbody></table>z",
        Sanitizers.TABLES.sanitize("<object><tr></object>z"));
    HtmlPolicyBuilder rows = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td").disallowTextIn("section");
    assertPolicy(
        rows, "<table><tr></tr></table>",
        "<section><section><tr></noscript></section>q</section>");
    assertPolicy(
        rows, "<table><tr></tr></table>z", "<section><tr></section>z");
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("b", "td").disallowTextIn("p"),
        "<td></td>q", "<td><p><tr><p></p>q");
  }

  @Test
  void testTextStaysHiddenInATableAfterAListWentBesideIt() {
    for (String part : new String[] {"table", "tbody", "tr"}) {
      assertPolicy(
          new HtmlPolicyBuilder().allowElements("table").disallowTextIn(part),
          "<table></table>z",
          "<table><tr><th><li>a</li></th>b</tr></table>z");
    }
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("table").disallowTextIn("tr"),
        "<table></table>bz",
        "<table><tr><th><li>a</li></th></tr>b</table>z");
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("table", "p")
            .disallowTextIn("table"),
        "<table></table><p>c</p>z",
        "<table><tr><th><li>a</li></th><p>c</p>b</table>z");
  }

  @Test
  void testItemsAroundDroppedSelectsStaySideBySide() {
    HtmlPolicyBuilder p = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "p", "table", "tr");
    String[][] cases = {
        {"<li><select><tr></tr></select>b</li>",
         "<li><table><tr></tr></table>b</li>"},
        {"<li><option><optgroup></optgroup></option></li>", "<li></li>"},
        {"<li><option>a<optgroup>b</optgroup></option></li>", "<li>ab</li>"},
        {"<li><select><optgroup><option>a</option></optgroup></select></li>",
         "<li>a</li>"},
    };
    for (String[] c : cases) {
      StringBuilder in = new StringBuilder();
      StringBuilder out = new StringBuilder("<ul>");
      for (int i = 0; i < 300; ++i) {
        in.append(c[0]);
        out.append(c[1]);
      }
      assertPolicy(p, out.append("</ul>").toString(), in.toString());
    }
    StringBuilder in = new StringBuilder();
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < 300; ++i) {
      in.append("<select><li>a</li></select><p>b</p>");
      out.append("<ul><li>a</li></ul><p>b</p>");
    }
    assertPolicy(p, out.toString(), in.toString());
    // Also a list that the policy dropped.
    for (String list : new String[] {"ul", "ol", "dir"}) {
      assertPolicy(
          p, "<ul><li>a</li></ul><p>b</p>",
          "<select><" + list + "><li>a</li></select><p>b</p>");
    }
    // Without its end tag, the select goes on after that of the item.
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("ul", "li")
            .disallowTextIn("select"),
        "<ul><li></li><li>c</li></ul>d",
        "<ul><li><select><option>a</option></li>b<li>c</li></ul>d");
  }

  /** None of them stays open and uses up the nesting limit. */
  @Test
  void testManyPiecesWithAStrayCell() {
    PolicyFactory all = Sanitizers.BLOCKS.and(Sanitizers.TABLES)
        .and(Sanitizers.FORMATTING);
    String[] cases = {
        "<div><div><td>x</div></td></div>",
        "<ul><li><ul><li><td>x</ul></td></li></ul>",
        "<button><b><th>x</th><li>y</li></b></button>",
    };
    for (String c : cases) {
      StringBuilder in = new StringBuilder();
      for (int i = 0; i < 300; ++i) { in.append(c); }
      String out = all.sanitize(in.toString());
      assertEquals(301, out.split("x", -1).length, c);
      assertEquals(301, out.split("<t[dh]>", -1).length, c);
    }
    // An end tag in the cell ends nothing around it, now or later.
    assertEquals(
        "<div>1<div>234<div>5</div>67</div>8</div>9",
        Sanitizers.BLOCKS.sanitize(
            "<div>1<div>2<td>3</div></td>4<div>5<td>6</td>7</div>8</div>9"));
    assertEquals(
        "<ul><li>1<b>2<ul><li>34</li></ul>5</b></li><li><b>6</b></li></ul>"
        + "<b>7</b>",
        Sanitizers.BLOCKS.and(Sanitizers.FORMATTING).sanitize(
            "<ul><li>1<b>2<ul><li>3<td>4</b></td></li></ul>5</li><li>6</li>"
            + "</ul>7"));
    assertEquals(
        "<div>a<table><tbody><tr><td>b</td></tr></tbody></table>z<p>r</p>e"
        + "</div>",
        all.sanitize("<object><div>a<td>b</td></object></div>z<p>r</p>e"));
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("b"), "k<b>m</b>",
        "<tr>k<td><html><tr><b><tr>m");
  }

  @Test
  void testTextOfANestedOptgroupStaysHidden() {
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("p").disallowTextIn("optgroup"),
        "d", "<optgroup>a<optgroup>b</optgroup>c</optgroup>d");
  }

  /** Browsers ignore such a start tag, but its end tag closes the outer one. */
  @Test
  void testTagWithTheNameOfAnOuterForeignElement() {
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("svg", "tr", "section", "desc"),
        "<svg><tr><section><desc>k</desc></section></tr></svg>",
        "<svg><tr><section><desc><tr>k");
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("math", "td", "section", "mi"),
        "<math><td><section><mi>k</mi></section></td></math>",
        "<math><td><section><mi><td>k");
    assertPolicy(
        new HtmlPolicyBuilder()
            .allowElements("svg", "tr", "desc", "table", "tbody", "td"),
        "<svg><tr><desc><table><tbody><tr><td>k</td></tr></tbody></table>"
        + "</desc></tr></svg>",
        "<svg><tr><desc><table><tr><td>k");
    for (String name : new String[] {"frame", "bgsound", "form"}) {
      assertPolicy(
          new HtmlPolicyBuilder().allowElements(name, "svg", "tr", "desc"),
          "<svg><" + name + "><tr><desc></desc></tr></" + name + "></svg>",
          "<svg><" + name + "><tr><desc><" + name + ">");
      assertPolicy(
          new HtmlPolicyBuilder().allowElements(name, "math", "tr", "mtext"),
          "<math><" + name + "><tr><mtext></mtext></tr></" + name + "></math>",
          "<math><" + name + "><tr><mtext><" + name + ">");
    }
    // Not in one of another name.
    assertPolicy(
        new HtmlPolicyBuilder().allowElements("svg", "form", "desc"),
        "<svg><desc><form>k</form></desc></svg>",
        "<svg><desc><form>k</form></desc></svg>");
  }

  @Test
  void testLinkInALinkInACellWithNoTableInAHeading() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a", "h1", "h2", "td")
        .allowAttributes("title").onElements("a").toFactory();
    assertEquals(
        "<h1><a title=\"1\"><td></td></a><a title=\"2\">k</a></h1><h2>x</h2>",
        p.sanitize("<h1><a title=1><td><a title=2>k</a><h2>x</h2>"));
  }

  @Test
  void testTextAfterTableClosedOnlyInOutput() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "select", "option", "details").toFactory();
    assertEquals(
        "<select><option><table></table><table></table></option></select>"
        + "<table></table><table></table>afterend",
        p.sanitize("<option><td><table><select><td>after</td>end"));
    assertEquals(
        "<table></table><details></details>after",
        p.sanitize("<svg><td><details></details>after"));
    // Not text that the application does not want there.
    PolicyFactory noText = new HtmlPolicyBuilder()
        .allowElements("table", "select", "option", "details")
        .disallowTextIn("td").toFactory();
    assertFalse(
        noText.sanitize("<svg><td><details></details>after").contains("after"));
  }

  @Test
  void testImpliedListThatBecomesATablePartStaysInTheTable() {
    for (String part : new String[] {"td", "th", "caption"}) {
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements("table", "tr", "li")
          .allowElements((name, attrs) -> part, "ul").toFactory();
      assertEquals(
          "<table><tr><" + part + "><li>x</li></" + part + "></tr></table>",
          p.sanitize("<table><tr><th><li>x</table>"));
    }
    PolicyFactory p = new HtmlPolicyBuilder().allowElements("tr", "td")
        .allowElements((name, attrs) -> "table", "select").toFactory();
    assertEquals(
        "<table><tr><td>x</td></tr></table>", p.sanitize("<option><td>x"));
  }

  @Test
  void testDroppedStartTagEndsNoItemOrButton() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("dl", "dt", "dd", "button")
        .allowAttributes("class").onElements("dl", "dt", "button")
        .disallowWithoutAttributes("dl", "dt", "button")
        .toFactory();
    assertEquals(
        "<dl class=\"o\"><dd>aqc</dd></dl>",
        p.sanitize("<dl class=o><dd>a<dl><dt id=i>q</dt></dl>c</dd></dl>"));
    assertEquals(
        "<dl class=\"o\"><dd>a</dd><dt class=\"i\">q</dt>c<dd>d</dd></dl>e",
        p.sanitize(
            "<dl class=o><dd>a<dl><dt class=i>q</dt></dl>c</dd><dd>d</dl>e"));
    assertEquals(
        "<button class=\"o\">aq</button>",
        p.sanitize("<button class=o>a<b><button id=i>q"));
    assertEquals(
        "<dl class=\"o\"><dd>aq</dd><dd>c</dd></dl>",
        p.sanitize("<dl class=o><dd>a<b><dt id=i>q</dt><dd>c</dl>"));
    assertEquals(
        "<dl class=\"o\"><dd>q</dd></dl>",
        p.sanitize("<dl class=o><dd><div><dt>q</dt></div></dd></dl>"));
    for (String[] c : new String[][] {{"dd", "dt"}, {"dt", "dd"}}) {
      assertEquals(
          "<" + c[0] + ">x</" + c[0] + ">",
          new HtmlPolicyBuilder().allowElements(c[0]).toFactory()
          .sanitize("<" + c[0] + "><b><" + c[1] + ">x"));
    }
  }

  @Test
  void testTextAfterAListInADroppedCell() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "tr").toFactory();
    assertEquals(
        "<tr></tr>a<ul><li>x</li><li>y</li></ul>z",
        p.sanitize(
            "<table><tr><td>a</td><td><ul><li><select><option>x</option>"
            + "</select></li><li>y</li></ul>z</td></tr></table>"));
  }

  @Test
  void testTextAfterATableWhoseCellsAreDropped() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "td").toFactory();
    for (String inCell : new String[] {
             "x", "<ul><li>x</li></ul>", "<li>x",
             "<select><option>x</option></select>"}) {
      assertEquals(
          "<table><td><table></table>xy</td><td>z</td></table>",
          p.sanitize(
              "<table><tr><td><table><tr><th>" + inCell
              + "</th></tr></table>y</td><td>z</td></tr></table>"));
    }
    // The inner table is dropped too.
    assertEquals(
        "<table class=\"k\"></table>xyz",
        new HtmlPolicyBuilder().allowElements("table")
            .allowAttributes("class").onElements("table")
            .disallowWithoutAttributes("table").toFactory().sanitize(
                "<table class=k><tr><td><table><tr><td><select><option>x"
                + "</select></td></tr></table>y</td></tr></table>z"));
  }

  @Test
  void testFormAfterAListOrSelectInADroppedCell() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "form").toFactory();
    for (String before : new String[] {
             "a", "<li>a", "<select><option>a</option></select>"}) {
      assertEquals(
          "<table></table>a<form>x</form>y",
          p.sanitize(
              "<table><tr><td>" + before
              + "<form>x</form>y</td></tr></table>"));
    }
  }

  @Test
  void testItemsOfADroppedListInADroppedCell() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "ul", "li").toFactory();
    for (String list : new String[] {"ol", "dir", "menu", "ul"}) {
      assertEquals(
          "<table></table><ul><li>x</li><li>y</li></ul>z",
          p.sanitize(
              "<table><tr><td><" + list + "><li>x</li><li>y</li></" + list
              + "></td></tr></table>z"));
    }
  }
}
