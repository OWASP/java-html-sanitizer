// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html.external;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.owasp.html.Handler;
import org.owasp.html.HtmlChangeListener;
import org.owasp.html.HtmlChangeReporter;
import org.owasp.html.HtmlPolicyBuilder;
import org.owasp.html.HtmlSanitizer;
import org.owasp.html.HtmlStreamEventProcessor;
import org.owasp.html.HtmlStreamEventReceiverWrapper;
import org.owasp.html.HtmlStreamRenderer;
import org.owasp.html.PolicyFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Checks that a configured preprocessor runs however a policy is used. */
class PreprocessorTest {
  private static final HtmlChangeListener<Object> LISTENER =
      new HtmlChangeListener<Object>() {
        public void discardedTag(Object context, String elementName) {
          // Only the output matters here.
        }

        public void discardedAttributes(
            Object context, String tagName, String... attributeNames) {
          // Only the output matters here.
        }
      };

  /** Appends mark to each chunk of text, so that running twice shows. */
  private static HtmlStreamEventProcessor marker(String mark) {
    return sink -> new HtmlStreamEventReceiverWrapper(sink) {
      @Override
      public void text(String text) {
        underlying.text(text + mark);
      }
    };
  }

  private static HtmlStreamRenderer renderer(StringBuilder out) {
    return HtmlStreamRenderer.create(out, Handler.DO_NOTHING);
  }

  /** The output of each way to run a builder's policy over whole HTML. */
  private static Map<String, String> everyPath(
      HtmlPolicyBuilder b, String html) {
    PolicyFactory f = b.toFactory();
    Map<String, String> outputs = new LinkedHashMap<>();
    outputs.put("sanitize", f.sanitize(html));
    outputs.put("sanitize, listener", f.sanitize(html, LISTENER, null));
    StringBuilder out = new StringBuilder();
    HtmlSanitizer.sanitize(html, b.build(renderer(out)));
    outputs.put("build", out.toString());
    out.setLength(0);
    HtmlSanitizer.sanitize(html, b.build(renderer(out), LISTENER, null));
    outputs.put("build, listener", out.toString());
    out.setLength(0);
    HtmlSanitizer.sanitize(html, f.apply(renderer(out)));
    outputs.put("apply", out.toString());
    out.setLength(0);
    HtmlSanitizer.sanitize(html, f.apply(renderer(out), LISTENER, null));
    outputs.put("apply, listener", out.toString());
    out.setLength(0);
    HtmlSanitizer.sanitize(
        html, f.apply(renderer(out)),
        HtmlStreamEventProcessor.Processors.IDENTITY);
    outputs.put("apply, identity", out.toString());
    out.setLength(0);
    HtmlChangeReporter<Object> reporter =
        new HtmlChangeReporter<>(renderer(out), LISTENER, null);
    reporter.setPolicy(f.apply(reporter.getWrappedRenderer()));
    HtmlSanitizer.sanitize(html, reporter.getWrappedPolicy());
    outputs.put("reporter", out.toString());
    return outputs;
  }

  @Test
  void aPreprocessorThatVetsScriptTextRunsOnEveryPath() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements("script").allowTextIn("script")
        .withPreprocessor(sink -> new HtmlStreamEventReceiverWrapper(sink) {
          @Override
          public void text(String text) {
            if (text.startsWith("ok")) { underlying.text(text); }
          }
        });
    everyPath(b, "<script>alert(1)</script><script>ok()</script>").forEach(
        (path, output) -> assertEquals(
            "<script></script><script>ok()</script>", output, path));
  }

  @Test
  void preprocessorsRunOnceAndInOrder() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("b")
        .withPreprocessor(marker("1")).withPreprocessor(marker("2"));
    everyPath(b, "<b>x</b>").forEach(
        (path, output) -> assertEquals("<b>x12</b>", output, path));

    PolicyFactory both = b.toFactory().and(new HtmlPolicyBuilder()
        .allowElements("i").withPreprocessor(marker("3")).toFactory());
    StringBuilder out = new StringBuilder();
    HtmlSanitizer.sanitize("<i>x</i>", both.apply(renderer(out)));
    assertEquals("<i>x123</i>", out.toString());
    assertEquals("<i>x123</i>", both.sanitize("<i>x</i>"));
  }

  @Test
  void anExplicitPreprocessorRunsFirstAndIsNotRepeated() {
    HtmlStreamEventProcessor own = marker("1");
    PolicyFactory f = new HtmlPolicyBuilder().allowElements("b")
        .withPreprocessor(own).toFactory();
    StringBuilder out = new StringBuilder();
    HtmlSanitizer.sanitize("<b>x</b>", f.apply(renderer(out)), marker("0"));
    assertEquals("<b>x01</b>", out.toString());

    // Code written when the policy did not bring it had to pass it again.
    out.setLength(0);
    HtmlSanitizer.sanitize("<b>x</b>", f.apply(renderer(out)), own);
    assertEquals("<b>x1</b>", out.toString());
  }

  @Test
  void explicitPreprocessorsRunAsGivenAndOnlyMissingOnesAreAdded() {
    HtmlStreamEventProcessor p = marker("1");
    HtmlStreamEventProcessor q = marker("2");
    HtmlStreamEventProcessor other = marker("0");
    PolicyFactory builder = new HtmlPolicyBuilder().allowElements("b")
        .withPreprocessor(p).withPreprocessor(q).toFactory();
    PolicyFactory joined = new HtmlPolicyBuilder().allowElements("b")
        .withPreprocessor(p).toFactory().and(new HtmlPolicyBuilder()
            .allowElements("b").withPreprocessor(q).toFactory());
    Map<HtmlStreamEventProcessor, String> expected = new LinkedHashMap<>();
    expected.put(p, "<b>x12</b>");
    expected.put(q, "<b>x21</b>");
    expected.put(HtmlStreamEventProcessor.Processors.compose(p, q),
        "<b>x12</b>");
    expected.put(HtmlStreamEventProcessor.Processors.compose(q, p),
        "<b>x21</b>");
    expected.put(HtmlStreamEventProcessor.Processors.compose(p, other),
        "<b>x102</b>");
    expected.put(HtmlStreamEventProcessor.Processors.compose(p, p),
        "<b>x112</b>");
    expected.put(marker("1"), "<b>x112</b>");
    StringBuilder out = new StringBuilder();
    for (PolicyFactory f : Arrays.asList(builder, joined)) {
      expected.forEach((explicit, output) -> {
        out.setLength(0);
        HtmlSanitizer.sanitize("<b>x</b>", f.apply(renderer(out)), explicit);
        assertEquals(output, out.toString());
        out.setLength(0);
        HtmlSanitizer.sanitize(
            "<b>x</b>", f.apply(renderer(out), LISTENER, null), explicit);
        assertEquals(output, out.toString());
      });
    }
  }

  /** Upgrading must not move a check ahead of what it has to check. */
  @Test
  void anExplicitCheckStillRunsAfterTheBuildersOwnPreprocessor() {
    HtmlStreamEventProcessor dropFirstLine =
        sink -> new HtmlStreamEventReceiverWrapper(sink) {
          @Override
          public void text(String text) {
            underlying.text(text.substring(text.indexOf('\n') + 1));
          }
        };
    HtmlStreamEventProcessor vet =
        sink -> new HtmlStreamEventReceiverWrapper(sink) {
          @Override
          public void text(String text) {
            if (text.startsWith("ok")) { underlying.text(text); }
          }
        };
    StringBuilder out = new StringBuilder();
    HtmlSanitizer.sanitize(
        "<script>ok()\nalert(1)</script>",
        new HtmlPolicyBuilder().allowElements("script").allowTextIn("script")
            .withPreprocessor(dropFirstLine).build(renderer(out)),
        HtmlStreamEventProcessor.Processors.compose(dropFirstLine, vet));
    assertEquals("<script></script>", out.toString());
  }

  @Test
  void aPreprocessorAddedTwiceToABuilderStillRunsTwice() {
    HtmlStreamEventProcessor p = marker("1");
    everyPath(new HtmlPolicyBuilder().allowElements("b")
        .withPreprocessor(p).withPreprocessor(p), "<b>x</b>").forEach(
            (path, output) -> assertEquals("<b>x11</b>", output, path));
  }

  /** Neither composing nor wrapping may take stack for each processor. */
  @Test
  void anyNumberOfPreprocessorsCanBeComposed() {
    int n = 100000;
    int[] wrapped = new int[1];
    HtmlStreamEventProcessor same = sink -> {
      ++wrapped[0];
      return sink;
    };
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("b");
    HtmlStreamEventProcessor explicit = marker("0");
    for (int i = 0; i < n; ++i) {
      b.withPreprocessor(same);
      explicit = HtmlStreamEventProcessor.Processors.compose(
          sink -> sink, explicit);
    }
    b.withPreprocessor(marker("1"));
    StringBuilder out = new StringBuilder();
    HtmlSanitizer.sanitize("<b>x</b>", b.build(renderer(out)), explicit);
    assertEquals("<b>x01</b>", out.toString());
    assertEquals(n, wrapped[0]);
    assertEquals("<b>x1</b>", b.toFactory().sanitize("<b>x</b>"));
  }

  /** Composing a processor with itself doubles it at no cost in memory. */
  @Test
  void aSharedCompositionIsNotSpreadOutInMemory() {
    int[] wrapped = new int[1];
    HtmlStreamEventProcessor explicit = sink -> {
      ++wrapped[0];
      return sink;
    };
    for (int i = 0; i < 26; ++i) {
      explicit = HtmlStreamEventProcessor.Processors.compose(
          explicit, explicit);
    }
    PolicyFactory f = new HtmlPolicyBuilder().allowElements("b")
        .withPreprocessor(marker("1")).toFactory();
    StringBuilder out = new StringBuilder();
    HtmlSanitizer.sanitize("<b>x</b>", f.apply(renderer(out)), explicit);
    assertEquals("<b>x1</b>", out.toString());
    assertEquals(1 << 26, wrapped[0]);
  }

  /** The balancer has to see the policy itself, whichever path is used. */
  @Test
  void everyPathBalancesAlike() {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder()
        .allowElements(
            "table", "tr", "td", "form", "p", "b", "svg", "desc", "ul", "li",
            "select", "option", "template")
        .withPreprocessor(marker("."));
    for (String html : Arrays.asList(
        "<table><form><tr><td>a<table>b</form><p>c",
        "<b><p>a</b>b<svg><desc><p>c</svg>d<li>e<ul>f",
        "<select><option>a<b>b<table>c</select>d",
        "<template><tr><td>a</template><form><form>b</form>c")) {
      Map<String, String> outputs = everyPath(b, html);
      String expected = outputs.get("sanitize");
      outputs.forEach((path, output) -> assertEquals(expected, output, path));
    }
  }

  /** What the documentation says of code that sends the events itself. */
  @Test
  void eventsSentToThePolicyDirectlyAreNotPreprocessed() {
    StringBuilder out = new StringBuilder();
    List<String> seen = new ArrayList<>();
    HtmlSanitizer.Policy p = new HtmlPolicyBuilder().allowElements("b")
        .withPreprocessor(sink -> {
          seen.add("wrapped");
          return sink;
        }).build(renderer(out));
    p.openDocument();
    p.openTag("b", new LinkedList<>());
    p.text("x");
    p.closeTag("b");
    p.closeDocument();
    assertEquals("<b>x</b>", out.toString());
    assertEquals(Arrays.asList(), seen);
  }
}
