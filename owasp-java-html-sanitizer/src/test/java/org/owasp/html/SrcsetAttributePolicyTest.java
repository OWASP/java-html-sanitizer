// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class SrcsetAttributePolicyTest {

  private static final PolicyFactory IMAGES = new HtmlPolicyBuilder()
      .allowElements("img")
      .allowAttributes("srcset").onElements("img")
      .allowUrlProtocols("https")
      .toFactory();

  private static String sanitize(String srcset) {
    String html = IMAGES.sanitize("<img srcset=\"" + srcset + "\">");
    if (html.isEmpty()) { return null; }
    assertTrue(html.startsWith("<img srcset=\""), html);
    assertTrue(html.endsWith("\" />"), html);
    return html.substring("<img srcset=\"".length(), html.length() - 4);
  }

  /**
   * A comma stuck to a URL that has no descriptor ends the URL.  The whole
   * value used to be dropped.
   */
  @Test
  void testCommaRightAfterAUrlWithoutADescriptor() {
    String[][] cases = {
        { "a.png, b.png 2x", "a.png , b.png 2x" },
        { "a.png,\n  b.png 2x,\n  c.png 3x", "a.png , b.png 2x , c.png 3x" },
        { "a.png, b.png, c.png", "a.png , b.png , c.png" },
        { "a.png 1x, b.png, c.png 3x", "a.png 1x , b.png , c.png 3x" },
        { "https://x.example/a.png, /b.png 2x",
          "https://x.example/a.png , /b.png 2x" },
        // What follows the comma is a URL even if it looks like a descriptor.
        { "a.png, 2x.png 2x", "a.png , 2x.png 2x" },
        { "a.png, 640w", "a.png , 640w" },
        { "a.png, 2x 2x", "a.png , 2x 2x" },
    };
    for (String[] c : cases) {
      assertEquals(c[1], sanitize(c[0]), c[0]);
      assertEquals(c[1], sanitize(c[1]), c[1]);
    }
  }

  /** Each URL is vetted on its own, without the comma. */
  @Test
  void testUrlsSplitAtACommaAreVetted() {
    String[][] cases = {
        { "javascript:alert(1), b.png 2x", "b.png 2x" },
        { "a.png, javascript:alert(1)", "a.png" },
        { "a.png, javascript:alert(1), b.png 2x", "a.png , b.png 2x" },
        { "javascript:alert(1), javascript:alert(2) 2x", null },
        { "http://x.example/a.png, /b.png 2x", "/b.png 2x" },
        { "//x.example/a.png, /b.png 2x", "/b.png 2x" },
        { "a.png, JaVaScRiPt&#58;alert(1) 2x", "a.png" },
        { "a.png&#44;&#32;javascript:alert(1)", "a.png" },
    };
    for (String[] c : cases) {
      assertEquals(c[1], sanitize(c[0]), c[0]);
    }
    List<String> vetted = new ArrayList<>();
    assertEquals(
        "a.png , b.png 2x",
        new SrcsetAttributePolicy((element, attribute, url) -> {
          vetted.add(url);
          return url;
        }).apply("img", "srcset", "a.png, b.png 2x"));
    assertEquals(Arrays.asList("a.png", "b.png"), vetted);
  }

  /** Other commas keep the result they had. */
  @Test
  void testOtherCommasAreLeftAlone() {
    String[][] cases = {
        // Dropped.
        { ",", null }, { ", ", null }, { ", a.png", null },
        { "a.png,", null }, { "a.png, ", null }, { "a.png,,", null },
        { "a.png,, b.png 2x", null }, { "a.png, , b.png 2x", null },
        { "a.png, ,b.png 2x", null }, { "a.png, b.png,", null },
        { ",a.png, b.png", null }, { "a.png ,, b.png", null },
        { "a.png, b.png 2x 3x", null }, { "a.png, b.png junk", null },
        { "a.png,javascript:alert(1) 2x", null },
        // A comma inside a URL, encoded so that it stays inside.
        { "a.png,b.png 2x", "a.png%2cb.png 2x" },
        { "a,b.png 1x, c.png 2x", "a%2cb.png 1x , c.png 2x" },
        { "a,b.png, c.png 2x", "a%2cb.png , c.png 2x" },
        { "w_300,h_200/a.png, w_600,h_400/a.png 2x",
          "w_300%2ch_200/a.png , w_600%2ch_400/a.png 2x" },
        { "a.png , b.png 2x", "a.png , b.png 2x" },
    };
    for (String[] c : cases) {
      assertEquals(c[1], sanitize(c[0]), c[0]);
    }
  }

  /**
   * The candidates a browser finds, as alternating URLs and descriptors, by
   * "parse a srcset attribute" in the HTML standard.  Descriptors are not
   * checked, and parentheses in them do not occur here.
   */
  private static List<String> candidates(String srcset) {
    List<String> found = new ArrayList<>();
    int i = 0, n = srcset.length();
    while (true) {
      while (i < n && " ,".indexOf(srcset.charAt(i)) >= 0) { ++i; }
      if (i == n) { return found; }
      int start = i;
      while (i < n && srcset.charAt(i) != ' ') { ++i; }
      int end = i;
      String descriptor = "";
      if (srcset.charAt(end - 1) == ',') {
        while (srcset.charAt(end - 1) == ',') { --end; }
      } else {
        int comma = srcset.indexOf(',', i);
        if (comma < 0) { comma = n; }
        descriptor = srcset.substring(i, comma).trim();
        i = comma;
      }
      found.add(srcset.substring(start, end));
      found.add(descriptor);
    }
  }

  /**
   * A browser reads the output of random values as exactly the candidates
   * that it reads in the input and that the URL policy allowed.
   */
  @Test
  void testBrowsersReadTheVettedCandidates() {
    long seed = Long.getLong("junit.seed", System.currentTimeMillis());
    Random rnd = new Random(seed);
    String[] parts = {
        ",", ",", " ", " ", ", ", "a", "b.png", "bad", "2x", " 2x", " 640w",
        "/" };
    int kept = 0;
    for (int run = 0; run < 100000; ++run) {
      StringBuilder in = new StringBuilder();
      for (int i = 1 + rnd.nextInt(10); --i >= 0;) {
        in.append(parts[rnd.nextInt(parts.length)]);
      }
      String srcset = in.toString();
      String out = new SrcsetAttributePolicy(
          (element, attribute, url) -> url.contains("bad") ? null : url)
          .apply("img", "srcset", srcset);
      if (out == null) { continue; }
      ++kept;
      List<String> want = new ArrayList<>();
      List<String> all = candidates(srcset);
      for (int i = 0; i < all.size(); i += 2) {
        if (!all.get(i).contains("bad")) {
          want.add(all.get(i).replace(",", "%2c"));
          want.add(all.get(i + 1));
        }
      }
      assertEquals(
          want, candidates(out),
          "\"" + srcset + "\" as \"" + out + "\" seed " + seed);
    }
    assertTrue(kept > 1000, "only " + kept + " values kept");
  }

  @Test
  void testManyCandidatesInLinearTime() {
    final int n = 200000;
    StringBuilder in = new StringBuilder();
    StringBuilder want = new StringBuilder();
    for (int i = 0; i < n; ++i) {
      in.append("a, ");
      want.append("a , ");
    }
    in.append("b 2x");
    want.append("b 2x");
    assertEquals(
        want.toString(),
        assertTimeoutPreemptively(
            Duration.ofSeconds(20), () -> sanitize(in.toString())));
  }
}
