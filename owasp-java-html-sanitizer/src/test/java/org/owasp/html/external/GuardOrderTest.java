// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html.external;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Set;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.owasp.html.AttributePolicy;
import org.owasp.html.AttributePolicy.JoinableAttributePolicy;
import org.owasp.html.CssSchema;
import org.owasp.html.ElementPolicy;
import org.owasp.html.ElementPolicy.JoinableElementPolicy;
import org.owasp.html.Handler;
import org.owasp.html.HtmlChangeListener;
import org.owasp.html.HtmlPolicyBuilder;
import org.owasp.html.HtmlSanitizer;
import org.owasp.html.HtmlStreamRenderer;
import org.owasp.html.PolicyFactory;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.owasp.html.AttributePolicy.IDENTITY_ATTRIBUTE_POLICY;

/** Exercises the joinable interfaces as an application outside the package. */
class GuardOrderTest {
  private interface Strategy
      extends JoinableAttributePolicy.JoinStrategy<JoinableAttributePolicy> {}

  private static final Strategy FIRST =
      policies -> policies.iterator().next();

  private static final class Rewrite implements JoinableAttributePolicy {
    private final UnaryOperator<String> rewrite;
    private final Strategy strategy;

    Rewrite(UnaryOperator<String> rewrite, Strategy strategy) {
      this.rewrite = rewrite;
      this.strategy = strategy;
    }

    Rewrite(String value) {
      this(ignored -> value, FIRST);
    }

    public String apply(String element, String attribute, String value) {
      return rewrite.apply(value);
    }

    public Strategy getJoinStrategy() {
      return strategy;
    }
  }

  private static HtmlPolicyBuilder builder(String... elements) {
    return new HtmlPolicyBuilder()
        .allowElements(elements).allowWithoutAttributes(elements)
        .allowAttributes("class").globally()
        .allowStyling().allowUrlsInStyles(IDENTITY_ATTRIBUTE_POLICY)
        .allowUrlProtocols("https");
  }

  @ParameterizedTest
  @CsvSource({
      "a,    href,          /ok,          javascript:alert(1)",
      "img,  src,           /ok,          javascript:alert(1)",
      "a,    xlink:href,    /ok,          javascript:alert(1)",
      "a,    ping,          /ok,          javascript:alert(1)",
      "a,    attributionsrc,/ok,          javascript:alert(1)",
      "img,  srcset,        /ok 2x,       javascript:alert(1) 2x",
      "link, imagesrcset,   /ok 2x,       javascript:alert(1) 2x",
      "path, fill,          red,          url(javascript:alert(1))",
      "path, clip-path,     none,         url(javascript:alert(1))",
      // The renderer drops U+007F, which leaves a url(.
      "path, fill,          red,          u\u007frl\u007f(javascript:alert(1))",
      "path, mask,          none,         u\u007frl\u007f(javascript:alert(1))",
      "a,    style,         color:red,    position:fixed",
      "set,  attributeName, class,        href",
  })
  void guardsCheckRewrittenValues(
      String element, String name, String original, String replacement) {
    String end = "img".equals(element) || "link".equals(element)
        ? " />" : "></" + element + ">";
    String input = "<" + element + " " + name + "=\"" + original + "\"" + end;
    String dropped = "<" + element + end;
    PolicyFactory base = builder(element)
        .allowAttributes(name).onElements(element).toFactory();
    // In particular, class must be an allowed animation target to begin with.
    assertEquals(input, base.sanitize(input));

    AttributePolicy plain = (e, a, v) -> replacement;
    for (AttributePolicy policy : Arrays.asList(plain, new Rewrite(replacement))) {
      PolicyFactory local = builder(element)
          .allowAttributes(name).matching(policy).onElements(element).toFactory();
      PolicyFactory global = builder(element)
          .allowAttributes(name).matching(policy).globally().toFactory();
      PolicyFactory both = builder(element)
          .allowAttributes(name).matching(policy).onElements(element)
          .allowAttributes(name).globally().toFactory();
      PolicyFactory globalOnly = builder()
          .allowAttributes(name).matching(policy).globally().toFactory();
      assertAll(
          () -> assertEquals(dropped, local.sanitize(input), "element"),
          () -> assertEquals(dropped, global.sanitize(input), "global"),
          () -> assertEquals(dropped, both.sanitize(input), "both"),
          () -> assertEquals(dropped, base.and(local).sanitize(input)),
          () -> assertEquals(dropped, local.and(base).sanitize(input)),
          () -> assertEquals(dropped, base.and(global).sanitize(input)),
          () -> assertEquals(dropped, global.and(base).sanitize(input)),
          () -> assertEquals(dropped, base.and(globalOnly).sanitize(input)),
          () -> assertEquals(dropped, globalOnly.and(base).sanitize(input)),
          () -> assertEquals(dropped, base.and(global).and(local).sanitize(input)),
          () -> assertEquals(dropped, base.and(global.and(local)).sanitize(input)));
    }
  }

  @Test
  void aPlainRewriteCannotRetargetAnAnimationToHref() {
    PolicyFactory factory = builder("svg", "a", "set")
        .allowAttributes("href").onElements("a")
        .allowAttributes("to").onElements("set")
        .allowAttributes("attributeName").matching((e, n, v) ->
            "class".equals(v) ? "href" : v).onElements("set").toFactory();
    assertEquals(
        "<svg><a href=\"/ok\"><set to=\"javascript:alert(1)\"></set></a></svg>",
        factory.sanitize("<svg><a href='/ok'><set attributeName='class'"
            + " to='javascript:alert(1)'></set></a></svg>"));
  }

  @Test
  void bothFactoriesMustAllowTheRewrittenAnimationTarget() {
    PolicyFactory a = builder("svg", "set")
        .allowAttributes("width").globally()
        .allowAttributes("attributeName").matching((e, n, v) ->
            "href".equals(v) ? "class" : "x".equals(v) ? "width"
            : "y".equals(v) ? "height" : v).onElements("set").toFactory();
    PolicyFactory b = builder("svg", "set")
        .allowAttributes("height").globally()
        .allowAttributes("attributeName").onElements("set").toFactory();
    String input = "<svg><set attributeName='href'></set>"
        + "<set attributeName='width'></set><set attributeName='height'></set>"
        + "<set attributeName='x'></set><set attributeName='y'></set></svg>";
    String expected = "<svg><set attributeName=\"class\"></set>"
        + "<set></set><set></set><set></set><set></set></svg>";
    assertEquals(expected, a.and(b).sanitize(input));
    assertEquals(expected, b.and(a).sanitize(input));
  }

  @Test
  void combinedPolicyChecksTheRewrittenAnimationTarget() {
    PolicyFactory constraint = new HtmlPolicyBuilder()
        .allowAttributes("class").matching(false, "ok").globally().toFactory();
    AttributePolicy plain = (e, n, v) -> "class";
    for (AttributePolicy rewrite : Arrays.asList(plain, new Rewrite("class"))) {
      PolicyFactory animation = new HtmlPolicyBuilder()
          .allowElements("svg", "set")
          .allowAttributes("class", "width").globally()
          .allowAttributes("attributeName").matching(rewrite).onElements("set")
          .allowAttributes("to").onElements("set").toFactory();
      String input = "<svg><set attributeName='width' to='bad'></set></svg>";
      String expected = "<svg><set to=\"bad\"></set></svg>";
      assertEquals("<svg><set attributeName=\"class\" to=\"bad\"></set></svg>",
          animation.sanitize(input));
      assertEquals(expected, animation.and(constraint).sanitize(input));
      assertEquals(expected, constraint.and(animation).sanitize(input));
    }
  }

  @Test
  void protocolGuardChecksRewritesInsideCss() {
    PolicyFactory base = builder("path")
        .allowAttributes("fill").onElements("path").toFactory();
    PolicyFactory rewrite = builder("path")
        .allowAttributes("fill").onElements("path")
        .allowUrlsInStyles(new Rewrite("javascript:alert(1)")).toFactory();
    String input = "<path fill='url(/ok)' style='background-image:url(/ok)'></path>";
    assertEquals("<path fill=\"url(&#39;/ok&#39;)\""
        + " style=\"background-image:url(&#39;/ok&#39;)\"></path>",
        base.sanitize(input));
    for (PolicyFactory f : Arrays.asList(
        rewrite, base.and(rewrite), rewrite.and(base),
        base.and(rewrite).and(base), base.and(rewrite.and(base)))) {
      assertEquals("<path></path>", f.sanitize(input));
    }
  }

  @Test
  void linkGuardSeesTargetAddedByJoinableElementPolicy() {
    JoinableElementPolicy addTarget = new JoinableElementPolicy() {
      public String apply(String name, List<String> attrs) {
        attrs.add("target");
        attrs.add("w");
        return name;
      }

      public JoinStrategy<JoinableElementPolicy> getJoinStrategy() {
        return policies -> policies.iterator().next();
      }
    };
    PolicyFactory links = builder("a").allowAttributes("href").onElements("a")
        .toFactory();
    PolicyFactory targets = new HtmlPolicyBuilder().allowElements(addTarget, "a")
        .toFactory();
    PolicyFactory both = builder("a").allowElements(addTarget, "a")
        .allowAttributes("href").onElements("a").toFactory();
    for (PolicyFactory f : Arrays.asList(
        both, links.and(targets), targets.and(links),
        links.and(targets).and(links), links.and(targets.and(links)))) {
      assertEquals("<a href=\"/ok\" target=\"w\" rel=\"noopener noreferrer\">x</a>",
          f.sanitize("<a href='/ok'>x</a>"));
    }
  }

  /**
   * An element policy may write a name in any case.  The renderer writes it
   * in lower case, and of two attributes with one name a browser keeps the
   * first.
   */
  @Test
  void linkGuardReadsNamesInAnyCase() {
    String[][] cases = {
        { "href", "/ok", "TARGET", "w", "",
          "<a href=\"/ok\" target=\"w\" rel=\"nofollow noopener noreferrer\">" },
        { "href", "/ok", "REL", "ugc", " target='w'",
          "<a href=\"/ok\" target=\"w\" rel=\"ugc nofollow noopener noreferrer\">" },
        { "HREF", "/ok", "Target", "w", " data-x='1'",
          "<a href=\"/ok\" target=\"w\" rel=\"nofollow noopener noreferrer\">" },
    };
    for (String[] c : cases) {
      ElementPolicy add = (name, attrs) -> {
        if (!attrs.contains("href")) { attrs.add(c[0]); attrs.add(c[1]); }
        attrs.add(c[2]);
        attrs.add(c[3]);
        return name;
      };
      PolicyFactory f = builder("a").allowElements(add, "a")
          .allowAttributes("href", "target").onElements("a")
          .requireRelsOnLinks("nofollow").toFactory();
      String href = "HREF".equals(c[0]) ? "" : " href='/ok'";
      assertRels(c[5], f.sanitize("<a" + href + c[4] + ">x</a>"));
    }
  }

  @Test
  void linkGuardAppliesToAnElementRenamedToALink() {
    ElementPolicy rename = (name, attrs) -> "a";
    PolicyFactory f = new HtmlPolicyBuilder().allowElements("a", "b")
        .allowElements(rename, "span")
        .allowElements((name, attrs) -> name, "area")
        .allowAttributes("href", "target").globally()
        .requireRelsOnLinks("nofollow").toFactory();
    PolicyFactory other = new HtmlPolicyBuilder().allowElements("span", "i")
        .toFactory();
    for (PolicyFactory g : Arrays.asList(f, f.and(other), other.and(f))) {
      for (String name : new String[] { "a", "span" }) {
        assertRels(
            "<a href=\"/ok\" target=\"w\" rel=\"nofollow noopener noreferrer\">",
            g.sanitize("<" + name + " href='/ok' target='w'>x</" + name + ">"));
      }
      // The builder promises rel values only on a.
      assertEquals("<b href=\"/ok\" target=\"w\">x</b>",
          g.sanitize("<b href='/ok' target='w'>x</b>"));
      assertEquals("<area href=\"/ok\" target=\"w\" />",
          g.sanitize("<area href='/ok' target='w'>"));
    }
  }

  @Test
  void linkGuardAppliesWhicheverFactoryRenames() {
    PolicyFactory rename = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "a", "span")
        .allowAttributes("href", "target").globally().toFactory();
    PolicyFactory skip = new HtmlPolicyBuilder().allowElements("a")
        .skipRelsOnLinks("noopener").toFactory();
    String input = "<span href='/ok' target='w'>x</span>";
    for (String[] elements : new String[][] { { "a" }, { "a", "span" } }) {
      PolicyFactory links = new HtmlPolicyBuilder().allowElements(elements)
          .requireRelsOnLinks("nofollow").toFactory();
      for (PolicyFactory f : Arrays.asList(
          links.and(rename), rename.and(links),
          links.and(rename).and(rename), rename.and(links.and(links)))) {
        assertRels(
            "<a href=\"/ok\" target=\"w\" rel=\"nofollow noopener noreferrer\">",
            f.sanitize(input));
      }
      for (PolicyFactory f : Arrays.asList(
          links.and(rename).and(skip), skip.and(links.and(rename)),
          rename.and(skip).and(links))) {
        assertRels(
            "<a href=\"/ok\" target=\"w\" rel=\"nofollow noreferrer\">",
            f.sanitize(input));
      }
    }
  }

  /** A policy can return any case, and a listener takes another path. */
  @Test
  void linkGuardAppliesToANameInAnyCaseAndWithAListener() {
    PolicyFactory f = new HtmlPolicyBuilder().allowElements("a")
        .requireRelsOnLinks("nofollow").toFactory()
        .and(new HtmlPolicyBuilder()
            .allowElements((name, attrs) -> "A", "span")
            .allowAttributes("href").onElements("span").toFactory());
    String input = "<span href='/ok' id='x'>x</span>";
    String expected = "<a href=\"/ok\" rel=\"nofollow\">x</a>";
    assertEquals(expected, f.sanitize(input));
    assertEquals(expected, f.sanitize(
        input, new HtmlChangeListener<Object>() {
          public void discardedTag(Object context, String elementName) {
            throw new AssertionError(elementName);
          }

          public void discardedAttributes(
              Object context, String tagName, String... attributeNames) {
            assertEquals(Arrays.asList("id"), Arrays.asList(attributeNames));
          }
        }, null));
  }

  /** The factory that requires the rels may know nothing of the renaming. */
  @Test
  void aRequirementOnAnElementHoldsWhenAnotherFactoryRenamesIt() {
    PolicyFactory requires = new HtmlPolicyBuilder().allowElements("span")
        .allowWithoutAttributes("span").requireRelsOnLinks("nofollow")
        .toFactory();
    PolicyFactory rename = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "a", "span")
        .allowAttributes("href").onElements("span").toFactory();
    for (PolicyFactory f : Arrays.asList(
        requires.and(rename), rename.and(requires))) {
      assertEquals("<a href=\"/ok\" rel=\"nofollow\">x</a>",
          f.sanitize("<span href='/ok'>x</span>"));
    }
    assertEquals("<span>x</span>",
        requires.sanitize("<span href='/ok'>x</span>"));
  }

  /** What the renaming factory skips cannot undo what links require. */
  @Test
  void aSkipOnTheRenamedElementDoesNotCancelWhatLinksRequire() {
    PolicyFactory links = new HtmlPolicyBuilder().allowElements("a")
        .allowAttributes("href", "target").onElements("a")
        .requireRelsOnLinks("nofollow").toFactory();
    PolicyFactory rename = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "a", "span")
        .allowAttributes("href", "target").onElements("span")
        .requireRelsOnLinks("ugc")
        .skipRelsOnLinks("nofollow", "noopener", "noreferrer").toFactory();
    String input = " href='/ok' target='w'>x";
    assertRels("<a href=\"/ok\" target=\"w\" rel=\"ugc\">",
        rename.sanitize("<span" + input));
    for (PolicyFactory f : Arrays.asList(
        links.and(rename), rename.and(links),
        rename.and(links).and(rename), links.and(rename).and(links))) {
      assertRels(
          "<a href=\"/ok\" target=\"w\" rel=\"ugc nofollow noopener noreferrer\">",
          f.sanitize("<span" + input));
      assertRels(
          "<a href=\"/ok\" target=\"w\" rel=\"nofollow noopener noreferrer\">",
          f.sanitize("<a" + input));
    }
  }

  /** Rebuilding the guard after and() must not join custom policies again. */
  @Test
  void rebuildingTheAnimationGuardDoesNotRejoinCustomPolicies() {
    Strategy last = policies -> {
      JoinableAttributePolicy result = null;
      for (JoinableAttributePolicy p : policies) { result = p; }
      return result;
    };
    Rewrite toWidth = new Rewrite(v -> "width", last);
    Strategy returnsToWidth = policies -> toWidth;
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("svg", "set")
        .allowAttributes("class", "width").globally();
    PolicyFactory f = b.allowAttributes("attributeName")
        .matching(new Rewrite(v -> v, returnsToWidth))
        .matching(new Rewrite(v -> v, last)).onElements("set").toFactory();
    PolicyFactory g = new HtmlPolicyBuilder().allowElements("svg", "set")
        .allowAttributes("class", "width").globally()
        .allowAttributes("attributeName")
        .matching(new Rewrite(v -> v, returnsToWidth))
        .onElements("set").toFactory();
    assertEquals("<svg><set attributeName=\"width\"></set></svg>",
        f.and(g).sanitize("<svg><set attributeName='class'></set></svg>"));
  }

  /** Time and memory have to be linear in the number of attributes. */
  @Test
  void linkGuardReadsManyAttributes() {
    // The sanitizer drops repeated names before the element policy runs, so
    // that policy has to add them for the guard to see them.
    int[] seen = new int[1];
    ElementPolicy addMany = (name, attrs) -> {
      List<String> given = new ArrayList<>(attrs);
      attrs.clear();
      for (int i = 0; i < 200000; ++i) {
        attrs.add("x");
        attrs.add("");
      }
      attrs.addAll(given);
      seen[0] = attrs.size() / 2;
      return "span".equals(name) ? "a" : name;
    };
    PolicyFactory f = new HtmlPolicyBuilder()
        .allowElements(addMany, "a", "b", "span")
        .allowAttributes("x", "href", "target").globally()
        .requireRelsOnLinks("nofollow").toFactory();
    StringBuilder out = new StringBuilder();
    for (String name : new String[] { "a", "b", "span" }) {
      for (List<String> attrs : Arrays.asList(
          new ArrayList<String>(), new LinkedList<String>())) {
        attrs.addAll(Arrays.asList("href", "/ok", "target", "w"));
        out.setLength(0);
        HtmlSanitizer.Policy policy = f.apply(
            HtmlStreamRenderer.create(out, Handler.DO_NOTHING));
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
          policy.openDocument();
          policy.openTag(name, attrs);
          policy.closeDocument();
        });
        assertEquals(200002, seen[0]);
        String tag = out.substring(0, out.indexOf(">") + 1);
        assertEquals(
            "b".equals(name) ? -1 : tag.lastIndexOf(" rel=\""),
            tag.indexOf(" rel=\""));
        if (!"b".equals(name)) {
          int rel = tag.indexOf(" rel=\"") + 6;
          assertEquals(
              new HashSet<>(Arrays.asList(
                  "nofollow", "noopener", "noreferrer")),
              rels(tag, rel));
        }
      }
    }
  }

  /** Compares start tags with the rel values in any order. */
  private static void assertRels(String expectedTag, String html) {
    String tag = html.substring(0, html.indexOf('>') + 1);
    int rel = expectedTag.indexOf("rel=\"") + 5;
    assertEquals(expectedTag.substring(0, rel), tag.substring(0, rel));
    assertEquals(rels(expectedTag, rel), rels(tag, rel));
  }

  private static Set<String> rels(String tag, int start) {
    String values = tag.substring(start, tag.length() - 2);
    return new HashSet<>(Arrays.asList(values.split(" ")));
  }

  @Test
  void customPoliciesRunInOrderAfterTrimmingAndBeforeTheGuard() {
    Strategy combine = new Strategy() {
      public JoinableAttributePolicy join(
          Iterable<? extends JoinableAttributePolicy> policies) {
        StringBuilder suffix = new StringBuilder();
        for (JoinableAttributePolicy p : policies) {
          assertTrue(p instanceof Rewrite);
          suffix.append(p.apply("a", "href", ""));
        }
        return new Rewrite(v -> v + suffix, this);
      }
    };
    PolicyFactory f = builder("a").allowAttributes("href")
        .matching(new Rewrite(v -> "https://example.org" + v, FIRST))
        .matching(new Rewrite("ignored"))
        .matching(new Rewrite(v -> "a", combine))
        .matching(new Rewrite(v -> "(b)", combine))
        .matching((e, n, v) -> {
          assertEquals("/ok", v);
          return v + "/";
        }).onElements("a").toFactory();
    assertEquals("<a href=\"https://example.org/ok/a%28b%29\"></a>",
        f.sanitize("<a href=' /ok '></a>"));
  }

  @Test
  void joiningGuardsStillIntersectsAllowlistsAndLetsTheDefaultYield() {
    PolicyFactory web = builder("a").allowUrlProtocols("http")
        .allowAttributes("href").onElements("a").toFactory();
    PolicyFactory secure = builder("a").allowUrlProtocols("mailto")
        .allowAttributes("href").onElements("a").toFactory();
    PolicyFactory defaults = new HtmlPolicyBuilder().allowElements("a")
        .allowWithoutAttributes("a").allowAttributes("href")
        .matching(new Rewrite(v -> v.substring(1), FIRST)).onElements("a")
        .toFactory();
    String input = "<a href='/http://example.org/'></a>"
        + "<a href='/https://example.org/'></a><a href='/mailto:a@b'></a>";
    for (PolicyFactory f : Arrays.asList(
        web.and(defaults).and(secure), web.and(defaults.and(secure)),
        secure.and(web).and(defaults), defaults.and(secure.and(web)))) {
      assertEquals("<a></a><a href=\"https://example.org/\"></a><a></a>",
          f.sanitize(input));
    }
  }

  @Test
  void aCustomStrategyCannotJoinWithAGuardEvenIfItClaimsEquality() {
    JoinableAttributePolicy style =
        (JoinableAttributePolicy) CssSchema.DEFAULT.toAttributePolicy();
    Strategy collision = new Strategy() {
      public int hashCode() { return style.getJoinStrategy().hashCode(); }

      public boolean equals(Object o) { return true; }

      public JoinableAttributePolicy join(
          Iterable<? extends JoinableAttributePolicy> policies) {
        throw new AssertionError("Only one custom policy");
      }
    };
    AttributePolicy rewrite = new Rewrite(v -> "position:fixed", collision);
    PolicyFactory plain = builder("a").allowAttributes("style").onElements("a")
        .toFactory();
    PolicyFactory f = builder("a").allowAttributes("style").matching(rewrite)
        .onElements("a").toFactory();
    for (PolicyFactory g : Arrays.asList(f, plain.and(f), f.and(plain))) {
      assertEquals("<a></a>", g.sanitize("<a style='color:red'></a>"));
    }
  }

  /**
   * An application can attach the policy for {@code style} itself, even where
   * it does not belong.  It is then one of the custom policies.
   */
  @Test
  void guardsCheckWhatAnApplicationsOwnCssPolicyProduces() {
    for (AttributePolicy css : Arrays.asList(
        CssSchema.DEFAULT.toAttributePolicy(),
        CssSchema.DEFAULT.toAttributePolicy(u -> u))) {
      for (String name : new String[] {
          "href", "ping", "srcset", "fill", "attributeName" }) {
        PolicyFactory plain = builder("a").allowAttributes(name)
            .onElements("a").toFactory();
        PolicyFactory f = builder("a").allowAttributes(name).matching(css)
            .onElements("a").toFactory();
        String input = "<a " + name + "='/a;color:red'></a>";
        assertEquals("color:red", css.apply("a", name, "/a;color:red"));
        for (PolicyFactory g : Arrays.asList(f, plain.and(f), f.and(plain))) {
          assertEquals("<a></a>", g.sanitize(input), name);
        }
      }
    }
  }

  @Test
  void aStrategyThatReturnsACssPolicyCannotHideTheGuard() {
    JoinableAttributePolicy css =
        (JoinableAttributePolicy) CssSchema.DEFAULT.toAttributePolicy();
    Strategy toCss = policies -> css;
    PolicyFactory a = builder("a").allowAttributes("style")
        .matching(new Rewrite(v -> v, toCss)).matching(css)
        .onElements("a").toFactory();
    PolicyFactory b = builder("a").allowAttributes("style")
        .matching(new Rewrite(v -> v, toCss))
        .matching(new Rewrite("position:fixed")).matching(css)
        .onElements("a").toFactory();
    String input = "<a style='color:red'></a>";
    assertEquals("<a style=\"color:red\"></a>", a.sanitize(input));
    for (PolicyFactory f : Arrays.asList(b, a.and(b), b.and(a))) {
      assertEquals("<a></a>", f.sanitize(input));
    }
  }

  @Test
  void aPolicyThatTwoStrategiesReturnRunsOnceInItsFirstPlace() {
    Rewrite p = new Rewrite(v -> v + "p", policies -> policies.iterator().next());
    Rewrite q = new Rewrite(v -> v + "q", policies -> policies.iterator().next());
    Strategy toP = policies -> p;
    Rewrite r = new Rewrite(v -> v + "r", toP);
    Rewrite s = new Rewrite(v -> v + "s", toP);
    assertEquals("xpq", AttributePolicy.Util.join(p, q, r, s)
        .apply("a", "class", "x"));
    assertEquals("xpq", AttributePolicy.Util.join(r, s, q, p)
        .apply("a", "class", "x"));
  }

  /** Which of the policies for url(...) runs first decides what is kept. */
  @Test
  void theBuildersUrlPolicyForStylesSeesWhatAnApplicationsCssPolicyReturns() {
    AttributePolicy css = CssSchema.DEFAULT.toAttributePolicy(
        u -> "/first".equals(u) ? "/second" : null);
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("p")
        .allowStyling().allowAttributes("style").matching(css).onElements("p");
    String input = "<p style='background-image:url(/first)'>x</p>";
    assertEquals("<p>x</p>", b.allowUrlsInStyles(
        (e, n, u) -> "/first".equals(u) ? u : null)
        .toFactory().sanitize(input));
    assertEquals(
        "<p style=\"background-image:url(&#39;/third&#39;)\">x</p>",
        b.allowUrlsInStyles((e, n, u) -> "/second".equals(u) ? "/third" : null)
        .toFactory().sanitize(input));
  }

  /** Each factory's allowlist applies to what the other's policy returns. */
  @Test
  void joinedPresentationGuardsCheckRewrittenUrls() {
    PolicyFactory secure = builder("path").allowAttributes("fill")
        .onElements("path").toFactory();
    PolicyFactory rewriting = builder("path").allowUrlProtocols("http")
        .allowUrlsInStyles((e, n, u) -> u.replace("https:", "http:"))
        .allowAttributes("fill").onElements("path").toFactory();
    String input = "<path fill='url(https://example.org/)'></path>";
    assertEquals(
        "<path fill=\"url(&#39;http://example.org/&#39;)\"></path>",
        rewriting.sanitize(input));
    for (PolicyFactory f : Arrays.asList(
        secure.and(rewriting), rewriting.and(secure))) {
      assertEquals("<path></path>", f.sanitize(input));
    }
  }

  @Test
  void anApplicationsCssPolicyKeepsItsPlaceAmongItsJoinablePolicies() {
    AttributePolicy css = CssSchema.withProperties(Arrays.asList("color"))
        .toAttributePolicy();
    AttributePolicy exact = new Rewrite(
        v -> "color:red".equals(v) ? "color:blue" : null, FIRST);
    AttributePolicy joined = AttributePolicy.Util.join(css, exact);
    assertEquals("color:blue",
        joined.apply("a", "style", "color:red;width:1px"));
  }
}
