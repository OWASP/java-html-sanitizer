// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URLDecoder;
import java.time.Duration;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What custom element policies may write to attributes that need a guard. */
class RewrittenAttributesTest {
  private static final String SCRIPT = "javascript:alert(1)";

  private static HtmlPolicyBuilder builder(ElementPolicy p, String element) {
    return new HtmlPolicyBuilder()
        .allowElements(p, element)
        .allowWithoutAttributes(element)
        .allowUrlProtocols("https")
        .allowAttributes("class", "href", "src", "title").onElements(element);
  }

  /** Renames an attribute and changes its value. */
  private static ElementPolicy move(
      String from, String to, UnaryOperator<String> change) {
    return (elementName, attrs) -> {
      int i = attrs.indexOf(from);
      if (i >= 0) {
        attrs.set(i, to);
        attrs.set(i + 1, change.apply(attrs.get(i + 1)));
      }
      return elementName;
    };
  }

  private static ElementPolicy move(String from, String to) {
    return move(from, to, UnaryOperator.identity());
  }

  private static ElementPolicy add(String... nameAndValue) {
    return (elementName, attrs) -> {
      attrs.addAll(Arrays.asList(nameAndValue));
      return elementName;
    };
  }

  @Test
  void testValueFromTheDocumentHasToPassTheGuard() {
    for (String to : new String[] {
             "HREF", "action", "formaction", "href", "ping", "poster", "src",
             "srcset", "xlink:href", "XLINK:HREF",
         }) {
      PolicyFactory p = builder(move("title", to), "a").toFactory();
      for (String url : new String[] {
               SCRIPT, "  JavaScript:alert(1)", "http://a.example/",
               "data:text/html,x",
           }) {
        assertEquals(
            "<a>x</a>", p.sanitize("<a title=\"" + url + "\">x</a>"),
            to + " " + url);
      }
      String kept = "https://a.example/";
      assertEquals(
          "<a " + ("HREF".equals(to) ? "href" : to) + "=\"" + kept + "\">x</a>",
          p.sanitize("<a title=" + kept + ">x</a>"), to);
    }
  }

  @Test
  void testPartOfAValueHasToPassTheGuard() {
    PolicyFactory unwrap = builder(
        move("href", "href", url -> url.replaceFirst(".*[?]u=", "")), "a")
        .toFactory();
    String good = "https://good.example/";
    assertEquals(
        "<a>x</a>",
        unwrap.sanitize("<a href=\"" + good + "?u=" + SCRIPT + "\">x</a>"));
    assertEquals(
        "<a>x</a>",
        unwrap.sanitize("<a href=\"" + good + "?u=ftp://a.example\">x</a>"));
    assertEquals(
        "<a href=\"/b\">x</a>",
        unwrap.sanitize("<a href=\"" + good + "?u=/b\">x</a>"));
  }

  @Test
  void testMoreAfterAUrlDoesNotMakeItTheApplications() {
    PolicyFactory p = builder(move("title", "href", url -> url + "#x"), "a")
        .toFactory();
    assertEquals("<a>x</a>", p.sanitize("<a title=http://a.example/>x</a>"));
    assertEquals("<a>x</a>", p.sanitize("<a title=data:text/html,a>x</a>"));
    assertEquals(
        "<a href=\"https://a.example/#x\">x</a>",
        p.sanitize("<a title=https://a.example/>x</a>"));
  }

  /** Two slashes start a host, so the document chose it. */
  @Test
  void testMoreAfterAHostDoesNotMakeItTheApplications() {
    for (String host : new String[] {
             "//evil.example/x", "/\\evil.example/x", "\\\\evil.example/x",
             "\\/evil.example/x", " //evil.example/x",
         }) {
      PolicyFactory p = builder(move("title", "href", url -> url + "?w=1"), "a")
          .allowOnlyRelativeUrls().toFactory();
      assertEquals(
          "<a>x</a>", p.sanitize("<a title=\"" + host + "\">x</a>"), host);
    }
    PolicyFactory p = builder(move("title", "href", url -> url + "?w=1"), "a")
        .allowOnlyRelativeUrls().toFactory();
    assertEquals(
        "<a href=\"/a?w&#61;1\">x</a>", p.sanitize("<a title=/a>x</a>"));
  }

  @Test
  void testMoreAfterTwoProtocolsDoesNotMakeItTheApplications() {
    for (String more : new String[] {"", "#x", "?w=1", "/more", " 2x"}) {
      PolicyFactory p = builder(
          move("title", "href", url -> url.split("[?#]")[0] + more), "a")
          .toFactory();
      for (String url : new String[] {
               "feed:http://a.example", "feed:http://a.example/?b",
               "view-source:https://a.example/#b", "a:b:c:http://a.example?b",
               "jar:http://a.example:80/b.jar!/", "data:text/html;b,c?d",
               "ftp:a.example?b",
           }) {
        assertEquals(
            "<a>x</a>", p.sanitize("<a title='" + url + "'>x</a>"),
            url + " " + more);
      }
    }
  }

  @Test
  void testCuttingAUrlDoesNotMakeItTheApplications() {
    PolicyFactory p = builder(
        move("title", "href",
             v -> v.split(" ")[0].replaceFirst("[?].*", "") + "?w=1"), "a")
        .toFactory();
    for (String url : new String[] {
             "http://a.example/x?y http://b.example/", "http://a.example?y",
             "//a.example/x?y", "data:text/html,x?y",
         }) {
      assertEquals(
          "<a>x</a>", p.sanitize("<a title=\"" + url + "\">x</a>"), url);
    }
    // The application's own, although the document has that host elsewhere.
    PolicyFactory own = builder(move("title", "href", v -> "app://b/" + v), "a")
        .toFactory();
    assertEquals(
        "<a href=\"app://b/http://a.example/\">x</a>",
        own.sanitize("<a title=http://a.example/>x</a>"));
  }

  @Test
  void testCleaningAUrlDoesNotMakeItTheApplications() {
    for (String url : new String[] {
             "HTTP://A.example/", "ht\ttp://a.exa mple/", "\u0001http://a.example/",
         }) {
      String in = "<a title=\"" + url + "\">x</a>";
      for (String more : new String[] { "", "#x" }) {
        PolicyFactory p = builder(
            move("title", "href",
                 v -> v.replaceAll("[\\x00- ]", "").toLowerCase(Locale.ROOT)
                     + more), "a")
            .toFactory();
        assertEquals("<a>x</a>", p.sanitize(in), in + more);
      }
    }
  }

  @Test
  void testAnAddedAttributeReplacesOneThatThePolicyCleaned() {
    ElementPolicy p = (name, attrs) -> {
      for (int i = 1; i < attrs.size(); i += 2) {
        attrs.set(i, attrs.get(i).trim().toLowerCase(Locale.ROOT));
      }
      attrs.add("sandbox");
      attrs.add("");
      return name;
    };
    PolicyFactory f = new HtmlPolicyBuilder()
        .allowElements(p, "iframe")
        .allowAttributes("sandbox").onElements("iframe").toFactory();
    for (String given : new String[] {
             "allow-scripts", "ALLOW-SCRIPTS", " allow-scripts",
         }) {
      assertEquals(
          "<iframe sandbox=\"\"></iframe>",
          f.sanitize("<iframe sandbox=\"" + given + "\"></iframe>"), given);
    }
  }

  private static ElementPolicy requireLocal(String attrName) {
    return (name, attrs) -> {
      for (int i = 0; i < attrs.size(); i += 2) {
        if (attrName.equalsIgnoreCase(attrs.get(i))) {
          return attrs.get(i + 1).startsWith("/local/") ? name : null;
        }
      }
      return null;
    };
  }

  /** A check sees the attribute that an earlier policy added. */
  @Test
  void testLaterChecksSeeTheAddedAttribute() {
    ElementPolicy add = (name, attrs) -> {
      int i = attrs.indexOf("title");
      if (i >= 0) {
        attrs.add("href");
        attrs.add(attrs.get(i + 1));
      }
      return name;
    };
    PolicyFactory check = builder(requireLocal("href"), "a")
        .allowUrlProtocols("https").toFactory();
    PolicyFactory adds = builder(add, "a")
        .allowUrlProtocols("https").toFactory();
    PolicyFactory[] combined = {
        adds.and(check), check.and(adds).and(check), check.and(adds.and(check)),
    };
    for (PolicyFactory p : combined) {
      assertEquals(
          "x", p.sanitize("<a href=/local/a title=https://b.example/>x</a>"));
      assertEquals(
          "<a title=\"/local/b\" href=\"/local/b\">x</a>",
          p.sanitize("<a href=/local/a title=/local/b>x</a>"));
    }
  }

  @Test
  void testRepeatedPolicyThatAddsAnAttributeKeepsTheElement() {
    PolicyFactory adds = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> {
          attrs.add("class");
          attrs.add("entry");
          return name;
        }, "p")
        .allowAttributes("class").globally().toFactory();
    PolicyFactory changes = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> {
          attrs.set(attrs.indexOf("class") + 1, "news");
          return name;
        }, "p").toFactory();
    assertEquals(
        "<p class=\"news\">x</p>",
        adds.and(changes).and(adds).sanitize("<p class=x>x</p>"));
  }

  /** What the document may not write there itself, it may not have copied. */
  @Test
  void testGlobalGuardsOfAnotherFactoryApply() {
    PolicyFactory global = new HtmlPolicyBuilder()
        .allowAttributes("href").globally()
        .allowUrlProtocols("https").toFactory();
    PolicyFactory none = builder(move("title", "href", v -> v), "a")
        .toFactory();
    PolicyFactory both = builder(move("title", "href", v -> v), "a")
        .allowUrlProtocols("http", "https").toFactory();
    for (PolicyFactory p : new PolicyFactory[] {
             none.and(global), global.and(none), both.and(global),
             global.and(both),
         }) {
      for (String url : new String[] {
               "http://a.example/", "https://a.example/", "//a.example/", "/a",
           }) {
        String expected = p.sanitize("<a href=\"" + url + "\">x</a>");
        assertEquals(
            url.startsWith("http:") ? "<a>x</a>"
            : url.startsWith("//") ? expected
            : "<a href=\"" + url + "\">x</a>",
            expected, url);
        assertEquals(
            expected, p.sanitize("<a title=\"" + url + "\">x</a>"), url);
      }
    }
  }

  /** A browser uses the first, whatever the letter case. */
  @Test
  void testRepeatedNameInCapitalsIsNoAddedAttribute() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg").allowElements(requireLocal("xlink:href"), "a")
        .allowAttributes("xlink:href", "XLINK:HREF").onElements("a")
        .allowUrlProtocols("https").toFactory();
    assertEquals(
        "<svg><a xlink:href=\"/local/a\">x</a></svg>",
        p.sanitize(
            "<svg><a xlink:href=/local/a XLINK:HREF=https://b.example/>x"));
    assertEquals(
        "<svg>x</svg>",
        p.sanitize(
            "<svg><a XLINK:HREF=https://b.example/ xlink:href=/local/a>x"));
  }

  /** A policy can decode a value into something the document did not have. */
  @Test
  void testScriptUrlIsDroppedWhereverItComesFrom() {
    for (String dropped : new String[] {
             "\u0000", "\u0001", "\u001f", "\u007f", "\ufffe", "\ud800", "\t",
             "\n", "",
         }) {
      for (String url : new String[] {
               dropped + SCRIPT, "java" + dropped + "script:alert(1)",
               " " + dropped + "JavaScript" + dropped + ":alert(1)",
               "vb" + dropped + "script:x",
           }) {
        PolicyFactory p = builder(move("title", "href", x -> url), "a")
            .toFactory();
        assertEquals("<a>x</a>", p.sanitize("<a title=q>x</a>"), url);
      }
    }
  }

  @Test
  void testWhatTheApplicationAddsIsKept() {
    String[][] kept = {
        {"a", "href", "myapp:open"},
        {"a", "href", "http://a.example/"},
        {"a", "target", "_blank"},
        {"div", "class", "a"},
        {"div", "style", "display:flex"},
        {"img", "src", "data:image/png;base64,AAAA"},
    };
    for (String[] c : kept) {
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(add(c[1], c[2]), c[0])
          .allowWithoutAttributes(c[0])
          .toFactory();
      String want = "<" + c[0] + " " + c[1] + "=\"" + c[2] + "\"";
      String out = p.sanitize("<" + c[0] + ">");
      assertEquals(want, out.substring(0, want.length()), c[2]);
    }
    PolicyFactory proxy = builder(
        move("src", "src", url -> "http://proxy.example/?u=" + url), "img")
        .toFactory();
    assertEquals(
        "<img src=\"http://proxy.example/?u&#61;https://a.example/b\" />",
        proxy.sanitize("<img src=https://a.example/b>"));
    PolicyFactory style = builder(
        move("style", "style", css -> css + ";display:flex"), "div")
        .allowStyling().toFactory();
    assertEquals(
        "<div style=\"color:red;display:flex\">x</div>",
        style.sanitize("<div style=color:red>x</div>"));
  }

  @Test
  void testStylesFromOtherAttributes() {
    CssSchema withFloat = CssSchema.union(
        CssSchema.DEFAULT,
        CssSchema.withProperties(Collections.singletonList("float")));
    String css = "float:left;color:red;background:url(https://a.example/)";
    String html = "<div title='" + css + "'>x</div>";
    PolicyFactory unset = builder(move("title", "style"), "div").toFactory();
    PolicyFactory set = builder(move("title", "style"), "div")
        .allowStyling(withFloat).toFactory();
    PolicyFactory other = new HtmlPolicyBuilder()
        .allowElements("div").toFactory();
    for (PolicyFactory p : new PolicyFactory[] {
             unset, unset.and(other), other.and(unset),
         }) {
      assertEquals("<div style=\"color:red\">x</div>", p.sanitize(html));
    }
    // A factory that says nothing on styles does not narrow the other.
    for (PolicyFactory p : new PolicyFactory[] {
             set, set.and(other), other.and(set), other.and(set).and(other),
         }) {
      assertEquals(
          "<div style=\"float:left;color:red\">x</div>", p.sanitize(html));
    }
  }

  @Test
  void testUrlsInSvgAttributes() {
    String html = "<path title='url(https://a.example/)'></path>";
    PolicyFactory unset = builder(move("title", "fill"), "path").toFactory();
    PolicyFactory set = builder(move("title", "fill"), "path")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .toFactory();
    PolicyFactory other = new HtmlPolicyBuilder()
        .allowElements("path").toFactory();
    assertEquals("<path></path>", unset.sanitize(html));
    for (PolicyFactory p : new PolicyFactory[] {
             set, set.and(other), other.and(set),
         }) {
      assertEquals(
          "<path fill=\"url(&#39;https://a.example/&#39;)\"></path>",
          p.sanitize(html));
    }
  }

  @Test
  void testAnimationTargets() {
    PolicyFactory p = builder(move("title", "attributename"), "set")
        .toFactory();
    for (String name : new String[] {
             "href", "HREF", " xlink:href", "style", "onclick", "rel",
             "target", "xlink:show",
         }) {
      assertEquals(
          "<set></set>", p.sanitize("<set title='" + name + "'></set>"), name);
    }
    assertEquals(
        "<set attributename=\"opacity\"></set>",
        p.sanitize("<set title=opacity></set>"));
  }

  @Test
  void testInCombinedPolicies() {
    PolicyFactory moves = builder(move("title", "href"), "a").toFactory();
    PolicyFactory plain = new HtmlPolicyBuilder()
        .allowElements("a")
        .allowAttributes("href").onElements("a")
        .allowUrlProtocols("https")
        .requireRelNofollowOnLinks()
        .toFactory();
    for (PolicyFactory p : new PolicyFactory[] {
             moves.and(plain), plain.and(moves), plain.and(moves).and(plain),
             moves.and(plain).and(moves),
         }) {
      assertEquals("<a>x</a>", p.sanitize("<a title=" + SCRIPT + ">x</a>"));
      assertEquals(
          "<a href=\"https://a.example/\" rel=\"nofollow\">x</a>",
          p.sanitize("<a title=https://a.example/>x</a>"));
    }
  }

  /** A browser uses the first, so the others cannot stand in for it. */
  @Test
  void testRepeatedNames() {
    assertEquals(
        "<a>x</a>",
        builder(add("href", SCRIPT, "HREF", "/ok"), "a").toFactory()
            .sanitize("<a>x</a>"));
    assertEquals(
        "<a href=\"/ok\">x</a>",
        builder(add("href", "/ok", "href", SCRIPT), "a").toFactory()
            .sanitize("<a>x</a>"));
  }

  /** What the application adds is not undone by what the document says. */
  @Test
  void testAddedValueReplacesTheDocuments() {
    HtmlPolicyBuilder frames = new HtmlPolicyBuilder()
        .allowElements(
            add("sandbox", "", "referrerpolicy", "no-referrer"), "iframe")
        .allowAttributes("sandbox", "referrerpolicy", "title").globally();
    assertEquals(
        "<iframe title=\"t\" sandbox=\"\" referrerpolicy=\"no-referrer\">"
        + "</iframe>",
        frames.toFactory().sanitize(
            "<iframe sandbox='allow-scripts' title=t"
            + " REFERRERPOLICY=unsafe-url></iframe>"));
    // Added in front or after, once or more, whatever the document guesses.
    ElementPolicy front = (el, attrs) -> {
      attrs.addAll(0, Arrays.asList("class", "mine"));
      return el;
    };
    for (String theirs : new String[] { "theirs", "mine", "later" }) {
      for (ElementPolicy p : Arrays.asList(
               front, add("class", "mine"), add("CLASS", "mine"),
               add("class", "mine", "class", "later"))) {
        String out = new HtmlPolicyBuilder().allowElements(p, "b")
            .allowAttributes("class").globally().toFactory()
            .sanitize("<b class=" + theirs + ">x</b>");
        assertEquals(
            "<b class=\"mine\">x</b>", out.replace("CLASS", "class"), theirs);
      }
    }
  }

  /** Has a join strategy of its own, so that it is not joined with others. */
  private static ElementPolicy joinable(ElementPolicy p) {
    Joinable.JoinStrategy<ElementPolicy.JoinableElementPolicy> strategy =
        new Joinable.JoinStrategy<ElementPolicy.JoinableElementPolicy>() {
          @Override
          public ElementPolicy.JoinableElementPolicy join(
              Iterable<? extends ElementPolicy.JoinableElementPolicy> ps) {
            return ps.iterator().next();
          }
        };
    return new ElementPolicy.JoinableElementPolicy() {
      @Override
      public String apply(String elementName, List<String> attrs) {
        return p.apply(elementName, attrs);
      }

      @Override
      public JoinStrategy<ElementPolicy.JoinableElementPolicy>
          getJoinStrategy() {
        return strategy;
      }
    };
  }

  /** That holds for joinable policies too, after a repeated check or not. */
  @Test
  void testJoinablePolicySeesTheAddedAttribute() {
    ElementPolicy a = (elementName, attrs) -> elementName;
    ElementPolicy b = (elementName, attrs) -> elementName;
    ElementPolicy added = joinable(add("class", "new"));
    ElementPolicy observe = joinable(
        (elementName, attrs) -> add(
            "title", attrs.get(attrs.indexOf("class") + 1))
            .apply(elementName, attrs));
    ElementPolicy[] policies = {
        ElementPolicy.Util.join(a, b, added, observe),
        ElementPolicy.Util.join(a, b, a, added, observe),
    };
    for (ElementPolicy p : policies) {
      assertEquals(
          "<p class=\"new\" title=\"new\">x</p>",
          builder(p, "p").toFactory().sanitize("<p class=old>x</p>"));
    }
  }

  /** An added value is the policy's own even if it is much like theirs. */
  @Test
  void testAddedValueThatDiffersInCaseOrSpaces() {
    ElementPolicy first = (elementName, attrs) -> {
      attrs.addAll(0, Arrays.asList("class", "Mine"));
      return elementName;
    };
    ElementPolicy last = add("class", "Mine");
    for (ElementPolicy p : new ElementPolicy[] {first, last}) {
      for (String theirs : new String[] {"mine", "m i n e", " Mine", "Mine"}) {
        assertEquals(
            "<p class=\"Mine\">x</p>",
            builder(p, "p").toFactory()
                .sanitize("<p class='" + theirs + "'>x</p>"),
            theirs);
      }
    }
  }

  /** Allowing the attribute does not lift what the other factory requires. */
  /** Changing case can turn a letter outside of ASCII into one inside. */
  @Test
  void testLettersOutsideOfAsciiDoNotHideWhereAValueIsFrom() {
    UnaryOperator<String> lower = value -> value.toLowerCase(Locale.ROOT);
    UnaryOperator<String> strip = value -> value.replaceAll("[^ -~]", "");
    for (UnaryOperator<String> change : Arrays.asList(lower, strip)) {
      PolicyFactory link = builder(move("title", "href", change), "a")
          .toFactory();
      for (String url : new String[] {
               "http://&#x212a;evil.example/", "http://evil.example/&Eacute;",
               "ftp://&eacute;evil.example/", "java&#x212a;script:alert(1)",
           }) {
        assertEquals(
            "<a>x</a>", link.sanitize("<a title='" + url + "'>x</a>"), url);
      }
    }
    PolicyFactory style = builder(move("title", "style", lower), "p")
        .allowStyling().toFactory();
    assertEquals(
        "<p style=\"color:red\">x</p>",
        style.sanitize("<p title='color:red;position:fixed;x:&Eacute;'>x</p>"));
    PolicyFactory frame = builder(
        ElementPolicy.Util.join(
            move("sandbox", "sandbox", lower), add("sandbox", "")), "iframe")
        .allowAttributes("sandbox").onElements("iframe").toFactory();
    assertEquals(
        "<iframe sandbox=\"\"></iframe>",
        frame.sanitize("<iframe sandbox='allow-scripts &Eacute;'></iframe>"));
  }

  /** The application's first value wins if both look like the document's. */
  @Test
  void testValueInFrontWinsOverACleanedCopy() {
    ElementPolicy inFront = (elementName, attrs) -> {
      for (int i = 1; i < attrs.size(); i += 2) {
        attrs.set(i, attrs.get(i).toLowerCase(Locale.ROOT));
      }
      attrs.addAll(
          0, Arrays.asList("sandbox", "allow-top-navigation-by-x"));
      return elementName;
    };
    PolicyFactory p = builder(inFront, "iframe")
        .allowAttributes("sandbox").onElements("iframe").toFactory();
    for (String given : new String[] {
             "allow-top-navigation -by-x", "ALLOW-top-navigation -by-x",
             "allow-top-navigation-by-x", "allow-scripts", "",
         }) {
      assertEquals(
          "<iframe sandbox=\"allow-top-navigation-by-x\"></iframe>",
          p.sanitize("<iframe sandbox='" + given + "'></iframe>"), given);
    }
  }

  /** Text that only names a protocol or media type is no copy of a URL. */
  @Test
  void testTextWithAProtocolDoesNotTakeTheApplicationsUrl() {
    String image = "data:image/gif;base64,R0lGOD";
    PolicyFactory p = builder(add("src", image), "img")
        .allowAttributes("alt").onElements("img").toFactory();
    for (String alt : new String[] {
             "why data:image URLs are slow", "data:", "data: x", "a data:,",
         }) {
      assertEquals(
          "<img alt=\"" + alt + "\" src=\"" + image + "\" />",
          p.sanitize("<img alt='" + alt + "'>"), alt);
    }
    PolicyFactory cut = builder(
        move("title", "href", url -> url.split("&")[0] + "&w=1"), "a")
        .toFactory();
    assertEquals(
        "<a>x</a>", cut.sanitize("<a title='data:text/html,a&amp;b'>x</a>"));
  }

  @Test
  void testEachFactoryThatAllowsTheElementHasToAllowTheUrl() {
    String[][] cases = {
        {"href", "http://b.example/", "<a>x</a>"},
        {"href", "/b", "<a href=\"/b\">x</a>"},
        {"ping", "http://b.example/", "<a>x</a>"},
        {"srcset", "http://b.example/", "<a>x</a>"},
        {"fill", "url(http://b.example/)", "<a>x</a>"},
    };
    for (String[] c : cases) {
      PolicyFactory importer = new HtmlPolicyBuilder()
          .allowElements(move("title", c[0]), "a").allowWithoutAttributes("a")
          .allowAttributes("title", c[0]).onElements("a")
          .allowUrlProtocols("http", "https").allowUrlsInStyles(URLS)
          .toFactory();
      PolicyFactory local = new HtmlPolicyBuilder()
          .allowElements("a").allowWithoutAttributes("a")
          .allowOnlyRelativeUrls().allowUrlsInStyles(URLS).toFactory();
      String input = "<a title='" + c[1] + "'>x</a>";
      assertEquals(c[2], importer.and(local).sanitize(input), c[0]);
      assertEquals(c[2], local.and(importer).sanitize(input), c[0]);
    }
  }

  private static final AttributePolicy URLS =
      AttributePolicy.IDENTITY_ATTRIBUTE_POLICY;

  /** As for the URLs of other attributes. */
  @Test
  void testEachFactoryHasToAllowTheUrlsInStyles() {
    for (String target : new String[] {"style", "fill"}) {
      String source = "data-" + target;
      ElementPolicy move = (elementName, attrs) -> {
        int i = attrs.indexOf(source);
        if (i >= 0) { attrs.set(i, target); }
        return elementName;
      };
      PolicyFactory p = new HtmlPolicyBuilder().allowElements(move, "g")
          .allowElements("svg").allowAttributes(source).onElements("g")
          .allowStyling()
          .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
          .allowUrlProtocols("http", "https").toFactory();
      PolicyFactory relative = new HtmlPolicyBuilder().allowElements("g")
          .allowOnlyRelativeUrls().toFactory();
      PolicyFactory https = new HtmlPolicyBuilder().allowElements("g")
          .allowUrlProtocols("https").toFactory();
      PolicyFactory silent =
          new HtmlPolicyBuilder().allowElements("g").toFactory();
      String before = "<svg><g " + source + "=\""
          + (target.equals("style") ? "background-image:" : "") + "url(";
      for (String url : new String[] {
             "http://e.example/x", "https://e.example/x", "/x"
           }) {
        String in = before + url + ")\"></g></svg>";
        String message = target + " " + url;
        String all = p.sanitize(in);
        assertTrue(all.contains(url), message);
        String none = "<svg><g></g></svg>";
        for (boolean first : new boolean[] {true, false}) {
          assertEquals(
              all, (first ? p.and(silent) : silent.and(p)).sanitize(in),
              message);
          assertEquals(
              url.startsWith("/") ? all : none,
              (first ? p.and(relative) : relative.and(p)).sanitize(in),
              message);
          assertEquals(
              url.startsWith("http:") ? none : all,
              (first ? p.and(https) : https.and(p)).sanitize(in), message);
        }
      }
      // Another factory does not allow more than p does by itself.
      PolicyFactory noProtocol =
          new HtmlPolicyBuilder().allowElements(move, "g")
          .allowElements("svg").allowAttributes(source).onElements("g")
          .allowStyling()
          .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
          .toFactory();
      assertEquals(
          "<svg><g></g></svg>",
          noProtocol.and(https).sanitize(
              before + "https://e.example/x)\"></g></svg>"),
          target);
    }
  }

  @Test
  void testUrlsInStylesWithoutAllowStyling() {
    ElementPolicy move = (elementName, attrs) -> {
      int i = attrs.indexOf("title");
      if (i >= 0) { attrs.set(i, "style"); }
      return elementName;
    };
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements(move, "p")
        .allowAttributes("title").onElements("p").allowUrlProtocols("https");
    String in =
        "<p title='color:red;background-image:url(https://e.example/x)'>";
    assertEquals("<p style=\"color:red\"></p>", b.toFactory().sanitize(in));
    assertEquals(
        "<p style=\"color:red;background-image:"
        + "url(&#39;https://e.example/x&#39;)\"></p>",
        b.allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
            .toFactory().sanitize(in));
  }

  /** Letters that only turn into each other in one direction, as sharp s. */
  @Test
  void testLetterCaseOfAllLetters() {
    for (boolean upper : new boolean[] {false, true}) {
      ElementPolicy move = (elementName, attrs) -> {
        int i = attrs.indexOf("title");
        if (i >= 0) {
          attrs.set(i, "href");
          String url = attrs.get(i + 1);
          attrs.set(
              i + 1,
              upper ? url.toUpperCase(Locale.ROOT)
              : url.toLowerCase(Locale.ROOT));
        }
        return elementName;
      };
      PolicyFactory p = new HtmlPolicyBuilder().allowElements(move, "a")
          .allowAttributes("title").onElements("a")
          .allowOnlyRelativeUrls().toFactory();
      for (int cp = 0x80; cp <= Character.MAX_CODE_POINT; ++cp) {
        if (!Character.isLetter(cp)
            || Character.toLowerCase(cp) == cp
               && Character.toUpperCase(cp) == cp
               && new String(Character.toChars(cp)).toUpperCase(Locale.ROOT)
                   .codePointAt(0) == cp) {
          continue;
        }
        String letter = new String(Character.toChars(cp));
        assertEquals(
            "x",
            p.sanitize("<a title='https://" + letter + ".example/'>x</a>"),
            Integer.toHexString(cp));
      }
    }
  }

  @Test
  void testLetterCaseInTurkish() {
    ElementPolicy lowerCase = (elementName, attrs) -> {
      int i = attrs.indexOf("sandbox");
      if (i >= 0) {
        attrs.set(
            i + 1, attrs.get(i + 1).toLowerCase(Locale.forLanguageTag("tr")));
      }
      attrs.add("sandbox");
      attrs.add("");
      return elementName;
    };
    assertEquals(
        "<iframe sandbox=\"\"></iframe>",
        new HtmlPolicyBuilder().allowElements(lowerCase, "iframe")
            .allowAttributes("sandbox").onElements("iframe").toFactory()
            .sanitize("<iframe sandbox='allow-scr\u0130pts'></iframe>"));
  }

  private static ElementPolicy change(
      String name, java.util.function.UnaryOperator<String> change) {
    return (elementName, attrs) -> {
      int i = attrs.indexOf(name);
      if (i >= 0) { attrs.set(i + 1, change.apply(attrs.get(i + 1))); }
      return elementName;
    };
  }

  /** What is in a string was no CSS when the guard looked at it. */
  @Test
  void testCssThatAPolicyCutsOutOfAStringInTheSameAttribute() {
    AttributePolicy proxy = (elementName, attributeName, url) ->
        "/proxy?" + url.replace("/", "");
    PolicyFactory first = new HtmlPolicyBuilder()
        .allowElements(
            change("style", css -> css.substring(css.indexOf(';') + 1)), "p")
        .allowStyling().allowUrlsInStyles(proxy).toFactory();
    assertEquals(
        "<p>x</p>",
        first.sanitize(
            "<p style=\"background:url('/x;position:fixed;top:0;y')\">x</p>"));
    // The application sees each URL once.
    assertEquals(
        "<p style=\"margin:0;background:url(&#39;/proxy?x&#39;)\">x</p>",
        first.sanitize(
            "<p style='color:red;margin:0;background:url(/x)'>x</p>"));
    PolicyFactory noQuotes = new HtmlPolicyBuilder().allowElements("svg")
        .allowElements(change("fill", css -> css.replace("'", "")), "path")
        .allowAttributes("fill").onElements("path").toFactory();
    for (String more : new String[] {"", " red", ", auto"}) {
      assertEquals(
          "<svg><path></path></svg>",
          noQuotes.sanitize(
              "<svg><path fill=\"'url(https://e.example/a)'" + more
              + "\"></path></svg>"));
    }
    assertEquals(
        "<svg><path fill=\"url(#a)\"></path></svg>",
        noQuotes.sanitize("<svg><path fill=\"url('#a')\"></path></svg>"));
    PolicyFactory noBackground = new HtmlPolicyBuilder()
        .allowElements(
            change("style", css -> css.replaceAll("background[^;]*;?", "")),
            "p")
        .allowStyling()
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .toFactory();
    for (String before : new String[] {"", "color:red;", "color:red;top:0;"}) {
      for (String hidden : new String[] {"", "//;", "/*;"}) {
        String out = noBackground.sanitize(
            "<p style=\"" + before + "background:url('/x;" + hidden
            + "position:fixed;top:0;y')\">x</p>");
        assertFalse(out.contains("fixed"), out);
        assertEquals(!before.isEmpty(), out.contains("color:red"), out);
      }
    }
    assertEquals(
        "<p style=\"color:red;margin:0\">x</p>",
        noBackground.sanitize(
            "<p style=\"color:red;background:url('/x');margin:0\">x</p>"));
    // It sees none a second time, whatever changes around it.
    PolicyFactory stroke = new HtmlPolicyBuilder().allowElements("svg")
        .allowElements(
            (elementName, attrs) -> {
              attrs.add("stroke");
              attrs.add(attrs.get(attrs.indexOf("fill") + 1));
              return elementName;
            }, "path")
        .allowAttributes("fill").onElements("path")
        .allowUrlsInStyles(proxy).toFactory();
    assertEquals(
        "<svg><path fill=\"url(&#39;/proxy?x&#39;)\""
        + " stroke=\"url(&#39;/proxy?x&#39;)\"></path></svg>",
        stroke.sanitize("<svg><path fill='url(/x)'></path></svg>"));
    for (String removed : new String[] {"'", " "}) {
      PolicyFactory without = new HtmlPolicyBuilder()
          .allowElements(change("style", css -> css.replace(removed, "")), "p")
          .allowStyling().allowUrlsInStyles(proxy).toFactory();
      for (String font : new String[] {
               "Times New Roman", "Open_Sans", "Font 2", "\u5b8b\u4f53"}) {
        String out = without.sanitize(
            "<p style=\"font-family:'" + font + "';background:url('/x')\">x"
            + "</p>");
        assertTrue(out.contains("/proxy?x"), out);
        assertTrue(out.contains("font-family:"), out);
      }
    }
  }

  /** The application's own are not judged by the document's. */
  @Test
  void testListWithUrlsOfTheDocumentAndOfTheApplication() {
    String gif = "data:image/gif;base64,R0lGODlh";
    for (String list : new String[] {"srcset", "ping"}) {
      String separator = "ping".equals(list) ? " " : " 1x , ";
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(
              move("title", list, url -> url + separator + gif), "img")
          .allowAttributes("title").onElements("img")
          .allowWithoutAttributes("img").allowUrlProtocols("https").toFactory();
      String[][] cases = {
        {"https://a.example/a.png", "https://a.example/a.png" + separator},
        {"ftp://a.example/a.png", ""},
        {"javascript:x", ""},
      };
      for (String[] c : cases) {
        assertEquals(
            "<img " + list + "=\"" + c[1] + gif + "\" />",
            p.sanitize("<img title=" + c[0] + ">"));
      }
    }
  }

  /** What is before a URL of the document can look like one, too. */
  @Test
  void testUrlAfterTheStartOfAnother() {
    for (String before : new String[] {
             "http://", "http://|", "http://x|", "//|", "//u@", "x-app://|",
             "http://http://", "http://a b@", "http://|x"}) {
      for (String list : new String[] {"ping", "srcset"}) {
        PolicyFactory p = new HtmlPolicyBuilder()
            .allowElements(
                move("title", list,
                     s -> s.substring(before.length())
                         + ("ping".equals(list) ? " /a" : " 1x, /a 2x")),
                "img")
            .allowAttributes("title").onElements("img")
            .allowOnlyRelativeUrls().toFactory();
        String out = p.sanitize(
            "<img title='" + before + "http://b.example/x'>");
        assertFalse(out.contains("b.example"), before + out);
        assertTrue(out.contains("/a"), before + out);
      }
    }
  }

  /** A policy can find a URL in a text that is not a list of URLs. */
  @Test
  void testUrlFoundInAnyText() {
    Pattern url = Pattern.compile("(?i)https?://[\\w.-]+|data:[^\\s#]+");
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements((elementName, attrs) -> {
          Matcher m = url.matcher(attrs.get(attrs.indexOf("title") + 1));
          attrs.clear();
          if (m.find()) {
            attrs.addAll(Arrays.asList("src", m.group() + "#a"));
          }
          return elementName;
        }, "iframe")
        .allowAttributes("title").onElements("iframe")
        .allowUrlProtocols("https").toFactory();
    for (String text : new String[] {
             "http://b.example/", "http:http://b.example/",
             "//http://b.example", "https:x-http://b.example/",
             "http://,http://b.example/",
             "see http://b.example\u00a0now", "&lt;http://b.example>now",
             "http://b.example&amp;x", "//data:text/html,x",
             "http:data:text/html,x", "a@data:text/html,x"}) {
      assertEquals(
          "<iframe></iframe>", p.sanitize("<iframe title='" + text + "'>"),
          text);
    }
    assertEquals(
        "<iframe src=\"https://b.example#a\"></iframe>",
        p.sanitize("<iframe title='http:https://b.example/'>"));
  }

  /** As where a link leads to a page that redirects. */
  @Test
  void testUrlDecodedFromAnother() {
    for (String more : new String[] {"", "&ref=own"}) {
      ElementPolicy unwrap = move("href", "href", url -> {
        try {
          return url.startsWith("/out?u=")
              ? URLDecoder.decode(url.substring(7), "UTF-8") + more : url;
        } catch (UnsupportedEncodingException | IllegalArgumentException e) {
          return url;
        }
      });
      PolicyFactory p = builder(unwrap, "a").toFactory();
      for (String url : new String[] {
               "http://b.example/", "http%3A%2F%2Fb.example%2F",
               "%68ttp%3a%2f%2f%62.example%2F", "data%3Atext%2Fhtml%2Cx",
               "http%3A%2F%2F%C3%A9b.example%2F"}) {
        assertEquals(
            "<a>x</a>", p.sanitize("<a href='/out?u=" + url + "'>x</a>"), url);
      }
      assertTrue(
          p.sanitize("<a href='/out?u=https%3A%2F%2Fb.example%2F'>x</a>")
              .startsWith("<a href=\"https://b.example/"));
      assertEquals(
          "<a href=\"/out?u&#61;%FF%zz%3\">x</a>",
          p.sanitize("<a href='/out?u=%FF%zz%3'>x</a>"));
    }
  }

  /** Resolving a URL without a protocol gives it one. */
  @Test
  void testHostOfTheDocumentWithAnotherProtocol() {
    URI base = URI.create("https://own.example/mail/");
    ElementPolicy resolve =
        move("title", "src", v -> base.resolve(v).toString());
    PolicyFactory relative = new HtmlPolicyBuilder()
        .allowElements(resolve, "img").allowAttributes("title")
        .onElements("img").allowOnlyRelativeUrls().toFactory();
    PolicyFactory https = builder(resolve, "img").toFactory();
    assertEquals("", relative.sanitize("<img title='//b.example/a.png'>"));
    for (PolicyFactory p : new PolicyFactory[] {relative, https}) {
      assertEquals(
          "<img src=\"https://own.example/mail/a.png\" />",
          p.sanitize("<img title='a.png'>"));
    }
    assertEquals(
        "<img src=\"https://b.example/a.png\" />",
        https.sanitize("<img title='//b.example/a.png'>"));
    PolicyFactory downgrade = builder(
        move("title", "href", v -> v.replaceFirst("^https:", "http:")), "a")
        .toFactory();
    assertEquals(
        "<a>x</a>", downgrade.sanitize("<a title='https:b.example'>x"));
  }

  /** A presentation attribute may refer to an element in the page. */
  @Test
  void testReferenceCopiedToAStyle() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(move("title", "style", v -> v), "p")
        .allowAttributes("title", "fill").onElements("p").allowStyling()
        .toFactory();
    String out = p.sanitize(
        "<p title='background-image:url(#a)' fill='url(#a)'>x</p>");
    assertEquals("<p fill=\"url(&#39;#a&#39;)\">x</p>", out);
  }

  @Test
  void testHostsWithOtherLetters() {
    UnaryOperator<String> upgrade = v -> v.replaceFirst("^http:", "https:");
    UnaryOperator<String> encode = v -> URI.create(v).toASCIIString();
    for (String url : new String[] {
             "http://\u043f\u0440.\u0440\u0444/a", "http://\u00e9b.example/a",
             "http://\u041f\u0440.\u0440\u0444/a"}) {
      for (UnaryOperator<String> change : Arrays.asList(
               upgrade, encode, v -> v.toLowerCase(Locale.ROOT))) {
        String out = new HtmlPolicyBuilder()
            .allowElements(move("title", "src", change), "img")
            .allowAttributes("title").onElements("img").allowOnlyRelativeUrls()
            .toFactory().sanitize("<img title='" + url + "'>");
        assertEquals("", out);
      }
    }
    // The application has other hosts.
    for (String own : new String[] {
             "https://\u043f\u0440.\u0440\u0444/a.png",
             "https://\u00e9.example/a.png", "https://xn--e1a.example/a.png",
             "https://own.example/a.png"}) {
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(add("src", own), "img")
          .allowAttributes("title").onElements("img").allowOnlyRelativeUrls()
          .toFactory();
      for (String title : new String[] {
               "https://b.example/", "http://\u0434.\u0440\u0444/",
               "http://\u0440\u0444/", "//\u00e9.b.example/"}) {
        assertTrue(
            p.sanitize("<img title='" + title + "'>").contains(" src="),
            own + " " + title);
      }
    }
  }

  @Test
  void testManyHostsInLinearTime() {
    int n = 1 << 17;
    StringBuilder longProtocol = new StringBuilder();
    for (int i = 0; i < n; ++i) { longProtocol.append('a'); }
    longProtocol.append("://b");
    for (int i = 0; i < n; ++i) { longProtocol.append(",@b"); }
    // Each source has one letter more than the last.
    int k = 1200;
    String[] names = new String[k];
    StringBuilder sources = new StringBuilder();
    StringBuilder host = new StringBuilder();
    for (int i = 0; i < k; ++i) {
      host.append('a');
      names[i] = "data-u" + i;
      sources.append(' ').append(names[i]).append("=https://").append(host);
    }
    StringBuilder list = new StringBuilder();
    for (int i = 0; i < k; ++i) {
      list.append("https://").append(host).append("b ");
    }
    for (String to : new String[] {"href", "ping"}) {
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(move("title", to, v -> v + "/audit"), "a")
          .allowAttributes("title").onElements("a")
          .allowAttributes(names).onElements("a")
          .allowUrlProtocols("https").allowWithoutAttributes("a").toFactory();
      assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
        String out = p.sanitize("<a title='" + longProtocol + "'>x</a>");
        assertFalse(out.contains("aaa"));
        p.sanitize("<a" + sources + " title='" + list + "'>x</a>");
      });
    }
  }

  private static String decode(String url, String charset) {
    try {
      return URLDecoder.decode(url, charset);
    } catch (UnsupportedEncodingException e) {
      throw new AssertionError(e);
    }
  }

  /**
   * Whether the URLDecoder of this Java version reads the value.  From Java 25
   * on it throws for a sign or a digit outside of ASCII in an escape.
   */
  private static boolean canApply(
      Function<String, String> change, String value) {
    try {
      change.apply(value);
      return true;
    } catch (IllegalArgumentException e) {
      assertTrue(value.contains("%+") || value.contains("\uff11"), value);
      return false;
    }
  }

  /** Leaving out only some characters outside of ASCII hides no host. */
  @Test
  void testHostWithoutSomeOfItsCharacters() {
    UnaryOperator<String> latin1 =
        v -> v.replaceAll("[^\\x00-\\xff]", "");
    UnaryOperator<String> first = v -> v.replaceFirst("\u200b", "");
    UnaryOperator<String> formats = v -> v.replaceAll("\\p{Cf}|\\p{Mn}", "");
    Function<String, String> firstPart = formats.andThen(
        v -> v.replaceFirst("^[^/]*[\\s\\p{Z}]+", "").split("[\\s\\p{Z}]+")[0]);
    Object[][] cases = {
        {latin1, "https://a\u017fb\u00e9.example/p"},
        {latin1, "https://a\u212ab\u00e9.example/p"},
        {latin1, "https://a\u0130b\u00e9.example/p"},
        {latin1.andThen(v -> v.toUpperCase(Locale.ROOT)),
         "https://\u017fb\u00df\u00e9.example/p"},
        {first, "https://a\u200bb\u00e9.example/p\u200b"},
        {first, "https://a\u200bb\u200b.example/p"},
        {formats.compose((String v) -> decode(v, "ISO-8859-1")),
         "https://a%E9%ADb.example/p"},
        {formats.compose((String v) -> decode(v, "UTF-8")),
         "https://a%C3%A9%C2%ADb.example/p"},
        {formats.compose((String v) -> decode(v, "UTF-8")),
         "https://a%E2%80%8Bb%C3%A9.example/p"},
        {formats, "https://ex\u00e4\u200bmp.example/%E2%80%8B"},
        {firstPart, "https://\u00e9vil.ex\u200bample/\u3000more"},
        {firstPart, "//\u00e9vil.ex\u200bample\u3000more"},
        {firstPart.compose((String v) -> decode(v, "UTF-8")),
         "http://%65vil.example%0cmore"},
        {firstPart.compose((String v) -> decode(v, "UTF-8")),
         "http://\u00e9%65vil.ex%E2%80%8Bample%0Bmore"},
        {firstPart, "\u00e9\u2003//\u00e9vil.ex\u200bample\u00a0more"},
        // URLDecoder also reads numbers with a sign.
        {formats.compose((String v) -> decode(v, "UTF-8")),
         "ht%+9tps://ev%-0il.example/p"},
    };
    for (Object[] c : cases) {
      @SuppressWarnings("unchecked")
      Function<String, String> change = (Function<String, String>) c[0];
      if (!canApply(change, (String) c[1])) { continue; }
      for (String to : new String[] {"href", "ping"}) {
        PolicyFactory p = new HtmlPolicyBuilder()
            .allowElements(move("title", to, change::apply), "a")
            .allowAttributes("title", "title%").onElements("a")
            .allowOnlyRelativeUrls().allowWithoutAttributes("a").toFactory();
        String html = "<a title='" + c[1] + "' title%='nothing'>x</a>";
        String out = p.sanitize(html);
        assertFalse(out.contains("example"), () -> to + " " + html + " " + out);
      }
    }
  }

  @Test
  void testOwnHostWithOtherLettersThanTheDocument() {
    PolicyFactory p = builder(
        (name, attrs) -> {
          attrs.add("src");
          attrs.add("https://b\u00fccher.example/a.png");
          return name;
        }, "img").allowAttributes("alt").onElements("img")
        .allowOnlyRelativeUrls().toFactory();
    for (String alt : new String[] {
        "https://b\u00f6cher.example/", "https://bcher.example/",
        "https://\u00fc.example/ b\u00fccher", "https://b\u00fccher.example.org/",
        "https://bu\u00fccher.example/", "https://cher.example/" }) {
      String out = p.sanitize("<img alt='" + alt + "'>");
      assertTrue(out.contains(" src="), () -> alt + " " + out);
    }
    String out = p.sanitize("<img alt='https://b\u00fc\u200bcher.example/'>");
    assertFalse(out.contains(" src="), out);
  }

  @Test
  void testOwnHostWithASymbol() {
    PolicyFactory p = builder(
        (name, attrs) -> {
          attrs.add("href");
          attrs.add("https://\u2603.example/");
          return name;
        }, "a").allowAttributes("title").onElements("a")
        .allowOnlyRelativeUrls().toFactory();
    assertTrue(
        p.sanitize("<a title='https://example/'>x</a>").contains(" href="));
    assertFalse(
        p.sanitize("<a title='https://\u2603.example/'>x</a>")
            .contains(" href="));
  }

  /** Each of the two makes no difference, so neither do both. */
  @Test
  void testCopiedUrlDecodedAndWithoutSpaces() {
    UnaryOperator<String> decode = v -> decode(v, "UTF-8");
    UnaryOperator<String> clean = v -> v.replaceAll("[^!-~]+", "");
    String[][] cases = {
        {"http://evil.exa+mple/", "http://evil.exa%6 Dple/",
         "http://evil.exa% 6\u00e9Dple/", "htt%7 0://evil.example/",
         "http://evil.exa%C3 %A9mple/", "http://evil.exa%+1mple/",
         "http://evil.exa%C3%A9+mple/", " http://evil. example%20x"},
        {"http://example.com/a+b", "/a%20b+c?d=%6D"},
    };
    for (int i = 0; i < 2; ++i) {
      for (UnaryOperator<String> change : Arrays.<UnaryOperator<String>>asList(
               v -> clean.apply(decode.apply(v)),
               v -> decode.apply(clean.apply(v)),
               v -> clean.apply(decode.apply(clean.apply(v))))) {
        PolicyFactory p = new HtmlPolicyBuilder()
            .allowElements(
                move("title", "href", v -> {
                  try {
                    return change.apply(v);
                  } catch (IllegalArgumentException ex) {
                    return "";
                  }
                }), "a")
            .allowAttributes("title", "href").onElements("a")
            .allowUrlProtocols(i == 0 ? "https" : "http")
            .allowWithoutAttributes("a").toFactory();
        for (String url : cases[i]) {
          String out = p.sanitize("<a title='" + url + "'>x</a>");
          // It is empty if URLDecoder throws.
          assertEquals(
              i == 1, out.replace("href=\"\"", "").contains("href="),
              url + " => " + out);
        }
      }
    }
  }

  /** Browsers load no such URL, but other programs could read the host. */
  @Test
  void testTextAfterACopiedHost() {
    for (String after : new String[] {
             " 2x", ", x", ",x", "\tz", "\u00a0z", ":80 x", " x/y" }) {
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(move("title", "href", v -> v + after), "a")
          .allowAttributes("title").onElements("a")
          .allowOnlyRelativeUrls().allowWithoutAttributes("a").toFactory();
      for (String url : new String[] {
               "http://evil.example", "http://u@evil.example" }) {
        assertEquals("<a>x</a>", p.sanitize("<a title='" + url + "'>x</a>"));
      }
    }
  }

  /** What is in front of an at sign is no host, also with a comma in it. */
  @Test
  void testUserNameWithACommaInAnOwnUrl() {
    PolicyFactory p = builder(
        (name, attrs) -> {
          attrs.add("href");
          attrs.add("https://doc.example,user@own.example/a");
          return name;
        }, "a").allowAttributes("title").onElements("a")
        .allowOnlyRelativeUrls().toFactory();
    assertTrue(
        p.sanitize("<a title='https://doc.example/'>x</a>").contains(" href="));
    assertFalse(
        p.sanitize("<a title='https://own.example/'>x</a>").contains(" href="));
  }

  @Test
  void testLongHostOutsideAsciiInLinearTime() {
    StringBuilder host = new StringBuilder("https://");
    for (int i = 0; i < 200000; ++i) { host.append('\u00e9'); }
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            move("title", "ping", v -> v.replaceFirst("\u00e9", "")), "a")
        .allowAttributes("title").onElements("a")
        .allowOnlyRelativeUrls().allowWithoutAttributes("a").toFactory();
    assertEquals(
        "<a>x</a>",
        assertTimeoutPreemptively(
            Duration.ofSeconds(20),
            () -> p.sanitize("<a title='" + host + ".example/'>x</a>")));
  }

  /** Each host is compared to all of the document that are like it. */
  @Test
  void testManySimilarHostsInLinearTime() {
    StringBuilder title = new StringBuilder("http: ");
    for (int i = 0; i < 60000; ++i) {
      title.append('a').append((char) (0x4e00 + i % 20000)).append(i / 20000)
          .append(' ');
    }
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            move("title", "ping",
                 v -> v.substring(6).replace("a", "https://h")), "a")
        .allowAttributes("title").onElements("a")
        .allowUrlProtocols("https").toFactory();
    String out = assertTimeoutPreemptively(
        Duration.ofSeconds(20),
        () -> p.sanitize("<a title='" + title + "'>x</a>"));
    assertTrue(out.contains("https://h"));
  }

  @Test
  void testLettersWithOneOtherCase() {
    for (int i = 0; i <= 0xffff; ++i) {
      char ch = (char) i;
      if (RewrittenAttributes.mayChangeLength(ch)) { continue; }
      String s = String.valueOf(ch);
      assertEquals(
          s.toUpperCase(Locale.ROOT),
          String.valueOf(Character.toUpperCase(ch)));
      assertEquals(
          s.toLowerCase(Locale.ROOT),
          String.valueOf(Character.toLowerCase(ch)));
    }
  }

  /** What a policy leaves out in front of decoding can be anywhere. */
  @Test
  void testCopiedUrlDecodedWithoutSomeCharacters() {
    UnaryOperator<String> withoutFormat =
        v -> decode(v.replaceAll("\\p{Cf}", ""), "UTF-8");
    String[] urls = {
        "d%6\u200b\uff11ta:text/html,x", "http://evil.ex%6\u200b\uff11mple/",
        "http://b%C3%A9\u00fc%6\u200b3her.example/",
        "http://%\u200bc3%\u200ba9\u00e9%\u200b2eexample/",
    };
    for (String to : new String[] {"href", "src", "ping"}) {
      PolicyFactory p = builder(move("title", to, withoutFormat), "a")
          .allowOnlyRelativeUrls().allowWithoutAttributes("a").toFactory();
      for (String url : urls) {
        if (!canApply(withoutFormat, url)) { continue; }
        assertEquals("<a>x</a>", p.sanitize("<a title='" + url + "'>x</a>"));
      }
    }
  }

  @Test
  void testHostThatIsStillEncodedAfterDecodingOnce() {
    for (String charset : new String[] {"UTF-8", "ISO-8859-1"}) {
      UnaryOperator<String> decode = v -> {
        try {
          return URLDecoder.decode(v, charset);
        } catch (UnsupportedEncodingException e) {
          throw new AssertionError(e);
        }
      };
      for (String to : new String[] {"href", "ping"}) {
        PolicyFactory p = new HtmlPolicyBuilder()
            .allowElements(move("title", to, decode), "a")
            .allowAttributes("title").onElements("a")
            .allowUrlProtocols("https").allowWithoutAttributes("a").toFactory();
        for (String url : new String[] {
            "//%2565vil.example/a", "http://evil%252Eexample/a",
            "mailto:%2565vil@evil.example", "//%C3%A9vil.example/a",
            "//%E9vil.example/a" }) {
          String html = "<a title=\"" + url + "\">x</a>";
          String out = p.sanitize(html);
          if ("//%E9vil.example/a".equals(url) && "UTF-8".equals(charset)) {
            // What comes out is no host.
            continue;
          }
          assertFalse(
              out.contains("vil"), () -> to + " " + charset + " " + out);
        }
      }
    }
  }

  @Test
  void testSomeOtherLettersLeftOutOfAHost() {
    UnaryOperator<String> clean = v -> v.replaceAll("\\p{Cf}|\\p{Mn}", "");
    UnaryOperator<String> trim = v -> v.replaceAll("\\s+", "");
    UnaryOperator<String> upgrade = v -> v.replaceFirst("^http:", "https:");
    for (String host : new String[] {
             "\u00e9\u200b.example", "\u00e9x\u200b.example",
             "b\u0301.\u00e9.example", "\u043f\u00ad\u0440.\u0440\u0444",
             "\u00e9%E2%80%8B.example", "\u00e9 .example", "\u00e9. example"}) {
      for (String to : new String[] {"src", "srcset"}) {
        for (UnaryOperator<String> last : Arrays.asList(
                 upgrade, v -> v, v -> v + "?w=1")) {
          PolicyFactory p = new HtmlPolicyBuilder()
              .allowElements(
                  move("title", to,
                       v -> last.apply(clean.apply(trim.apply(
                           v.replace("%E2%80%8B", "\u200b"))))),
                  "img")
              .allowAttributes("title").onElements("img")
              .allowOnlyRelativeUrls().toFactory();
          assertEquals(
              "", p.sanitize("<img title='http://" + host + "/a'>"), host);
        }
      }
    }
    // Text with the same letters is not the host of the application.
    PolicyFactory own = new HtmlPolicyBuilder()
        .allowElements(
            add("src", "https://\u043f\u0440\u0438.\u0440\u0444/a.png"), "img")
        .allowAttributes("title").onElements("img").allowOnlyRelativeUrls()
        .toFactory();
    assertTrue(own.sanitize(
        "<img title='\u043f\u0440\u0438 \u0440\u0444. https://b.example/'>")
        .contains(" src="));
  }

  @Test
  void testHostsWithoutLettersAtTheirStart() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            move("title", "src", v -> v.replaceFirst("^(http:)?//", "https://")),
            "img")
        .allowAttributes("title").onElements("img").allowOnlyRelativeUrls()
        .toFactory();
    for (String host : new String[] {
             ",.b.example", "[::]", "-", "_", ".", "-.b.example",
             "\ud83d\ude00", "\u2603"}) {
      for (String protocol : new String[] {"", "http:"}) {
        assertEquals(
            "", p.sanitize("<img title='" + protocol + "//" + host + "/a'>"));
      }
    }
  }

  @Test
  void testUserNameWithACommaInAUrlOfTheDocument() {
    for (String url : new String[] {
             "http://,b.example/x", "http://a,b@b.example/",
             "http://a, b@b.example/", "//a,c:d@b.example/"}) {
      for (String to : new String[] {"src", "srcset"}) {
        String out = new HtmlPolicyBuilder()
            .allowElements(move("title", to, s -> s + "?v=1 2x"), "img")
            .allowAttributes("title").onElements("img").allowOnlyRelativeUrls()
            .toFactory().sanitize("<img title='" + url + "'>");
        // In a list, what is after the comma can be a file.
        assertFalse(out.contains("//"), out);
      }
    }
  }

  /** Only the start is the same. */
  @Test
  void testLongAddressOfTheApplication() {
    String name = String.join("", Collections.nCopies(63, "a"));
    String own = "mailto:" + name + "@support.example";
    PolicyFactory p = builder(add("href", own), "a").toFactory();
    assertTrue(
        p.sanitize("<a title='mailto:" + name + "@b.example'>x</a>")
            .contains("&#64;support.example\""));
    assertFalse(
        p.sanitize("<a title='" + own + "?subject=x'>x</a>").contains("href"));
  }

  /** What is allowed in one attribute does not have to be in another. */
  @Test
  void testUrlInCssCopiedToAStricterAttribute() {
    ElementPolicy copy = (elementName, attrs) -> {
      int i = attrs.indexOf("fill");
      if (i >= 0) { attrs.addAll(Arrays.asList("stroke", attrs.get(i + 1))); }
      return elementName;
    };
    AttributePolicy any = AttributePolicy.IDENTITY_ATTRIBUTE_POLICY;
    PolicyFactory from = new HtmlPolicyBuilder()
        .allowElements("svg").allowElements(copy, "path")
        .allowAttributes("fill").onElements("path")
        .allowUrlProtocols("https").allowUrlsInStyles(any).toFactory();
    HtmlPolicyBuilder[] to = {
      new HtmlPolicyBuilder().allowOnlyRelativeUrls().allowUrlsInStyles(any),
      new HtmlPolicyBuilder().allowUrlProtocols("https").allowUrlsInStyles(
          AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY),
    };
    for (HtmlPolicyBuilder b : to) {
      PolicyFactory stroke = b.allowAttributes("stroke").globally().toFactory();
      PolicyFactory strokeOnPath = b.allowElements("path").toFactory();
      for (PolicyFactory p : new PolicyFactory[] {
               from.and(stroke), stroke.and(from),
               from.and(strokeOnPath), strokeOnPath.and(from)}) {
        String out = p.sanitize(
            "<svg><path fill='url(https://a.example/x)'></path></svg>");
        assertTrue(out.contains(" fill="), out);
        assertFalse(out.contains(" stroke="), out);
      }
    }
  }

  /** The style has passed only the check of the application. */
  @Test
  void testUrlInUncheckedCssCopiedToAnotherAttribute() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg")
        .allowElements(
            move("style", "fill", css -> css.substring(css.indexOf("url"))),
            "path")
        .allowAttributes("style").matching((e, a, value) -> value)
        .onElements("path").allowUrlProtocols("https")
        .allowUrlsInStyles((e, a, url) ->
            url.startsWith("https://own.example/") ? url : null)
        .toFactory();
    String svg = "<svg><path style='background:url(https://%s/x)'></path>";
    assertFalse(
        p.sanitize(String.format(svg, "a.example")).contains("fill"));
    assertTrue(
        p.sanitize(String.format(svg, "own.example")).contains("fill"));
  }

  /** A policy may remove what is around it. */
  @Test
  void testDeclarationsInsideAUrlInCss() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            move("style", "style",
                 css -> css.replaceAll("background:[^;]*;?", "")),
            "p")
        .allowStyling()
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .toFactory();
    for (String css : new String[] {
             "/a;position:fixed;y", "/a;position:fixedbackground:;;y",
             "/a;position:fixedbackground:;;top:0background:;;y"}) {
      assertEquals(
          "<p style=\"color:red\">x</p>",
          p.sanitize(
              "<p style=\"color:red;background:url('" + css + "')\">x</p>"));
    }
  }

  /** Both are the same but for spaces.  The name tells them apart. */
  @Test
  void testAddedValueLikeOneThatThePolicyCleaned() {
    String configured = new String("nofollow ugc");
    ElementPolicy trimAndAdd = (elementName, attrs) -> {
      for (int i = 1; i < attrs.size(); i += 2) {
        attrs.set(i, attrs.get(i).trim());
      }
      attrs.add("rel");
      attrs.add(configured);
      return elementName;
    };
    PolicyFactory p = new HtmlPolicyBuilder().allowElements(trimAndAdd, "a")
        .allowAttributes("href", "rel").onElements("a").toFactory();
    for (String rel : new String[] {"x", "nofollowugc ", "nofollowugc"}) {
      assertEquals(
          "<a href=\"/x\" rel=\"nofollow ugc\">x</a>",
          p.sanitize("<a href=/x rel='" + rel + "'>x</a>"), rel);
    }
  }

  /** The host is after the last at sign. */
  @Test
  void testUserNameWithACommaThatAPolicyRemoves() {
    ElementPolicy withoutUserName = (elementName, attrs) -> {
      int i = attrs.indexOf("title");
      if (i >= 0) {
        attrs.set(i, "href");
        attrs.set(
            i + 1, attrs.get(i + 1).replaceFirst("^(\\w*:?/*)[^/]*@", "$1"));
      }
      return elementName;
    };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(withoutUserName, "a").allowWithoutAttributes("a")
        .allowAttributes("title").onElements("a")
        .allowUrlProtocols("https").toFactory();
    for (String user : new String[] {
             "u", "u,v", ",", ",,", "u,", "u:p,q", "u@x,v", "u,v@x", "u v",
             "u http:v"}) {
      for (String start : new String[] {
               "http://", "ftp://", "//", "http:", "http:/", "ftp:///",
               "x-app://"}) {
        String url = start + user + "@evil.example:80/a";
        assertEquals("<a>x</a>", p.sanitize("<a title='" + url + "'>x</a>"));
      }
      assertEquals(
          "<a href=\"https://a.example/b\">x</a>",
          p.sanitize("<a title='https://" + user + "@a.example/b'>x</a>"));
    }
  }

  /** One that lists no protocol leaves them to the others. */
  @Test
  void testProtocolsOfUrlsInStylesFromAFactoryWithoutTheElement() {
    for (String target : new String[] {"style", "fill"}) {
      ElementPolicy copy = (elementName, attrs) -> {
        int i = attrs.indexOf("title");
        if (i >= 0) { attrs.set(i, target); }
        return elementName;
      };
      HtmlPolicyBuilder forAll = new HtmlPolicyBuilder()
          .allowUrlProtocols("https")
          .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY);
      if ("style".equals(target)) {
        forAll.allowStyling();
      } else {
        forAll.allowAttributes(target).globally();
      }
      PolicyFactory globals = forAll.toFactory();
      PolicyFactory local = new HtmlPolicyBuilder()
          .allowElements(copy, "div").allowAttributes("title").onElements("div")
          .toFactory();
      PolicyFactory relative = new HtmlPolicyBuilder()
          .allowElements(copy, "div").allowAttributes("title").onElements("div")
          .allowOnlyRelativeUrls().toFactory();
      PolicyFactory silent =
          new HtmlPolicyBuilder().allowElements("div").toFactory();
      String css = "style".equals(target) ? "background-image:" : "";
      String in = "<div title='" + css + "url(https://a.example/x)'>x</div>";
      String kept = "<div " + target + "=\"" + css
          + "url(&#39;https://a.example/x&#39;)\">x</div>";
      for (PolicyFactory p : new PolicyFactory[] {
               relative.and(globals), globals.and(relative),
               relative.and(globals).and(silent),
               silent.and(relative).and(globals)}) {
        assertEquals("<div>x</div>", p.sanitize(in));
      }
      for (PolicyFactory p : new PolicyFactory[] {
               local.and(globals), globals.and(local),
               local.and(globals).and(silent), local.and(silent).and(globals),
               silent.and(globals).and(local)}) {
        assertEquals(kept, p.sanitize(in));
      }
      assertEquals(
          "<div " + target + "=\"" + css + "url(&#39;/x&#39;)\">x</div>",
          relative.and(globals).sanitize(
              "<div title='" + css + "url(/x)'>x</div>"));
    }
  }

  /** Whether its path has a slash decides if the protocol is enough. */
  @Test
  void testUrlWithoutAHostThatAPolicyChanges() {
    String[][] cases = {
      // In the HTML, from the policy, and whether it stays.
      {"x-app:thumbs/a", "x-app:full/a", ""},
      {"x-app:thumbs/a", "x-app:/full/a", ""},
      {"x-app:/thumbs/a", "x-app:full/a", ""},
      {"see x-app:thumbs/a", "x-app:full/a", ""},
      {"x-app:v1:dir/thumbs/a", "x-app:v1:dir/full/a", ""},
      {"x-app:a:/thumbs/b", "x-app:a:/full/b", ""},
      {"x-app:a,b/thumbs", "x-app:c,b/full", ""},
      {"x-app:a b/thumbs", "x-app:c b/full", ""},
      {"x-app:" + new String(new char[70]).replace('\0', 'a') + "/b",
       "x-app:c/b", ""},
      {"feed:https://u@a.example/", "feed:https://a.example/", ""},
      {"(ftp://a.example).", "ftp://a.example/b", ""},
      {"(ftp://a.example).", "ftp://own.example/b", "stays"},
      {"x-app:/", "x-app:/?own=1", ""},
      {"x-app:id.jpg", "x-app:id.webp", ""},
      {"x-app:open?a/b", "x-app:delete?a/b", ""},
      {"sms:123&body=x", "sms:123&w=1", ""},
      {"sms:123", "sms:456", "stays"},
      {"(tel:123).", "tel:123?w=1", ""},
      {"xhttp://a.example/a", "http://a.example/b", ""},
      {"http://&#x212a;a.example b", "http://a.example/b", ""},
      {"x http://&#x212a;.example b", "http://k.example/b", ""},
      {"http:/&#9;/&eacute;a.example b", "http://a.example/b", ""},
      {"1http:a.example/a", "http:a.example/b", ""},
      {"xdata:text/html,a", "data:text/html,a#b", ""},
      {"zx-app:a", "x-app:b", ""},
      {"http:/&#9;/a.example 2x", "http:/\t/a.example?w=1", ""},
      {"//&#10;a.example 2x", "//\na.example?w=1", ""},
      {"data:image/", "data:image/png,x", "stays"},
      {"data:image/png,", "data:image/png,x", ""},
      {"http:/thumbs/a.png", "http:/full/a.png", ""},
      {"HTTP:thumbs/a.png", "http:full/a.png", ""},
      {"http:/thumbs/a.png", "http://own.example/a.png", "stays"},
      {"ftp://[2001:db8::2]/x", "ftp://[2001:db8::1]/x", "stays"},
      {"(ftp://[2001:db8::2]).", "ftp://[2001:db8::2]/y", ""},
      {"ftp://u@[2001:db8::2]:80/x", "ftp://[2001:db8::2]/x", ""},
      {"mailto:s", "mailto:support@own.example", "stays"},
      {"mailto:s@a.example?x", "mailto:s@a.example", ""},
      {"data:text/x@html,a", "data:text/html,a", ""},
      {"data:text/h:1tml,a", "data:text/html,a", ""},
      {"data:image/x,a", "data:image/svg+xml,a", ""},
      {"data:image/png,x", "data:image/gif,x", "stays"},
      {"x-app:a/b", "y-app:a/c", "stays"},
      {"tel:123", "tel:456", "stays"},
      {"mailto:a/b@a.example", "mailto:c/d@own.example", "stays"},
      {"data:image/png,x", "data:text/plain,x", "stays"},
      {"feed:https://a.example/", "feed:https://own.example/", ""},
    };
    for (String[] c : cases) {
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements((elementName, attrs) -> {
            attrs.add("href");
            attrs.add(c[1]);
            return elementName;
          }, "a")
          .allowAttributes("title").onElements("a")
          .allowUrlProtocols("https").toFactory();
      String out = p.sanitize("<a title='" + c[0] + "'>x</a>");
      assertEquals(!c[2].isEmpty(), out.contains(" href="), out);
    }
  }

  /** The protocol is that of what the application's own policy returns. */
  @Test
  void testUrlRewriterThatCanBeJoinedRunsBeforeTheProtocolCheck() {
    final class Proxy implements AttributePolicy.JoinableAttributePolicy {
      @Override
      public String apply(String element, String attribute, String value) {
        return "https://proxy.example/?u=" + value;
      }

      @Override
      public Joinable.JoinStrategy<AttributePolicy.JoinableAttributePolicy>
      getJoinStrategy() {
        return policies -> policies.iterator().next();
      }
    }
    for (String target : new String[] {"style", "fill"}) {
      PolicyFactory importer = new HtmlPolicyBuilder()
          .allowElements((elementName, attrs) -> {
            int i = attrs.indexOf("title");
            if (i >= 0) { attrs.set(i, target); }
            return elementName;
          }, "p")
          .allowAttributes("title").onElements("p")
          .allowUrlProtocols("https").allowUrlsInStyles(new Proxy())
          .toFactory();
      PolicyFactory silent =
          new HtmlPolicyBuilder().allowElements("p").toFactory();
      PolicyFactory relative = new HtmlPolicyBuilder()
          .allowElements("p").allowOnlyRelativeUrls().toFactory();
      String css = "style".equals(target) ? "background-image:" : "";
      String in = "<p title='" + css + "url(http://a.example/x)'>x</p>";
      for (PolicyFactory p : new PolicyFactory[] {
               importer, importer.and(importer), importer.and(silent),
               silent.and(importer)}) {
        assertEquals(
            "<p " + target + "=\"" + css + "url(&#39;https://proxy.example/"
            + "?u&#61;http://a.example/x&#39;)\">x</p>",
            p.sanitize(in));
      }
      assertEquals("<p>x</p>", importer.and(relative).sanitize(in));
    }
  }

  /** What is between the protocol and the path can look like no host. */
  @Test
  void testUrlWhoseHostIsMissingOrStartsWithAComma() {
    ElementPolicy resize = (elementName, attrs) -> {
      int i = attrs.indexOf("data-src");
      if (i < 0) { return elementName; }
      String url = attrs.get(i + 1);
      int query = url.indexOf('?');
      attrs.add("href");
      attrs.add((query < 0 ? url : url.substring(0, query))
                .replace("/thumbs/", "/full/") + "?w=300");
      return elementName;
    };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(resize, "a").allowAttributes("data-src").onElements("a")
        .allowUrlProtocols("https").toFactory();
    for (String url : new String[] {
             "//evil.example/a?x", "//,@evil.example/a?x",
             "\\\\,@evil.example/a?x", "//,:@evil.example/a?x",
             "//,evil.example/a", "x-app:/thumbs/a", "x-app:///thumbs/a",
             "x-app:/dir/thumbs/a", "tel:/thumbs/../5550100",
             "x-app:dir/thumbs/a", "X-App:dir\\thumbs/thumbs/a"}) {
      String out = p.sanitize("<a data-src='" + url + "'>x</a>");
      assertFalse(out.contains(" href="), out);
    }
    // Those of the application stay, whatever the element had.
    ElementPolicy own = (elementName, attrs) -> {
      attrs.add("href");
      attrs.add("mailto:me@own.example");
      return elementName;
    };
    PolicyFactory q = new HtmlPolicyBuilder()
        .allowElements(own, "a").allowAttributes("title").onElements("a")
        .allowUrlProtocols("https").toFactory();
    assertEquals(
        "<a title=\"mailto:you&#64;a.example, x-app:///a\" "
        + "href=\"mailto:me&#64;own.example\">x</a>",
        q.sanitize("<a title='mailto:you@a.example, x-app:///a'>x</a>"));
  }

  @Test
  void testStartOfAHostDoesNotTakeTheApplicationsUrl() {
    ElementPolicy add = (elementName, attrs) -> {
      attrs.add("src");
      attrs.add("https://cdn.example/x.png");
      return elementName;
    };
    PolicyFactory p = new HtmlPolicyBuilder().allowElements(add, "img")
        .allowAttributes("alt").onElements("img").toFactory();
    for (String alt : new String[] {"https://c", "//c", "https://cdn.exampl"}) {
      assertEquals(
          "<img alt=\"" + alt + "\" src=\"https://cdn.example/x.png\" />",
          p.sanitize("<img alt='" + alt + "'>"));
    }
    for (String alt : new String[] {
           "https://cdn.example", "https://cdn.example/",
           "https://cdn.example/x"
         }) {
      assertEquals(
          "<img alt=\"" + alt + "\" />",
          p.sanitize("<img alt='" + alt + "'>"));
    }
  }

  @Test
  void testDataUrlWhoseParametersAPolicyRemoves() {
    ElementPolicy move = (elementName, attrs) -> {
      int i = attrs.indexOf("title");
      if (i >= 0) {
        attrs.set(i, "src");
        attrs.set(i + 1, attrs.get(i + 1).replace(";charset=utf-8", ""));
      }
      return elementName;
    };
    PolicyFactory p = new HtmlPolicyBuilder().allowElements(move, "iframe")
        .allowAttributes("title").onElements("iframe")
        .allowUrlProtocols("https").toFactory();
    assertEquals(
        "<iframe></iframe>",
        p.sanitize("<iframe title='data:text/html;charset=utf-8,x'></iframe>"));
  }

  @Test
  void testHostsAreComparedAsAWhole() {
    ElementPolicy cleaned = move(
        "title", "href",
        v -> v.replaceFirst("[^/@]*@", "").replaceFirst(":[0-9]+", "")
            .replaceFirst("[?].*", "") + "?w=1");
    String[] theirs = {
        "http://b.example/a?x", "http://user@b.example/a?x",
        "http://user:pw@b.example/a?x", "http://b.example:80/a?x",
        "//user@b.example/a?x", "HTTP://User@B.example/a?x",
    };
    for (String url : theirs) {
      assertEquals(
          "<a>x</a>",
          builder(cleaned, "a").toFactory()
              .sanitize("<a title='" + url + "'>x</a>"),
          url);
    }
    // The document only has a host whose name starts with the policy's.
    ElementPolicy proxy = move(
        "href", "href", v -> "http://proxy.example/?u=" + v);
    String url = "https://a.example/http://proxy.example.evil.example/p";
    assertEquals(
        "<a href=\"http://proxy.example/?u&#61;" + url + "\">x</a>",
        builder(proxy, "a").toFactory()
            .sanitize("<a href='" + url + "'>x</a>"));
  }

  /** The value is judged as the renderer writes it. */
  @Test
  void testRelsOnASvgLinkWhoseShowIsDecoded() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            move("title", "xlink:show", v -> v.replace("%00", "\0")), "a")
        .allowElements("svg")
        .allowAttributes("title", "xlink:href").onElements("a")
        .toFactory();
    for (String show : new String[] {"new", "n%00ew", " NEW%00"}) {
      String out = p.sanitize(
          "<svg><a xlink:href=/x title='" + show + "'>x</a></svg>");
      assertTrue(out.contains(" rel=\"noopener noreferrer\""), out);
    }
  }

  /** The document has no say in which of two policies decides. */
  @Test
  void testDocumentDoesNotChooseBetweenAddedValues() {
    ElementPolicy[] first = new ElementPolicy[2];
    ElementPolicy[] last = new ElementPolicy[2];
    String[] values = {"", "allow-forms"};
    for (int i = 0; i < 2; ++i) {
      String value = values[i];
      first[i] = (elementName, attrs) -> {
        attrs.addAll(0, Arrays.asList("sandbox", value));
        return elementName;
      };
      last[i] = add("sandbox", value);
    }
    String[] theirs = {
        "", " sandbox", " sandbox=\"\"", " sandbox=allow-forms",
        " sandbox=allow-scripts", " sandbox=' allow-forms '",
    };
    for (ElementPolicy[] policies : new ElementPolicy[][] {first, last}) {
      for (int i = 0; i < 2; ++i) {
        PolicyFactory p = sandboxed(policies[i])
            .and(sandboxed(policies[1 - i]));
        String expected = p.sanitize("<iframe title=t></iframe>")
            .replace(" title=\"t\"", "");
        for (String attr : theirs) {
          assertEquals(
              expected,
              p.sanitize("<iframe title=t" + attr + "></iframe>")
                  .replace(" title=\"t\"", ""),
              attr);
        }
      }
    }
  }

  private static PolicyFactory sandboxed(ElementPolicy p) {
    return new HtmlPolicyBuilder().allowElements(p, "iframe")
        .allowAttributes("sandbox", "title").onElements("iframe").toFactory();
  }

  /** Not even with the value that the first policy writes. */
  @Test
  void testAttributeThatAPolicyReplacesIsItsOwnWhateverItWas() {
    ElementPolicy strict = (elementName, attrs) -> {
      attrs.clear();
      attrs.add("title");
      attrs.add("");
      return elementName;
    };
    ElementPolicy named = (elementName, attrs) -> {
      int i = attrs.indexOf("title");
      if (i < 0) {
        attrs.add("title");
        attrs.add("one");
      } else {
        attrs.set(i + 1, "one");
      }
      return elementName;
    };
    // These two still have the value from the document.
    ElementPolicy cleaned = move(
        "title", "title", value -> value.toLowerCase(Locale.ROOT).trim());
    ElementPolicy last = (elementName, attrs) -> {
      int i = attrs.indexOf("title");
      if (i >= 0) {
        attrs.remove(i);
        String value = attrs.remove(i);
        attrs.add("title");
        attrs.add(value);
      }
      return elementName;
    };
    PolicyFactory adds = builder(add("title", "two"), "a").toFactory();
    for (String title : new String[] {
             "", " title=''", " title", " title=' '", " title=one",
             " TITLE=ONE", " title=two", " title=x"}) {
      String in = "<a" + title + ">x</a>";
      assertEquals(
          "<a title=\"\">x</a>",
          builder(strict, "a").toFactory().and(adds).sanitize(in), in);
      assertEquals(
          "<a title=\"one\">x</a>",
          builder(named, "a").toFactory().and(adds).sanitize(in), in);
    }
    for (ElementPolicy theirs : new ElementPolicy[] {cleaned, last}) {
      for (String title : new String[] {"Y", "y", " y", "one", "two"}) {
        assertEquals(
            "<a title=\"two\">x</a>",
            builder(theirs, "a").toFactory().and(adds)
                .sanitize("<a title='" + title + "'>x</a>"));
      }
    }
  }

  /** Though without letter case and spaces the two are alike. */
  @Test
  void testAddedValueReplacesOneThatThePolicyCleaned() {
    ElementPolicy trims = (elementName, attrs) -> {
      for (int i = 1; i < attrs.size(); i += 2) {
        attrs.set(i, attrs.get(i).trim());
      }
      return elementName;
    };
    ElementPolicy adds = add("title", "button");
    ElementPolicy both = (elementName, attrs) ->
        adds.apply(trims.apply(elementName, attrs), attrs);
    PolicyFactory one = builder(both, "a").toFactory();
    PolicyFactory two = builder(trims, "a").toFactory()
        .and(builder(adds, "a").toFactory());
    for (String title : new String[] {
             "", " ", "x", " x", "button", " button", " but ton", " BUTTON"}) {
      String in = "<a title='" + title + "'>x</a>";
      assertEquals("<a title=\"button\">x</a>", one.sanitize(in), in);
      assertEquals("<a title=\"button\">x</a>", two.sanitize(in), in);
    }
  }

  /** An empty value in the document is not the one that a policy writes. */
  @Test
  void testEmptyValueThatAPolicyWritesIsItsOwn() {
    ElementPolicy strict = (elementName, attrs) -> {
      int i = attrs.indexOf("sandbox");
      if (i >= 0) {
        attrs.set(i + 1, "");
      } else {
        attrs.add("sandbox");
        attrs.add("");
      }
      return elementName;
    };
    PolicyFactory a = sandbox(strict);
    PolicyFactory b = sandbox(add("sandbox", "allow-forms"));
    for (String sandbox : new String[] {
             "", " sandbox", " sandbox=''", " sandbox=allow-scripts",
             " sandbox=allow-forms"}) {
      String in = "<iframe" + sandbox + "></iframe>";
      for (PolicyFactory p : new PolicyFactory[] {
               a.and(b), a.and(b).and(a), b.and(a)}) {
        assertEquals("<iframe sandbox=\"\"></iframe>", p.sanitize(in), in);
      }
    }
  }

  private static PolicyFactory sandbox(ElementPolicy policy) {
    return new HtmlPolicyBuilder()
        .allowElements(policy, "iframe")
        .allowAttributes("sandbox").onElements("iframe")
        .allowWithoutAttributes("iframe").toFactory();
  }

  /** The attribute is there, so the repeated policy has nothing to correct. */
  @Test
  void testRepeatedPolicyWithANameInOtherLettersKeepsTheElement() {
    PolicyFactory camel = builder(add("tiTle", "b"), "a").toFactory();
    PolicyFactory lower = builder(add("title", "b"), "a").toFactory();
    PolicyFactory other = builder(add("name", "c"), "a").toFactory();
    for (String in : new String[] {"<a>x</a>", "<a title=a>x</a>"}) {
      for (PolicyFactory p : new PolicyFactory[] {
               lower.and(camel).and(other).and(camel),
               camel.and(lower).and(other).and(lower)}) {
        assertEquals(
            "<a title=\"b\" name=\"c\">x</a>", p.sanitize(in), in);
      }
    }
  }

  /** A URL such as "sms:?body=x" is one of the protocol all the same. */
  @Test
  void testUrlWithNothingAfterItsProtocol() {
    ElementPolicy top = move(
        "title", "href", value -> value.split("#")[0] + "#top");
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(top, "a").allowAttributes("title").onElements("a")
        .allowWithoutAttributes("a").allowUrlProtocols("https").toFactory();
    for (String url : new String[] {
             "x-app:?cmd=1", "sms:?body=x", "mailto:?to=a", "data:,x",
             "javascript:?x", "x-app:", "X-APP:?a", " x-app:?a"}) {
      String out = p.sanitize("<a title='" + url + "#a'>x</a>");
      assertFalse(out.contains("href"), out);
    }
    for (String url : new String[] {
             "/p?a:b", "?a:b", "https:?q", "https://a.example/?q"}) {
      String out = p.sanitize("<a title='" + url + "#a'>x</a>");
      assertTrue(out.contains(" href=\"" + url + "#top\""), out);
    }
  }

  /** Text that only has the protocol of the URL in it says nothing about it. */
  @Test
  void testTextThatIsJustAProtocolDoesNotTakeTheApplicationsUrl() {
    String[][] cases = {
        {"https://cdn.example/b.png", "https:", "https:/", "https://", "//"},
        {"//cdn.example/b.png", "/", "//"},
    };
    for (String[] c : cases) {
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(add("src", c[0]), "img")
          .allowAttributes("alt").onElements("img").toFactory();
      for (String alt : c) {
        if (alt == c[0]) { continue; }
        assertEquals(
            "<img alt=\"" + alt + "\" src=\"" + c[0] + "\" />",
            p.sanitize("<img alt='" + alt + "'>"));
      }
    }
  }

  /** Each URL of a list that a policy puts together is judged. */
  @Test
  void testUrlsInAListThatThePolicyPutsTogether() {
    ElementPolicy join = (elementName, attrs) -> {
      String one = attrs.get(attrs.indexOf("data-src") + 1);
      String two = attrs.get(attrs.indexOf("data-src-2x") + 1);
      return add(
          "srcset", one + " 1x, " + two + " 2x", "ping", "/log " + two)
          .apply(elementName, attrs);
    };
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(join, "img").allowUrlProtocols("https")
        .allowAttributes("data-src", "data-src-2x").onElements("img")
        .toFactory();
    String[][] cases = {
        {"b.png", "a.png 1x, b.png 2x", "/log b.png"},
        {"https://b.example/", "a.png 1x , https://b.example/ 2x",
         "/log https://b.example/"},
        {"http://b.example/", "a.png 1x", null},
        {"//b.example/", "a.png 1x", null},
        {"\\\\b.example/", "a.png 1x", null},
        {"HTTP://b.example/", "a.png 1x", null},
    };
    for (String[] c : cases) {
      String out = p.sanitize(
          "<img data-src=a.png data-src-2x='" + c[0] + "'>");
      assertTrue(out.contains(" srcset=\"" + c[1] + "\""), out);
      if (c[2] == null) {
        assertFalse(out.contains("b.example/ 2x"), out);
        assertFalse(out.matches(".* ping=\"[^\"]*b\\.example.*"), out);
      } else {
        assertTrue(out.contains(" ping=\"" + c[2] + "\""), out);
      }
    }
    // The application's own URLs are kept, whatever protocol they have.
    PolicyFactory own = new HtmlPolicyBuilder()
        .allowElements(add("srcset", "a.png 1x, app://b/ 2x"), "img")
        .allowAttributes("title").onElements("img")
        .toFactory();
    assertEquals(
        "<img title=\"http://b.example/\" srcset=\"a.png 1x, app://b/ 2x\" />",
        own.sanitize("<img title=http://b.example/>"));
  }

  @Test
  void testElementLeftWithoutAttributes() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(move("title", "href"), "a")
        .allowAttributes("title").onElements("a")
        .toFactory();
    assertEquals("x", p.sanitize("<a title=" + SCRIPT + ">x</a>"));
  }

  @Test
  void testInLinearTime() {
    final int n = 1 << 18;
    String a = new String(new char[n]).replace('\0', 'a');
    PolicyFactory append = builder(
        move("href", "href", url -> url + "b"), "a").toFactory();
    PolicyFactory split = builder(
        (elementName, attrs) -> {
          int i = attrs.indexOf("title");
          List<String> words = Arrays.asList(attrs.get(i + 1).split(" "));
          for (String word : words) {
            attrs.add("href");
            attrs.add("https://a.example/" + word);
          }
          return elementName;
        }, "a").toFactory();
    PolicyFactory list = builder(
        move("title", "srcset", urls -> urls + ", b.png 2x"), "img")
        .toFactory();
    assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
      list.sanitize(
          "<img title='" + a.replace("aaaa", "//b,") + "' alt='"
          + a.replace("aaaa", "//c ") + "'>");
      append.sanitize("<a href=" + a + " title=" + a + a + ">x</a>");
      // The JDK takes quadratic time for the case of many sigmas or sharp s.
      for (String many : new String[] {
               ":", "a:", "a:b/", "http:", "http:a,", "http:/a ", "//a,",
               "x-app:///a,", "a:b://c,", "http://", "http://|", "//ab:/",
               "\u03a3", "\u00df", "a\u0130"}) {
        append.sanitize("<a href='" + a.replace("a", many) + "'>x</a>");
        append.sanitize(
            "<a href=/b title='" + a.replace("a", many) + "@b/'>x</a>");
      }
      split.sanitize("<a title='" + a.replace("a", "w ") + "'>x</a>");
      // As many attributes as URLs.
      String[] names = new String[32768];
      StringBuilder html = new StringBuilder("<a");
      for (int i = 0; i < names.length; ++i) {
        names[i] = "data-u" + i;
        html.append(' ').append(names[i]).append("=https://a").append(i)
            .append(".example/p");
      }
      ElementPolicy join = (elementName, attrs) -> {
        StringBuilder urls = new StringBuilder("/own");
        for (Iterator<String> i = attrs.iterator(); i.hasNext();) {
          i.next();  // The name.
          urls.append(' ').append(i.next()).append("#top");
        }
        attrs.clear();
        attrs.addAll(Arrays.asList("ping", urls.toString()));
        return elementName;
      };
      new HtmlPolicyBuilder().allowElements(join, "a")
          .allowAttributes(names).onElements("a").allowUrlProtocols("https")
          .toFactory().sanitize(html.append(">x</a>").toString());
    });
  }

  /** UTF-16 reads two bytes that are letters of ASCII as one character. */
  @Test
  void testDecodingsInTheDefaultCharset() {
    String url = "https://%68%74.example/x";
    assertTrue(
        RewrittenAttributes.withDecodings(url, StandardCharsets.UTF_16BE)
            .containsAll(Arrays.asList(
                url, "https://ht.example/x", "https://\u6874.example/x")));
    assertEquals(
        new LinkedHashSet<>(Arrays.asList(url, "https://ht.example/x")),
        RewrittenAttributes.withDecodings(url, StandardCharsets.UTF_8));
  }

  /** Digits of two scripts in the HTML say nothing about a URL of the policy. */
  @Test
  void testOwnUrlStaysBesideDigitsOfTwoScripts() {
    ElementPolicy help = (elementName, attrs) -> {
      attrs.addAll(Arrays.asList("href", "https://static.example/help"));
      return elementName;
    };
    assertEquals(
        "<a title=\"%\u0661\u06f2\" href=\"https://static.example/help\">x</a>",
        new HtmlPolicyBuilder().allowElements(help, "a")
            .allowAttributes("title").onElements("a").toFactory()
            .sanitize("<a title='%\u0661\u06f2'>x</a>"));
  }

  /** Turkish and Lithuanian have rules of their own for the letter i. */
  @Test
  void testCopiedUrlInAnotherCaseOfTheDefaultLocale() {
    Locale before = Locale.getDefault();
    try {
      for (String language : new String[] {"lt", "tr", "az", "en"}) {
        Locale.setDefault(Locale.forLanguageTag(language));
        for (boolean isAscii : new boolean[] {false, true}) {
          for (boolean isUpper : new boolean[] {false, true}) {
            ElementPolicy copy = (elementName, attrs) -> {
              String url = attrs.get(attrs.indexOf("title") + 1);
              // As an application does it, without a Locale.
              url = isUpper ? url.toUpperCase() : url.toLowerCase();
              attrs.add("href");
              attrs.add(isAscii ? url.replaceAll("[^ -~]", "") : url);
              return elementName;
            };
            PolicyFactory p = new HtmlPolicyBuilder()
                .allowElements(copy, "a").allowAttributes("title", "href")
                .onElements("a").toFactory();
            for (String url : new String[] {
                "https://\u00cc.attacker.example/", "//ev\u0128I.example/x",
                "https://bIiad.example/", "mailto:bob@\u0130I\u0131i.example"}) {
              String out = p.sanitize("<a title='" + url + "'>x</a>");
              assertTrue(
                  !out.contains("href=")
                  // Not a protocol, so the URL is relative.
                  || out.contains("href=\"MA\u0130LTO:"),
                  language + " " + isUpper + " " + isAscii + ": " + out);
            }
          }
        }
        ElementPolicy own = (elementName, attrs) -> {
          attrs.addAll(Arrays.asList("href", "https://static.site.example/i"));
          return elementName;
        };
        assertEquals(
            "<a title=\"I like this site\" href=\"https://static.site.example/i\">"
            + "x</a>",
            new HtmlPolicyBuilder().allowElements(own, "a")
                .allowAttributes("title", "href").onElements("a").toFactory()
                .sanitize("<a title='I like this site'>x</a>"));
      }
    } finally {
      Locale.setDefault(before);
    }
  }
}
