// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.ListIterator;
import java.util.Locale;
import java.util.RandomAccess;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.owasp.html.AttributePolicy.Util.join;

class RepeatedPolicyTest {
  private static final String GOOD = "https://good.example/";
  private static final String EMBED = GOOD + "embed?u=";
  private static final String PROXY = "https://proxy.example/?u=";
  private static final String INPUT = EMBED + "https://evil.example/";
  private static final String OK = GOOD + "x";

  private static final AttributePolicy CHECK =
      (e, n, v) -> v.startsWith(GOOD) ? v : null;
  private static final AttributePolicy UNWRAP =
      (e, n, v) -> v.startsWith(EMBED) ? v.substring(EMBED.length()) : v;
  private static final AttributePolicy REWRITE = (e, n, v) -> PROXY + v;
  private static final AttributePolicy APPEND = (e, n, v) -> v + "&t=1";
  private static final AttributePolicy SHORT =
      (e, n, v) -> v.length() < 500 ? v : null;
  private static final AttributePolicy OTHER =
      (e, n, v) -> v.length() < 600 ? v : null;
  private static final AttributePolicy LOWER =
      (e, n, v) -> v.toLowerCase(Locale.ROOT);
  private static final AttributePolicy DECODE =
      (e, n, v) -> v.replace("%41", "A");

  @Test
  void repeatedChecksAndNormalizersSeeTheNewValue() {
    for (AttributePolicy p : Arrays.asList(
        join(CHECK, join(UNWRAP, CHECK)),
        join(CHECK, UNWRAP, CHECK),
        join(join(CHECK, UNWRAP), CHECK),
        join(join(CHECK, SHORT, UNWRAP), join(CHECK, SHORT)),
        join(join(CHECK, UNWRAP, SHORT), join(CHECK, SHORT)))) {
      assertNull(p.apply("img", "src", INPUT));
      assertEquals(OK, p.apply("img", "src", EMBED + OK));
    }
    AttributePolicy cleaner = join(LOWER, DECODE, LOWER);
    assertNull(cleaner.apply("img", "src", GOOD + "%41"));
    assertEquals(OK, cleaner.apply("img", "src", GOOD + "X"));
    assertNull(join(join(UNWRAP, LOWER, CHECK), UNWRAP).apply(
        "img", "src", EMBED + "HTTPS://good.example/embed?u=https://evil.example/"));
    assertEquals(INPUT, join(UNWRAP, CHECK, UNWRAP)
        .apply("img", "src", EMBED + INPUT));
  }

  @Test
  void addingACheckPreservesTheEarlierCheck() {
    String prefix = GOOD + "go?u=";
    AttributePolicy redirect = (e, n, v) -> prefix + v;
    AttributePolicy first = join(CHECK, join(UNWRAP, CHECK, redirect));
    AttributePolicy both = join(first, CHECK);
    assertNull(first.apply("img", "src", INPUT));
    assertNull(both.apply("img", "src", INPUT));
    assertEquals(prefix + OK, both.apply("img", "src", EMBED + OK));
    assertNull(join(CHECK, join(UNWRAP, join(CHECK, UNWRAP)))
        .apply("img", "src", INPUT));
    assertNull(join(CHECK, join(UNWRAP, CHECK, REWRITE), CHECK)
        .apply("img", "src", EMBED + OK));

    PolicyFactory check = factory("src", CHECK);
    PolicyFactory all = check.and(factory("src", UNWRAP, CHECK, redirect)).and(check);
    assertEquals("<img />", all.sanitize(image("src", INPUT)));
    assertEquals(image("src", prefix + OK), all.sanitize(image("src", EMBED + OK)));
  }

  @Test
  void recheckWithoutRewritingAgain() {
    AttributePolicy base = join(CHECK, REWRITE);
    AttributePolicy m = join(SHORT, join(CHECK, SHORT, REWRITE));
    for (AttributePolicy p : Arrays.asList(
        join(join(m, OTHER), m), join(m, join(m, OTHER)),
        join(base, join(SHORT, CHECK, REWRITE)), base, join(base, base),
        join(join(base, SHORT), join(base, OTHER)),
        join(join(base, SHORT), base), join(REWRITE, join(SHORT, REWRITE)),
        join(join(CHECK, SHORT, REWRITE), base),
        join(base, SHORT, join(CHECK, REWRITE, OTHER)))) {
      assertEquals(PROXY + OK, p.apply("img", "src", OK));
    }
    assertEquals(PROXY + OK + "&t=1",
        join(join(REWRITE, APPEND), REWRITE).apply("img", "src", OK));
    AttributePolicy checked = join(join(CHECK, UNWRAP), base);
    assertEquals(PROXY + OK, checked.apply("img", "src", EMBED + OK));
    assertNull(checked.apply("img", "src", INPUT));
    assertNull(join(CHECK, REWRITE, CHECK).apply("img", "src", OK));
    assertNull(join(base, join(CHECK, SHORT)).apply("img", "src", OK));
    // Same policies, different grouping.  Only the second repeats the pair.
    AttributePolicy flat = join(base, SHORT, CHECK, REWRITE);
    AttributePolicy grouped = join(base, SHORT, base);
    assertNotEquals(flat, grouped);
    assertNull(flat.apply("img", "src", OK));
    assertEquals(PROXY + OK, grouped.apply("img", "src", OK));
    assertEquals(grouped, join(grouped, grouped));
  }

  private static PolicyFactory factory(String name, AttributePolicy... policies) {
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("img")
        .allowWithoutAttributes("img").allowUrlProtocols("https");
    if ("style".equals(name) || "fill".equals(name)) {
      b.allowUrlsInStyles(join(policies));
      if ("style".equals(name)) {
        b.allowStyling();
      } else {
        b.allowAttributes(name).onElements("img");
      }
    } else {
      HtmlPolicyBuilder.AttributeBuilder a = b.allowAttributes(name);
      for (AttributePolicy p : policies) { a.matching(p); }
      a.onElements("img");
    }
    return b.toFactory();
  }

  private static String image(String name, String url) {
    String value = url.replace("=", "&#61;");
    if ("style".equals(name) || "fill".equals(name)) {
      value = "url(&#39;" + value + "&#39;)";
      if ("style".equals(name)) { value = "background-image:" + value; }
    }
    return "<img " + name + "=\"" + value + "\" />";
  }

  @ParameterizedTest
  @ValueSource(strings = { "src", "srcset", "fill", "style" })
  void factoryChecksRewrittenUrls(String name) {
    PolicyFactory check = factory(name, CHECK);
    PolicyFactory unwrap = factory(name, UNWRAP);
    PolicyFactory both = factory(name, CHECK, SHORT);
    for (PolicyFactory f : Arrays.asList(
        check.and(factory(name, UNWRAP, CHECK)),
        factory(name, CHECK, UNWRAP, CHECK),
        check.and(unwrap).and(check),
        factory(name, CHECK, UNWRAP).and(check),
        check.and(unwrap.and(check)),
        factory(name, CHECK, SHORT, UNWRAP).and(both),
        factory(name, CHECK, UNWRAP, SHORT).and(both))) {
      assertEquals("<img />", f.sanitize(image(name, INPUT)));
      assertEquals(image(name, OK), f.sanitize(image(name, EMBED + OK)));
    }
    PolicyFactory lower = factory(name, LOWER);
    PolicyFactory cleaner = lower.and(factory(name, DECODE)).and(lower);
    assertEquals("<img />", cleaner.sanitize(image(name, GOOD + "%41")));
    assertEquals(image(name, OK), cleaner.sanitize(image(name, GOOD + "X")));
    PolicyFactory nested = factory(name, UNWRAP, LOWER, CHECK).and(unwrap);
    assertEquals("<img />", nested.sanitize(image(name,
        EMBED + "HTTPS://good.example/embed?u=https://evil.example/")));
  }

  @ParameterizedTest
  @ValueSource(strings = { "src", "srcset", "fill", "style" })
  void factoryReusesSharedRewrites(String name) {
    PolicyFactory base = factory(name, CHECK, REWRITE);
    PolicyFactory extra = base.and(factory(name, SHORT));
    PolicyFactory rewrite = factory(name, REWRITE);
    PolicyFactory check = factory(name, CHECK);
    String input = image(name, OK);
    PolicyFactory m = factory(name, SHORT).and(factory(name, CHECK, SHORT, REWRITE));
    PolicyFactory other = factory(name, OTHER);
    for (PolicyFactory f : Arrays.asList(
        m.and(other).and(m), m.and(m.and(other)),
        base.and(factory(name, SHORT, CHECK, REWRITE)), base, base.and(base),
        extra.and(base.and(other)),
        extra.and(base), rewrite.and(factory(name, SHORT, REWRITE)),
        factory(name, CHECK, SHORT, REWRITE).and(base))) {
      assertEquals(image(name, PROXY + OK), f.sanitize(input));
    }
    PolicyFactory checked = factory(name, CHECK, UNWRAP).and(base);
    assertEquals(image(name, PROXY + OK), checked.sanitize(image(name, EMBED + OK)));
    assertEquals("<img />", checked.sanitize(image(name, INPUT)));
    PolicyFactory appended = factory(name, REWRITE, APPEND).and(rewrite);
    assertEquals(image(name, PROXY + OK + "&amp;t=1"), appended.sanitize(input));
    assertEquals("<img />", check.and(rewrite).and(check).sanitize(input));
    assertEquals("<img />", base.and(factory(name, CHECK, SHORT)).sanitize(input));
  }

  private static PolicyFactory withGlobalCheck(String name, AttributePolicy local) {
    return new HtmlPolicyBuilder().allowElements("img")
        .allowWithoutAttributes("img").allowUrlProtocols("https")
        .allowAttributes(name).matching(CHECK).globally()
        .allowAttributes(name).matching(local).onElements("img").toFactory();
  }

  @ParameterizedTest
  @ValueSource(strings = { "src", "srcset" })
  void bothGlobalChecksStillApply(String name) {
    PolicyFactory a = withGlobalCheck(name, SHORT);
    PolicyFactory b = withGlobalCheck(name, UNWRAP);
    PolicyFactory global = new HtmlPolicyBuilder().allowUrlProtocols("https")
        .allowAttributes(name).matching(CHECK).globally().toFactory();
    for (PolicyFactory f : Arrays.asList(a.and(b), b.and(a),
        factory(name, CHECK, UNWRAP).and(global))) {
      assertEquals("<img />", f.sanitize(image(name, INPUT)));
      assertEquals(image(name, OK), f.sanitize(image(name, EMBED + OK)));
    }
  }

  @Test
  void attributeTrialExceptionsRejectTheAttribute() {
    AttributePolicy check = (e, n, v) -> {
      if ("bad".equals(v)) { throw new IllegalArgumentException(); }
      return "change".equals(v) ? "bad" : v;
    };
    AttributePolicy strip = (e, n, v) -> v.substring(1);
    PolicyFactory f = factory("title", check, strip, check);
    assertEquals("<img />", f.sanitize(image("title", "#bad")));
    assertEquals("<img />", f.sanitize(image("title", "#change")));
    assertEquals(image("title", "ok"), f.sanitize(image("title", "#ok")));
    assertThrows(IllegalArgumentException.class,
        () -> f.sanitize(image("title", "bad")));
  }

  @Test
  void elementTrialExceptionsRejectTheElement() {
    ElementPolicy check = (name, attrs) -> {
      if ("div".equals(name)) { throw new IllegalArgumentException(); }
      return "section".equals(name) ? "div" : name;
    };
    ElementPolicy rename = (name, attrs) -> attrs.isEmpty() ? "div" : "section";
    PolicyFactory a = new HtmlPolicyBuilder().allowElements(check, "p", "div")
        .allowAttributes("title").onElements("p").toFactory();
    PolicyFactory b = new HtmlPolicyBuilder().allowElements(rename, "p").toFactory();
    PolicyFactory f = a.and(b).and(a);
    assertEquals("x", f.sanitize("<p>x</p>"));
    assertEquals("x", f.sanitize("<p title='ok'>x</p>"));
    assertEquals("<p>x</p>", a.sanitize("<p>x</p>"));
    assertThrows(IllegalArgumentException.class, () -> f.sanitize("<div>x</div>"));
  }

  @Test
  void trialErrorsPropagate() {
    AttributePolicy attr = (e, n, v) -> {
      if (!OK.equals(v)) { throw new AssertionError(); }
      return v;
    };
    assertThrows(AssertionError.class,
        () -> factory("src", attr, REWRITE, attr).sanitize(image("src", OK)));
    ElementPolicy element = (name, attrs) -> {
      if (!"p".equals(name)) { throw new AssertionError(); }
      return name;
    };
    ElementPolicy rename = (name, attrs) -> "div";
    assertThrows(AssertionError.class, () -> ElementPolicy.Util
        .join(element, rename, element).apply("p", new ArrayList<>()));
  }

  @Test
  void checksOnTheWholeFillValueRunBeforeItsUrlGuard() {
    AttributePolicy check = (e, n, v) -> v.startsWith("url(" + GOOD) ? v : null;
    AttributePolicy unwrap = (e, n, v) -> v.replace(EMBED, "");
    PolicyFactory f = new HtmlPolicyBuilder().allowElements("path")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowUrlProtocols("https")
        .allowAttributes("fill").matching(check).matching(unwrap).matching(check)
        .onElements("path").toFactory();
    assertEquals("<path></path>",
        f.sanitize("<path fill='url(" + INPUT + ")'></path>"));
    assertEquals("<path fill=\"url(&#39;" + OK + "&#39;)\"></path>",
        f.sanitize("<path fill='url(" + EMBED + OK + ")'></path>"));
  }

  @Test
  void identityDisappearsAndRejectAllWins() {
    AttributePolicy identity = AttributePolicy.IDENTITY_ATTRIBUTE_POLICY;
    AttributePolicy reject = AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY;
    assertSame(CHECK, join(identity, CHECK, identity, CHECK, identity));
    assertSame(reject, join(CHECK, UNWRAP, CHECK, reject, REWRITE));
    AttributePolicy never = (e, n, v) -> {
      throw new AssertionError("Ran after rejection");
    };
    assertNull(join(CHECK, UNWRAP, CHECK, reject, never).apply("img", "src", INPUT));
  }

  @Test
  void trimsOnlyAtTheStart() {
    PolicyFactory a = factory("src", (e, n, v) -> OK.equals(v) ? " " + v : null);
    PolicyFactory b = factory("src", (e, n, v) -> (" " + OK).equals(v) ? OK : null);
    assertEquals(image("src", OK), a.and(b).sanitize(image("src", " " + OK + " ")));
  }

  @Test
  void recheckEveryAttributeOnOneLargeTag() {
    PolicyFactory f = factory("src", CHECK, UNWRAP, CHECK);
    StringBuilder html = new StringBuilder("<img");
    for (int i = 0; i < 199_999; ++i) {
      html.append(" src='").append(INPUT).append("'");
    }
    html.append(" src='").append(OK).append("'>");
    assertEquals(image("src", OK), assertTimeoutPreemptively(
        Duration.ofSeconds(20), () -> f.sanitize(html.toString())));
  }

  /**
   * Element policies run after the URL protocol guard, so the repeated check
   * is all that stops a {@code javascript:} URL here.
   */
  @Test
  void repeatedElementPolicySeesRewrittenUrl() {
    String good = "https://good.example/";
    String redirect = good + "go?u=";
    ElementPolicy check = (name, attrs) -> {
      int href = attrs.indexOf("href");
      return href < 0 || attrs.get(href + 1).startsWith(good) ? name : null;
    };
    ElementPolicy unwrap = (name, attrs) -> {
      int href = attrs.indexOf("href");
      if (href >= 0 && attrs.get(href + 1).startsWith(redirect)) {
        attrs.set(href + 1, attrs.get(href + 1).substring(redirect.length()));
      }
      return name;
    };
    PolicyFactory joined = links(check).and(links(unwrap)).and(links(check));
    PolicyFactory oneBuilder = links(check, unwrap, check);
    for (PolicyFactory policy : new PolicyFactory[] { joined, oneBuilder }) {
      assertEquals("x", policy.sanitize(
          "<a href=\"" + redirect + "javascript:alert(1)\">x</a>"));
      assertEquals("x", policy.sanitize(
          "<a href=\"" + redirect + "https://evil.example/\">x</a>"));
      assertEquals("<a href=\"" + good + "page\">x</a>", policy.sanitize(
          "<a href=\"" + redirect + good + "page\">x</a>"));
    }
  }

  private static PolicyFactory links(ElementPolicy... policies) {
    HtmlPolicyBuilder builder = new HtmlPolicyBuilder()
        .allowUrlProtocols("https");
    for (ElementPolicy policy : policies) {
      builder.allowElements(policy, "a");
    }
    return builder.allowAttributes("href").onElements("a").toFactory();
  }

  @Test
  void repeatedElementPolicySeesNameAndInPlaceChanges() {
    ElementPolicy check = (name, attrs) ->
        "p".equals(name) && attrs.contains("good") ? name : null;
    ElementPolicy rename = (name, attrs) -> "div";
    ElementPolicy edit = (name, attrs) -> {
      ListIterator<String> it = attrs.listIterator(attrs.size());
      it.previous();
      it.set("other");
      return name;
    };
    for (List<String> attrs : Arrays.asList(
        new ArrayList<String>(), new LinkedList<String>())) {
      for (int i = 0; i < 200000; ++i) {
        attrs.add("data-x");
        attrs.add("x");
      }
      attrs.add("title");
      attrs.add("good");
      assertNull(ElementPolicy.Util.join(check, rename, check).apply("p", attrs));
      assertNull(ElementPolicy.Util.join(check, edit, check).apply("p", attrs));
      ElementPolicy add = (name, pairs) -> {
        pairs.add("class");
        pairs.add("ok");
        return name;
      };
      assertEquals("div",
          ElementPolicy.Util.join(add, rename, add).apply("p", attrs));
      assertEquals(400_004, attrs.size());
    }
    PolicyFactory a = new HtmlPolicyBuilder().allowElements(check, "p")
        .allowAttributes("title").onElements("p").toFactory();
    PolicyFactory b = new HtmlPolicyBuilder().allowElements(edit, "p").toFactory();
    assertEquals("<p title=\"good\">x</p>", a.sanitize("<p title=good>x</p>"));
    assertEquals("x", a.and(b).and(a).sanitize("<p title=good>x</p>"));
  }

  @Test
  void noDuplicateAddedAttributeOnEqualContent() {
    ElementPolicy add = (name, attrs) -> {
      attrs.add("title");
      attrs.add("ok");
      return name;
    };
    ElementPolicy copy = (name, attrs) -> {
      attrs.replaceAll(String::new);
      return new String(name);
    };
    List<String> attrs = new LinkedList<>();
    assertEquals("p", ElementPolicy.Util.join(add, copy, add).apply("p", attrs));
    assertEquals(Arrays.asList("title", "ok"), attrs);
  }

  @Test
  void recheckClassNamesWithoutCleaningThemAgain() {
    AttributePolicy classes = (e, n, v) -> {
      List<String> kept = new ArrayList<>();
      for (String word : v.split(" ")) {
        if ("btn".equals(word) || "red".equals(word)) { kept.add(word); }
      }
      return String.join(" ", kept);
    };
    AttributePolicy rename = (e, n, v) -> v.replace("red", "fixed");
    AttributePolicy p = join(classes, rename, classes);
    assertNull(p.apply("img", "class", "btn red"));
    assertEquals("btn", p.apply("img", "class", "btn other"));
    PolicyFactory f = factory("class", classes);
    PolicyFactory both = f.and(factory("class", rename)).and(f);
    assertEquals("<img />", both.sanitize(image("class", "btn red")));
    assertEquals(image("class", "btn"), both.sanitize(image("class", "btn other")));
  }

  @Test
  void pendingCheckWaitsForTheWholeRewrite() {
    AttributePolicy strip = (e, n, v) -> v.substring("https://".length());
    AttributePolicy restore = (e, n, v) -> "https://" + v;
    assertEquals(OK, join(CHECK, strip, restore, CHECK).apply("img", "src", OK));
  }

  @Test
  void equalityIncludesChangesAllowedByAnEarlierOperand() {
    AttributePolicy grouped = join(REWRITE, join(CHECK, REWRITE));
    AttributePolicy flat = join(REWRITE, CHECK);
    // The two joins have different check positions. Both check the
    // rewritten value even when CHECK also runs first.
    assertNotEquals(grouped, flat);
    assertNull(join(CHECK, grouped).apply("img", "src", OK));
    assertNull(join(CHECK, flat).apply("img", "src", OK));
    AttributePolicy copy = join(REWRITE, join(CHECK, REWRITE));
    assertEquals(grouped, copy);
    assertEquals(grouped.hashCode(), copy.hashCode());
  }

  @Test
  void noPolicyLookupsDuringApplication() {
    class Check implements AttributePolicy {
      boolean built;

      public String apply(String e, String n, String v) {
        return CHECK.apply(e, n, v);
      }

      @Override
      public int hashCode() {
        if (built) { throw new AssertionError("hashCode during apply"); }
        return 1;
      }

      @Override
      public boolean equals(Object o) {
        if (built) { throw new AssertionError("equals during apply"); }
        return o instanceof Check;
      }
    }
    Check first = new Check();
    Check second = new Check();
    AttributePolicy p = join(first, join(UNWRAP, second, REWRITE));
    first.built = second.built = true;
    assertNull(p.apply("img", "src", INPUT));
    assertEquals(PROXY + OK, p.apply("img", "src", EMBED + OK));
  }

  @Test
  void equalStrategyResultsRunOnlyOnce() {
    class Append implements AttributePolicy {
      public String apply(String e, String n, String v) { return v + "!"; }
      @Override public int hashCode() { return 1; }
      @Override public boolean equals(Object o) { return o instanceof Append; }
    }
    class Special extends Append implements AttributePolicy.JoinableAttributePolicy {
      public JoinStrategy<JoinableAttributePolicy> getJoinStrategy() {
        return policies -> this;
      }
    }
    AttributePolicy ordinary = new Append();
    AttributePolicy special = new Special();
    assertEquals("x!", join(ordinary, special).apply("p", "title", "x"));
    assertEquals("x!", join(special, new Special()).apply("p", "title", "x"));
  }

  @Test
  void rebuildingAnimationGuardPreservesRepeatedCheck() {
    AttributePolicy check = (e, n, v) -> "class".equals(v) ? v : null;
    AttributePolicy edit = (e, n, v) -> "title";
    PolicyFactory f = new HtmlPolicyBuilder()
        .allowElements("svg", "set").allowAttributes("class", "title").globally()
        .allowAttributes("attributeName").matching(check).matching(edit)
        .matching(check).onElements("set").toFactory();
    String input = "<svg><set attributeName='class'></set></svg>";
    assertEquals("<svg><set></set></svg>",
        f.and(new HtmlPolicyBuilder().toFactory()).sanitize(input));
  }

  @Test
  void elementTrialsKeepTheCallersListKindAtBothCheckPositions() {
    ElementPolicy rename = (name, attrs) -> "div";
    ElementPolicy next = (name, attrs) -> "section";
    for (List<String> input : Arrays.asList(
        new ArrayList<String>(), new LinkedList<String>())) {
      List<String> seen = new ArrayList<>();
      ElementPolicy check = (name, attrs) -> {
        assertEquals(input instanceof RandomAccess, attrs instanceof RandomAccess);
        seen.add(name);
        return name;
      };
      ElementPolicy middle = ElementPolicy.Util.join(rename, check, next);
      ElementPolicy both = ElementPolicy.Util.join(check, middle, check);
      assertEquals("section", both.apply("p", input));
      assertEquals(Arrays.asList("p", "div", "section"), seen);
    }
  }

  @Test
  void firstNullValueStillCountsWhenCheckingForCleanup() {
    ElementPolicy clean = (name, attrs) -> {
      attrs.replaceAll(v -> v == null ? "later" : v);
      return name;
    };
    ElementPolicy add = (name, attrs) -> {
      attrs.addAll(Arrays.asList("title", null, "title", "later"));
      return name;
    };
    List<String> attrs = new ArrayList<>();
    assertNull(ElementPolicy.Util.join(clean, add, clean).apply("p", attrs));
    assertEquals(Arrays.asList("title", null, "title", "later"), attrs);
  }

  @Test
  void elementRechecksUseCopiesAndCompareFirstValues() {
    ElementPolicy add = (name, attrs) -> {
      attrs.add("title");
      attrs.add("ok");
      return name;
    };
    ElementPolicy appendClass = (name, attrs) -> {
      attrs.add("class");
      attrs.add("btn");
      return name;
    };
    ElementPolicy replace = (name, attrs) -> {
      ListIterator<String> it = attrs.listIterator();
      while (it.hasNext()) {
        if ("title".equals(it.next())) {
          it.remove();
          it.next();
          it.remove();
          break;
        }
        it.next();
      }
      return add.apply(name, attrs);
    };
    for (ElementPolicy p : Arrays.asList(add, replace)) {
      List<String> attrs = new LinkedList<>();
      ElementPolicy joined = ElementPolicy.Util.join(p, appendClass, p);
      assertEquals("p", joined.apply("p", attrs));
      assertEquals(Arrays.asList("title", "ok", "class", "btn"), attrs);
    }
    ElementPolicy change = (name, attrs) -> {
      attrs.replaceAll(v -> "ok".equals(v) ? "other" : v);
      return name;
    };
    List<String> attrs = new ArrayList<>();
    assertNull(ElementPolicy.Util.join(replace, change, replace).apply("p", attrs));
    assertEquals(Arrays.asList("title", "other"), attrs);
  }

  /** Removing through an iterator is linear only in a linked list. */
  @Test
  void elementRecheckOfManyRemovedAttributesIsLinear() {
    ElementPolicy strip = (name, attrs) -> {
      for (Iterator<String> it = attrs.iterator(); it.hasNext();) {
        boolean drop = it.next().startsWith("data-");
        if (drop) { it.remove(); }
        it.next();
        if (drop) { it.remove(); }
      }
      return name;
    };
    ElementPolicy expand = (name, attrs) -> {
      for (int i = 0; i < 400_000; ++i) {
        attrs.add("data-x");
        attrs.add("x");
      }
      return name;
    };
    ElementPolicy p = ElementPolicy.Util.join(strip, expand, strip);
    assertNull(assertTimeoutPreemptively(Duration.ofSeconds(10),
        () -> p.apply("p", new LinkedList<>(Arrays.asList("title", "ok")))));
  }

  @Test
  void elementChangeDetectionIncludesIgnoredDuplicates() {
    ElementPolicy check = (name, attrs) -> attrs.size() == 2 ? name : null;
    ElementPolicy duplicate = (name, attrs) -> {
      attrs.add("title");
      attrs.add("other");
      return name;
    };
    List<String> attrs = new LinkedList<>(Arrays.asList("title", "ok"));
    assertNull(ElementPolicy.Util.join(check, duplicate, check).apply("p", attrs));
  }

  @Test
  void protocolSubclassesMayMakeDifferentDecisions() {
    class Filter extends FilterUrlByProtocolAttributePolicy {
      final boolean allow;
      Filter(boolean allow) {
        super(Collections.singleton("https"));
        this.allow = allow;
      }
      @Override
      public String apply(String e, String n, String v) {
        return allow ? super.apply(e, n, v) : null;
      }
    }
    Filter yes = new Filter(true);
    Filter no = new Filter(false);
    assertSame(yes, join(yes, yes));
    assertNotEquals(yes, no);
    assertNull(join(yes, no).apply("img", "src", OK));
    AttributePolicy a = new FilterUrlByProtocolAttributePolicy(
        Collections.singleton("https"));
    AttributePolicy b = new FilterUrlByProtocolAttributePolicy(
        Collections.singleton("https"));
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertNotEquals(a, yes);
    assertNotEquals(yes, a);
    assertSame(a, join(a, b));
  }

  @Test
  void separateLambdasWithTheSameCodeBothRun() {
    AttributePolicy first = (e, n, v) -> PROXY + v;
    AttributePolicy second = (e, n, v) -> PROXY + v;
    assertEquals(PROXY + PROXY + OK, join(first, second).apply("img", "src", OK));
  }

  @Test
  void protocolSubclassRewritesOncePerInstance() {
    class Rewrite extends FilterUrlByProtocolAttributePolicy {
      Rewrite() { super(Collections.singleton("https")); }
      @Override public String apply(String e, String n, String v) {
        return PROXY + v;
      }
    }
    Rewrite first = new Rewrite();
    Rewrite second = new Rewrite();
    assertEquals(first.hashCode(), second.hashCode());
    assertEquals(PROXY + PROXY + OK, join(first, second).apply("img", "src", OK));
    assertEquals(PROXY + OK, join(first, first).apply("img", "src", OK));
  }

  private static PolicyFactory links(AttributePolicy... policies) {
    HtmlPolicyBuilder.AttributeBuilder href = new HtmlPolicyBuilder()
        .allowElements("a").allowUrlProtocols("https").allowAttributes("href");
    for (AttributePolicy p : policies) { href = href.matching(p); }
    return href.onElements("a").toFactory();
  }

  @Test
  void aRewriteInBothFactoriesRunsBeforeACheckInOnlyTheSecond() {
    AttributePolicy vet = new FilterUrlByProtocolAttributePolicy(
        Collections.singletonList("https"));
    AttributePolicy go = (e, n, v) -> "https://example.com/go/" + v;
    String input = "<a href=\"javascript:x\">x</a>";
    assertEquals("<a href=\"https://example.com/go/javascript:x\">x</a>",
        links(go).and(links(vet, go)).sanitize(input));
    assertEquals("x", links(vet, go).and(links(vet, go)).sanitize(input));
  }

  @Test
  void globalRewriteRunsLastOnElementsThatOnlyTheOtherFactoryAllows() {
    HtmlPolicyBuilder a = new HtmlPolicyBuilder().allowElements("iframe")
        .allowUrlProtocols("https");
    a.allowAttributes("src").matching(CHECK).matching(UNWRAP).globally();
    HtmlPolicyBuilder b = new HtmlPolicyBuilder().allowElements("iframe", "img")
        .allowUrlProtocols("https");
    b.allowAttributes("src").matching(CHECK).onElements("iframe", "img");

    PolicyFactory joined = a.toFactory().and(b.toFactory());
    String img = "<img src=\"" + INPUT + "\" />";
    assertEquals("<iframe></iframe>",
        joined.sanitize("<iframe src=\"" + INPUT + "\"></iframe>"));
    assertEquals("<img src=\"https://evil.example/\" />",
        joined.sanitize(img));

    // The remedy that the documentation gives.
    a.allowAttributes("src").matching(CHECK).matching(UNWRAP)
        .matching((e, n, v) -> CHECK.apply(e, n, v)).globally();
    assertEquals("", a.toFactory().and(b.toFactory()).sanitize(img));
    assertEquals("", b.toFactory().and(a.toFactory()).sanitize(img));
  }

  @Test
  void aCheckForUrlsInStylesSeesTheRewrittenUrl() {
    Function<String, String> check = url -> url.startsWith(GOOD) ? url : null;
    Function<String, String> rewrite = url -> "https://other.example/";
    PolicyFactory both = styles(check, rewrite);
    String input = "<p style=\"color:red;background-image:url('" + OK
        + "')\">x</p>";
    String rewritten = both.sanitize(input);
    assertTrue(rewritten.contains("https://other.example/"), rewritten);
    assertEquals(rewritten, both.and(both).sanitize(input));
    assertEquals("<p style=\"color:red\">x</p>",
        both.and(styles(check)).sanitize(input));
  }

  @SafeVarargs
  private static PolicyFactory styles(Function<String, String>... urls) {
    HtmlPolicyBuilder.AttributeBuilder style = new HtmlPolicyBuilder()
        .allowElements("p").allowUrlProtocols("https")
        .allowUrlsInStyles(AttributePolicy.IDENTITY_ATTRIBUTE_POLICY)
        .allowAttributes("style");
    for (Function<String, String> url : urls) {
      style = style.matching(CssSchema.DEFAULT.toAttributePolicy(url));
    }
    return style.onElements("p").toFactory();
  }

  @Test
  void aWrappedProtocolFilterCleansUpAgain() {
    AttributePolicy filter = new FilterUrlByProtocolAttributePolicy(
        Collections.singletonList("https"));
    AttributePolicy addParentheses = (e, n, v) -> v + "(b)";
    String input = "<a href=\"https://example.com/\">x</a>";
    assertEquals("x", links(filter, addParentheses).and(links(filter))
        .sanitize(input));
    assertEquals("<a href=\"https://example.com/%28b%29\">x</a>",
        links(filter, addParentheses)
            .and(links((e, a, v) -> filter.apply(e, a, v))).sanitize(input));
  }

  @Test
  void recheckKeepsWhatAPolicyWouldNeedSeveralPassesToClean() {
    AttributePolicy strip = (e, n, v) -> v.startsWith("x:")
        ? v.substring(2) : v;
    AttributePolicy unwrap = (e, n, v) -> v.replace("wrapped ", "");
    AttributePolicy joined = join(join(strip, unwrap), strip);
    assertNull(joined.apply("p", "title", "wrapped x:a"));
    assertEquals("x:x:a", joined.apply("p", "title", "wrapped x:x:a"));
  }

  /** A policy that maps the digits 0, 1 and 2 to those of a string. */
  private static AttributePolicy digits(String results) {
    return (e, n, v) -> results.substring(
        Integer.parseInt(v), Integer.parseInt(v) + 1);
  }

  @Test
  void nestedJoinKeepsTheCheckAfterPoliciesThatRanBeforeIt() {
    AttributePolicy x = digits("121");
    AttributePolicy y = digits("110");
    AttributePolicy z = digits("002");
    AttributePolicy inner = join(y, join(x, join(join(z, y), x)));
    // Once y has turned 0 into 1 and x that into 2, y would clean up the 2.
    assertNull(join(z, inner).apply("p", "title", "0"));
  }

  @Test
  void joinsOfManyRepeatedPoliciesAreFast() {
    List<AttributePolicy> checks = new ArrayList<>();
    for (int i = 0; i < 250; ++i) {
      int limit = 100 + i;
      checks.add((e, n, v) -> v.length() < limit ? v : null);
    }
    AttributePolicy all = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
      AttributePolicy p = join(CHECK, UNWRAP);
      for (AttributePolicy check : checks) { p = join(p, check); }
      Collections.reverse(checks);
      for (AttributePolicy check : checks) { p = join(p, check); }
      return join(p, CHECK);
    });
    assertEquals(OK, all.apply("img", "src", EMBED + OK));
    assertNull(all.apply("img", "src", INPUT));
  }

  @Test
  void overlappingJoinsKeepOneCopyOfEachPolicy() {
    AttributePolicy combined = CHECK;
    for (int i = 0; i < 24; ++i) {
      int limit = 100 + i;
      AttributePolicy size = (e, n, v) -> v.length() < limit ? v : null;
      combined = join(join(size, combined), join(combined, size));
    }
    assertEquals(25, ((JoinedAttributePolicy) combined).policies.size());
    assertEquals(OK, combined.apply("img", "src", OK));
    assertNull(combined.apply("img", "src", PROXY + OK));
  }

  @Test
  void alternatingFactoriesAddOnlyTheirOwnOrdinaryPolicies() {
    PolicyFactory a = factory("src", CHECK);
    PolicyFactory b = factory("src", SHORT);
    PolicyFactory q = a;
    for (int i = 0; i < 60; ++i) {
      q = q.and(b).and(q);
    }
    // One trim, two ordinary policies and one protocol guard.
    assertEquals(4, size(q));
    assertEquals(image("src", OK), q.sanitize(image("src", OK)));
  }

  private static int size(PolicyFactory f) {
    AttributePolicy p = ((ElementAndAttributePolicyBasedSanitizerPolicy)
        f.apply(HtmlStreamRenderer.create(new StringBuilder(), Handler.DO_NOTHING)))
        .elAndAttrPolicies.get("img").attrPolicies.get("src");
    return ((JoinedAttributePolicy) p).policies.size();
  }

  /** Each step used to copy the checks of all factories before it. */
  @Test
  void joiningManyFactoriesWithOneSharedCheckIsFast() {
    PolicyFactory all = assertTimeoutPreemptively(
        Duration.ofSeconds(10), () -> {
          PolicyFactory joined = new HtmlPolicyBuilder().toFactory();
          for (int i = 0; i < 400; ++i) {
            String bad = "bad" + i;
            joined = joined.and(
                new HtmlPolicyBuilder()
                    .allowElements("p")
                    .allowAttributes("title")
                    .matching((e, n, v) -> v.equals(bad) ? null : v)
                    .matching(CHECK)
                    .globally()
                    .toFactory());
          }
          return joined;
        });
    assertEquals("<p>x</p>", all.sanitize("<p title=bad0>x</p>"));
    assertEquals("<p>x</p>", all.sanitize("<p title=other>x</p>"));
    assertEquals(
        "<p title=\"" + OK + "\">x</p>",
        all.sanitize("<p title=" + OK + ">x</p>"));
  }
}
