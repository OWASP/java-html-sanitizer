// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.ListIterator;
import java.util.Locale;
import java.util.Map;
import java.util.NavigableSet;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

import javax.annotation.Nullable;
import javax.annotation.concurrent.Immutable;

/**
 * Checks the attributes that a custom {@link ElementPolicy} changed or added,
 * which the attribute policies do not see.
 * <p>
 * A value that the element had in one of its attributes, or part of one, comes
 * from the document.  It has to pass what the builder requires of a URL or of
 * CSS in that attribute.  Any other value is the application's own.  It may
 * use a protocol or a CSS property that the document may not, but a
 * {@code javascript:} URL is dropped, since the application may have put it
 * together from what the document says.
 */
@TCB
@Immutable
final class RewrittenAttributes {
  private final AttributePolicy url;
  private final AttributePolicy srcset;
  private final AttributePolicy urlList;
  /** Null if the builder allows no styling, as opposed to restricting it. */
  private final @Nullable AttributePolicy style;
  /** What a URL in CSS has to pass.  Null if the builder allows none. */
  private final @Nullable AttributePolicy styleUrl;
  /** For an attribute that no factory allows. */
  private final AttributePolicy styleGuard;
  private final AttributePolicy presentationGuard;

  RewrittenAttributes(
      AttributePolicy url, AttributePolicy srcset, AttributePolicy urlList,
      @Nullable AttributePolicy style, @Nullable AttributePolicy styleUrl) {
    this.url = url;
    this.srcset = srcset;
    this.urlList = urlList;
    this.style = style;
    this.styleUrl = styleUrl;
    this.styleGuard = styleGuardFor(null);
    this.presentationGuard = presentationGuardFor(null);
  }

  /**
   * Requires what both require.  A builder that says nothing on styles leaves
   * them to the other, except for the protocols of the URLs in them.
   */
  RewrittenAttributes and(RewrittenAttributes b) {
    if (this == b) { return this; }
    return new RewrittenAttributes(
        AttributePolicy.Util.join(url, b.url),
        AttributePolicy.Util.join(srcset, b.srcset),
        AttributePolicy.Util.join(urlList, b.urlList),
        joinIfBoth(style, b.style),
        joinIfBoth(styleUrl, b.styleUrl));
  }

  /**
   * Joins the same two only once, for the elements of two factories, which
   * mostly share them.
   */
  static final class Joiner {
    private @Nullable RewrittenAttributes a;
    private @Nullable RewrittenAttributes b;
    private @Nullable RewrittenAttributes joined;

    RewrittenAttributes join(RewrittenAttributes c, RewrittenAttributes d) {
      if (joined == null || a != c || b != d) {
        a = c;
        b = d;
        joined = c.and(d);
      }
      return joined;
    }
  }

  private static @Nullable AttributePolicy joinIfBoth(
      @Nullable AttributePolicy a, @Nullable AttributePolicy b) {
    return a == null ? b : b == null ? a : AttributePolicy.Util.join(a, b);
  }

  /**
   * What an attribute has to pass: what each factory that allows the element
   * requires, and what the attribute's own guard does, if it has one.
   */
  AttributePolicy guardFor(
      HtmlPolicyBuilder.GuardKind kind, @Nullable AttributePolicy own) {
    switch (kind) {
      case STYLE:
        return own == null ? styleGuard : styleGuardFor(own);
      case PRESENTATION:
        return own == null ? presentationGuard : presentationGuardFor(own);
      case SRCSET:
        return own == null ? srcset : AttributePolicy.Util.join(own, srcset);
      case URL_LIST:
        return own == null ? urlList : AttributePolicy.Util.join(own, urlList);
      default:
        return own == null ? url : AttributePolicy.Util.join(own, url);
    }
  }

  private AttributePolicy styleGuardFor(@Nullable AttributePolicy own) {
    AttributePolicy styles = joinIfBoth(own, style);
    // Without allowStyling, the default schema applies.
    return withUrlGuard(styles != null ? styles : new StylingPolicy(
        CssSchema.DEFAULT, new StylingPolicy.UrlPolicyRewriter(urlInCss()),
        true));
  }

  private AttributePolicy presentationGuardFor(@Nullable AttributePolicy own) {
    return withUrlGuard(
        own != null && styleUrl == null
        ? own
        : AttributePolicy.Util.join(
            own, new PresentationAttributePolicy(urlInCss())));
  }

  private AttributePolicy urlInCss() {
    return styleUrl != null
        ? styleUrl : AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY;
  }

  /**
   * The guard of a value in CSS that also requires the protocols that the
   * factories list, if any does.  One that allows no styling, or not for all
   * elements, may have no part in {@code guard}.
   */
  private AttributePolicy withUrlGuard(AttributePolicy guard) {
    return UrlProtocolGuard.NONE.equals(url)
        ? guard : withUrlPolicy(guard, policy -> then(policy, url));
  }

  /** A guard of CSS with a change to the policies that it has for URLs. */
  private static AttributePolicy withUrlPolicy(
      AttributePolicy guard, UnaryOperator<AttributePolicy> change) {
    if (guard instanceof JoinedAttributePolicy) {
      List<AttributePolicy> parts = new ArrayList<>();
      for (AttributePolicy part : ((JoinedAttributePolicy) guard).policies) {
        parts.add(withUrlPolicy(part, change));
      }
      return AttributePolicy.Util.join(parts.toArray(new AttributePolicy[0]));
    }
    if (guard instanceof StylingPolicy) {
      return ((StylingPolicy) guard).withUrlPolicy(change);
    }
    return guard instanceof PresentationAttributePolicy
        ? ((PresentationAttributePolicy) guard).withUrlPolicy(change) : guard;
  }

  /**
   * A guard of CSS that leaves out what the URLs in it have passed already in
   * another such attribute, except the protocols, and all if it was in the same
   * one.  The application may have URLs rewritten, but not twice.
   */
  private AttributePolicy exceptCheckedUrls(
      AttributePolicy guard, String lowerCaseName, Given given) {
    Set<String> own = new HashSet<>();
    Map<String, Set<AttributePolicy>> others = new HashMap<>();
    for (Map.Entry<String, String> e : given.values.entrySet()) {
      HtmlPolicyBuilder.GuardKind kind =
          HtmlPolicyBuilder.guardKindOf(e.getKey());
      if (e.getValue() != null
          && (kind == HtmlPolicyBuilder.GuardKind.STYLE
              || kind == HtmlPolicyBuilder.GuardKind.PRESENTATION)) {
        if (lowerCaseName.equals(e.getKey())) {
          addUrlsInCss(e.getValue(), own);
          continue;
        }
        Set<String> urls = new HashSet<>();
        addUrlsInCss(e.getValue(), urls);
        AttributePolicy passedGuard = given.guards.get(e.getKey());
        if (passedGuard == null) { continue; }
        if (kind == HtmlPolicyBuilder.GuardKind.PRESENTATION) {
          // No policy has seen those there.
          urls.removeIf(u -> u.startsWith("#"));
        }
        if (urls.isEmpty()) { continue; }
        Set<AttributePolicy> passed = urlPoliciesIn(passedGuard);
        for (String u : urls) {
          others.merge(u, passed, (a, b) -> {
            Set<AttributePolicy> both = new HashSet<>(a);
            both.addAll(b);
            return both;
          });
        }
      }
    }
    if (own.isEmpty() && others.isEmpty()) { return guard; }
    boolean anyProtocol = UrlProtocolGuard.NONE.equals(url);
    return withUrlPolicy(
        guard,
        policy -> (elementName, attributeName, u) -> {
          if (own.contains(u)) { return u; }
          Set<AttributePolicy> passed = others.get(u);
          if (passed == null) {
            return policy.apply(elementName, attributeName, u);
          }
          List<AttributePolicy> rest = new ArrayList<>();
          addParts(policy, rest);
          rest.removeAll(passed);
          AttributePolicy other = rest.isEmpty()
              ? AttributePolicy.IDENTITY_ATTRIBUTE_POLICY
              : AttributePolicy.Util.join(rest.toArray(new AttributePolicy[0]));
          return (anyProtocol ? other : then(other, url))
              .apply(elementName, attributeName, u);
        });
  }

  /** The policies that a guard of CSS has for the URLs in it. */
  private static Set<AttributePolicy> urlPoliciesIn(AttributePolicy guard) {
    List<AttributePolicy> parts = new ArrayList<>();
    withUrlPolicy(guard, policy -> {
      addParts(policy, parts);
      return policy;
    });
    return new HashSet<>(parts);
  }

  private static void addParts(
      AttributePolicy policy, List<AttributePolicy> parts) {
    if (policy instanceof JoinedAttributePolicy) {
      for (AttributePolicy part : ((JoinedAttributePolicy) policy).policies) {
        addParts(part, parts);
      }
    } else if (policy instanceof OneAfterAnother) {
      addParts(((OneAfterAnother) policy).first, parts);
      addParts(((OneAfterAnother) policy).second, parts);
    } else {
      parts.add(policy);
    }
  }

  private static void addUrlsInCss(String css, Set<String> urls) {
    for (CssTokens.TokenIterator it = CssTokens.lex(css).iterator();
         it.hasNext(); it.advance()) {
      if (it.type() == CssTokens.TokenType.URL) {
        String token = it.token();
        urls.add(CssGrammar.cssContent(token.substring(4, token.length() - 1)));
      }
    }
  }

  /**
   * Requires that of what the first returns.  Not joined, since a guard for the
   * protocols without any would yield to the second, and a policy of the
   * application that can be joined would run after it.
   */
  static AttributePolicy then(AttributePolicy first, AttributePolicy second) {
    return new OneAfterAnother(first, second);
  }

  private static final class OneAfterAnother implements AttributePolicy {
    final AttributePolicy first;
    final AttributePolicy second;

    OneAfterAnother(AttributePolicy first, AttributePolicy second) {
      this.first = first;
      this.second = second;
    }

    @Override
    public @Nullable String apply(
        String elementName, String attributeName, String value) {
      String result = first.apply(elementName, attributeName, value);
      return result == null
          ? null : second.apply(elementName, attributeName, result);
    }
  }

  /**
   * The values by name in lower case, as {@link #vet} wants them.  Puts copies
   * of them in {@code attrs} too, so that none is a constant of a program.
   */
  static Map<String, String> copyValues(List<String> attrs) {
    Map<String, String> values = new HashMap<>();
    for (ListIterator<String> it = attrs.listIterator(); it.hasNext();) {
      String name = it.next();
      String value = it.next();
      String copy = value == null ? null : new String(value);
      it.set(copy);
      values.putIfAbsent(Strings.toLowerCase(name), copy);
    }
    return values;
  }

  /**
   * Removes from {@code attrs} what a custom policy may not have put there.
   *
   * @param before the attributes that the custom policy was given.
   * @param givenNames the names in the document's list, by identity.
   * @param guards what an attribute that the combined policy allows has to
   *     pass, by name in lower case.
   * @param guardsOfDocument what those in {@code before} have passed.
   */
  void vet(
      String elementName, Map<String, String> before, Set<String> givenNames,
      List<String> attrs, Map<String, AttributePolicy> guards,
      Map<String, AttributePolicy> guardsOfDocument) {
    // Leaves one attribute of each name, as a browser does.
    keepPairs(usedPairs(before, givenNames, attrs, new HashSet<>()), attrs);
    // Judging one value for each name keeps this linear however many the
    // policy added.
    Given given = new Given(before, guardsOfDocument);
    filter(
        attrs,
        (pair, name, value) -> vet(elementName, name, value, given, guards));
  }

  /**
   * Leaves one attribute of each name before another custom policy runs.
   *
   * @param given the attributes that still have the value from the document.
   *     Those that the policy added or changed are removed, so that the
   *     document has no say in which of the policies decides on them.
   * @param givenNames the names in the document's list, by identity.
   */
  static void settleBetweenPolicies(
      Map<String, String> given, Set<String> givenNames, List<String> attrs) {
    Set<String> stillGiven = new HashSet<>();
    keepPairs(usedPairs(given, givenNames, attrs, stillGiven), attrs);
    given.keySet().retainAll(stillGiven);
    if (given.isEmpty()) { return; }
    for (Iterator<String> it = attrs.iterator(); it.hasNext();) {
      String name = it.next();
      if (!it.hasNext()) { break; }
      String value = it.next();
      String lowerCaseName = Strings.toLowerCase(name);
      String givenValue = given.get(lowerCaseName);
      if (givenValue == null || value == null) { continue; }
      // The policy may have written a value that happens to be like theirs.
      // What is left of spaces may be a constant too, so there the name has to
      // tell.
      if (value.isEmpty() && !givenValue.isEmpty()
              ? !givenNames.contains(name)
              : !isSameObject(value, givenValue) && isConstant(value)) {
        given.remove(lowerCaseName);
      } else {
        // The next one is given this.
        given.put(lowerCaseName, value);
      }
    }
  }

  /**
   * Whether the string is a constant of a program.  Those are interned, and
   * what a policy makes of a value from the document is not, unless it is empty.
   * See {@link #copyValues}.
   */
  private static boolean isConstant(String s) {
    // Of a string that is not interned yet, intern() returns the string itself.
    return isSameObject(s, new String(s).intern());
  }

  /** The names in {@code attrs}, by identity. */
  static Set<String> namesByIdentity(List<String> attrs) {
    Set<String> names = Collections.newSetFromMap(new IdentityHashMap<>());
    for (Iterator<String> it = attrs.iterator(); it.hasNext();) {
      names.add(it.next());
      if (it.hasNext()) { it.next(); }
    }
    return names;
  }

  private static boolean isSameObject(
      @Nullable Object a, @Nullable Object b) {
    return a == b;
  }

  private static void keepPairs(
      Map<String, Integer> usedPairs, List<String> attrs) {
    if (2 * usedPairs.size() >= attrs.size() - 1) { return; }
    filter(
        attrs,
        (pair, name, value) ->
            usedPairs.get(Strings.toLowerCase(name)) == pair ? value : null);
  }

  private interface PairFilter {
    /** The value to keep, or null to drop the attribute. */
    @Nullable String apply(int pair, String name, String value);
  }

  private static void filter(List<String> attrs, PairFilter filter) {
    int nKept = 0;
    boolean changed = false;
    int pair = -1;
    ListIterator<String> write = attrs.listIterator();
    for (Iterator<String> read = attrs.iterator(); read.hasNext();) {
      String name = read.next();
      String value = read.hasNext() ? read.next() : null;
      ++pair;
      String kept = value == null ? null : filter.apply(pair, name, value);
      if (kept == null && value != null) {
        changed = true;
        continue;
      }
      write.next();
      if (changed) { write.set(name); }
      if (!write.hasNext()) { break; }
      write.next();
      if (changed || kept != value) { write.set(kept); }
      ++nKept;
    }
    if (changed) {
      attrs.subList(2 * nKept, attrs.size()).clear();
    }
  }

  /**
   * For each name in lower case, which of the pairs in {@code attrs} to use.
   * A browser uses the first of the attributes with one name.  That is not to
   * be what the document says where the policy added its own value, so the
   * pair that the policy was given yields to the one after it.
   *
   * @param givenNames the names in the document's list, by identity.
   * @param given receives the names that only have the pair that was given.
   */
  private static Map<String, Integer> usedPairs(
      Map<String, String> before, Set<String> givenNames, List<String> attrs,
      Set<String> given) {
    Map<String, SameName> byName = new HashMap<>();
    int pair = 0;
    for (Iterator<String> it = attrs.iterator(); it.hasNext(); ++pair) {
      String givenName = it.next();
      String name = Strings.toLowerCase(givenName);
      if (!it.hasNext()) { break; }
      String value = it.next();
      SameName pairs = byName.get(name);
      if (pairs == null) {
        pairs = new SameName(before.get(name));
        byName.put(name, pairs);
      }
      pairs.add(pair, value, givenNames.contains(givenName));
    }
    Map<String, Integer> usedPairs = new HashMap<>();
    for (Map.Entry<String, SameName> e : byName.entrySet()) {
      SameName pairs = e.getValue();
      usedPairs.put(
          e.getKey(),
          pairs.second >= 0 && pairs.likest == pairs.first
              ? pairs.second : pairs.first);
      if (pairs.second < 0 && pairs.likeness >= SameName.CLEANED) {
        given.add(e.getKey());
      }
    }
    return usedPairs;
  }

  /** Finds which of the attributes with one name is the one that was given. */
  private static final class SameName {
    /** The value differs in letter case, spaces and control characters. */
    private static final int CLEANED = 1;
    private static final int EXACT = 2;

    private final @Nullable String given;
    private @Nullable String foldedGiven;
    int first = -1;
    int second = -1;
    int likest = -1;
    int likeness;
    /** How sure it is that the likest one is not of the policy. */
    private int likestRank;

    SameName(@Nullable String given) { this.given = given; }

    void add(int pair, @Nullable String value, boolean hasGivenName) {
      if (first < 0) {
        first = pair;
      } else if (second < 0) {
        second = pair;
      }
      if (given == null || value == null || likeness == EXACT) { return; }
      if (value.equals(given)) {
        likest = pair;
        likeness = EXACT;
        return;
      }
      if (foldedGiven == null) { foldedGiven = fold(given); }
      if (fold(value).equals(foldedGiven)) {
        // Of two, the one that is not a constant of the policy, or else the
        // one whose name is still the one from the document.  Else the later
        // one, so that the first one is used, as browsers do.  Otherwise the
        // document could choose by adding spaces.
        int rank = (isConstant(value) ? 0 : 2) + (hasGivenName ? 1 : 0);
        if (likest < 0 || rank >= likestRank) {
          likest = pair;
          likestRank = rank;
        }
        likeness = CLEANED;
      }
    }
  }

  private @Nullable String vet(
      String elementName, String name, String givenValue, Given given,
      Map<String, AttributePolicy> guards) {
    String lowerCaseName = Strings.toLowerCase(name);
    HtmlPolicyBuilder.GuardKind kind =
        HtmlPolicyBuilder.guardKindOf(lowerCaseName);
    String before = given.values.get(lowerCaseName);
    if (kind == null || givenValue.equals(before)) {
      return givenValue;
    }
    // Judge what the renderer will write.
    String value = Encoding.stripBannedCodeunits(givenValue);
    // The document has to pass this to give the attribute the value itself.
    AttributePolicy guard = guards.get(lowerCaseName);
    if (guard == null) { guard = guardFor(kind, null); }
    switch (kind) {
      case ANIMATION_TARGET:
        String target = Strings.toLowerCase(Strings.stripHtmlSpaces(value));
        return HtmlPolicyBuilder.guardKindOf(target) != null
            || target.startsWith("on") || "rel".equals(target)
            || "target".equals(target) || "xlink:show".equals(target)
            ? null : value;
      case STYLE: case PRESENTATION:
        return comesFrom(value, given, lowerCaseName)
            || (before != null
                && (isCutFromAString(value, before)
                    || (kind == HtmlPolicyBuilder.GuardKind.STYLE
                        && hasSemicolonInAString(before))))
            ? exceptCheckedUrls(guard, lowerCaseName, given)
              .apply(elementName, name, value)
            : value;
      default:
        boolean isList = kind != HtmlPolicyBuilder.GuardKind.URL;
        if (isAscii(value)
            ? comesFrom(value, given, null) : given.contains(value)) {
          return guard.apply(elementName, name, value);
        }
        boolean isImage = "img".equals(elementName);
        if (extendsUrl(value, given, isList, isImage)) {
          return (isList ? forUrlsFromDocument(guard, given) : guard)
              .apply(elementName, name, value);
        }
        return !isList && runsScript(value) ? null : value;
    }
  }

  /** Leaves the URLs of the application in a list alone. */
  private static AttributePolicy forUrlsFromDocument(
      AttributePolicy guard, Given given) {
    if (guard instanceof SrcsetAttributePolicy) {
      return new SrcsetAttributePolicy(
          ifFromDocument(
              ((SrcsetAttributePolicy) guard).urlPolicy(), given));
    }
    return guard instanceof UrlListAttributePolicy
        ? new UrlListAttributePolicy(
            ifFromDocument(
                ((UrlListAttributePolicy) guard).urlPolicy(), given))
        : guard;
  }

  private static AttributePolicy ifFromDocument(
      AttributePolicy policy, Given given) {
    return (elementName, attributeName, url) ->
        runsScript(url)
        || extendsUrl(url, given, false, "img".equals(elementName))
        ? policy.apply(elementName, attributeName, url) : url;
  }

  /**
   * The value in upper or lower case, one letter at a time.  The methods of
   * {@link String} look at the letters around a sigma, and copy the result
   * for each sharp s, so many of those took them quadratic time.
   */
  private static String toCase(String s, boolean upper) {
    StringBuilder sb = new StringBuilder(s.length());
    for (int i = 0, n = s.length(); i < n;) {
      int start = i;
      char ch = s.charAt(i++);
      if (!mayChangeLength(ch)) {
        sb.append(
            upper ? Character.toUpperCase(ch) : Character.toLowerCase(ch));
      } else {
        if (i < n && Character.isSurrogatePair(ch, s.charAt(i))) { ++i; }
        String letter = s.substring(start, i);
        sb.append(
            upper ? letter.toUpperCase(Locale.ROOT)
            : letter.toLowerCase(Locale.ROOT));
      }
    }
    return sb.toString();
  }

  /**
   * Whether the character can be one with several letters as its other case, or
   * a part of one outside of the basic plane.  {@link Character} knows the
   * other case of the others, and is much faster.
   */
  static boolean mayChangeLength(char ch) {
    return ch >= 0x80
        && (ch == '\u00df' || ch == '\u0130' || ch == '\u0149'
            || ch == '\u01f0' || ch == '\u0390' || ch == '\u03b0'
            || ch == '\u0587' || (ch >= '\u1e96' && ch <= '\u1e9e')
            || (ch >= '\u1f50' && ch <= '\u1fff')
            || (ch >= '\ufb00' && ch <= '\ufb17')
            || Character.isSurrogate(ch));
  }

  private static String foldCase(String given) {
    // Some letters only agree in one of the two cases.  The capital sharp s
    // turns into the small one, and only that into two letters.
    return toCase(
        toCase(toCase(Encoding.stripBannedCodeunits(given), false), true),
        false);
  }

  /** Leaves out letter case, spaces and control characters. */
  private static String fold(String given) {
    String value = foldCase(given);
    StringBuilder sb = new StringBuilder(value.length());
    for (int i = 0, n = value.length(); i < n; ++i) {
      char ch = value.charAt(i);
      // The dot above is what is left of a Turkish capital i, if the policy
      // uses other rules for letters.
      if (ch > ' ' && ch != '\u0307' && !Character.isSpaceChar(ch)) {
        sb.append(ch);
      }
    }
    return sb.toString();
  }

  /**
   * Leaves out what a policy may change in a value from the document without
   * making it the application's: letter case, spaces, control characters, and
   * all outside of ASCII.  Those are in no protocol and no name in CSS that
   * matters here.
   */
  private static String normalize(String given) {
    return asciiIn(fold(given));
  }

  /**
   * What {@link #normalize} can make of a value after a policy changed the
   * case of its letters, left out those outside of ASCII, or did both.  Some of
   * those have a letter of ASCII as their other case.
   */
  private static Set<String> spellings(String given) {
    if (asciiIn(given).length() == given.length()) {
      return Collections.singleton(normalize(given));
    }
    Set<String> spellings = new LinkedHashSet<>();
    spellings.add(normalize(given));
    spellings.add(normalize(asciiIn(given)));
    spellings.add(normalize(asciiIn(toCase(given, false))));
    spellings.add(normalize(asciiIn(toCase(given, true))));
    return spellings;
  }

  /**
   * What a policy makes of the letter i if it changes the case without a
   * {@link Locale}, and that of the system has rules of its own for it, as for
   * Turkish or Lithuanian.  The other letters stay as they are.
   */
  private static Set<String> inCasesOfDefaultLocale(String given) {
    Locale locale = Locale.getDefault();
    if ("I\u00cc".toLowerCase(locale).equals("i\u00ec")) {
      return Collections.emptySet();
    }
    Set<String> texts = new LinkedHashSet<>();
    StringBuilder lower = new StringBuilder(given.length());
    StringBuilder upper = new StringBuilder(given.length());
    for (int i = 0, n = given.length(); i < n; ++i) {
      char ch = given.charAt(i);
      if ("Ii\u0130\u0131\u00cc\u00cd\u0128".indexOf(ch) < 0) {
        lower.append(ch);
        upper.append(ch);
      } else {
        String letter = String.valueOf(ch);
        lower.append(letter.toLowerCase(locale));
        upper.append(letter.toUpperCase(locale));
      }
    }
    texts.add(lower.toString());
    texts.add(upper.toString());
    return texts;
  }

  /** Like {@link #spellings}, but with the spaces. */
  private static Set<String> withSpaces(String given) {
    Set<String> texts = new LinkedHashSet<>();
    texts.add(given);
    if (asciiIn(given).length() != given.length()) {
      texts.add(asciiIn(given));
      texts.add(asciiIn(toCase(given, false)));
      texts.add(asciiIn(toCase(given, true)));
    }
    for (String text : new ArrayList<>(texts)) {
      texts.add(withoutLineBreaks(text));
    }
    return texts;
  }

  /** Decodes what is percent-encoded, once. */
  private static String decodePercent(String s) {
    return decodePercent(s, StandardCharsets.UTF_8);
  }

  /**
   * The text itself, and what it can be after a policy decoded it once and left
   * out spaces and characters outside of ASCII before that or after it.
   */
  private static Set<String> withDecodings(String text) {
    return withDecodings(text, Charset.defaultCharset());
  }

  static Set<String> withDecodings(String text, Charset defaultCharset) {
    Set<String> texts = new LinkedHashSet<>();
    texts.add(text);
    if (text.indexOf('%') < 0 && text.indexOf('+') < 0) { return texts; }
    Set<String> sources = new LinkedHashSet<>();
    sources.add(text);
    for (int i = 0; i < 2; ++i) {
      String joined = joinEscapes(text, i != 0, false);
      sources.add(joined);
      sources.add(withoutSpaces(joined));
    }
    for (String s : sources) {
      String decoded = decodePercent(s);
      texts.add(decoded);
      if (!isAscii(decoded)) {
        texts.add(decodePercent(s, StandardCharsets.ISO_8859_1));
      }
      // The default of URLDecoder is not always UTF-8, and it can be one that
      // reads bytes of ASCII in another way, as UTF-16 does.
      if (!StandardCharsets.UTF_8.equals(defaultCharset)) {
        texts.add(decodePercent(s, defaultCharset));
      }
    }
    if (!isAscii(text)
        || withoutSpaces(text).length() != text.length()) {
      for (int i = 0; i < 2; ++i) {
        String joined = joinEscapes(text, i != 0, true);
        texts.add(decodePercent(joined));
        texts.add(decodePercent(withoutSpaces(joined)));
      }
      // A ligature has more letters in upper case, which can be hex digits.
      texts.add(
          decodePercent(joinEscapes(toCase(text, true), true, true)));
    }
    if (text.indexOf('+') >= 0) {
      // URLDecoder makes a space of it, which the policy can leave out.
      for (String s : new ArrayList<>(texts)) { texts.add(s.replace('+', ' ')); }
    }
    return texts;
  }

  /**
   * Leaves out spaces and characters outside of ASCII in each percent-encoded
   * byte.  A policy that decodes has left them out before.
   *
   * @param allDigits whether to keep digits outside of ASCII there, which
   *     URLDecoder reads too.
   * @param joinBytes whether to leave them out between the bytes of one
   *     character in UTF-8, too.
   */
  private static String joinEscapes(
      String s, boolean allDigits, boolean joinBytes) {
    if (s.indexOf('%') < 0) { return s; }
    int n = s.length();
    StringBuilder sb = new StringBuilder(n);
    // How many bytes of the character are still to come.
    int nMissing = 0;
    for (int i = 0; i < n;) {
      int first = s.charAt(i) == '%' ? afterIgnorable(s, i + 1, allDigits) : n;
      int second = first < n ? afterIgnorable(s, first + 1, allDigits) : n;
      int low = second < n ? Character.digit(s.charAt(second), 16) : -1;
      if (low >= 0 && isHexOrSign(s.charAt(first))) {
        sb.append('%').append(s.charAt(first)).append(s.charAt(second));
        i = second + 1;
        int high = Character.digit(s.charAt(first), 16);
        nMissing = high >= 0xc ? (high == 0xf ? 3 : high == 0xe ? 2 : 1)
            : high >= 8 && nMissing > 0 ? nMissing - 1 : 0;
        if (joinBytes && nMissing > 0) {
          int next = afterIgnorable(s, i, false);
          if (next < n && s.charAt(next) == '%') { i = next; }
        }
      } else {
        nMissing = 0;
        sb.append(s.charAt(i++));
      }
    }
    return sb.toString();
  }

  private static String withoutSpaces(String s) {
    StringBuilder sb = new StringBuilder(s.length());
    for (int i = 0, n = s.length(); i < n; ++i) {
      if (s.charAt(i) > ' ') { sb.append(s.charAt(i)); }
    }
    return sb.toString();
  }

  private static int afterIgnorable(String s, int start, boolean allDigits) {
    int i = start;
    while (i < s.length() && (s.charAt(i) <= ' ' || s.charAt(i) >= 0x7f)
           && !(allDigits && Character.digit(s.charAt(i), 16) >= 0)) {
      ++i;
    }
    return i;
  }

  private static boolean isHexOrSign(char ch) {
    return ch == '+' || ch == '-' || Character.digit(ch, 16) >= 0;
  }

  private static String decodePercent(String s, Charset charset) {
    if (s.indexOf('%') < 0) { return s; }
    int n = s.length();
    StringBuilder sb = new StringBuilder(n);
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    for (int i = 0; i < n;) {
      int high = -1;
      int low = -1;
      if (s.charAt(i) == '%' && i + 2 < n) {
        high = Character.digit(s.charAt(i + 1), 16);
        low = Character.digit(s.charAt(i + 2), 16);
        // URLDecoder reads "%+9" as a tab and "%-0" as a zero.
        if (s.charAt(i + 1) == '+' || (s.charAt(i + 1) == '-' && low == 0)) {
          high = 0;
        }
      }
      if (high >= 0 && low >= 0) {
        bytes.write(16 * high + low);
        i += 3;
        if (i < n) { continue; }
      }
      if (bytes.size() != 0) {
        sb.append(new String(bytes.toByteArray(), charset));
        bytes.reset();
      }
      if (high < 0 || low < 0) { sb.append(s.charAt(i++)); }
    }
    return sb.toString();
  }

  private static boolean isAscii(String s) {
    return asciiIn(s).length() == s.length();
  }

  private static String asciiIn(String s) {
    StringBuilder sb = new StringBuilder(s.length());
    for (int i = 0, n = s.length(); i < n; ++i) {
      char ch = s.charAt(i);
      if (ch < 0x7f) { sb.append(ch); }
    }
    return sb.toString();
  }

  /** What the attributes had, prepared once for all that a policy wrote. */
  private static final class Given {
    final Map<String, String> values;
    /** What they have passed, by name in lower case. */
    final Map<String, AttributePolicy> guards;
    private final Map<String, Set<String>> spellings = new HashMap<>();
    /** What could be a protocol, each with its colon and spelled backwards. */
    private @Nullable NavigableSet<String> protocols;
    /** All that could be a host, or a part of an address or media type. */
    private final Set<String> words = new HashSet<>();
    private final Set<Character> symbols = new HashSet<>();
    /** Whether a browser could read a host somewhere. */
    private boolean hasTwoSlashes;
    private boolean hasProtocolWithHost;
    /** What could be a host and has characters outside of ASCII. */
    private final Map<String, Set<String>> hostTexts = new HashMap<>();
    /** How much more to compare with those, so that it takes linear time. */
    private long stepsLeft = 6400;

    Given(Map<String, String> values, Map<String, AttributePolicy> guards) {
      this.values = values;
      this.guards = guards;
    }

    /** Like {@link #comesFrom}, but with the characters outside of ASCII. */
    boolean contains(String value) {
      String part = fold(value);
      if (part.isEmpty()) { return false; }
      int[] borders = borders(part);
      for (String v : values.values()) {
        if (v != null
            && RewrittenAttributes.contains(fold(v), part, borders)) {
          return true;
        }
      }
      return false;
    }

    Set<String> spellingsOf(String value) {
      return spellings.computeIfAbsent(value, v -> {
        Set<String> all = new LinkedHashSet<>(spellings(v));
        for (String t : inCasesOfDefaultLocale(v)) { all.addAll(spellings(t)); }
        return all;
      });
    }

    /**
     * Whether it has the protocol and all words of one of the hosts after it,
     * together or not.  A policy can find a URL in a text in many ways, so this
     * does not look for the places where one could start.  A letter in front of
     * the protocol makes no difference, nor does which one it is of those that
     * a host follows: a URL without a protocol gets one when it is resolved.
     */
    boolean hasOrigin(String protocol, Set<String> hosts) {
      if (protocols == null) {
        protocols = new TreeSet<>();
        for (String value : values.values()) {
          if (value == null) { continue; }
          // Decoded, it can be the target of a link to a page that redirects.
          for (String text : withDecodings(value)) {
            addAllWords(text);
            for (String t : inCasesOfDefaultLocale(text)) { addAllWords(t); }
          }
        }
        for (String withHost : HOST_FOLLOWS) {
          hasProtocolWithHost = hasProtocolWithHost || hasProtocol(withHost);
        }
      }
      // Also if the host has no letter or digit, as in "//[::]/".
      if (!("//".equals(protocol) || HOST_FOLLOWS.contains(protocol)
            ? hasTwoSlashes || hasProtocolWithHost : hasProtocol(protocol))) {
        return false;
      }
      for (String host : hosts) {
        // What the policy decoded can still be percent-encoded, as browsers
        // allow in a host.
        if (hasHost(decodePercent(host)) || hasHost(host)) { return true; }
      }
      return false;
    }

    private boolean hasHost(String host) {
      for (String text : hostTextsIn(host)) {
        if (!(symbols.containsAll(symbolsIn(text))
              && words.containsAll(wordsIn(foldCase(text), false)))
            && !hasHostText(text)) {
          return false;
        }
      }
      return true;
    }

    /** The characters outside of ASCII that separate words here. */
    private static Set<Character> symbolsIn(String text) {
      Set<Character> symbols = new HashSet<>();
      for (int i = 0, n = text.length(); i < n; ++i) {
        char ch = text.charAt(i);
        if (ch > 0x7f && !isInWord(ch, false)) { symbols.add(ch); }
      }
      return symbols;
    }

    /**
     * Whether the policy can have made the text by leaving out characters
     * outside of ASCII, any of them, and by changing the case of letters.
     */
    private boolean hasHostText(String text) {
      Set<String> candidates = hostTexts.get(keyOf(text));
      if (candidates == null) { return false; }
      String folded = trimPunctuation(fold(text));
      for (String candidate : candidates) {
        if (isLeftOf(candidate, folded)) { return true; }
      }
      return false;
    }

    /**
     * Whether {@code folded} is left of the text without some of the characters
     * outside of ASCII.  Such a character can also be there in its other case,
     * which can have letters of ASCII.  Also true if that takes too long.
     */
    private boolean isLeftOf(String text, String folded) {
      // Each candidate takes a step, also one that does not match at all.
      if (stepsLeft < 0) { return true; }
      int length = folded.length();
      // How much of folded the text so far can be.
      BitSet matched = new BitSet(length + 1);
      matched.set(0);
      for (int i = 0, n = text.length(); i < n;) {
        int start = i;
        i += Character.charCount(text.codePointAt(i));
        char ch = text.charAt(start);
        BitSet next = new BitSet(length + 1);
        stepsLeft -= 1 + (length >> 6);
        String letter = ch < 0x80 ? null : fold(text.substring(start, i));
        for (int k = -1; (k = matched.nextSetBit(k + 1)) >= 0;) {
          --stepsLeft;
          if (letter == null) {
            if (k < length && folded.charAt(k) == Character.toLowerCase(ch)) {
              next.set(k + 1);
            }
            if ((k == 0 || k == length)
                && isAsciiPunctuation(Character.toLowerCase(ch))) {
              next.set(k);
            }
          } else {
            next.set(k);
            addMatches(letter, 0, folded, k, next);
          }
        }
        if (next.isEmpty()) { return false; }
        // No page has that many.  To check a URL too many is safe.
        if (stepsLeft < 0) { return true; }
        matched = next;
      }
      return matched.get(length);
    }

    private static void addMatches(
        String letter, int i, String folded, int k, BitSet matched) {
      if (i == letter.length()) {
        matched.set(k);
        return;
      }
      char ch = letter.charAt(i);
      if (k < folded.length() && folded.charAt(k) == ch) {
        addMatches(letter, i + 1, folded, k + 1, matched);
      }
      if (ch >= 0x80) { addMatches(letter, i + 1, folded, k, matched); }
    }

    private void addHostTexts(String value) {
      for (String host : hostTextsIn(value)) {
        addHostText(host);
        // A policy may also split it at a space outside of ASCII.
        for (int i = 0, n = host.length(); i < n; ++i) {
          int start = i;
          while (i < n && !Character.isSpaceChar(host.charAt(i))) { ++i; }
          if (start < i && i - start < n) {
            addHostText(host.substring(start, i));
          }
        }
      }
    }

    private void addHostText(String host) {
      if (!isAscii(host)
          && hostTexts.computeIfAbsent(keyOf(host), k -> new LinkedHashSet<>())
              .add(host)) {
        stepsLeft += 64L * host.length();
      }
    }

    private static List<String> hostTextsIn(String text) {
      List<String> hosts = new ArrayList<>();
      for (int i = 0, n = text.length(); i < n; ++i) {
        int start = i;
        while (i < n && (isInWord(Character.toLowerCase(text.charAt(i)), true)
                         || text.charAt(i) >= 0x80)) {
          ++i;
        }
        if (start < i) { hosts.add(text.substring(start, i)); }
      }
      return hosts;
    }

    /**
     * What stays the same in a host if a policy leaves out characters outside
     * of ASCII or changes the case of letters.
     */
    private static String keyOf(String host) {
      StringBuilder sb = new StringBuilder(host.length());
      for (int i = 0, n = host.length(); i < n; ++i) {
        char ch = Character.toLowerCase(host.charAt(i));
        // Some others, such as a sharp s, have these as their other case.
        if (host.charAt(i) < 0x7f && "afhijklnstwy".indexOf(ch) < 0) {
          sb.append(ch);
        }
      }
      return trimPunctuation(sb.toString());
    }

    private static String trimPunctuation(String s) {
      int start = 0;
      int end = s.length();
      while (start < end && isAsciiPunctuation(s.charAt(start))) { ++start; }
      while (start < end && isAsciiPunctuation(s.charAt(end - 1))) { --end; }
      return s.substring(start, end);
    }

    private boolean hasProtocol(String protocol) {
      String fromEnd = reverse(protocol);
      String next = protocols.ceiling(fromEnd);
      return next != null && next.startsWith(fromEnd);
    }

    private void addAllWords(String given) {
      // As the renderer writes it.
      String value = Encoding.stripBannedCodeunits(given);
      addWordsInAnyCase(value);
      if (value.length() != given.length()) {
        // A policy may split it at one that the renderer leaves out, such as a
        // decoded form feed, and leave out others.
        addWordsInAnyCase(
            Encoding.stripBannedCodeunits(withSpacesForControls(given)));
      }
    }

    /** With spaces outside of ASCII for those that are not white space. */
    private static String withSpacesForControls(String s) {
      StringBuilder sb = new StringBuilder(s);
      for (int i = 0, n = s.length(); i < n; ++i) {
        char ch = s.charAt(i);
        if (ch <= ' ' && Character.isWhitespace(ch)) {
          sb.setCharAt(i, ' ');
        } else if (ch < ' ' || (ch >= 0x7f && ch <= 0x9f)) {
          sb.setCharAt(i, '\u00a0');
        }
      }
      return sb.toString();
    }

    private void addWordsInAnyCase(String value) {
      Set<String> texts = new LinkedHashSet<>(spellings(value));
      // A policy may also split it at a space.
      texts.addAll(withSpaces(value));
      for (String text : texts) { addWords(text); }
      if (!isAscii(value)) {
        // A host can have those too.
        words.addAll(wordsIn(foldCase(value), false));
        words.addAll(wordsIn(fold(value), false));
        words.addAll(wordsIn(foldCase(withoutLineBreaks(value)), false));
        symbols.addAll(symbolsIn(value));
        addHostTexts(value);
        addHostTexts(withoutLineBreaks(value));
        addHostTexts(value.replaceAll("[\\x00- \\x7f]+", ""));
      }
    }

    private void addWords(String text) {
      hasTwoSlashes = hasTwoSlashes || TWO_SLASHES.matcher(text).find();
      words.addAll(wordsIn(Strings.toLowerCase(text), true));
      for (int i = 0, start = 0, n = text.length(); i < n; ++i) {
        if (isInProtocol(text, i)) { continue; }
        if (text.charAt(i) == ':') {
          protocols.add(
              reverse(Strings.toLowerCase(text.substring(start, i + 1))));
        }
        start = i + 1;
      }
    }

    /** What is between all that is in no host name. */
    private static List<String> wordsIn(String lowerCase, boolean onlyAscii) {
      List<String> words = new ArrayList<>();
      for (int i = 0, n = lowerCase.length(); i < n; ++i) {
        int start = i;
        while (i < n && isInWord(lowerCase.charAt(i), onlyAscii)) { ++i; }
        int end = i;
        // Such as the dot at the end of a sentence.
        while (start < end && isAsciiPunctuation(lowerCase.charAt(start))) {
          ++start;
        }
        while (start < end && isAsciiPunctuation(lowerCase.charAt(end - 1))) {
          --end;
        }
        if (start < end) { words.add(lowerCase.substring(start, end)); }
      }
      return words;
    }

    private static boolean isInWord(char lowerCase, boolean onlyAscii) {
      return (lowerCase >= 'a' && lowerCase <= 'z')
          || (lowerCase >= '0' && lowerCase <= '9')
          || lowerCase == '.' || lowerCase == '-' || lowerCase == '_'
          || (!onlyAscii && lowerCase > 0x7f
              && (Character.isLetterOrDigit(lowerCase)
                  || Character.isSurrogate(lowerCase)));
    }

    private static String reverse(String s) {
      return new StringBuilder(s).reverse().toString();
    }
  }

  /** Whether an attribute other than {@code except} had the value in it. */
  private static boolean comesFrom(
      String value, Given before, @Nullable String except) {
    String part = normalize(value);
    if (part.isEmpty()) { return false; }
    int[] borders = null;
    for (Map.Entry<String, String> e : before.values.entrySet()) {
      String given = e.getValue();
      if (given == null || e.getKey().equals(except)) { continue; }
      if (borders == null) { borders = borders(part); }
      for (String spelling : before.spellingsOf(given)) {
        if (contains(spelling, part, borders)) { return true; }
      }
    }
    return false;
  }

  /**
   * Whether the CSS is part of what the attribute had, but not in whole tokens.
   * Those the guard has seen, but not what was inside a string or a URL.
   */
  private static boolean isCutFromAString(String value, String given) {
    if (!comesFrom(
            withoutQuotes(value),
            new Given(
                Collections.singletonMap("", withoutQuotes(given)),
                Collections.emptyMap()),
            null)) {
      return false;
    }
    String part = tokensIn(value);
    return !contains(tokensIn(given), part, borders(part));
  }

  /**
   * Whether a semicolon in the style is in a string or a URL.  A policy that
   * removes the text around it, such as a {@code background} up to the next
   * semicolon, can make a declaration of what is inside.
   */
  private static boolean hasSemicolonInAString(String style) {
    int n = 0;
    for (int i = -1; (i = style.indexOf(';', i + 1)) >= 0;) { ++n; }
    if (n == 0) { return false; }
    for (CssTokens.TokenIterator it = CssTokens.lex(style).iterator();
         it.hasNext(); it.advance()) {
      if (it.type() == CssTokens.TokenType.SEMICOLON) { --n; }
    }
    return n > 0;
  }

  /** The tokens, with none for a comment.  In browsers, "//" starts none. */
  private static CssTokens.TokenIterator lex(String css) {
    return CssTokens.lex(
        css.replace("//", "/_/_").replace("/*", "/_*")).iterator();
  }

  /** A policy may remove them around a part of the CSS. */
  private static String withoutQuotes(String css) {
    return css.replace("\"", "").replace("'", "");
  }

  /** The tokens without spaces, with something between that is in none. */
  private static String tokensIn(String css) {
    StringBuilder sb = new StringBuilder().append('\0');
    for (CssTokens.TokenIterator it = lex(css); it.hasNext(); it.advance()) {
      if (it.type() != CssTokens.TokenType.WHITESPACE) {
        sb.append(fold(it.token())).append('\0');
      }
    }
    return sb.toString();
  }

  /**
   * For each prefix of {@code s}, the length of the longest shorter prefix
   * that it ends with.
   */
  private static int[] borders(String s) {
    int[] borders = new int[s.length()];
    for (int i = 1, k = 0; i < borders.length; ++i) {
      while (k != 0 && s.charAt(i) != s.charAt(k)) { k = borders[k - 1]; }
      if (s.charAt(i) == s.charAt(k)) { ++k; }
      borders[i] = k;
    }
    return borders;
  }

  /**
   * Like {@link String#contains}, but linear.  That compares again from each
   * place where the two start alike, which a document can make every place.
   */
  private static boolean contains(String s, String part, int[] borders) {
    for (int i = 0, k = 0, n = s.length(); i < n; ++i) {
      while (k != 0 && s.charAt(i) != part.charAt(k)) { k = borders[k - 1]; }
      if (s.charAt(i) == part.charAt(k) && ++k == borders.length) {
        return true;
      }
    }
    return false;
  }

  /**
   * Whether the document chose the protocol or the host of the URL: one of the
   * attributes had both, or was a URL that this one only has more after.  In a
   * list, that goes for each URL.
   *
   * @param isImage whether the element shows an image, which runs no script.
   */
  private static boolean extendsUrl(
      String given, Given before, boolean isList, boolean isImage) {
    String whole = fold(given);
    // Browsers leave out what is in front of the URL.
    int start = 0;
    while (start < given.length() && given.charAt(start) <= ' ') { ++start; }
    String value = given.substring(start);
    Map<String, Set<String>> origins = new HashMap<>();
    // Spaces may separate URLs, or be part of one that a browser cleans.
    new Origins(value, origins, isImage).addAll(!isList);
    new Origins(whole, origins, isImage).addAll(!isList);
    new Origins(withoutLineBreaks(value), origins, isImage)
        .addAll(!isList);
    for (Map.Entry<String, Set<String>> e : origins.entrySet()) {
      if (before.hasOrigin(e.getKey(), e.getValue())) { return true; }
    }
    return false;
  }

  /** Browsers leave these out of a URL, but not the spaces in it. */
  private static String withoutLineBreaks(String s) {
    return s.replace("\t", "").replace("\n", "").replace("\r", "");
  }

  private static final Pattern TWO_SLASHES = Pattern.compile("[/\\\\]{2}");

  private static boolean isSlash(char ch) { return ch == '/' || ch == '\\'; }

  /** Browsers read a host after these with or without two slashes. */
  private static final Set<String> HOST_FOLLOWS = Collections.unmodifiableSet(
      new HashSet<>(Arrays.asList("ftp:", "http:", "https:", "ws:", "wss:")));

  /** The address says more than these, and the URL runs nothing. */
  private static final Set<String> ADDRESS_FOLLOWS =
      Collections.unmodifiableSet(
          new HashSet<>(Arrays.asList("mailto:", "sms:", "tel:")));

  /**
   * Collects the protocol with the host of the URLs that a policy wrote, in
   * linear time.  Neither a user name nor a port makes it another host.  Of a
   * URL without a host, this takes the protocol, with the address or the media
   * type if that tells the URLs of the document and of the application apart
   * without risk.
   */
  private static final class Origins {
    private final String text;
    private final int n;
    /** The hosts by protocol, so that a long protocol is there only once. */
    private final Map<String, Set<String>> origins;
    private final boolean isImage;
    private boolean isList;
    /**
     * The hosts after the same protocol if the last one could be a user name
     * instead, which can have commas and spaces in it.
     */
    private @Nullable Set<String> beforeUserName;

    /** @param isImage whether the policy wrote the source of an image. */
    Origins(
        String text, Map<String, Set<String>> origins, boolean isImage) {
      this.text = text;
      this.n = text.length();
      this.origins = origins;
      this.isImage = isImage;
    }

    /** Adds each URL in the text, or only one that it starts with. */
    void addAll(boolean onlyAtStart) {
      isList = !onlyAtStart;
      int start = 0;
      boolean isAfterStart = false;
      for (int i = 0; i < n;) {
        char ch = text.charAt(i);
        if (beforeUserName != null) {
          if (ch == '@') {
            i = addHost(beforeUserName, i + 1);
            start = i;
            continue;
          }
          if (isSlash(ch) || ch == '?' || ch == '#') { beforeUserName = null; }
        }
        if (isAfterStart && beforeUserName == null) { return; }
        if (isAfterStart || isInProtocol(text, i)) {
          ++i;
          continue;
        }
        if (ch == ':' && start < i) {
          i = addUrl(
              Strings.toLowerCase(text.substring(start, i + 1)), i + 1);
        } else {
          int end = afterSlashes(i);
          i = end - i >= 2 ? addHost(hostsAfter("//"), end) : Math.max(end, i + 1);
        }
        isAfterStart = onlyAtStart;
        start = i;
      }
    }

    /** Adds a URL with a protocol, and returns where another could start. */
    private int addUrl(String protocol, int start) {
      int i = afterSlashes(start);
      if (i - start == 2 || HOST_FOLLOWS.contains(protocol)) {
        // On a page with the protocol, "http:/a" is a path.
        Set<String> hosts = hostsAfter(protocol);
        if (i - start < 2) { hosts.add(""); }
        return addHost(hosts, i);
      }
      boolean isAddress = ADDRESS_FOLLOWS.contains(protocol);
      if (i == start && (isAddress || "data:".equals(protocol))) {
        int end = i;
        while (end < n && !endsAddress(text.charAt(end))
               && text.charAt(end) != ':'
               && !(isAddress && isSlash(text.charAt(end)))) {
          ++end;
        }
        String first = Strings.toLowerCase(text.substring(i, end));
        if (isAddress || runsNoScript(first)) {
          hostsAfter(protocol).add(first);
          return i;
        }
      }
      hostsAfter(protocol).add("");
      return i;
    }

    /** Whether nothing with this media type runs script in a frame. */
    private boolean runsNoScript(String mediaType) {
      return mediaType.isEmpty() || "text/plain".equals(mediaType)
          || (isImage && mediaType.startsWith("image/"))
          || (!mediaType.endsWith("xml")
              && (mediaType.startsWith("image/")
                  || mediaType.startsWith("audio/")
                  || mediaType.startsWith("video/")
                  || mediaType.startsWith("font/")));
    }

    /** Adds what is up to a slash or, in a list, a comma or space. */
    private int addHost(Set<String> hosts, int start) {
      int end = start;
      while (end < n && !endsHost(text.charAt(end), isList)) { ++end; }
      String host = hostOf(Strings.toLowerCase(text.substring(start, end)));
      hosts.add(host);
      // No browser loads a host with a space in it, but other programs could
      // read the URL up to there.
      int cut = 0;
      while (cut < host.length() && !isSpaceOrComma(host.charAt(cut))) {
        ++cut;
      }
      if (cut != 0 && cut < host.length()) {
        hosts.add(hostOf(host.substring(0, cut)));
      }
      beforeUserName =
          end < n && (text.charAt(end) == ',' || text.charAt(end) <= ' ')
          ? hosts : null;
      return end;
    }

    private Set<String> hostsAfter(String protocol) {
      return origins.computeIfAbsent(protocol, p -> new HashSet<>());
    }

    private int afterSlashes(int start) {
      int end = start;
      while (end < n && isSlash(text.charAt(end))) { ++end; }
      return end;
    }
  }

  private static boolean isAsciiPunctuation(char lowerCase) {
    return lowerCase < 0x7f && !(lowerCase >= 'a' && lowerCase <= 'z')
        && !(lowerCase >= '0' && lowerCase <= '9');
  }

  private static boolean isSpaceOrComma(char ch) {
    return ch <= ' ' || ch == ',' || Character.isSpaceChar(ch);
  }

  private static boolean endsHost(char ch, boolean isInList) {
    return isSlash(ch) || ch == '?' || ch == '#'
        || (isInList && (ch <= ' ' || ch == ','));
  }

  /** Or a media type.  A policy may remove what follows. */
  private static boolean endsAddress(char ch) {
    return ch <= ' ' || ch == ',' || ch == ';' || ch == '&' || ch == '?'
        || ch == '#';
  }

  private static boolean isInProtocol(String text, int index) {
    char ch = text.charAt(index);
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
        || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.';
  }

  /** The host in what is between the slashes of a URL. */
  private static String hostOf(String authority) {
    int end = authority.length();
    int digits = end;
    while (digits > 0 && authority.charAt(digits - 1) >= '0'
           && authority.charAt(digits - 1) <= '9') {
      --digits;
    }
    if (digits > 0 && authority.charAt(digits - 1) == ':') { end = digits - 1; }
    return authority.substring(authority.lastIndexOf('@') + 1, end);
  }

  /** Whether a browser runs script when it follows the URL. */
  private static boolean runsScript(String url) {
    StringBuilder protocol = new StringBuilder();
    for (int i = 0, n = url.length(); i < n; ++i) {
      char ch = url.charAt(i);
      // The URL parser drops tabs and line breaks anywhere, and other control
      // characters and spaces in front.
      if (ch == '\t' || ch == '\n' || ch == '\r'
          || (ch <= ' ' && protocol.length() == 0)) {
        continue;
      }
      if (ch == ':') {
        String lowerCase = Strings.toLowerCase(protocol.toString());
        return "javascript".equals(lowerCase) || "vbscript".equals(lowerCase);
      }
      if (protocol.length() == 10) { return false; }
      protocol.append(ch);
    }
    return false;
  }
}
