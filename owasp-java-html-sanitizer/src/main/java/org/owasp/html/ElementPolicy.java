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

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.RandomAccess;
import java.util.Set;

import javax.annotation.Nullable;
import javax.annotation.concurrent.Immutable;

import org.owasp.html.Joinable.JoinHelper;

/**
 * A policy that can be applied to an element to decide whether or not to
 * allow it in the output, possibly after transforming attributes.
 * <p>
 * Element policies are applied <strong>after</strong>
 * {@link AttributePolicy attribute policies} so
 * they can be used to add extra attributes.
 * <p>
 * What a policy writes to a URL attribute, {@code style} or an SVG attribute
 * that takes {@code url(...)} is checked afterwards if it comes from the HTML,
 * and if the policy is used with {@link HtmlPolicyBuilder}.  Other values are
 * not checked, except as described below.  A value that the element already had
 * in some attribute, or part of one, comes from the HTML, and so does a URL if
 * its protocol and its host are both in the attributes.  In a list of URLs,
 * such as {@code srcset}, each is checked.  If one URL in a {@code srcset}
 * comes from the HTML, the sanitizer has to accept the whole list as it would
 * in HTML, and commas in its URLs become {@code %2c}.
 * <ul>
 *   <li>{@code http:}, {@code https:}, {@code ws:}, {@code wss:}, {@code ftp:}
 *     and a URL that starts with {@code //} count as the same protocol.  A URL
 *     without a host, as in {@code x-app:open}, counts as one from the HTML if
 *     the HTML has its protocol, also at the end of a longer word.
 *   <li>For a {@code mailto:}, {@code tel:} or {@code sms:} URL, the address or
 *     number has to be in the attributes too.  For a {@code data:} URL of type
 *     {@code text/plain}, or of an {@code image/}, {@code audio/},
 *     {@code video/} or {@code font/} type, so does the media type.  For any
 *     other type, such as {@code text/html} or {@code application/font-woff},
 *     and for a URL that names none, {@code data:} is enough.  That is also so
 *     for an SVG image in any element but {@code img}.
 *   <li>A URL is also recognized after one of these usual changes: other letter
 *     case, spaces, control characters or characters outside of ASCII left out,
 *     and percent-encoding added or decoded once, in UTF-8, ISO-8859-1 or the
 *     default character set of Java.  Many combinations of them are recognized
 *     too, but not all.
 * </ul>
 * <p>
 * Such a value has to be a URL or CSS that the builder allows there.  A builder
 * without {@code allowStyling} allows {@link CssSchema#DEFAULT}.  For example,
 * a policy that copies {@code data-src} to {@code src} needs
 * {@link HtmlPolicyBuilder#allowUrlProtocols} for absolute URLs.  After
 * {@link PolicyFactory#and}, each factory that lists protocols has to allow
 * such a URL, if it allows the element, or the attribute on all elements, and
 * at least one of these factories has to allow the protocol of an absolute URL.
 * If one factory disallows the attribute on all elements, only those that allow
 * the element count.  A URL that starts with {@code //} needs both {@code http}
 * and {@code https}.  A URL of the policy's own can be left out too, if its
 * protocol and host are in the HTML, as described above, and the builder does
 * not allow it.
 * <p>
 * Any other value is kept as the policy's own, except a {@code javascript:} or
 * {@code vbscript:} URL in an attribute that holds one URL, even if the builder
 * allows that protocol.  So if a policy decodes or cuts a URL from the HTML,
 * joins one from two attributes, or changes a value from it in another way or
 * in more than one, it has to check the result itself.  Examples of other ways
 * are putting text in front, decoding Base64, decoding twice, converting a host
 * to or from {@code xn--}, normalizing Unicode (which
 * {@code URI.toASCIIString()} also does), removing characters inside a URL,
 * such as {@code ..}, and percent-decoding CSS, changing it or adding something
 * to it, even a {@code ;}, also if only a URL in it changes.  The value of an
 * SVG attribute that takes {@code url(...)}, such as {@code fill}, counts as CSS
 * here.  In an attribute with URLs, the sanitizer can still recognize a URL
 * after such a change if its protocol and host are in the HTML.  Do not expect
 * that for a URL in a style that the policy added something to.  There is one exception: if the
 * {@code style} attribute that the policy was given has a {@code ;} in a string
 * or a URL, the sanitizer checks the whole new style.  A {@code matching(...)}
 * policy does not see what an element policy writes.
 * <p>
 * Other attributes are not checked.  Do not put text from the HTML into one
 * that holds a script or markup, such as {@code onclick} or {@code srcdoc},
 * or into CSS that the policy puts together.  One exception is the
 * {@code attributeName} of an SVG animation.  It may not name
 * {@code style}, an attribute that takes a URL or {@code url(...)}, an event
 * handler, {@code rel}, {@code target} or {@code xlink:show}, even if the value
 * is the policy's own.
 * <p>
 * A policy can be called more than once for an element, and for one that is not
 * written in the end.  So its result must not depend on earlier calls.
 *
 * @author Mike Samuel (mikesamuel@gmail.com)
 * @see HtmlPolicyBuilder#allowElements(ElementPolicy, String...)
 */
@TCB public interface ElementPolicy {
  /**
   * Most names are in lower case.  Some of SVG and MathML, such as
   * {@code foreignObject} and {@code viewBox}, have capitals if the HTML
   * spells them just so, and are in lower case otherwise.  A name with a
   * colon, such as {@code xlink:href}, is spelled as in the HTML.  So a check
   * on a name must ignore case.
   *
   * @param elementName the element name.
   * @param attrs a list of alternating attribute names and values.
   *    The list may be added to or removed from.  When removing, be careful to
   *    remove both the name and its associated value.  An attribute that the
   *    policy adds replaces the one of the same name from the HTML, in any case
   *    of letters.  To keep both values, as for two classes, change the value
   *    that is there.  A policy that changes that value, in more than letter
   *    case and spaces, and also adds an attribute of the same name has to
   *    remove the changed one.  Otherwise the one that is first in the list
   *    wins.  The same goes for two combined policies that both add an
   *    attribute of one name, or of which one changes it and the other adds it.
   *    There is one exception.  The second one can win if the first removes the
   *    attribute and adds its own, makes that value at run time, and the HTML
   *    has the same value, up to letter case and spaces.  So do not combine
   *    policies that give one attribute different values.  If a policy sets an
   *    attribute to the value that it already has, it can count as unchanged.
   *    A policy that runs later can still change it.
   *
   * @return {@code null} to disallow the element, or the adjusted element name.
   */
  public @Nullable String apply(String elementName, List<String> attrs);


  /** Utilities for working with element policies. */
  public static final class Util {
    private Util() { /* uninstantiable */ }

    /**
     * Given zero or more element policies, returns an element policy that
     * combines them, failing early if any of them fails.
     * <p>
     * Ordinary policies run first, in the order given.  Joinable ones follow,
     * grouped by join strategy in order of first occurrence.  The guard for
     * link {@code rel} values that {@link HtmlPolicyBuilder} installs runs
     * last.
     * <p>
     * An ordinary policy rewrites only at its first use, even if it is given
     * again.  Two policies are the same if they are one object or compare
     * equal.  Two lambda expressions with the same code are usually different
     * policies, but Java does not guarantee that.  If another policy changes the name or attributes between
     * uses, the sanitizer may call the repeated policy again, possibly
     * several times, to check the result.  It must have no side effects and
     * must not depend on how often it runs.
     * <p>
     * A recheck can reject the element but never rewrites it.  It gives the
     * policy a modifiable copy of the attributes, which may be a different
     * kind of {@code List}.  A {@code RuntimeException} during a recheck
     * counts as a rejection.  If the policy would clean up the element and
     * then accept the cleaned element unchanged, the recheck rejects it.  To
     * have it clean up the element again instead, pass an unequal object for
     * the second use.
     * <p>
     * If the policy would change or reject even its own result, the recheck
     * keeps the element as it is.  So do not rely on rechecks of a policy
     * that needs several passes to clean up an element: an unclean element
     * can get through.
     */
    public static final ElementPolicy join(ElementPolicy... policies) {
      PolicyJoiner joiner = new PolicyJoiner();
      for (ElementPolicy p : policies) {
        if (p != null) {
          joiner.unroll(p);
        }
      }
      return joiner.join();
    }

    static final class PolicyJoiner
        extends JoinHelper<ElementPolicy, JoinableElementPolicy> {

      PolicyJoiner() {
        super(
            ElementPolicy.class, JoinableElementPolicy.class,
            REJECT_ALL_ELEMENT_POLICY, IDENTITY_ELEMENT_POLICY);
      }

      @Override
      @Nullable JoinedElementPolicy split(ElementPolicy x) {
        return x instanceof JoinedElementPolicy
            ? (JoinedElementPolicy) x : null;
      }

      @Override
      ElementPolicy rejoin(
          List<ElementPolicy> policies, int ordinaryStart, int ordinaryEnd,
          @Nullable RecheckTable[] tables) {
        return new JoinedElementPolicy(
            policies, ordinaryStart, ordinaryEnd, tables);
      }
    }
  }

  /** An element policy that returns the element unchanged. */
  public static final ElementPolicy IDENTITY_ELEMENT_POLICY
      = new ElementPolicy() {
    public String apply(String elementName, List<String> attrs) {
      return elementName;
    }
  };

  /** An element policy that rejects all elements. */
  public static final ElementPolicy REJECT_ALL_ELEMENT_POLICY
      = new ElementPolicy() {
    public @Nullable String apply(String elementName, List<String> attrs) {
      return null;
    }
  };

  @SuppressWarnings("javadoc")
  static interface JoinableElementPolicy
  extends ElementPolicy, Joinable<JoinableElementPolicy> {
    // Parameterized appropriately.
  }
}

@Immutable
final class JoinedElementPolicy extends JoinedPolicies<ElementPolicy>
    implements ElementPolicy {
  JoinedElementPolicy(
      List<ElementPolicy> policies, int ordinaryStart, int ordinaryEnd,
      @Nullable RecheckTable[] tables) {
    super(policies, ordinaryStart, ordinaryEnd, tables);
  }

  public @Nullable String apply(String elementName, List<String> attrs) {
    return apply(elementName, attrs, null, () -> { });
  }

  /**
   * @param given the values that the document gave the element, by name.  An
   *     attribute that a policy adds then replaces the one of that name before
   *     the next policy looks at it.  Null to leave both.
   * @param beforeGuards run after the custom policies, before the guards.
   */
  @Nullable String apply(
      String elementName, List<String> attrs,
      @Nullable Map<String, String> given, Runnable beforeGuards) {
    int guardStart = policies.size();
    while (guardStart != 0
           && PolicyGuard.mustRunLast(policies.get(guardStart - 1))) {
      --guardStart;
    }
    Map<String, String> undecided = given == null
        ? null : new HashMap<>(given);
    Set<String> givenNames = given == null
        ? Collections.emptySet() : RewrittenAttributes.namesByIdentity(attrs);
    String name = elementName;
    if (!needsRechecks) {
      for (int i = 0; i < policies.size(); ++i) {
        if (i == guardStart) { beforeGuards.run(); }
        name = policies.get(i).apply(name, attrs);
        if (name == null) { return null; }
        if (undecided != null && i < guardStart) {
          RewrittenAttributes.settleBetweenPolicies(
              undecided, givenNames, attrs);
        }
      }
      if (guardStart == policies.size()) { beforeGuards.run(); }
      return name;
    }

    boolean randomAccess = attrs instanceof RandomAccess;
    int lastChange = -1;
    for (int i = 0; i < ordinaryEnd; ++i) {
      String before = name;
      List<String> snapshot = new ArrayList<>(attrs);
      name = policies.get(i).apply(before, attrs);
      if (name == null) { return null; }
      if (undecided != null) {
        RewrittenAttributes.settleBetweenPolicies(
            undecided, givenNames, attrs);
      }
      // A later policy can observe even a change in order or duplicates.
      if (!name.equals(before) || !snapshot.equals(attrs)) {
        if (!recheck(lastChange, i,
            p -> accepts(p, before, snapshot, randomAccess))) {
          return null;
        }
        lastChange = i;
      }
    }
    String result = name;
    if (!recheck(lastChange, ordinaryEnd,
        p -> accepts(p, result, attrs, randomAccess))) {
      return null;
    }
    for (int i = ordinaryEnd; i < policies.size(); ++i) {
      if (i == guardStart) { beforeGuards.run(); }
      name = policies.get(i).apply(name, attrs);
      if (name == null) { return null; }
      if (undecided != null && i < guardStart) {
        RewrittenAttributes.settleBetweenPolicies(
            undecided, givenNames, attrs);
      }
    }
    if (guardStart == policies.size()) { beforeGuards.run(); }
    return name;
  }

  private static boolean accepts(
      ElementPolicy p, String name, List<String> attrs, boolean randomAccess) {
    List<String> trial = randomAccess
        ? new ArrayList<>(attrs) : new LinkedList<>(attrs);
    try {
      String w = p.apply(name, trial);
      if (w == null) { return false; }
      if (w.equals(name) && trial.equals(attrs)) { return true; }
      Map<String, String> values = firstValues(trial);
      if (w.equals(name) && values.equals(firstValues(attrs))) { return true; }
      String again = p.apply(w, trial);
      return !w.equals(again) || !values.equals(firstValues(trial));
    } catch (RuntimeException ex) {
      return false;
    }
  }

  // Only the first value of each name counts when deciding whether a
  // policy would correct the element. Attribute order does not matter.
  // So a policy that adds an attribute which another policy changed since
  // does not lose the element. Nor does one that spells the name otherwise.
  private static Map<String, String> firstValues(List<String> attrs) {
    Map<String, String> values = new HashMap<>();
    for (Iterator<String> it = attrs.iterator(); it.hasNext();) {
      String name = Strings.toLowerCase(it.next());
      if (!it.hasNext()) { break; }
      String value = it.next();
      if (!values.containsKey(name)) { values.put(name, value); }
    }
    return values;
  }
}
