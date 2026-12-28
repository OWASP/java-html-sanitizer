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
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.RandomAccess;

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
 *
 * @author Mike Samuel (mikesamuel@gmail.com)
 * @see HtmlPolicyBuilder#allowElements(ElementPolicy, String...)
 */
@TCB public interface ElementPolicy {
  /**
   * @param elementName the lower-case element name.
   * @param attrs a list of alternating attribute names and values.
   *    The list may be added to or removed from.  When removing, be
   *    careful to remove both the name and its associated value.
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
    String name = elementName;
    if (!needsRechecks) {
      for (ElementPolicy part : policies) {
        name = part.apply(name, attrs);
        if (name == null) { break; }
      }
      return name;
    }

    boolean randomAccess = attrs instanceof RandomAccess;
    int lastChange = -1;
    for (int i = 0; i < ordinaryEnd; ++i) {
      String before = name;
      List<String> snapshot = new ArrayList<>(attrs);
      name = policies.get(i).apply(before, attrs);
      if (name == null) { return null; }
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
    for (int i = ordinaryEnd; i < policies.size() && name != null; ++i) {
      name = policies.get(i).apply(name, attrs);
    }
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
  private static Map<String, String> firstValues(List<String> attrs) {
    Map<String, String> values = new HashMap<>();
    for (Iterator<String> it = attrs.iterator(); it.hasNext();) {
      String name = it.next();
      if (!it.hasNext()) { break; }
      String value = it.next();
      if (!values.containsKey(name)) { values.put(name, value); }
    }
    return values;
  }
}
