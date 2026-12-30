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

import java.util.List;

import javax.annotation.CheckReturnValue;
import javax.annotation.Nullable;

import org.owasp.html.Joinable.JoinHelper;

/**
 * A policy that can be applied to an HTML attribute to decide whether or not to
 * allow it in the output, possibly after transforming its value.
 * <p>
 * A policy can be called more than once for an attribute, and for one of an
 * element that is not written in the end.  So its result must not depend on
 * earlier calls.
 *
 * @author Mike Samuel (mikesamuel@gmail.com)
 * @see HtmlPolicyBuilder.AttributeBuilder#matching(AttributePolicy)
 */
@TCB public interface AttributePolicy {

  /**
   * Most names are in lower case.  Some of SVG and MathML, such as
   * {@code foreignObject} and {@code viewBox}, have capitals if the HTML
   * spells them just so, and are in lower case otherwise.  A name with a
   * colon, such as {@code xlink:href}, is spelled as in the HTML.  So a check
   * on a name must ignore case.
   *
   * @param elementName the element name.
   * @param attributeName the attribute name.
   * @param value the attribute value without quotes and with HTML entities
   *     decoded.
   *
   * @return {@code null} to disallow the attribute or the adjusted value if
   *     allowed.
   */
  public @Nullable String apply(
      String elementName, String attributeName, String value);


  /** Utilities for working with attribute policies. */
  public static final class Util {

    /**
     * An attribute policy that combines the given policies, failing early if
     * any of them fails.
     * <p>
     * Ordinary policies run first, in the order given.  Joinable ones follow,
     * grouped by join strategy in order of first occurrence.  The guards that
     * {@link HtmlPolicyBuilder} installs run last.
     * <p>
     * An ordinary policy rewrites only at its first use, even if it is given
     * again.  Two policies are the same if they are one object or compare
     * equal.  Two lambda expressions with the same code are usually different
     * policies, but Java does not guarantee that.  If another policy changes
     * the value between uses, the sanitizer may call the repeated policy again,
     * possibly several times, to check the result.  It must have no side
     * effects and must not depend on how often it runs.
     * <p>
     * A recheck can reject the attribute but never rewrites it.  A
     * {@code RuntimeException} during a recheck counts as a rejection.
     * If the policy would clean up the value and then accept the cleaned
     * value unchanged, the recheck rejects the attribute.  To have it clean
     * up the value again instead, pass an unequal object for the second use.
     * Two plain {@link FilterUrlByProtocolAttributePolicy} objects with the
     * same protocols are equal, so wrap one in a lambda.
     * <p>
     * If the policy would change or reject even its own result, the recheck
     * keeps the value as it is.  So do not rely on rechecks of a policy that
     * needs several passes to clean up a value: an unclean value can get
     * through.
     */
    @CheckReturnValue
    public static final AttributePolicy join(AttributePolicy... policies) {
      AttributePolicyJoiner joiner = new AttributePolicyJoiner();

      for (AttributePolicy p : policies) {
        if (p != null) {
          joiner.unroll(p);
        }
      }

      return joiner.join();
    }

    static final class AttributePolicyJoiner
    extends JoinHelper<AttributePolicy, JoinableAttributePolicy> {

      AttributePolicyJoiner() {
        super(AttributePolicy.class,
            JoinableAttributePolicy.class,
            REJECT_ALL_ATTRIBUTE_POLICY,
            IDENTITY_ATTRIBUTE_POLICY);
      }

      @Override
      @Nullable JoinedAttributePolicy split(AttributePolicy x) {
        return x instanceof JoinedAttributePolicy
            ? (JoinedAttributePolicy) x : null;
      }

      @Override
      AttributePolicy rejoin(
          List<AttributePolicy> policies, int ordinaryStart, int ordinaryEnd,
          @Nullable RecheckTable[] tables) {
        return new JoinedAttributePolicy(
            policies, ordinaryStart, ordinaryEnd, tables);
      }
    }
  }

  /** An attribute policy that returns the value unchanged. */
  public static final AttributePolicy IDENTITY_ATTRIBUTE_POLICY
      = new AttributePolicy() {
        public String apply(
            String elementName, String attributeName, String value) {
          return value;
        }
      };

  /** An attribute policy that rejects all values. */
  public static final AttributePolicy REJECT_ALL_ATTRIBUTE_POLICY
      = new AttributePolicy() {
        public @Nullable String apply(
            String elementName, String attributeName, String value) {
          return null;
        }
      };

  /** An attribute policy that is joinable. */
  static interface JoinableAttributePolicy
  extends AttributePolicy, Joinable<JoinableAttributePolicy> {
    // Parameterized Appropriately.
  }
}
