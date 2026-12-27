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

import javax.annotation.Nullable;
import javax.annotation.concurrent.Immutable;

@Immutable
final class JoinedAttributePolicy extends JoinedPolicies<AttributePolicy>
    implements AttributePolicy {
  // A single initial trim, never a check on what a custom policy returns.
  static final AttributePolicy TRIM_HTML_SPACES =
      (elementName, attributeName, value) -> Strings.stripHtmlSpaces(value);

  JoinedAttributePolicy(
      List<AttributePolicy> policies, int ordinaryStart, int ordinaryEnd,
      @Nullable RecheckTable[] tables) {
    super(policies, ordinaryStart, ordinaryEnd, tables);
  }

  JoinedAttributePolicy(
      List<AttributePolicy> parts, JoinedAttributePolicy original) {
    super(parts, original);
  }

  public @Nullable String apply(
      String elementName, String attributeName, @Nullable String rawValue) {
    String value = rawValue;
    if (!needsRechecks) {
      for (AttributePolicy p : policies) {
        if (value == null) { break; }
        value = p.apply(elementName, attributeName, value);
      }
      return value;
    }

    if (value == null) { return null; }
    int lastChange = -1;
    for (int i = 0; i < ordinaryEnd; ++i) {
      String before = value;
      value = policies.get(i).apply(elementName, attributeName, before);
      if (value == null) { return null; }
      if (!value.equals(before)) {
        if (!recheck(lastChange, i,
            p -> accepts(p, elementName, attributeName, before))) {
          return null;
        }
        lastChange = i;
      }
    }
    String result = value;
    if (!recheck(lastChange, ordinaryEnd,
        p -> accepts(p, elementName, attributeName, result))) {
      return null;
    }
    for (int i = ordinaryEnd; i < policies.size() && value != null; ++i) {
      value = policies.get(i).apply(elementName, attributeName, value);
    }
    return value;
  }

  // A change that sticks is a correction. A rewrite such as adding a
  // prefix would change the value again. Never keep either trial result.
  private static boolean accepts(
      AttributePolicy p, String element, String attribute, String v) {
    try {
      String w = p.apply(element, attribute, v);
      return w != null
          && (w.equals(v) || !w.equals(p.apply(element, attribute, w)));
    } catch (RuntimeException ex) {
      return false;
    }
  }

  @Override
  public boolean equals(Object o) {
    if (!(o instanceof JoinedAttributePolicy)) { return false; }
    JoinedAttributePolicy that = (JoinedAttributePolicy) o;
    return policies.equals(that.policies) && sameChecks(that);
  }

  @Override
  public int hashCode() {
    return 31 * policies.hashCode() + checksHashCode();
  }
}
