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

import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.annotation.Nullable;
import javax.annotation.concurrent.Immutable;

import static org.owasp.shim.Java8Shim.j8;

/**
 * Encapsulates all the information needed by the
 * {@link ElementAndAttributePolicyBasedSanitizerPolicy} to sanitize one kind
 * of element.
 */
@Immutable
final class ElementAndAttributePolicies {
  final String elementName;
  final ElementPolicy elPolicy;
  final Map<String, AttributePolicy> attrPolicies;
  final HtmlTagSkipType htmlTagSkipType;
  final RewrittenAttributes rewrittenAttributes;
  /**
   * What the builders require of the attributes that need a guard, by name in
   * lower case.  Unlike {@link #rewrittenAttributes}, this knows a factory
   * that allows the attribute globally and not the element.
   */
  private final Map<String, AttributePolicy> guards;
  /** What those in the document have passed, which can be less. */
  private final Map<String, AttributePolicy> guardsOfDocument;
  /** Whether application code decides how the element is emitted. */
  final boolean hasCustomElementPolicy;

  ElementAndAttributePolicies(
      String elementName,
      ElementPolicy elPolicy,
      Map<? extends String, ? extends AttributePolicy>
        attrPolicies,
      HtmlTagSkipType htmlTagSkipType,
      RewrittenAttributes rewrittenAttributes) {
    this.elementName = elementName;
    this.elPolicy = elPolicy;
    this.attrPolicies = j8().mapCopyOf(attrPolicies);
    this.htmlTagSkipType = htmlTagSkipType;
    this.rewrittenAttributes = rewrittenAttributes;
    this.hasCustomElementPolicy = isCustom(elPolicy);
    this.guardsOfDocument = hasCustomElementPolicy
        ? guardsIn(this.attrPolicies) : Collections.emptyMap();
    Map<String, AttributePolicy> required = new HashMap<>(guardsOfDocument);
    required.replaceAll((name, own) ->
        rewrittenAttributes.guardFor(HtmlPolicyBuilder.guardKindOf(name), own));
    this.guards = required;
  }

  private static Map<String, AttributePolicy> guardsIn(
      Map<String, AttributePolicy> attrPolicies) {
    Map<String, AttributePolicy> guards = new HashMap<>();
    for (Map.Entry<String, AttributePolicy> e : attrPolicies.entrySet()) {
      String name = Strings.toLowerCase(e.getKey());
      if (HtmlPolicyBuilder.guardKindOf(name) == null) { continue; }
      AttributePolicy policy = e.getValue();
      List<AttributePolicy> parts = policy instanceof JoinedAttributePolicy
          ? ((JoinedAttributePolicy) policy).policies
          : Collections.singletonList(policy);
      for (AttributePolicy part : parts) {
        if (PolicyGuard.mustRunLast(part)) {
          guards.merge(name, part, AttributePolicy.Util::join);
        }
      }
    }
    return guards;
  }

  private static boolean isCustom(ElementPolicy policy) {
    if (policy instanceof JoinedElementPolicy) {
      for (ElementPolicy part : ((JoinedElementPolicy) policy).policies) {
        if (isCustom(part)) { return true; }
      }
      return false;
    }
    return !(policy == ElementPolicy.IDENTITY_ELEMENT_POLICY
             || policy == ElementPolicy.REJECT_ALL_ELEMENT_POLICY
             || PolicyGuard.mustRunLast(policy));
  }

  /** Runs the element policy and checks the attributes that it wrote. */
  @Nullable String applyElementPolicy(List<String> attrs) {
    if (!hasCustomElementPolicy) { return elPolicy.apply(elementName, attrs); }
    Map<String, String> before = RewrittenAttributes.copyValues(attrs);
    Set<String> names = RewrittenAttributes.namesByIdentity(attrs);
    Runnable vet = () ->
        rewrittenAttributes.vet(
            elementName, before, names, attrs, guards, guardsOfDocument);
    if (elPolicy instanceof JoinedElementPolicy) {
      return ((JoinedElementPolicy) elPolicy).apply(
          elementName, attrs, before, vet);
    }
    String adjustedName = elPolicy.apply(elementName, attrs);
    if (adjustedName != null) { vet.run(); }
    return adjustedName;
  }

  ElementAndAttributePolicies and(
      ElementAndAttributePolicies p, RewrittenAttributes.Joiner joiner) {
    assert elementName.equals(p.elementName):
      elementName + " != " + p.elementName;
    Map<String, AttributePolicy> joinedAttrPolicies
        = new HashMap<>();
    for (Map.Entry<String, AttributePolicy> e : this.attrPolicies.entrySet()) {
      String attrName = e.getKey();
      AttributePolicy a = e.getValue();
      AttributePolicy b = p.attrPolicies.get(attrName);
      if (b != null) {
        a = AttributePolicy.Util.join(a, b);
      }
      joinedAttrPolicies.put(attrName, a);
    }
    for (Map.Entry<String, AttributePolicy> e : p.attrPolicies.entrySet()) {
      String attrName = e.getKey();
      if (!this.attrPolicies.containsKey(attrName)) {
        joinedAttrPolicies.put(attrName, e.getValue());
      }
    }

    return new ElementAndAttributePolicies(
        elementName,
        ElementPolicy.Util.join(elPolicy, p.elPolicy),
        Collections.unmodifiableMap(joinedAttrPolicies),
        this.htmlTagSkipType.and(p.htmlTagSkipType),
        joiner.join(this.rewrittenAttributes, p.rewrittenAttributes));
  }

  ElementAndAttributePolicies andGlobals(
      Map<String, AttributePolicy> globalAttrPolicies) {
    if (globalAttrPolicies.isEmpty()) { return this; }
    Map<String, AttributePolicy> anded = null;
    for (Map.Entry<String, AttributePolicy> e : this.attrPolicies.entrySet()) {
      String attrName = e.getKey();
      AttributePolicy globalAttrPolicy = globalAttrPolicies.get(attrName);
      if (globalAttrPolicy != null) {
        AttributePolicy attrPolicy = e.getValue();
        AttributePolicy joined = AttributePolicy.Util.join(
            attrPolicy, globalAttrPolicy);
        if (!joined.equals(attrPolicy)) {
          if (anded == null) {
            anded = new LinkedHashMap<>(this.attrPolicies);
          }
          anded.put(attrName, joined);
        }
      }
    }
    for (Map.Entry<String, AttributePolicy> e : globalAttrPolicies.entrySet()) {
      String attrName = e.getKey();
      if (!this.attrPolicies.containsKey(attrName)) {
        if (anded == null) {
          anded = new LinkedHashMap<>(this.attrPolicies);
        }
        anded.put(attrName, e.getValue());
      }
    }
    if (anded == null) { return this; }
    return new ElementAndAttributePolicies(
        elementName, elPolicy, anded, htmlTagSkipType, rewrittenAttributes);
  }

}
