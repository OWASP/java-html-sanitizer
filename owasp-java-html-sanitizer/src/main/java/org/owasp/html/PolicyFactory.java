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
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;

/**
 * A factory that can be used to link a sanitizer to an output receiver and that
 * provides a convenient <code>{@link PolicyFactory#sanitize sanitize}</code>
 * method and a <code>{@link PolicyFactory#and and}</code> method to compose
 * policies.
 *
 * @author Mike Samuel (mikesamuel@gmail.com)
 */
@ThreadSafe
@Immutable
@TCB
public final class PolicyFactory
    implements Function<HtmlStreamEventReceiver, HtmlSanitizer.Policy> {

  private final Map<String, ElementAndAttributePolicies> policies;
  private final Map<String, AttributePolicy> globalAttrPolicies;
  private final Set<String> textContainers;
  /**
   * Elements in which text is disallowed, from
   * {@link HtmlPolicyBuilder#disallowTextIn}, whether the element is kept,
   * renamed or dropped.  Disjoint from {@link #textContainers}.
   */
  private final Set<String> disallowedTextContainers;
  private final HtmlStreamEventProcessor preprocessor;
  private final HtmlStreamEventProcessor postprocessor;

  PolicyFactory(
      Map<String, ElementAndAttributePolicies> policies,
      Set<String> textContainers,
      Set<String> disallowedTextContainers,
      Map<String, AttributePolicy> globalAttrPolicies,
      HtmlStreamEventProcessor preprocessor,
      HtmlStreamEventProcessor postprocessor) {
    this.policies = policies;
    this.textContainers = textContainers;
    this.disallowedTextContainers = disallowedTextContainers;
    this.globalAttrPolicies = globalAttrPolicies;
    this.preprocessor = preprocessor;
    this.postprocessor = postprocessor;
  }

  /** The processor that {@link #sanitize} applies before the policy. */
  HtmlStreamEventProcessor preprocessor() {
    return preprocessor;
  }

  /**
   * Produces a sanitizer that emits tokens to {@code out}.
   * <p>
   * Pass it to {@link HtmlSanitizer#sanitize(String, HtmlSanitizer.Policy)},
   * which also runs any preprocessor from
   * {@link HtmlPolicyBuilder#withPreprocessor}.  Code that sends events to the
   * policy itself, or that hides it in a receiver of its own, has to run the
   * preprocessor itself.
   */
  public HtmlSanitizer.Policy apply(@Nonnull HtmlStreamEventReceiver out) {
    return new ElementAndAttributePolicyBasedSanitizerPolicy(
        postprocessor.wrap(out), policies, textContainers,
        disallowedTextContainers, preprocessor);
  }

  /**
   * Produces a sanitizer that emits tokens to {@code out} and that notifies
   * any {@code listener} of any dropped tags, attributes and text.
   * Text the policy removes from a kept literal-content element is reported
   * through {@link HtmlChangeListener#discardedText} with any {@code out}.
   * Content that {@code out} itself cannot render, such as a {@code -->}
   * inside a kept {@code script} element, is reported only when {@code out}
   * is an {@link HtmlStreamRenderer}, possibly behind
   * {@link HtmlStreamEventReceiverWrapper} decorators, since that is where
   * the second decision to drop it is made;
   * {@link #sanitize(String, HtmlChangeListener, Object)} always uses one.
   * @param out a renderer that receives approved tokens only.
   * @param listener if non-null, receives notifications of tags, attributes
   *     and text that were rejected.  This may tie into intrusion detection
   *     systems.
   * @param context if {@code (listener != null)} then the context value passed
   *     with notifications.  This can be used to let the listener know from
   *     which connection or request the questionable HTML was received.
   */
  public <CTX> HtmlSanitizer.Policy apply(
      HtmlStreamEventReceiver out, @Nullable HtmlChangeListener<CTX> listener,
      @Nullable CTX context) {
    if (listener == null) {
      return apply(out);
    } 
    HtmlChangeReporter<CTX> r = new HtmlChangeReporter<>(
        out, listener, context);
    r.setPolicy(apply(r.getWrappedRenderer()));
    return r.getWrappedPolicy();
  }

  /** A convenience function that sanitizes a string of HTML. */
  public String sanitize(@Nullable String html) {
    return sanitize(html, null, null);
  }

  /**
   * A convenience function that sanitizes a string of HTML and reports
   * the names of rejected elements and attributes to listener, along with
   * the rejected attributes' values and any content the policy or renderer
   * could not emit.
   * @param html the string of HTML to sanitize.
   * @param listener if non-null, receives notifications of tags, attributes
   *     and text that were rejected.  This may tie into intrusion detection
   *     systems.
   * @param context if {@code (listener != null)} then the context value passed
   *     with notifications.  This can be used to let the listener know from
   *     which connection or request the questionable HTML was received.
   * @return a string of HTML that complies with this factory's policy.
   */
  public <CTX> String sanitize(
      @Nullable String html,
      @Nullable HtmlChangeListener<CTX> listener, @Nullable CTX context) {
    if (html == null) { return ""; }
    StringBuilder out = new StringBuilder(html.length());
    HtmlSanitizer.sanitize(
        html,
        apply(
            HtmlStreamRenderer.create(out, Handler.DO_NOTHING),
            listener,
            context));
    return out.toString();
  }

  /**
   * Produces a factory that allows the union of the grants, and intersects
   * policies where they overlap on a particular granted attribute or element
   * name.
   * <p>
   * An ordinary attribute or element policy rewrites only once, even if both
   * factories have it.  Two policies are the same if they are one object or
   * compare equal.  Two lambda expressions with the same code are usually
   * different policies, but Java does not guarantee that.  If the value changes between uses, the sanitizer may
   * call the repeated policy again, possibly several times, to check the new
   * value.  It must have no side effects and must not depend on how often it
   * runs.  See {@link AttributePolicy.Util#join} and
   * {@link ElementPolicy.Util#join} for when a recheck rejects a value.
   * <p>
   * For example, on an element that both factories allow, if both use the
   * same URL check followed by the same rewrite, using the same objects, the
   * check applies only to the original URL.  If this factory has both and the
   * other has only the check, the rewritten URL must pass the check too.
   * <p>
   * On such an element, this factory's ordinary policies run before those
   * that only the other factory has.  So a check that only the other factory
   * has sees the value after this factory's rewrites, even after a rewrite
   * that both have.  To check the original value, give this factory the same
   * check too, before its rewrites.
   * <p>
   * Within one factory, ordinary policies set with
   * {@link HtmlPolicyBuilder.AttributeBuilder#globally()} run after an
   * element's own ordinary policies, so they can repeat one of its checks.
   * But if only the other factory allows an element, this factory's global
   * ones run after the other factory's ordinary policies for it, so the other
   * factory's checks may miss what they rewrite.  This includes the URLs in
   * styles that {@link HtmlPolicyBuilder#allowUrlsInStyles} vets.  If this
   * factory rewrites an attribute globally, check the result in the
   * same global rule, after the rewrite.
   * <p>
   * The guard a builder puts on URL attributes when it allowed no protocol
   * is a default rather than a policy, so it yields here to the other
   * factory's protocol allowlist; two allowlists intersect like any other
   * overlapping policies.  A builder configured with
   * {@link HtmlPolicyBuilder#allowOnlyRelativeUrls} instead supplies an
   * explicit empty allowlist that continues to reject absolute URLs after
   * composition.  See {@link HtmlPolicyBuilder#allowUrlProtocols}.
   * <p>
   * A {@code style} attribute that a builder allowed without a schema or a
   * {@code matching(...)} policy counts as allowed under
   * {@link CssSchema#DEFAULT} and that builder's URL settings.  If the other
   * factory also allows {@code style} on an element, only what both allow is
   * kept there, whether the other vets it by a schema or by a
   * {@code matching(...)} policy.
   * <p>
   * An SVG animation may target only an attribute that the combined attribute
   * policies allow with any value on every element.  What an
   * {@link ElementPolicy} does to attributes is not considered, and neither is
   * a {@code disallowAttributes(...).onElements(...)} in one factory if the
   * other allows the attribute globally, since that allows it on the element
   * too.  Each factory's own limits on what its animations may target stay in
   * force.
   * <p>
   * An element that a custom element policy renames to {@code a} gets the
   * {@code rel} values that the combined policy requires on {@code a}.  If
   * neither factory allows {@code a} itself, it gets those of the factories
   * that allow the element.
   * <p>
   * If both factories allow the same element, a {@code rel} value that one of
   * them skips with {@link HtmlPolicyBuilder#skipRelsOnLinks} is not added
   * there, even if the other requires it with
   * {@link HtmlPolicyBuilder#requireRelsOnLinks}.
   * <p>
   * An attribute that one factory disallows globally is not kept from the HTML
   * on any element, whichever factory allows the element.
   * <p>
   * The order matters if both factories allow an element, and one calls
   * {@code allowWithoutAttributes} for it and the other
   * {@code disallowWithoutAttributes}: the call in {@code f} wins.
   * <p>
   * It also matters if both have an element policy for an element.  The one of
   * this factory runs first.  If both add an attribute of the same name, the
   * output has the one from this factory, if its value is a constant of the
   * program and the policy of {@code f} does not remove or change the attribute.
   * See {@link ElementPolicy#apply} for other values.
   * <p>
   * A URL that an element policy takes from the HTML has to be allowed by each
   * factory that lists protocols, if it allows the element, or the attribute on
   * all elements.  One with {@link HtmlPolicyBuilder#allowOnlyRelativeUrls}
   * allows only relative URLs.  For an absolute URL, at least one of these
   * factories has to allow its protocol.  But if one factory disallows the
   * attribute on all elements, only those count that allow the element.
   * <p>
   * A style that an element policy takes from the HTML has to be allowed by
   * each factory that calls {@link HtmlPolicyBuilder#allowStyling()}, that
   * allows {@code style} on all elements, or that allows it on the element
   * without a {@code matching(...)} policy.  Each of them has to allow the
   * property and, for a URL, to call
   * {@link HtmlPolicyBuilder#allowUrlsInStyles}.  For an absolute URL, one of
   * the factories that allow styling or {@code style} also has to call
   * {@link HtmlPolicyBuilder#allowUrlProtocols}.  The rule above for URLs
   * applies to URLs in styles too.
   * <p>
   * {@link HtmlPolicyBuilder#disallowTextIn} in one factory has no effect if
   * the other allows the element and does not disallow its text too.  The
   * exceptions are {@code colgroup}, {@code table}, {@code thead},
   * {@code tbody}, {@code tfoot} and {@code tr}: there it stays in effect.
   * <p>
   * The pre- and postprocessors of both factories run, this factory's first.
   * One that both have runs twice.
   */
  public PolicyFactory and(PolicyFactory f) {
    Map<String, ElementAndAttributePolicies> builder
        = new HashMap<>();
    RewrittenAttributes.Joiner joiner = new RewrittenAttributes.Joiner();
    // Merge this and f into a map of element names to attribute policies.
    for (Map.Entry<String, ElementAndAttributePolicies> e
        : policies.entrySet()) {
      String elName = e.getKey();
      ElementAndAttributePolicies p = e.getValue();
      ElementAndAttributePolicies q = f.policies.get(elName);
      if (q != null) {
        p = p.and(q, joiner);
      } else {
        // Mix in any globals that are not already taken into account in this.
        p = p.andGlobals(f.globalAttrPolicies);
      }
      builder.put(elName, p);
    }
    // Handle keys that are in f but not in this.
    for (Map.Entry<String, ElementAndAttributePolicies> e
        : f.policies.entrySet()) {
      String elName = e.getKey();
      if (!policies.containsKey(elName)) {
        ElementAndAttributePolicies p = e.getValue();
        // Mix in any globals that are not already taken into account in this.
        p = p.andGlobals(globalAttrPolicies);
        builder.put(elName, p);
      }
    }
    Set<String> allTextContainers;
    if (this.textContainers.containsAll(f.textContainers)) {
      allTextContainers = this.textContainers;
    } else if (f.textContainers.containsAll(this.textContainers)) {
      allTextContainers = f.textContainers;
    } else {
      Set<String> containerBuilder = new HashSet<>();
      this.textContainers.forEach(containerBuilder::add);
      f.textContainers.forEach(containerBuilder::add);
      allTextContainers = Collections.unmodifiableSet(containerBuilder);
    }
    // A disallowTextIn from either factory carries over, unless the other
    // allows text in that element: grants union here as they do above, and
    // the two sets stay disjoint as they are in a single builder.
    Set<String> disallowedBuilder
        = new HashSet<>(this.disallowedTextContainers);
    disallowedBuilder.addAll(f.disallowedTextContainers);
    disallowedBuilder.removeAll(allTextContainers);
    Set<String> allDisallowedTextContainers
        = Collections.unmodifiableSet(disallowedBuilder);
    Map<String, AttributePolicy> allGlobalAttrPolicies;
    if (f.globalAttrPolicies.isEmpty()) {
      allGlobalAttrPolicies = this.globalAttrPolicies;
    } else if (this.globalAttrPolicies.isEmpty()) {
      allGlobalAttrPolicies = f.globalAttrPolicies;
    } else {
      Map<String, AttributePolicy> ab = new HashMap<>();
      for (Map.Entry<String, AttributePolicy> e
          : this.globalAttrPolicies.entrySet()) {
        String attrName = e.getKey();
        ab.put(
            attrName,
            AttributePolicy.Util.join(
                e.getValue(), f.globalAttrPolicies.get(attrName)));
      }
      for (Map.Entry<String, AttributePolicy> e
          : f.globalAttrPolicies.entrySet()) {
        String attrName = e.getKey();
        if (!this.globalAttrPolicies.containsKey(attrName)) {
          ab.put(attrName, e.getValue());
        }
      }
      allGlobalAttrPolicies = ab;
    }
    // Either factory may constrain an attribute that the other lets an SVG
    // animation change.
    allGlobalAttrPolicies = new HashMap<>(allGlobalAttrPolicies);
    HtmlPolicyBuilder.guardAnimationTargets(allGlobalAttrPolicies, builder);
    HtmlStreamEventProcessor compositionOfPreprocessors
        = HtmlStreamEventProcessor.Processors.compose(
            this.preprocessor, f.preprocessor);
    HtmlStreamEventProcessor compositionOfPostprocessors
        = HtmlStreamEventProcessor.Processors.compose(
            this.postprocessor, f.postprocessor);
    return new PolicyFactory(
        Collections.unmodifiableMap(builder), allTextContainers,
        allDisallowedTextContainers,
        Collections.unmodifiableMap(allGlobalAttrPolicies),
        compositionOfPreprocessors, compositionOfPostprocessors);
  }
}
