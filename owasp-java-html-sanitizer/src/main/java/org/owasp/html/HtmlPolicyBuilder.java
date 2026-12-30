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
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.annotation.Nullable;
import javax.annotation.concurrent.NotThreadSafe;

import org.owasp.html.ElementPolicy.JoinableElementPolicy;

import static org.owasp.shim.Java8Shim.j8;

/**
 * Conveniences for configuring policies for the {@link HtmlSanitizer}.
 *
 * <h2>Usage</h2>
 * <p>
 * To create a policy, first construct an instance of this class; then call
 * <code>allow&hellip;</code> methods to turn on tags, attributes, and other
 * processing modes; and finally call <code>build(renderer)</code> or
 * <code>toFactory()</code>.
 * </p>
 * <pre class="prettyprint lang-java">
 * // Define the policy.
 * Function&lt;HtmlStreamEventReceiver, HtmlSanitizer.Policy&gt; policy
 *     = new HtmlPolicyBuilder()
 *         .allowElements("a", "p")
 *         .allowAttributes("href").onElements("a")
 *         .toFactory();
 *
 * // Sanitize your output.
 * HtmlSanitizer.sanitize(myHtml, policy.apply(myHtmlStreamRenderer));
 * </pre>
 *
 * <h3>Embedded Content</h3>
 * <p>
 * Recognized URL attributes are filtered by
 * {@link HtmlPolicyBuilder#allowUrlProtocols protocol}.  This does not inspect
 * nested documents or browser directives; see the security note on
 * {@link #allowAttributes}.
 * {@link HtmlPolicyBuilder#allowStandardUrlProtocols} allows widely used URL
 * protocols.  See "Customization" below for ways to do further filtering.
 * If you allow links it might be worthwhile to
 * {@link HtmlPolicyBuilder#requireRelNofollowOnLinks() require}
 * {@code rel=nofollow}.
 * </p>
 * <p>
 * This class does not sanitize JavaScript.  Script elements and event handler
 * attributes are disallowed by default, but a policy can explicitly allow them.
 * Policy authors are responsible for vetting any script or other active content
 * they allow.  See the security notes on {@link #allowAttributes} and
 * {@link #allowTextIn}.
 * </p>
 * <p>
 * This class does not attempt to faithfully parse and sanitize CSS.
 * It does provide {@link HtmlPolicyBuilder#allowStyling() one} styling option
 * that allows through a few CSS properties that allow textual styling, but that
 * disallow image loading, history stealing, layout breaking, code execution,
 * etc.
 * </p>
 *
 * <h3>Customization</h3>
 * <p>
 * You can easily do custom processing on tags and attributes by supplying your
 * own {@link ElementPolicy element policy} or
 * {@link AttributePolicy attribute policy} when calling
 * <code>allow&hellip;</code>.
 * E.g. to convert headers into {@code <div>}s, you could use an element policy
 * </p>
 * <pre class="prettyprint lang-java">
 * new HtmlPolicyBuilder()
 *   .allowElements(
 *     new ElementPolicy() {
 *       public String apply(String elementName, List&lt;String&gt; attributes){
 *         attributes.add("class");
 *         attributes.add("header-" + elementName);
 *         return "div";
 *       }
 *     },
 *     "h1", "h2", "h3", "h4", "h5", "h6")
 *   .build(outputChannel)
 * </pre>
 *
 * <h3>Rules of Thumb</h3>
 * <p>
 * Throughout this class, several rules hold:
 * <ul>
 *   <li>Everything is denied by default.  There are
 *     <code>disallow&hellip;</code> methods, but those reverse
 *     allows instead of rolling back overly permissive defaults.
 *   <li>The order of allows and disallows does not matter.
 *     Disallows trump allows whether they occur before or after them.
 *     The exceptions are URL protocols, text in an element, elements
 *     without attributes, and {@code rel} values that are required or
 *     skipped: there the last call for a name wins.  The policy for URLs in
 *     styles is the one given last.
 *     The only method that needs to be called in a particular place is
 *     {@link HtmlPolicyBuilder#build}.
 *     Allows or disallows after {@code build} is called have no
 *     effect on the already built policy.
 *   <li>Element and attribute policies are applied in the following order:
 *     element specific attribute policy, global attribute policy, element
 *     policy.
 *     Element policies come last so they can observe all the post-processed
 *     attributes, and so they can add attributes that are exempt from
 *     attribute policies.  URLs and CSS that they take from an attribute of
 *     the same element still have to be ones that the builder allows: see
 *     {@link ElementPolicy}.
 *     Element specific policies go first, so they can normalize content to
 *     a form that might be acceptable to a more simplistic global policy.
 * </ul>
 *
 * <h3>Thread safety and efficiency</h3>
 * <p>
 * In short: build a {@link PolicyFactory} once with {@link #toFactory()} and
 * share it across threads.  Do not share a builder, and do not share a policy
 * built with {@link #build}.
 * <p>
 * In detail, there are three objects here with three different rules:
 * <ul>
 *   <li><b>{@code HtmlPolicyBuilder} is not thread-safe.</b>  It is mutable,
 *     so confine it to the thread that is configuring it.
 *   <li><b>{@link PolicyFactory}, from {@link #toFactory()}, is thread-safe
 *     and immutable.</b>  This is the object to build once and reuse.  Binding
 *     one to an output channel is cheap, so there is no reason to cache
 *     anything further down.
 *   <li><b>The {@link HtmlSanitizer.Policy} from {@link #build} is not
 *     thread-safe</b>, and neither is it reusable across concurrent
 *     sanitizations: it is bound to a single output channel and keeps state to
 *     track whether text inside disallowed elements should be suppressed.  Use
 *     one per sanitization.
 * </ul>
 * <p>
 * Sharing a stateful policy across threads corrupts output rather than
 * security: a race cannot make the policy accept something it would otherwise
 * reject, but it can interleave or suppress the wrong content.
 * <p>
 * The same rule applies to anything you plug in.  An
 * {@link HtmlStreamEventProcessor} is asked to
 * {@link HtmlStreamEventProcessor#wrap wrap} a sink once per sanitization, so
 * any per-document state a pre-processor keeps belongs in the receiver it
 * returns, not in the processor itself.
 * </p>
 *
 * @author Mike Samuel (mikesamuel@gmail.com)
 */
@TCB
@NotThreadSafe
public class HtmlPolicyBuilder {
  /**
   * The default set of elements that are removed if they have no attributes.
   * Since {@code <img>} is in this set, by default, a policy will remove
   * {@code <img src=javascript:alert(1337)>} because its URL is not allowed
   * and it has no other attributes that would warrant it appearing in the
   * output.
   */
  public static final Set<String> DEFAULT_SKIP_IF_EMPTY
      = j8().setOf("a", "font", "img", "input", "span");

  static final Map<String, HtmlTagSkipType> DEFAULT_SKIP_TAG_MAP_IF_EMPTY_ATTR;
  static {
    Map<String, HtmlTagSkipType> builder = new HashMap<>();
    for (String elementName : DEFAULT_SKIP_IF_EMPTY) {
      builder.put(elementName, HtmlTagSkipType.SKIP_BY_DEFAULT);
    }
    DEFAULT_SKIP_TAG_MAP_IF_EMPTY_ATTR = Collections.unmodifiableMap(builder);
  }

  /**
   * These
   * <a href="https://developer.mozilla.org/en-US/docs/Web/HTML/Link_types"
   * >{@code rel}</a> attribute values leaking information to the linked site,
   * and prevents the linked page from redirecting your page to a phishing site
   * when opened from a third-party link from your site.
   *
   * @see <a href="https://mathiasbynens.github.io/rel-noopener/"
   *      >About rel=noopener</a>
   */
  public static final List<String> DEFAULT_RELS_ON_TARGETTED_LINKS
      = j8().listOf("noopener", "noreferrer");

  static final String DEFAULT_RELS_ON_TARGETTED_LINKS_STR
      = DEFAULT_RELS_ON_TARGETTED_LINKS.stream().collect(Collectors.joining(" "));

  private final Map<String, ElementPolicy> elPolicies = new LinkedHashMap<>();
  private final Map<String, Map<String, AttributePolicy>> attrPolicies
      = new LinkedHashMap<>();
  private final Map<String, AttributePolicy> globalAttrPolicies
      = new LinkedHashMap<>();
  private final Set<String> allowedProtocols = new HashSet<>();
  /** Whether URL values must stay relative when factories are combined. */
  private boolean onlyRelativeUrls;
  private final Map<String, HtmlTagSkipType> skipIssueTagMap = new LinkedHashMap<>(DEFAULT_SKIP_TAG_MAP_IF_EMPTY_ATTR);
  /** What allowTextIn and disallowTextIn said, by element name. */
  private final Map<String, Boolean> textContainers = new LinkedHashMap<>();
  private HtmlStreamEventProcessor postprocessor =
      HtmlStreamEventProcessor.Processors.IDENTITY;
  private HtmlStreamEventProcessor preprocessor =
      HtmlStreamEventProcessor.Processors.IDENTITY;
  private CssSchema stylingPolicySchema = null;
  /**
   * True when {@link #stylingPolicySchema} was installed by
   * {@code allowAttributes("style").globally()} rather than chosen by the
   * caller, so an explicit {@link #allowStyling(CssSchema)} may replace it.
   */
  private boolean stylingPolicySchemaIsImplicit = false;
  private AttributePolicy styleUrlPolicy =
      AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY;
  private Set<String> extraRelsForLinks;
  private Set<String> skipRelsForLinks;

  /**
   * Allows the named elements.
   */
  public HtmlPolicyBuilder allowElements(String... elementNames) {
    return allowElements(ElementPolicy.IDENTITY_ELEMENT_POLICY, elementNames);
  }

  /**
   * Disallows the named elements.  Elements are disallowed by default, so
   * there is no need to disallow elements, unless you are making an exception
   * based on an earlier allow.
   */
  public HtmlPolicyBuilder disallowElements(String... elementNames) {
    return allowElements(ElementPolicy.REJECT_ALL_ELEMENT_POLICY, elementNames);
  }

  private static HtmlElementTables METADATA = HtmlElementTables.get();
  /**
   * Allow the given elements with the given policy.
   * <p>
   * Whether text may appear inside an element the policy renames follows the
   * name given here, which {@link #allowTextIn} and {@link #disallowTextIn}
   * take as well, not the name the policy returns: a policy that turns
   * {@code span} into {@code div} keeps the text of the span whether or not
   * {@code div} is allowed in its own right.  The one exception is a rename
   * into an element whose content a browser reads literally, such as
   * {@code style} or {@code script}, which keeps text only if that name was
   * also passed to {@code allowTextIn}, as it would have to be if written.
   * A void element renamed to one that is not void, such as {@code br} to
   * {@code span}, is closed at once, since no close tag will come for it.
   *
   * @param policy May remove or add attributes, change the element name, or
   *    deny the element.
   */
  public HtmlPolicyBuilder allowElements(
      ElementPolicy policy, String... elementNames) {
    invalidateCompiledState();
    for (String elementName : elementNames) {
      elementName = HtmlLexer.canonicalElementName(elementName);
      ElementPolicy newPolicy = ElementPolicy.Util.join(
          elPolicies.get(elementName), policy);
      // Don't remove if newPolicy is the always reject policy since we want
      // that to infect later allowElement calls for this particular element
      // name.  rejects should have higher priority than allows.
      elPolicies.put(elementName, newPolicy);
    }
    return this;
  }

  /**
   * A canned policy that allows a number of common formatting elements.
   */
  public HtmlPolicyBuilder allowCommonInlineFormattingElements() {
    return allowElements(
        "b", "i", "font", "s", "u", "o", "sup", "sub", "ins", "del", "strong",
        "strike", "tt", "code", "big", "small", "br", "span", "em");
  }

  /**
   * A canned policy that allows a number of common block elements.
   */
  public HtmlPolicyBuilder allowCommonBlockElements() {
    return allowElements(
        "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li",
        "blockquote");
  }

  /**
   * Allows text content in the named elements.
   * By default, text content is allowed in any
   * {@link #allowElements allowed elements} that can contain character data per
   * the HTML5 spec, but text content is not allowed by default in elements that
   * contain content of other kinds (like JavaScript in {@code <script>}
   * elements.
   * <p>
   * To write a policy that whitelists {@code <script>} or {@code <style>}
   * elements, first {@code allowTextIn("script")}.
   * <p>
   * <b>Security note:</b> this method allows the element's text through as
   * <i>text</i>; it does not vet that text.  In particular, allowing text in
   * {@code <style>} does <b>not</b> run the stylesheet through
   * {@link CssSchema}: the schema guards the {@code style} <i>attribute</i>,
   * so a rule like {@code a { background: url(javascript:alert(1)) }} inside a
   * {@code <style>} element survives untouched, as does any selector that
   * restyles the surrounding page.  The same goes for {@code <script>}, where
   * the text is script source.  If you allow text in either element and the
   * input is untrusted, vet that text yourself, for example with a
   * {@link #withPreprocessor pre-processor} that parses and rewrites it.
   */
  public HtmlPolicyBuilder allowTextIn(String... elementNames) {
    invalidateCompiledState();
    for (String elementName : elementNames) {
      elementName = HtmlLexer.canonicalElementName(elementName);
      textContainers.put(elementName, true);
    }
    return this;
  }

  /**
   * Disallows text in elements with the given name.
   * <p>
   * This is useful when an element contains text that is not meant to be
   * displayed to the end-user.
   * Typically these elements are styled {@code display:none} in browsers'
   * default stylesheets, or, like {@code <template>} contain text nodes that
   * are eventually for human consumption, but which are created in a separate
   * document fragment.
   * <p>
   * This applies to the element as the author wrote it, whether the policy
   * keeps it, renames it or drops it.  With both
   * {@code disallowElements("template")} and
   * {@code disallowTextIn("template")} in effect,
   * {@code <template>hidden</template>} contributes nothing to the output,
   * where dropping the element alone would leave {@code hidden} behind as
   * bare text.
   * <p>
   * Text belongs to the nearest enclosing element that survives the policy,
   * so this does not reach text inside a nested element that survives:
   * {@code <template><p>shown</p></template>} keeps {@code shown} if
   * {@code <p>} is allowed and kept.  It is not a way to drop an element
   * together with everything inside it.
   */
  public HtmlPolicyBuilder disallowTextIn(String... elementNames) {
    invalidateCompiledState();
    for (String elementName : elementNames) {
      elementName = HtmlLexer.canonicalElementName(elementName);
      textContainers.put(elementName, false);
    }
    return this;
  }

  /**
   * Assuming the given elements are allowed, allows them to appear without
   * attributes.
   *
   * @see #DEFAULT_SKIP_TAG_MAP_IF_EMPTY_ATTR
   * @see #disallowWithoutAttributes
   */
  public HtmlPolicyBuilder allowWithoutAttributes(String... elementNames) {
    invalidateCompiledState();
    for (String elementName : elementNames) {
      elementName = HtmlLexer.canonicalElementName(elementName);
      skipIssueTagMap.put(elementName, HtmlTagSkipType.DO_NOT_SKIP);
    }
    return this;
  }

  /**
   * Disallows the given elements from appearing without attributes.
   *
   * @see #DEFAULT_SKIP_TAG_MAP_IF_EMPTY_ATTR
   * @see #allowWithoutAttributes
   */
  public HtmlPolicyBuilder disallowWithoutAttributes(String... elementNames) {
    invalidateCompiledState();
    for (String elementName : elementNames) {
      elementName = HtmlLexer.canonicalElementName(elementName);
      skipIssueTagMap.put(elementName, HtmlTagSkipType.SKIP);
    }
    return this;
  }

  /**
   * Returns an object that lets you associate policies with the given
   * attributes, and allow them globally or on specific elements.
   * <p>
   * <b>Security note:</b> allowing an attribute does not make its value safe
   * for every use a browser makes of it.  In particular:
   * <ul>
   * <li>Event handler attributes ({@code on*}, such as {@code onclick})
   * contain JavaScript that the browser can execute; it is not vetted.</li>
   * <li>{@code srcdoc} on {@code iframe} contains a nested HTML document.
   * Its value is not recursively sanitized.  Escaping it for the outer
   * attribute does not stop the browser from parsing that document and
   * executing scripts in it.</li>
   * <li>{@code http-equiv} and {@code content} on {@code meta} can specify
   * browser directives.  For example, {@code refresh} can navigate the page;
   * its URL is not checked by the {@link #allowUrlProtocols URL protocol
   * guard}.</li>
   * </ul>
   * Policy authors must leave these attributes disallowed or supply policies
   * that vet their active content for the intended use.  Use an
   * {@link ElementPolicy} for checks that depend on multiple attributes,
   * such as {@code http-equiv} together with {@code content}.
   * The prepackaged policies in {@link Sanitizers} do not allow these
   * attributes.
   */
  public AttributeBuilder allowAttributes(String... attributeNames) {
    List<String> builder = new ArrayList<>();
    for (String attributeName : attributeNames) {
      builder.add(HtmlLexer.canonicalAttributeName(attributeName));
    }
    return new AttributeBuilder(Collections.unmodifiableList(builder));
  }

  /**
   * Reverse an earlier attribute {@link #allowAttributes allow}.
   * <p>
   * For this to have an effect you must call at least one of
   * {@link AttributeBuilder#globally} and {@link AttributeBuilder#onElements}.
   * <p>
   * Attributes are disallowed by default, so there is no need to call this
   * with a laundry list of attribute/element pairs.
   * <p>
   * This rejects the attribute whatever its value, and a
   * {@link AttributeBuilder#matching matching} call on the returned builder
   * has <b>no effect</b>: rejecting everything and then narrowing to the
   * values that match still rejects everything.  To keep an attribute except
   * where its value matches, allow it with a pattern that excludes those
   * values instead:
   * <pre class="prettyprint lang-java">
   * // Not this: the pattern is ignored and every src is dropped.
   * .disallowAttributes("src").matching(BAD_URL).onElements("img")
   *
   * // This: keep the values that are not bad.
   * .allowAttributes("src")
   *     .matching(v -&gt; !BAD_URL.matcher(v).find())
   *     .onElements("img")
   * </pre>
   * A factory built the second way can also narrow a more permissive one
   * through {@link PolicyFactory#and}, since {@code and} intersects the two
   * attribute policies.  After {@code and}, an attribute disallowed globally
   * stays disallowed.  One disallowed on some elements only can be allowed by
   * the other factory.
   */
  public AttributeBuilder disallowAttributes(String... attributeNames) {
    return this.allowAttributes(attributeNames)
        .matching(AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY);
  }


  private HtmlPolicyBuilder allowAttributesGlobally(
      AttributePolicy policy, List<String> attributeNames) {
    invalidateCompiledState();
    for (String attributeName : attributeNames) {
      // We reinterpret the identity policy later via policy joining since its
      // the default passed from the policy-less method, but we don't do
      // anything here since we don't know until build() is called whether the
      // policy author wants to allow certain URL protocols or wants to deal
      // with styles.
      AttributePolicy oldPolicy = globalAttrPolicies.get(attributeName);
      globalAttrPolicies.put(
          attributeName, AttributePolicy.Util.join(oldPolicy, policy));
    }
    return this;
  }

  private HtmlPolicyBuilder allowAttributesOnElements(
      AttributePolicy policy, List<String> attributeNames,
      List<String> elementNames) {
    invalidateCompiledState();
    for (String elementName : elementNames) {
      Map<String, AttributePolicy> policies = attrPolicies.get(elementName);
      if (policies == null) {
        policies = new LinkedHashMap<>();
        attrPolicies.put(elementName, policies);
      }
      for (String attributeName : attributeNames) {
        AttributePolicy oldPolicy = policies.get(attributeName);
        policies.put(
            attributeName,
            AttributePolicy.Util.join(oldPolicy, policy));
      }
    }
    return this;
  }

  /**
   * Adds
   * <a href="https://developer.mozilla.org/en-US/docs/Web/HTML/Link_types"
   * >{@code rel=nofollow}</a>
   * to links.
   *
   * @see #DEFAULT_RELS_ON_TARGETTED_LINKS
   * @see #skipRelsOnLinks
   */
  public HtmlPolicyBuilder requireRelNofollowOnLinks() {
    return requireRelsOnLinks("nofollow");
  }

  /**
   * Adds
   * <a href="https://developer.mozilla.org/en-US/docs/Web/HTML/Link_types"
   * >{@code rel="..."}</a> to {@code <a href="...">} tags beyond those in
   * {@link #DEFAULT_RELS_ON_TARGETTED_LINKS}.
   * <p>
   * When {@link PolicyFactory#and} combines two factories that both allow the
   * link element, a value that one of them skips is not added, even if the other
   * requires it.
   *
   * @see #skipRelsOnLinks
   */
  public HtmlPolicyBuilder requireRelsOnLinks(String... linkValues) {
    this.invalidateCompiledState();
    if (this.extraRelsForLinks == null) {
      this.extraRelsForLinks = new LinkedHashSet<>();
    }
    for (String linkValue : linkValues) {
      linkValue = HtmlLexer.canonicalKeywordAttributeValue(linkValue);
      if (Strings.containsHtmlSpace(linkValue)) {
        throw new IllegalArgumentException("spaces in input.  use f(\"foo\", \"bar\") not f(\"foo bar\")");
      }
      this.extraRelsForLinks.add(linkValue);
    }
    if (this.skipRelsForLinks != null) {
      this.skipRelsForLinks.removeAll(this.extraRelsForLinks);
    }
    return this;
  }

  /**
   * Opts out of some of the {@link #DEFAULT_RELS_ON_TARGETTED_LINKS} from being added
   * to links, and reverses previous calls to requireRelsOnLinks with the given link values.
   * If the policy allows the {@code rel} that the HTML has, a value given here
   * is also removed from that on each link to which the policy adds values: one
   * with a {@code target} or {@code xlink:show="new"}, and every link if
   * the policy requires a value.
   * <p>
   * When {@link PolicyFactory#and} combines two factories that both allow the
   * link element, a value that one of them skips is not added, even if the other
   * requires it.
   *
   * @see #requireRelsOnLinks
   */
  public HtmlPolicyBuilder skipRelsOnLinks(String... linkValues) {
    this.invalidateCompiledState();
    if (this.skipRelsForLinks == null) {
      this.skipRelsForLinks = new HashSet<>();
    }
    for (String linkValue : linkValues) {
      linkValue = HtmlLexer.canonicalKeywordAttributeValue(linkValue);
      if (Strings.containsHtmlSpace(linkValue)) {
        throw new IllegalArgumentException("spaces in input.  use f(\"foo\", \"bar\") not f(\"foo bar\")");
      }
      this.skipRelsForLinks.add(linkValue);
    }
    if (this.extraRelsForLinks != null) {
      this.extraRelsForLinks.removeAll(this.skipRelsForLinks);
    }
    return this;
  }

  /**
   * Adds to the set of protocols that are allowed in URL attributes.
   * For each URL attribute that is allowed, we further constrain it by
   * only allowing the value through if it specifies no protocol, or if it
   * specifies one in the allowedProtocols white-list.
   * This is done regardless of whether any protocols have been allowed, so
   * allowing the attribute "href" globally with the identity policy but
   * not white-listing any protocols, leaves only relative URLs such as
   * {@code /path} in "href".  One that names a host, such as
   * {@code //example.org/}, is dropped as well.
   * <p>
   * That default is not itself an allowlist, and {@link PolicyFactory#and}
   * treats it differently from one.  A factory that allowed no protocol,
   * combined with one that did, defers to it, so the combination allows the
   * protocols the other factory allowed.  Two factories that each allowed
   * some protocols together allow only those both allowed.  Use
   * {@link #allowOnlyRelativeUrls()} when this builder should continue to
   * reject every URL with a protocol after it is combined with another
   * factory.
   * <p>
   * The guard runs after any policies attached to the attribute with
   * {@link AttributeBuilder#matching(AttributePolicy) matching}, and after
   * the policy given to {@link #allowUrlsInStyles}, so it vets the value
   * they produce.  The first of them sees a trimmed value, and all of them
   * run before the guard has vetted the protocol or percent-encoded anything,
   * so a policy that rewrites URLs must vet the protocol itself; see
   * {@code matching} for the details and an example.
   * <p>
   * Do not allow any <code>*script</code> such as <code>javascript</code>
   * protocols if you might use this policy with untrusted code.
   */
  public HtmlPolicyBuilder allowUrlProtocols(String... protocols) {
    invalidateCompiledState();
    // If there is at least one allowed protocol, then allow URLs and
    // add a filter that checks href and src values.

    // Do not allow href and srcs through otherwise, and only allow on images
    // and links.
    for (String protocol : protocols) {
      protocol = Strings.toLowerCase(protocol);
      allowedProtocols.add(protocol);
    }
    return this;
  }

  /**
   * Restricts URL values to relative URLs.
   * A relative URL here has neither a protocol nor an authority, so values
   * such as {@code path}, {@code /path}, {@code ?query}, and {@code #fragment}
   * are allowed, while {@code https://example.org/} and the protocol-relative
   * {@code //example.org/} are rejected.  Browsers treat backslashes as
   * slashes when resolving against an HTTP(S) page, so equivalent authority
   * spellings such as {@code \\example.org/} are rejected too.
   * <p>
   * Unlike the default guard used when {@link #allowUrlProtocols} was never
   * called, this is an explicit restriction.  It continues to reject every
   * URL with a protocol when the resulting factory is combined with another
   * factory by {@link PolicyFactory#and}.  Use this on a restrictive builder
   * that previously relied on its empty protocol set to narrow another
   * factory during composition.
   * <p>
   * This restriction takes precedence over calls to
   * {@code allowUrlProtocols}, regardless of call order.  It does not itself
   * allow any URL attribute or URLs in styles, and it reaches only those
   * this builder allows: {@code and()} unions grants, so a URL attribute
   * that only the other factory allows keeps that factory's protocols.
   */
  public HtmlPolicyBuilder allowOnlyRelativeUrls() {
    invalidateCompiledState();
    onlyRelativeUrls = true;
    return this;
  }

  /**
   * Reverses a decision made by {@link #allowUrlProtocols}.
   * Unless {@link #allowOnlyRelativeUrls()} was called, removing every
   * allowed protocol makes the builder use the default guard that yields to
   * another factory's allowlist during {@link PolicyFactory#and}.
   */
  public HtmlPolicyBuilder disallowUrlProtocols(String... protocols) {
    invalidateCompiledState();
    for (String protocol : protocols) {
      protocol = Strings.toLowerCase(protocol);
      allowedProtocols.remove(protocol);
    }
    return this;
  }

  /**
   * A canned URL protocol policy that allows <code>http</code>,
   * <code>https</code>, and <code>mailto</code>.
   */
  public HtmlPolicyBuilder allowStandardUrlProtocols() {
    return allowUrlProtocols("http", "https", "mailto");
  }

  /**
   * Convert <code>style="&lt;CSS&gt;"</code> to sanitized CSS which allows
   * color, font-size, type-face, and other styling using the default schema;
   * but which does not allow content to escape its clipping context.
   * <p>
   * That is the reason
   * {@link CssSchema#DEFAULT} withholds the properties that position, stack
   * or hide an element or choose its layout mode: {@code display}, {@code position},
   * {@code float}, {@code clear}, {@code overflow}, {@code z-index},
   * {@code opacity}, {@code visibility}, the offsets, and the flexbox, grid
   * and {@code transform} families.  Note that this excludes {@code display:block} just as it excludes
   * {@code display:none} -- the whole property is withheld, not a few values.
   * <p>
   * What an element paints can still reach past its own box.  The default
   * schema does not limit the size of an {@code outline}, a
   * {@code box-shadow}, a {@code text-shadow} or a {@code text-indent}, so
   * untrusted content can paint over the page around it.  Put sanitized
   * output that may have styles in a block container that clips, for example
   * a {@code div} with {@code overflow:hidden} or {@code contain:paint}.  An
   * inline container such as a {@code span} does not clip.
   * <p>
   * A policy that needs layout control can opt in with
   * {@link CssSchema#union}, which is the supported way to widen the default
   * schema:
   *
   * <pre>{@code
   * CssSchema layout = CssSchema.withProperties(Arrays.asList(
   *     "display", "grid-template-columns", "gap",
   *     "repeat()", "minmax()"));   // functions need listing too
   * builder.allowStyling(CssSchema.union(CssSchema.DEFAULT, layout));
   * }</pre>
   *
   * Weigh that against the content you are sanitizing: layout control is what
   * lets untrusted markup cover or hide the page around it.  Note that
   * {@code position:fixed} and {@code position:sticky} are withheld even
   * then, because they escape a scrolling container entirely.
   *
   * @see CssSchema#union
   */
  public HtmlPolicyBuilder allowStyling() {
    allowStyling(CssSchema.DEFAULT);
    return this;
  }

  /**
   * Convert <code>style="&lt;CSS&gt;"</code> to sanitized CSS which allows
   * color, font-size, type-face, and other styling using the given schema.
   * <p>
   * Naming a schema here replaces the default that
   * {@code allowAttributes("style").globally()} installs, in either order, so
   * a schema narrower than {@link CssSchema#DEFAULT} stays narrow.  Calling
   * this more than once with a schema of your own combines them with
   * {@link CssSchema#union}, which throws if two of them define the same
   * property differently; use {@link CssSchema#withOverrides} to say which
   * definition wins.
   *
   * @param whitelist the CSS properties to allow in a style attribute.  Must
   *     not be null: null is no restriction and can let any style through
   *     unchecked.
   */
  public HtmlPolicyBuilder allowStyling(CssSchema whitelist) {
    invalidateCompiledState();

    // An implicit schema is the default that allowAttributes("style")
    // .globally() installs so that styling is sanitized at all.  A caller
    // naming a schema is choosing one, not adding to that default, so it
    // replaces it.  Unioning instead would silently hand back DEFAULT to a
    // caller who asked for something narrower.  Two explicit calls still
    // union, which is the documented way to combine schemas.
    if (this.stylingPolicySchema == null || this.stylingPolicySchemaIsImplicit) {
      this.stylingPolicySchema = whitelist;
    } else {
      this.stylingPolicySchema =
          CssSchema.union(stylingPolicySchema, whitelist);
    }
    this.stylingPolicySchemaIsImplicit = false;

    // Allow the style attribute, and then we will fix it up later.  This allows
    // us to attach the final URL policy to the style attribute policy, while
    // still not allowing styles when allowStyling is followed by a call to
    // disallowAttributesGlobally("style").
    this.allowAttributesGlobally(
        AttributePolicy.IDENTITY_ATTRIBUTE_POLICY, j8().listOf("style"));

    return this;
  }

  /**
   * Allow URLs in CSS styles.
   * For example,
   * {@code <span style="background-image: url(http://example.com/image.png)">}.
   * <p>
   * URLs in CSS are typically loaded without user-interaction, the way links
   * are, so a greater degree of scrutiny is warranted.
   * <p>
   * <b>This method only narrows what is allowed; it cannot widen it.</b>  A
   * URL has to clear both the policy given here and the protocol guard built
   * from {@link #allowUrlProtocols(String...)}, in that order.  Calling this
   * again replaces the policy given before; to require two, pass them
   * {@linkplain AttributePolicy.Util#join joined}.  The policy sees each URL
   * without the whitespace around it.  It runs before the guard has vetted the
   * protocol, so it can be handed a {@code javascript:} URL the
   * builder never allowed.  That is harmless for a policy that only accepts or
   * rejects, since the guard still rejects the URL afterwards, but a policy
   * that rewrites URLs must vet the protocol itself, as
   * {@link AttributeBuilder#matching(AttributePolicy) matching} describes.
   * <p>
   * If {@code allowUrlProtocols} was never called, the guard rejects every
   * URL that names a protocol whatever this policy said about it, so
   * {@code allowUrlsInStyles} on its own admits only relative URLs.  Pair it
   * with an {@code allowUrlProtocols} call:
   *
   * <pre>{@code
   * new HtmlPolicyBuilder()
   *     .allowStyling()
   *     .allowUrlProtocols("https")          // without this, the guard drops
   *     .allowUrlsInStyles(myUrlPolicy)      // every absolute URL this keeps
   * }</pre>
   *
   * @param newStyleUrlPolicy receives each URL from the CSS before the
   *     protocol guard does, and may return null to veto the URL or the URL
   *     to use.  URLs will be reported as content in {@code <img src=...>}.
   */
  public HtmlPolicyBuilder allowUrlsInStyles(
      AttributePolicy newStyleUrlPolicy) {
    this.invalidateCompiledState();
    this.styleUrlPolicy = newStyleUrlPolicy;
    return this;
  }

  /**
   * Inserts a pre-processor into the pipeline between the lexer and the policy.
   * Pre-processors receive HTML events before the policy, so the policy will
   * be applied to anything they add.
   * Pre-processors are not in the TCB since they cannot bypass the policy.
   * <p>
   * {@link PolicyFactory#sanitize(String)} and {@link HtmlSanitizer#sanitize}
   * run it.  Code that sends events to the policy from {@link #build} or
   * {@link PolicyFactory#apply} itself, or that wraps that policy in a policy
   * of its own, has to run the pre-processor itself.
   */
  public HtmlPolicyBuilder withPreprocessor(HtmlStreamEventProcessor pp) {
    this.preprocessor = HtmlStreamEventProcessor.Processors.compose(
        this.preprocessor, pp);
    return this;
  }

  /**
   * Inserts a post-processor into the pipeline between the policy and the
   * output sink.
   * Post-processors can insert events into the stream that are not vetted
   * by the policy, so they are in the TCB.
   * <p>
   * Try doing what you want with a pre-processor instead of a post-processor
   * but if you're thinking of doing search/replace on a sanitized string, then
   * definitely use either a pre or post-processor instead.
   */
  public HtmlPolicyBuilder withPostprocessor(HtmlStreamEventProcessor pp) {
    this.postprocessor = HtmlStreamEventProcessor.Processors.compose(
        this.postprocessor, pp);
    return this;
  }

  /**
   * Maps attribute names that need extra handling to producers of those
   * extra guards.
   */
  private static final Map<String, AttributeGuardMaker> ATTRIBUTE_GUARDS;
  static {
    // For each URL attribute that is allowed, we further constrain it by
    // only allowing the value through if it specifies no protocol, or if it
    // specifies one in the allowedProtocols white-list.
    // This is done regardless of whether any protocols have been allowed, so
    // allowing the attribute "href" globally with the identity policy but
    // not white-listing any protocols, leaves only relative URLs in "href".
    Map<String, AttributeGuardMaker> builder =
        new HashMap<>();
    AttributeGuardMaker identityGuard = new AttributeGuardMaker() {
      @Override
      AttributePolicy makeGuard(AttributeGuardIntermediates intermediates) {
        return intermediates.urlAttributePolicy;
      }

      @Override
      boolean trimsValue() { return true; }
    };
    for (String urlAttributeName : new String[] {
        "action", "archive", "background", "cite", "classid", "codebase", "data",
        "dsync", "environmentmap", "formaction", "href", "icon", "longdesc", "manifest", "poster",
        "profile", "src", "usemap",
        // SVG links: browsers follow xlink:href, the SVG 1.1 spelling of href,
        // on a, use, image and the other elements that accept href.
        "xlink:href",
    }) {
      builder.put(urlAttributeName, identityGuard);
    }
    builder.put("style", new AttributeGuardMaker() {

      @Override
      AttributePolicy makeGuard(AttributeGuardIntermediates intermediates) {
        if (intermediates.cssSchema == null) {
          return null;
        }
        return stylingPolicy(intermediates.cssSchema, intermediates);
      }

      @Override
      boolean trimsValue() { return false; }

    });
    // An SVG animation (set, animate, ...) rewrites the attribute that its
    // attributeName names, on its parent or on the element its href targets,
    // with values from its to, from, by and values attributes, after the
    // sanitizer has vetted them as plain strings.  So attributeName may name
    // only an attribute that the policy keeps whatever its value and on
    // whatever element: <set attributeName="href" to="javascript:..."> turns
    // a link into script that runs on click.
    builder.put("attributename", new AttributeGuardMaker() {

      @Override
      AttributePolicy makeGuard(AttributeGuardIntermediates intermediates) {
        return new AttributeNameGuard(intermediates.animatableAttributeNames);
      }

      @Override
      boolean trimsValue() { return false; }

    });
    // imagesrcset is the srcset of <link rel=preload as=image>, with the same
    // syntax, and browsers fetch its URLs as they do those in srcset.
    AttributeGuardMaker srcsetGuard = new AttributeGuardMaker() {

      @Override
      AttributePolicy makeGuard(AttributeGuardIntermediates intermediates) {
        return new SrcsetAttributePolicy(intermediates.urlAttributePolicy);
      }

      @Override
      boolean trimsValue() { return true; }

    };
    builder.put("srcset", srcsetGuard);
    builder.put("imagesrcset", srcsetGuard);
    // Lists of URLs separated by spaces.  Browsers send a request to each URL
    // in ping when a link is followed, and to each in attributionsrc for
    // attribution reporting.
    AttributeGuardMaker urlListGuard = new AttributeGuardMaker() {

      @Override
      AttributePolicy makeGuard(AttributeGuardIntermediates intermediates) {
        return new UrlListAttributePolicy(intermediates.urlAttributePolicy);
      }

      @Override
      boolean trimsValue() { return true; }

    };
    builder.put("ping", urlListGuard);
    builder.put("attributionsrc", urlListGuard);
    // SVG presentation attributes whose CSS value can name a resource with
    // url(...).  Browsers fetch it when the page loads, as they do a url(...)
    // in a style attribute, so each URL has to pass what one in style does.
    AttributeGuardMaker presentationGuard = new AttributeGuardMaker() {

      @Override
      AttributePolicy makeGuard(AttributeGuardIntermediates intermediates) {
        return new PresentationAttributePolicy(
            AttributePolicy.Util.join(
                intermediates.styleUrlPolicy,
                intermediates.urlAttributePolicy));
      }

      @Override
      boolean trimsValue() { return false; }

    };
    for (String presentationAttributeName : new String[] {
        "clip-path", "cursor", "fill", "filter", "marker", "marker-end",
        "marker-mid", "marker-start", "mask", "stroke",
    }) {
      builder.put(presentationAttributeName, presentationGuard);
    }
    ATTRIBUTE_GUARDS = Collections.unmodifiableMap(builder);
  }

  /** Vets CSS against the schema and its URLs as the builder was told to. */
  private static StylingPolicy stylingPolicy(
      CssSchema schema, AttributeGuardIntermediates intermediates) {
    return new StylingPolicy(
        schema,
        new StylingPolicy.UrlPolicyRewriter(
            AttributePolicy.Util.join(
                intermediates.styleUrlPolicy,
                intermediates.urlAttributePolicy)),
        true);
  }

  /** What a guarded attribute holds. */
  enum GuardKind { URL, SRCSET, URL_LIST, STYLE, PRESENTATION, ANIMATION_TARGET }

  /** What the attribute holds if it needs a guard, or null. */
  static @Nullable GuardKind guardKindOf(String lowerCaseName) {
    if (!ATTRIBUTE_GUARDS.containsKey(lowerCaseName)) { return null; }
    switch (lowerCaseName) {
      case "attributename": return GuardKind.ANIMATION_TARGET;
      case "style": return GuardKind.STYLE;
      case "srcset": case "imagesrcset": return GuardKind.SRCSET;
      case "ping": case "attributionsrc": return GuardKind.URL_LIST;
      default:
        return ATTRIBUTE_GUARDS.get(lowerCaseName).trimsValue()
            ? GuardKind.URL : GuardKind.PRESENTATION;
    }
  }

  /** Whether the attribute holds a URL, or a list of them, by itself. */
  static boolean isUrlAttribute(String attributeName) {
    AttributeGuardMaker guard = guardMakerFor(attributeName);
    return guard != null && guard.trimsValue();
  }

  /** Puts the trimming that a custom policy relies on ahead of it. */
  private static AttributePolicy trimmingFor(
      AttributeGuardMaker guardMaker, AttributePolicy customPolicy) {
    // Without a custom policy, only the guard looks at the value.
    return guardMaker.trimsValue()
        && !AttributePolicy.IDENTITY_ATTRIBUTE_POLICY.equals(customPolicy)
        ? AttributePolicy.Util.join(
            JoinedAttributePolicy.TRIM_HTML_SPACES, customPolicy)
        : customPolicy;
  }

  /**
   * The guard for an allowed attribute name, if it needs one.
   * The lookup ignores case because
   * {@link HtmlLexer#canonicalAttributeName} keeps the case of namespaced
   * names, so a policy can allow {@code XLINK:HREF}, while browsers
   * lower-case every attribute name and treat that as {@code xlink:href}.
   */
  private static @Nullable AttributeGuardMaker guardMakerFor(
      String attributeName) {
    return ATTRIBUTE_GUARDS.get(Strings.toLowerCase(attributeName));
  }

  /**
   * Produces a policy based on the allow and disallow calls previously made.
   *
   * @param out receives calls to open only tags allowed by
   *      previous calls to this object.
   *      Typically a {@link HtmlStreamRenderer}.
   */
  public HtmlSanitizer.Policy build(HtmlStreamEventReceiver out) {
    return toFactory().apply(out);
  }

  /**
   * Produces a policy based on the allow and disallow calls previously made.
   *
   * @param out receives calls to open only tags allowed by
   *      previous calls to this object.
   *      Typically a {@link HtmlStreamRenderer}.
   * @param listener is notified of dropped tags, attributes and text so that
   *      intrusion detection systems can be alerted to questionable HTML.
   *      If {@code null} then no notifications are sent.
   * @param context if {@code (listener != null)} then the context value passed
   *      with alerts.  This can be used to let the listener know from which
   *      connection or request the questionable HTML was received.
   */
  public <CTX> HtmlSanitizer.Policy build(
      HtmlStreamEventReceiver out,
      @Nullable HtmlChangeListener<? super CTX> listener,
      @Nullable CTX context) {
    return toFactory().apply(out, listener, context);
  }

  /**
   * Like {@link #build} but can be reused to create many different policies
   * each backed by a different output channel.
   */
  public PolicyFactory toFactory() {
    Set<String> textContainerSetBuilder = new HashSet<>();
    Set<String> disallowedTextContainerSetBuilder = new HashSet<>();
    for (Map.Entry<String, Boolean> textContainer
         : this.textContainers.entrySet()) {
      if (Boolean.TRUE.equals(textContainer.getValue())) {
        textContainerSetBuilder.add(textContainer.getKey());
      } else {
        disallowedTextContainerSetBuilder.add(textContainer.getKey());
      }
    }
    CompiledState compiled = compilePolicies();
    // An allowed element that can hold text is a text container unless told
    // otherwise.  Decided here and not in allowElements(...), so that a later
    // disallowElements(...) counts too.  A rejected element is not compiled
    // and grants nothing: under PolicyFactory.and, a grant for it would cancel
    // a disallowTextIn for the same element in the other factory.
    for (String elementName : compiled.compiledPolicies.keySet()) {
      if (!this.textContainers.containsKey(elementName)
          && METADATA.canContainPlainText(METADATA.indexForName(elementName))) {
        textContainerSetBuilder.add(elementName);
      }
    }

    return new PolicyFactory(
        compiled.compiledPolicies,
        Collections.unmodifiableSet(textContainerSetBuilder),
        Collections.unmodifiableSet(disallowedTextContainerSetBuilder),
        j8().mapCopyOf(compiled.globalAttrPolicies),
        preprocessor, postprocessor);
  }

  // Speed up subsequent builds by caching the compiled policies.
  private transient CompiledState compiledState;

  private static final class CompiledState {
    final Map<String, AttributePolicy> globalAttrPolicies;
    final Map<String, ElementAndAttributePolicies> compiledPolicies;

    CompiledState(
        Map<String, AttributePolicy> globalAttrPolicies,
        Map<String, ElementAndAttributePolicies> compiledPolicies) {
      this.globalAttrPolicies = globalAttrPolicies;
      this.compiledPolicies = compiledPolicies;
    }
  }

  /** Called by mutators to signal that any compiled policy is out-of-date. */
  private void invalidateCompiledState() {
    compiledState = null;
  }

  private CompiledState compilePolicies() {
    if (compiledState != null) { return compiledState; }

    // Copy maps before normalizing in case builder is reused.
    @SuppressWarnings("hiding")
    Map<String, ElementPolicy> elPolicies
        = new LinkedHashMap<>(this.elPolicies);
    @SuppressWarnings("hiding")
    Map<String, Map<String, AttributePolicy>> attrPolicies
        = new LinkedHashMap<>(this.attrPolicies);
    for (Map.Entry<String, Map<String, AttributePolicy>> e :
         attrPolicies.entrySet()) {
      e.setValue(new LinkedHashMap<>(e.getValue()));
    }
    @SuppressWarnings("hiding")
    Map<String, AttributePolicy> globalAttrPolicies
        = new LinkedHashMap<>(this.globalAttrPolicies);
    @SuppressWarnings("hiding")
    Set<String> allowedProtocols = j8().setCopyOf(this.allowedProtocols);

    // Implement requireRelsOnLinks & skip...
    for (Map.Entry<String, ElementPolicy> e : elPolicies.entrySet()) {
      boolean isLink = "a".equals(e.getKey());
      // A custom policy, from here or from a factory joined later, can rename
      // any other element to a.
      e.setValue(ElementPolicy.Util.join(
          e.getValue(),
          RelsOnLinksPolicy.create(
              this.extraRelsForLinks != null
              ? this.extraRelsForLinks : j8().setOf(),
              this.skipRelsForLinks != null
              ? this.skipRelsForLinks : j8().setOf(),
              !isLink)));
    }

    RewrittenAttributes rewrittenAttributes;
    // Add guards on top of any custom policies.
    {
      final AttributePolicy urlAttributePolicy =
          onlyRelativeUrls
          ? UrlProtocolGuard.RELATIVE_ONLY
          : UrlProtocolGuard.forProtocols(allowedProtocols);

      AttributeGuardIntermediates intermediates = new AttributeGuardIntermediates(
          urlAttributePolicy, this.styleUrlPolicy, this.stylingPolicySchema,
          animatableAttributeNames(globalAttrPolicies, attrPolicies.values()));
      rewrittenAttributes = new RewrittenAttributes(
          urlAttributePolicy,
          ATTRIBUTE_GUARDS.get("srcset").makeGuard(intermediates),
          ATTRIBUTE_GUARDS.get("ping").makeGuard(intermediates),
          intermediates.cssSchema != null
              ? stylingPolicy(intermediates.cssSchema, intermediates) : null,
          AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY.equals(
              intermediates.styleUrlPolicy)
              ? null
              : AttributePolicy.Util.join(
                  intermediates.styleUrlPolicy, urlAttributePolicy));
      for (Map.Entry<String, AttributePolicy> e
           : globalAttrPolicies.entrySet()) {
        AttributeGuardMaker guardMaker = guardMakerFor(e.getKey());
        if (guardMaker != null) {
          e.setValue(AttributePolicy.Util.join(
              guardMaker.makeGuard(intermediates),
              trimmingFor(guardMaker, e.getValue())));
        }
      }
      // Implement guards not implemented on global policies in the per-element
      // policy maps.
      for (Map<String, AttributePolicy> policies : attrPolicies.values()) {
        for (Map.Entry<String, AttributePolicy> e : policies.entrySet()) {
          String attributeName = e.getKey();
          AttributeGuardMaker guardMaker = guardMakerFor(attributeName);
          if (guardMaker != null) {
            // Needed even when a global policy brings the guard: the policy
            // for the element runs before the global one.
            e.setValue(trimmingFor(guardMaker, e.getValue()));
          }
          if (globalAttrPolicies.containsKey(attributeName)) {
            continue;
          }
          if (guardMaker != null) {
            e.setValue(AttributePolicy.Util.join(
                guardMaker.makeGuard(intermediates), e.getValue()));
          }
          // A style that no schema and no policy of the author's vets gets
          // the default schema, as allowAttributes("style").globally() does.
          // Decided here and not in onElements(...), so that a later
          // allowStyling(schema) is not widened, or narrowed, by the default.
          if (intermediates.cssSchema == null
              && "style".equals(Strings.toLowerCase(attributeName))
              && AttributePolicy.IDENTITY_ATTRIBUTE_POLICY.equals(
                  e.getValue())) {
            e.setValue(stylingPolicy(CssSchema.DEFAULT, intermediates));
          }
        }
      }
    }

    Map<String, ElementAndAttributePolicies> policiesBuilder
        = new HashMap<>();
    for (Map.Entry<String, ElementPolicy> e : elPolicies.entrySet()) {
      String elementName = e.getKey();
      ElementPolicy elPolicy = e.getValue();
      if (ElementPolicy.REJECT_ALL_ELEMENT_POLICY.equals(elPolicy)) {
        continue;
      }

      Map<String, AttributePolicy> elAttrPolicies
          = attrPolicies.get(elementName);
      if (elAttrPolicies == null) {
        elAttrPolicies = j8().mapOfEntries();
      }

      Map<String, AttributePolicy> attrsBuilder
          = new HashMap<>();

      for (Map.Entry<String, AttributePolicy> ape : elAttrPolicies.entrySet()) {
        String attributeName = ape.getKey();
        // Handle below so we don't end up putting the same key into the map
        // twice.  Map.Builder hates that.
        if (globalAttrPolicies.containsKey(attributeName)) { continue; }
        AttributePolicy policy = ape.getValue();
        if (!AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY.equals(policy)) {
          attrsBuilder.put(attributeName, policy);
        }
      }
      for (Map.Entry<String, AttributePolicy> ape
           : globalAttrPolicies.entrySet()) {
        String attributeName = ape.getKey();
        AttributePolicy policy = AttributePolicy.Util.join(
            elAttrPolicies.get(attributeName), ape.getValue());
        // An attribute disallowed globally stays in the map, so that a policy
        // combined with this one cannot allow it on this element.
        if (!AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY.equals(policy)
            || AttributePolicy.REJECT_ALL_ATTRIBUTE_POLICY.equals(
                ape.getValue())) {
          attrsBuilder.put(attributeName, policy);
        }
      }

      policiesBuilder.put(
          elementName,
          new ElementAndAttributePolicies(
              elementName,
              elPolicy, Collections.unmodifiableMap(attrsBuilder),
              getHtmlTagSkipType(elementName), rewrittenAttributes
          )
      );
    }
    compiledState = new CompiledState(
        globalAttrPolicies, Collections.unmodifiableMap(policiesBuilder));
    return compiledState;
  }

  /**
   * The attributes an SVG animation may target.  An animation can write
   * any value into its target on any element, so only an attribute that
   * the policy would keep with any value on any element qualifies: one
   * allowed globally with no value constraint, not narrowed or
   * disallowed on any element, and needing no guard.  rel, target and
   * xlink:show are left out because RelsOnLinksPolicy decides a link's rels from them as
   * the sanitizer sees them.
   */
  private static Set<String> animatableAttributeNames(
      Map<String, AttributePolicy> globalAttrPolicies,
      Iterable<? extends Map<String, AttributePolicy>> elementAttrPolicies) {
    Set<String> names = new HashSet<>();
    for (Map.Entry<String, AttributePolicy> e : globalAttrPolicies.entrySet()) {
      String attributeName = e.getKey();
      if (AttributePolicy.IDENTITY_ATTRIBUTE_POLICY.equals(e.getValue())
          && guardMakerFor(attributeName) == null
          && !"rel".equals(attributeName)
          && !"target".equals(attributeName)
          && !"xlink:show".equals(Strings.toLowerCase(attributeName))) {
        names.add(attributeName);
      }
    }
    for (Map<String, AttributePolicy> policies : elementAttrPolicies) {
      for (Map.Entry<String, AttributePolicy> e : policies.entrySet()) {
        if (!AttributePolicy.IDENTITY_ATTRIBUTE_POLICY.equals(e.getValue())) {
          names.remove(e.getKey());
        }
      }
    }
    return j8().setCopyOf(names);
  }

  /**
   * Guards attributeName in policies that {@link PolicyFactory#and} combined,
   * since each builder's own guard knows only the constraints in that builder.
   *
   * @param globalAttrPolicies the combined global policies.  Modified in place.
   * @param policies the combined element policies, which take the global ones
   *     into account.  Modified in place.
   */
  static void guardAnimationTargets(
      Map<String, AttributePolicy> globalAttrPolicies,
      Map<String, ElementAndAttributePolicies> policies) {
    boolean allowed = allowsAttributeName(globalAttrPolicies);
    List<Map<String, AttributePolicy>> elementAttrPolicies = new ArrayList<>();
    for (ElementAndAttributePolicies p : policies.values()) {
      elementAttrPolicies.add(p.attrPolicies);
      allowed = allowed || allowsAttributeName(p.attrPolicies);
    }
    if (!allowed) { return; }
    AttributeNameGuard guard = new AttributeNameGuard(
        animatableAttributeNames(globalAttrPolicies, elementAttrPolicies));
    addAttributeNameGuard(globalAttrPolicies, guard);
    for (Map.Entry<String, ElementAndAttributePolicies> e
         : policies.entrySet()) {
      ElementAndAttributePolicies p = e.getValue();
      if (allowsAttributeName(p.attrPolicies)) {
        Map<String, AttributePolicy> guarded = new HashMap<>(p.attrPolicies);
        addAttributeNameGuard(guarded, guard);
        e.setValue(new ElementAndAttributePolicies(
            p.elementName, p.elPolicy, guarded, p.htmlTagSkipType,
            p.rewrittenAttributes));
      }
    }
  }

  /**
   * The guard that adds {@code rel} values to {@code a} under the given
   * policies, for elements that a custom policy renames to {@code a}, or null
   * if the policies do not allow {@code a}.
   */
  static @Nullable ElementPolicy linkGuard(
      Map<String, ElementAndAttributePolicies> policies) {
    ElementAndAttributePolicies link = policies.get("a");
    return link != null ? relsGuardOf(link.elPolicy) : null;
  }

  private static @Nullable RelsOnLinksPolicy relsGuardOf(ElementPolicy policy) {
    if (policy instanceof RelsOnLinksPolicy) {
      return (RelsOnLinksPolicy) policy;
    }
    if (policy instanceof JoinedElementPolicy) {
      for (ElementPolicy part : ((JoinedElementPolicy) policy).policies) {
        if (part instanceof RelsOnLinksPolicy) {
          return (RelsOnLinksPolicy) part;
        }
      }
    }
    return null;
  }

  /** The names under which a policy can allow attributeName; see HtmlLexer. */
  private static final String[] ATTRIBUTE_NAME_SPELLINGS = {
      "attributeName", "attributename" };

  private static boolean allowsAttributeName(
      Map<String, AttributePolicy> attrPolicies) {
    for (String name : ATTRIBUTE_NAME_SPELLINGS) {
      if (attrPolicies.containsKey(name)) { return true; }
    }
    return false;
  }

  private static void addAttributeNameGuard(
      Map<String, AttributePolicy> attrPolicies, AttributeNameGuard guard) {
    for (String name : ATTRIBUTE_NAME_SPELLINGS) {
      attrPolicies.computeIfPresent(name, (k, policy) -> guard.addTo(policy));
    }
  }

  private HtmlTagSkipType getHtmlTagSkipType(String elementName) {
    HtmlTagSkipType htmlTagSkipType = skipIssueTagMap.get(elementName);
    if (htmlTagSkipType == null) {
      if (DEFAULT_SKIP_TAG_MAP_IF_EMPTY_ATTR.containsKey(elementName)) {
        return HtmlTagSkipType.SKIP_BY_DEFAULT;
      }
      return HtmlTagSkipType.DO_NOT_SKIP_BY_DEFAULT;
    }

    return htmlTagSkipType;
  }

  /**
   * Builds the relationship between attributes, the values that they may have,
   * and the elements on which they may appear.
   *
   * @author Mike Samuel
   */
  public final class AttributeBuilder {
    private final List<String> attributeNames;
    private AttributePolicy policy = AttributePolicy.IDENTITY_ATTRIBUTE_POLICY;

    AttributeBuilder(List<? extends String> attributeNames) {
      this.attributeNames = j8().listCopyOf(attributeNames);
    }

    /**
     * Filters and/or transforms the attribute values
     * allowed by later {@code allow*} calls.
     * Multiple calls to {@code matching} are combined so that the policies
     * receive the value in order, each seeing the value after any
     * transformation by a previous policy.  A
     * {@link AttributePolicy.JoinableAttributePolicy}, such as one from
     * {@link CssSchema#toAttributePolicy()}, runs after the ordinary ones.
     * <p>
     * An ordinary policy rewrites only once, even if you give it again.  Two
     * policies are the same if they are one object or compare equal.  Two
     * lambda expressions with the same code are usually different policies,
     * but Java does not guarantee that.
     * If the value changes between uses, the sanitizer may call the policy
     * again, possibly several times, to check the new value.  It must have
     * no side effects and must not depend on how often it runs.  See
     * {@link AttributePolicy.Util#join} for when a recheck rejects the value.
     * Ordinary policies set with {@link #globally()} come after the
     * element's own ordinary policies, so they can repeat a check too.
     * <p>
     * On a URL attribute such as {@code href} or {@code src}, the protocol
     * guard built from {@link HtmlPolicyBuilder#allowUrlProtocols} runs after
     * the policies given here and vets what they produce.  The first policy
     * to run sees the value after entity decoding and without the HTML whitespace
     * around it, but before the guard percent-encodes parentheses and control
     * characters, so a pattern should match them as written; one that expects
     * the encoded form rejects the raw one, which fails closed.  A later
     * policy sees what the one before it returned, which is not trimmed
     * again.
     * <p>
     * In an attribute that holds a list of URLs, such as {@code srcset} or
     * {@code ping}, the first policy sees the whole list, trimmed at its two
     * ends, and the guard later drops the URLs it rejects.  A check on how the value
     * starts therefore does not cover the list; split it and check each URL.
     * <p>
     * The policies also run before the guard has rejected anything, so a
     * policy can be handed {@code javascript:alert(1)} even though the builder
     * allowed no such protocol.  That is harmless for a policy that only
     * accepts or rejects, since the guard still rejects the value afterwards,
     * but a policy that rewrites one URL into another, such as a redirector or
     * proxy that returns {@code "https://example.com/go?u=" + value}, would
     * hand the guard an {@code https:} URL that carries the unvetted one to the
     * redirector.  Such a policy should vet the protocol itself first, for
     * example by putting a {@link FilterUrlByProtocolAttributePolicy} ahead
     * of it.  The policy that vets must not be a
     * {@code JoinableAttributePolicy}, since those run after all ordinary
     * policies, whatever order you add them in.  Encode the URL too, or a
     * {@code &} in it starts another parameter of the redirector:
     *
     * <pre>{@code
     * AttributePolicy vetProtocol = new FilterUrlByProtocolAttributePolicy(
     *     Arrays.asList("http", "https"));
     * AttributePolicy redirect = (element, attribute, url) -> {
     *   try {
     *     return "https://example.com/go?u=" + URLEncoder.encode(url, "UTF-8");
     *   } catch (UnsupportedEncodingException ex) {
     *     return null;  // Does not happen, as Java always has UTF-8.
     *   }
     * };
     * new HtmlPolicyBuilder()
     *     .allowElements("a")
     *     .allowAttributes("href")
     *         .matching(vetProtocol)
     *         .matching(redirect)
     *         .onElements("a")
     *     .allowUrlProtocols("https");
     * }</pre>
     * <p>
     * Since the combination fails as soon as one policy rejects, this has no
     * effect on a builder from {@link HtmlPolicyBuilder#disallowAttributes},
     * which already rejects every value.  See that method for how to reject
     * only some.
     *
     * @param attrPolicy must not be null: null is ignored, so it is no
     *     restriction.
     */
    public AttributeBuilder matching(AttributePolicy attrPolicy) {
      this.policy = AttributePolicy.Util.join(this.policy, attrPolicy);
      return this;
    }

    /**
     * Restrict the values allowed by later {@code allow*} calls to those
     * matching the pattern.
     * Multiple calls to {@code matching} are combined to restrict to the
     * intersection of possible matched values.
     * <p>
     * The values come from the input, so the pattern has to cope with long and
     * hostile ones.  Java matches a repeated group such as {@code (?:a|b)*}
     * by recursion, and runs out of stack on a value of a few thousand
     * characters, fewer on a small thread stack; the value is then rejected.
     * Prefer a character class.  A possessive quantifier such as
     * {@code (?:a|b)*+} does not recurse either, but does not go back into a
     * repetition it has matched, so {@code (?:a|ab)*+} does not match
     * {@code ab}.
     */
    public AttributeBuilder matching(Pattern pattern) {
      // These value policies are lambdas rather than anonymous classes on
      // purpose.  An anonymous class here captures the AttributeBuilder, which
      // captures the HtmlPolicyBuilder, so the PolicyFactory it ends up in --
      // typically a static final that lives as long as the JVM -- would keep
      // the whole builder and its intermediate maps reachable.  A lambda that
      // uses only its parameters and locals captures nothing else.
      return matching(
          (elementName, attributeName, value) ->
              pattern.matcher(value).matches() ? value : null);
    }

    /**
     * Restrict the values allowed by later {@code allow*} calls to those
     * matching the given predicate.
     * Multiple calls to {@code matching} are combined to restrict to the
     * intersection of possible matched values.
     */
    public AttributeBuilder matching(Predicate<? super String> filter) {
      // A lambda, not an anonymous class; see matching(Pattern).
      return matching(
          (elementName, attributeName, value) ->
              filter.test(value) ? value : null);
    }

    /**
     * Restrict the values allowed by later {@code allow*} calls to those
     * supplied.
     * Multiple calls to {@code matching} are combined to restrict to the
     * intersection of possible matched values.
     * <p>
     * When {@code ignoreCase} is true the attribute value is lower-cased
     * before it is looked up but {@code allowedValues} is used as given, so
     * the allowed values must already be lower-case; one that is not can
     * never match.
     */
    public AttributeBuilder matching(
        boolean ignoreCase, String... allowedValues) {
      // Not setOf, which throws for a repeated value on Java 10 and later.
      return matching(ignoreCase, new HashSet<>(Arrays.asList(allowedValues)));
    }

    /**
     * Restrict the values allowed by later {@code allow*} calls to those
     * supplied.
     * Multiple calls to {@code matching} are combined to restrict to the
     * intersection of possible matched values.
     * <p>
     * When {@code ignoreCase} is true the attribute value is lower-cased
     * before it is looked up but {@code allowedValues} is used as given, so
     * the allowed values must already be lower-case; one that is not can
     * never match.
     */
    public AttributeBuilder matching(
        boolean ignoreCase, Set<? extends String> allowedValues) {
      Set<String> allowed = j8().setCopyOf(allowedValues);
      // A lambda, not an anonymous class; see matching(Pattern).
      return matching((elementName, attributeName, uncanonValue) -> {
        String value = ignoreCase
            ? Strings.toLowerCase(uncanonValue)
            : uncanonValue;
        return allowed.contains(value) ? value : null;
      });
    }

    /**
     * Allows the given attributes on any elements but filters the
     * attributes' values based on previous calls to {@code matching(...)}.
     * Global attribute policies are applied after element specific policies,
     * except as {@link AttributePolicy.Util#join} says.
     * Be careful of using this with attributes like <code>type</code> which
     * have different meanings on different attributes.
     * Also be careful of allowing globally attributes like <code>href</code>
     * which can have more far-reaching effects on tags like
     * <code>&lt;base&gt;</code> and <code>&lt;link&gt;</code> than on
     * <code>&lt;a&gt;</code> because in the former, they have an effect without
     * user interaction and can change the behavior of the current page.
     */
    @SuppressWarnings("synthetic-access")
    public HtmlPolicyBuilder globally() {
      if (attributeNames.contains("style")) {
        // Make sure styling is sanitized rather than passed through, but do
        // not overrule a schema the caller named, in either order.
        if (HtmlPolicyBuilder.this.stylingPolicySchema == null) {
          allowStyling();
          HtmlPolicyBuilder.this.stylingPolicySchemaIsImplicit = true;
        }
      }
      return HtmlPolicyBuilder.this.allowAttributesGlobally(
          policy, attributeNames);
    }

    /**
     * Allows the named attributes on the given elements but filters the
     * attributes' values based on previous calls to {@code matching(...)}.
     * <p>
     * A {@code style} attribute is vetted against the schema given to
     * {@link HtmlPolicyBuilder#allowStyling(CssSchema)}, which also allows
     * {@code style} on every element, or against {@link CssSchema#DEFAULT}
     * after {@code allowAttributes("style").globally()}; any
     * {@code matching(...)} policies apply too.  Without either, it is vetted
     * by the {@code matching(...)} policies alone, and if there are none, or
     * only {@link AttributePolicy#IDENTITY_ATTRIBUTE_POLICY}, against
     * {@link CssSchema#DEFAULT}.  The builder's own vetting drops every
     * {@code url(...)} unless {@link HtmlPolicyBuilder#allowUrlsInStyles}
     * allows it; absolute URLs also need
     * {@link HtmlPolicyBuilder#allowUrlProtocols}.  To use another schema on
     * these elements only, pass {@link CssSchema#toAttributePolicy} to
     * {@code matching}.  {@link PolicyFactory#and} intersects the default
     * with any style policy of the other factory.
     */
    @SuppressWarnings("synthetic-access")
    public HtmlPolicyBuilder onElements(String... elementNames) {
      List<String> builder = new ArrayList<>();
      for (String elementName : elementNames) {
        builder.add(HtmlLexer.canonicalElementName(elementName));
      }
      return HtmlPolicyBuilder.this.allowAttributesOnElements(
          policy, attributeNames, Collections.unmodifiableList(builder));
    }
  }


  private static final class AttributeNameGuard extends PolicyGuard
      implements AttributePolicy.JoinableAttributePolicy {
    /** Keeps the names that every guard allows. */
    private static final Joinable.JoinStrategy<
        AttributePolicy.JoinableAttributePolicy> INTERSECT = toJoin -> {
          Set<String> common = null;
          for (AttributePolicy.JoinableAttributePolicy p : toJoin) {
            Set<String> names = ((AttributeNameGuard) p).animatable;
            if (common == null) {
              common = new HashSet<>(names);
            } else {
              common.retainAll(names);
            }
          }
          return new AttributeNameGuard(j8().setCopyOf(common));
        };

    private final Set<String> animatable;

    AttributeNameGuard(Set<String> animatable) {
      this.animatable = animatable;
    }

    public @Nullable String apply(
        String elementName, String attributeName, String value) {
      return animatable.contains(value) ? value : null;
    }

    public Joinable.JoinStrategy<AttributePolicy.JoinableAttributePolicy>
    getJoinStrategy() {
      return INTERSECT;
    }

    /**
     * Adds this guard to a policy, by narrowing the guard that ends it if it
     * has one.  Joining the policy again instead would hand an application's
     * join strategy what it returned the first time.
     */
    AttributePolicy addTo(AttributePolicy policy) {
      if (policy instanceof JoinedAttributePolicy) {
        JoinedAttributePolicy joined = (JoinedAttributePolicy) policy;
        List<AttributePolicy> parts = new ArrayList<>(joined.policies);
        int last = parts.size() - 1;
        if (parts.get(last) instanceof AttributeNameGuard) {
          parts.set(last, AttributePolicy.Util.join(parts.get(last), this));
          return new JoinedAttributePolicy(parts, joined);
        }
      }
      return AttributePolicy.Util.join(policy, this);
    }
  }

  private static final class RelsOnLinksPolicy extends PolicyGuard
      implements ElementPolicy.JoinableElementPolicy {
    final Set<String> extra;
    final Set<String> skip;
    /**
     * True on an element other than {@code a}, where this applies only once a
     * custom policy has renamed the element to {@code a}.
     */
    final boolean onlyIfRenamed;
    final List<String> whenTargetPresent;

    static final RelsOnLinksPolicy EMPTY = new RelsOnLinksPolicy(
        j8().setOf(), j8().setOf(), false);

    static RelsOnLinksPolicy create(
        Set<? extends String> extra,
        Set<? extends String> skip,
        boolean onlyIfRenamed) {
      if (extra.isEmpty() && skip.isEmpty() && !onlyIfRenamed) {
        return EMPTY;
      }
      return new RelsOnLinksPolicy(extra, skip, onlyIfRenamed);
    }

    RelsOnLinksPolicy(
        Set<? extends String> extra,
        Set<? extends String> skip,
        boolean onlyIfRenamed) {
      this.onlyIfRenamed = onlyIfRenamed;
      this.extra = j8().setCopyOf(extra);
      this.skip = j8().setCopyOf(skip);
      Set<String> targetOnly = new HashSet<>();
      targetOnly.addAll(DEFAULT_RELS_ON_TARGETTED_LINKS);
      targetOnly.removeAll(extra);
      targetOnly.removeAll(skip);
      this.whenTargetPresent = j8().listCopyOf(targetOnly);
    }

    /**
     * The index of the value of the first attribute with the given name, in
     * any case, or -1.  A custom element policy may add a name in upper case,
     * and the renderer writes it in lower case.
     */
    private static int indexOfAttributeValue(
        String canonAttrName, List<String> attrs) {
      int i = 0;
      for (Iterator<String> it = attrs.iterator(); it.hasNext(); ++i) {
        String s = it.next();
        if ((i & 1) == 0 && canonAttrName.equals(Strings.toLowerCase(s))) {
          return i + 1;
        }
      }
      return -1;
    }

    /**
     * True if attrs has a URL that browsers follow when the element is
     * clicked: {@code href}, or {@code xlink:href} on an SVG link.  Either
     * can be in any case, as above.
     */
    private static boolean hasLinkUrl(List<String> attrs) {
      for (Iterator<String> it = attrs.iterator(); it.hasNext();) {
        String name = Strings.toLowerCase(it.next());
        if ("href".equals(name) || "xlink:href".equals(name)) {
          return true;
        }
        if (it.hasNext()) {
          it.next();  // Skip the value.
        }
      }
      return false;
    }

    /** Browsers treat this as {@code target="_blank"} on an SVG link. */
    private static boolean opensNewWindowAsSvg(List<String> attrs) {
      int show = indexOfAttributeValue("xlink:show", attrs);
      return show >= 0 && attrs.get(show) != null
          // As the renderer will write it.
          && "new".equals(Strings.toLowerCase(Strings.stripHtmlSpaces(
              Encoding.stripBannedCodeunits(attrs.get(show)))));
    }

    public String apply(String elementName, List<String> attrs) {
      if ((!onlyIfRenamed || "a".equals(Strings.toLowerCase(elementName)))
          && hasLinkUrl(attrs)) {
        // It's a link.
        boolean hasTarget = indexOfAttributeValue("target", attrs) >= 0
            || opensNewWindowAsSvg(attrs);
        if (hasTarget || !extra.isEmpty()) {
          int relIndex = indexOfAttributeValue("rel", attrs);
          String relValue;

          if (relIndex < 0 && hasTarget && extra.isEmpty() && skip.isEmpty()) {
            relValue = DEFAULT_RELS_ON_TARGETTED_LINKS_STR;
          } else {
            StringBuilder sb = new StringBuilder();
            Set<String> present = new HashSet<>();
            if (relIndex >= 0) {
              // Preserve values that are not explicitly skipped.
              String rels = attrs.get(relIndex);
              int left = 0, n = rels.length();
              for (int i = 0; i <= n; ++i) {
                if (i == n || Strings.isHtmlSpace(rels.charAt(i))) {
                  if (left < i) {
                    final String rel = rels.substring(left, i);
                    final String lowerCaseRel = Strings.toLowerCase(rel);
                    if ((skip.isEmpty() || !skip.contains(lowerCaseRel)) && !present.contains(lowerCaseRel)) {
                      present.add(lowerCaseRel);
                      sb.append(lowerCaseRel).append(' ');
                    }
                  }
                  left = i + 1;
                }
              }
            }
            for (String s : extra) {
              if (!present.contains(s)) {
                sb.append(s).append(' ');
                present.add(s);
              }
            }
            if (hasTarget) {
              for (String s : whenTargetPresent) {
                if (!present.contains(s)) {
                  sb.append(s).append(' ');
                  present.add(s);
                }
              }
            }
            int sblen = sb.length();
            if (sblen == 0) {
              relValue = "";
            } else {
              // Trim last space.
              relValue = sb.substring(0, sb.length() - 1);
            }
          }
          if (relValue.isEmpty()) {
            if (relIndex >= 0) {
              attrs.subList(relIndex - 1, relIndex + 1).clear();
            }
          } else {
            if (relIndex < 0) {
              attrs.add("rel");
              attrs.add(relValue);
            } else {
              attrs.set(relIndex, relValue);
            }
          }
        }
      }
      return elementName;
    }

    public Joinable.JoinStrategy<JoinableElementPolicy>
    getJoinStrategy() {
      return JoinRelsOnLinksPolicies.INSTANCE;
    }
  }

  static final class JoinRelsOnLinksPolicies
  implements Joinable.JoinStrategy<JoinableElementPolicy> {

    static final JoinRelsOnLinksPolicies INSTANCE
        = new JoinRelsOnLinksPolicies();

    public JoinableElementPolicy join(
        Iterable<? extends JoinableElementPolicy> toJoin) {
      Set<String> extra = new LinkedHashSet<>();
      Set<String> skip = new LinkedHashSet<>();
      boolean onlyIfRenamed = true;
      for (JoinableElementPolicy ep : toJoin) {
        RelsOnLinksPolicy p = (RelsOnLinksPolicy) ep;
        onlyIfRenamed &= p.onlyIfRenamed;
        extra.addAll(p.extra);
        skip.addAll(p.skip);
      }
      extra.removeAll(skip);
      return RelsOnLinksPolicy.create(extra, skip, onlyIfRenamed);
    }
  }
}


/**
 * Given some policy builder state, produces a guard for an HTML attribute
 * that needs extra handling on top of any policy-author-supplied custom
 * attribute policy.
 */
abstract class AttributeGuardMaker {
  abstract AttributePolicy makeGuard(AttributeGuardIntermediates intermediates);

  /**
   * True if the guard drops HTML whitespace around the value, so that the
   * custom attribute policies, which run before it, have to see the value
   * without that whitespace to judge what reaches the output.
   */
  abstract boolean trimsValue();
}

/**
 * A grab bag of state that is useful when coming up with guards for HTML
 * attributes that need extra handling on top of any policy-author-supplied
 * custom attribute policy.
 */
final class AttributeGuardIntermediates {
  final AttributePolicy urlAttributePolicy;
  final AttributePolicy styleUrlPolicy;
  final CssSchema cssSchema;
  /**
   * The names an SVG animation's attributeName may take: attributes the
   * policy allows globally, whatever their value, on every element.
   */
  final Set<String> animatableAttributeNames;

  AttributeGuardIntermediates(
      AttributePolicy urlAttributePolicy,
      AttributePolicy styleUrlPolicy,
      CssSchema cssSchema,
      Set<String> animatableAttributeNames) {
    this.urlAttributePolicy = urlAttributePolicy;
    this.styleUrlPolicy = styleUrlPolicy;
    this.cssSchema = cssSchema;
    this.animatableAttributeNames = animatableAttributeNames;
  }
}
