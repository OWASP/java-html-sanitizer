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
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import javax.annotation.Nullable;
import javax.annotation.concurrent.NotThreadSafe;

import static org.owasp.shim.Java8Shim.j8;

/**
 * A sanitizer policy that applies element and attribute policies to tags.
 */
@TCB
@NotThreadSafe
class ElementAndAttributePolicyBasedSanitizerPolicy
    implements HtmlSanitizer.Policy,
               HtmlSanitizer.PreprocessedPolicy,
               TagBalancingHtmlStreamEventReceiver.TextSuppressionPolicy,
               TagBalancingHtmlStreamEventReceiver.OpenTagOutputPolicy,
               TagBalancingHtmlStreamEventReceiver.PushedOutTablePolicy,
               TagBalancingHtmlStreamEventReceiver.FormPointerPolicy,
               HtmlChangeReporter.AttributelessSkipPolicy,
               HtmlChangeReporter.DroppedTextSource,
               HtmlChangeReporter.DiscardedAttributeSource {
  private static final HtmlElementTables METADATA = HtmlElementTables.get();
  /**
   * Twice the nesting limit of {@link HtmlSanitizer}.  Only a caller that uses
   * the policy without it can have more elements open in the output.
   */
  private static final int MAX_DEPTH_TO_END_OUTPUT = 512;
  final Map<String, ElementAndAttributePolicies> elAndAttrPolicies;
  final Set<String> allowedTextContainers;
  /**
   * Elements in which text is disallowed, from
   * {@link HtmlPolicyBuilder#disallowTextIn}, by the name the author wrote:
   * the rule holds whether the policy keeps, renames or drops the element.
   * Disjoint from {@link #allowedTextContainers}.
   */
  final Set<String> disallowedTextContainers;
  private final HtmlStreamEventReceiver out;
  private final HtmlStreamEventProcessor preprocessor;
  /** Adds rel values to an element that a policy renamed to {@code a}. */
  private final @Nullable ElementPolicy linkGuard;
  /**
   * True to skip textual content.  Used to ignore the content of embedded CDATA
   * content that is not meant to be human-readable.
   * <p>
   * While a document is open, this is the gate {@link #openElementStack}
   * implies.  Text belongs to the nearest enclosing element the policy kept,
   * and is emitted only if that element is an allowed text container under
   * the name the author wrote, and, where the policy emitted it under a name
   * a browser reads literally, under that name too.  A dropped element between
   * the text and that container is not a container in the output, so it does
   * not decide -- unless its content is never meant to be read as text
   * ({@link #SKIPPABLE_ELEMENT_CONTENT}) or text in it was disallowed, either
   * of which suppresses the text.  Outside a document it is true, so stray
   * text is dropped.
   * <p>
   * The gate costs constant time per tag: each push derives the new value from
   * the old one, and {@link #skipTextBeforeOpen} remembers the old one so a
   * pop can restore it.  Re-deriving it by walking the stack would be
   * quadratic on a long run of unknown tags, which the balancer forwards
   * without counting them toward its nesting limit.
   */
  transient boolean skipText = true;
  /**
   * True while an emitted element whose content the renderer writes literally
   * is open.  A nested start tag cannot be emitted in that context, so it must
   * be treated as dropped before it can become a text container in the policy.
   */
  private boolean inKeptLiteralElement;
  /**
   * True while a kept element whose text the renderer emits unescaped, such
   * as {@code <style>}, {@code <script>} or {@code <iframe>}, is open as an
   * allowed text container, so {@link #text} knows to strip the tags the
   * lexer hands over as text.  Maintained like {@link #skipText}.
   */
  private boolean inKeptCdataElement;
  /**
   * The adjusted name of the outermost kept literal-content element, or null
   * outside one.  This accompanies {@link #inKeptCdataElement} so a listener
   * can identify the element whose text the policy filtered.
   */
  private @Nullable String keptCdataElementName;
  /**
   * True while a kept {@code svg} or {@code math} element is open, so that a
   * browser parses the content of every element inside it as markup.
   * Maintained like {@link #skipText}, and in step with the renderer's own
   * count of the same elements, since the renderer sees the tags this policy
   * emits.  {@link #isLiteralContentElement} says why it matters.
   */
  private boolean inForeignContent;
  /** Browser tree-construction context for the tags actually emitted. */
  private HtmlSanitizer.ForeignContentContext outputForeignContent
      = new HtmlSanitizer.ForeignContentContext();
  /**
   * Contexts inside retained, emitted HTML template elements: exact, or
   * unknown from the start where the template's parent context was unknown.
   */
  private final List<HtmlSanitizer.ForeignContentContext>
      outputTemplateForeignContents = new ArrayList<>();
  /** Output depth at each corresponding retained HTML template start. */
  private final IntVector outputTemplateForeignContentDepths = new IntVector();
  /**
   * The last few characters emitted for the kept literal-content element that
   * is open.  Text arrives in chunks, and {@link #stripTags} needs them to see
   * a comment delimiter that removing a tag would otherwise splice together
   * across a chunk boundary.
   */
  private String literalTextTail = "";
  /**
   * Alternating input names and adjusted names of elements opened by the
   * caller, for the input names a close tag can come for: the ones that are
   * not void.  The adjusted name is null where there is nothing to close in
   * the output, because the element was dropped or emitted as a void one.
   */
  private final List<String> openElementStack = new ArrayList<>();
  /**
   * How many entries on {@link #openElementStack} have each input name, as
   * an array of one count, with no key for a name that has none.
   * {@link #closeTag} asks this before it walks the stack for the entry to
   * close.  A walk that finds one also pops everything it passed, so only one
   * that finds none could repeat.
   */
  private Map<String, int[]> openInputNameCounts = new HashMap<>();
  /**
   * Indices into {@link #openElementStack} of the output names that are not
   * null, innermost last: the elements that are open in the output now,
   * which the nesting limit bounds.  The stack also holds an entry for every
   * element that was dropped or whose output was closed early, which it does
   * not bound, so a search for an open output element walks these instead.
   */
  private final IntVector emittedOutputEntries = new IntVector();
  /**
   * The identity of each of them in {@link #outputForeignContent}, or 0 if it
   * did not track the element.
   */
  private final IntVector emittedOutputSerials = new IntVector();
  /**
   * Indices into {@link #openElementStack} of the output names that bound
   * the scope a form start is judged in: table, caption, select, td,
   * template and th, innermost last.  {@link #formStartTagUsesTableRules}
   * walks these instead of the whole stack, which holds an entry for every
   * element the policy dropped and is not bounded by the nesting limit: a run
   * of unclosed unknown tags made every later start tag rescan all of them.
  */
  private final IntVector tableScopeOutputEntries = new IntVector();
  /**
   * Indices of emitted elements that bound the output scope of a form end.
   * Keeping only boundaries makes the retired-form check constant-time even
   * when the logical stack contains an unbounded run of dropped elements.
   */
  private final IntVector formScopeOutputEntries = new IntVector();
  /**
   * Indices into {@link #openElementStack} of the output names that a start
   * tag of a table part, form, template or form control is judged by, one
   * index for each kind, innermost last.  A caller may drive this policy
   * without the tag balancer and so without its nesting limit, and a walk of
   * the open elements at each start tag would then be quadratic.
   */
  private final IntVector tablePartOutputEntries = new IntVector();
  /** The same for what {@link #putsMarkerOnFormattingList} names. */
  private final IntVector markerOutputEntries = new IntVector();
  /** The same for svg and math. */
  private final IntVector foreignRootOutputEntries = new IntVector();
  /** The same for formatting elements. */
  private final IntVector formattingOutputEntries = new IntVector();
  /** The same for forms, in any namespace. */
  private final IntVector formOutputEntries = new IntVector();
  /** The same for templates, in any namespace. */
  private final IntVector templateOutputEntries = new IntVector();
  /** The same for templates that are HTML elements. */
  private final IntVector htmlTemplateOutputEntries = new IntVector();
  /** The same for selects that are HTML elements. */
  private final IntVector htmlSelectOutputEntries = new IntVector();
  /**
   * The same for what decides whether a start tag ends an open item, button,
   * ruby part or heading: what it can end, and what bounds the search.  The
   * innermost entry decides.  Here and below, an {@code svg} or {@code math}
   * root and the tags of the document are left out, since a browser has closed
   * or ignored them.  See {@link #isOpenOnlyInOutput}.
   */
  private final IntVector itemScopeOutputEntries = new IntVector();
  /** The same for a button. */
  private final IntVector buttonScopeOutputEntries = new IntVector();
  /** The same for a link. */
  private final IntVector linkScopeOutputEntries = new IntVector();
  /** The same for a nobr. */
  private final IntVector nobrScopeOutputEntries = new IntVector();
  /** The same for a part of a ruby. */
  private final IntVector rubyScopeOutputEntries = new IntVector();
  /**
   * The same for a paragraph.  Another element whose start tag ended the one
   * around it already bounds the search too.
   */
  private final IntVector paragraphScopeOutputEntries = new IntVector();
  /** The same for a heading: these without the paragraphs. */
  private final IntVector headingScopeOutputEntries = new IntVector();
  /** The same for any element. */
  private final IntVector contentOutputEntries = new IntVector();
  /** Those of them that are neither formatting nor special in a browser. */
  private final IntVector ordinaryOutputEntries = new IntVector();
  /** Those of them that are special only in some browsers. */
  private final IntVector dialogOutputEntries = new IntVector();
  /**
   * The same for tables that are HTML elements, and what a table can be in
   * inside another one.
   */
  private final IntVector tableOrCellOutputEntries = new IntVector();
  /** Parts of a table with no table around, which a browser ignores. */
  private final IntVector partWithoutTableOutputEntries = new IntVector();
  /**
   * The same for elements of SVG and MathML other than roots and integration
   * points, and for HTML elements that have the name of one.
   */
  private final IntVector foreignContentOutputEntries = new IntVector();
  /** The same for lists. */
  private final IntVector listOutputEntries = new IntVector();
  /**
   * The outermost element, if any, that the end tag of an {@code svg} or
   * {@code math} in it has ended in a browser, but not in the output.
   */
  private final IntVector endedByAnotherOutputEntries = new IntVector();
  /** Dropped elements that hide their text, except for the innermost entry. */
  private final IntVector hiddenTextEntries = new IntVector();
  /** Every index of entries on {@link #openElementStack}. */
  private final IntVector[] outputEntryIndexes = {
    emittedOutputEntries, tableScopeOutputEntries, formScopeOutputEntries,
    tablePartOutputEntries, markerOutputEntries, foreignRootOutputEntries,
    formattingOutputEntries, formOutputEntries, templateOutputEntries,
    htmlTemplateOutputEntries, htmlSelectOutputEntries,
    itemScopeOutputEntries, buttonScopeOutputEntries, linkScopeOutputEntries,
    nobrScopeOutputEntries, rubyScopeOutputEntries,
    paragraphScopeOutputEntries, headingScopeOutputEntries,
    contentOutputEntries, ordinaryOutputEntries, listOutputEntries,
    tableOrCellOutputEntries, foreignContentOutputEntries,
    endedByAnotherOutputEntries, partWithoutTableOutputEntries,
    hiddenTextEntries, dialogOutputEntries,
  };
  /** Those that bound a search for what a start tag ends. */
  private final IntVector[] searchScopes = {
    itemScopeOutputEntries, buttonScopeOutputEntries, linkScopeOutputEntries,
    nobrScopeOutputEntries, rubyScopeOutputEntries, paragraphScopeOutputEntries,
    headingScopeOutputEntries, contentOutputEntries, ordinaryOutputEntries,
  };
  /**
   * Bit {@code k} is the value {@link #skipText} had before the {@code k}-th
   * element on {@link #openElementStack} was pushed, so that popping back to
   * {@code k} elements restores it.
   */
  private final FlagVector skipTextBeforeOpen = new FlagVector();
  /** The same for {@link #inKeptLiteralElement}. */
  private final FlagVector inKeptLiteralBeforeOpen = new FlagVector();
  /** The value of {@link #suppressOutputAndContent} before each open. */
  private final FlagVector suppressOutputAndContentBeforeOpen = new FlagVector();
  /** True inside a subtree the balancer cannot serialize safely. */
  private transient boolean suppressOutputAndContent;
  /** The same for {@link #inKeptCdataElement}. */
  private final FlagVector inKeptCdataBeforeOpen = new FlagVector();
  /** The same for {@link #inForeignContent}. */
  private final FlagVector inForeignContentBeforeOpen = new FlagVector();
  /** Whether each emitted, stacked output element is in SVG or MathML. */
  private final FlagVector outputElementInForeignContent = new FlagVector();
  /**
   * The same, but judged by names alone where the context is unknown, so true
   * for each element that a browser may have in SVG or MathML.
   */
  private final FlagVector outputElementMayBeForeign = new FlagVector();
  /** Which of those are in SVG and not in MathML, by the names around them. */
  private final FlagVector outputElementMayBeSvg = new FlagVector();
  /** Which of those are integration points, in which a browser reads HTML. */
  private final FlagVector outputElementMayHoldHtml = new FlagVector();
  /** The open templates that a browser may have closed, if they were in SVG. */
  private final FlagVector outputTemplateMayBeClosed = new FlagVector();
  /**
   * HTML elements whose content a browser reads as text up to the first end
   * tag of the same name, in any case: the raw-text and RCDATA elements,
   * noembed and noframes, which the sanitizer reads as markup but a browser
   * reads as text, and noscript, which a browser reads as text when
   * scripting is on.
   */
  private static final String[] TEXT_CONTENT_ELEMENT_NAMES = {
    "iframe", "noembed", "noframes", "noscript", "plaintext", "script",
    "style", "textarea", "title", "xmp",
  };
  /**
   * How many of each of {@link #TEXT_CONTENT_ELEMENT_NAMES} are open in the
   * output as HTML elements.
   */
  private final int[] openTextContentElements =
      new int[TEXT_CONTENT_ELEMENT_NAMES.length];
  /** The same for {@link #keptCdataElementName}; entries may be null. */
  private final List<String> keptCdataNameBeforeOpen = new ArrayList<>();
  /**
   * True if {@link #out} is the library's own renderer, possibly behind
   * {@link HtmlStreamEventReceiverWrapper} decorators, so that what it escapes
   * and the names it writes are known.  See {@link #isLiteralContentElement},
   * {@link #applyPolicies} and {@link #processOutputStartTag}.
   */
  private final boolean outIsLibraryRenderer;

  /** Told about filtered literal content; null while nobody is listening. */
  private @Nullable HtmlStreamRenderer.DroppedTextListener droppedTextListener;
  /** Told exactly which input attributes an attribute policy rejects. */
  private @Nullable HtmlChangeReporter.DiscardedAttributeListener
      discardedAttributeListener;
  /** The output name, if any, produced by the most recent open-tag call. */
  private transient @Nullable String outputElementNameForLastOpenTag;
  /** Whether that element was inserted using SVG or MathML rules. */
  private transient boolean outputElementForLastOpenTagUsedForeignContentRules;
  /** Whether the most recent open closed a previously emitted HTML select. */
  private transient boolean outputSelectRetiredForLastOpenTag;
  /** Whether that output select was also the matching logical input select. */
  private transient boolean inputSelectRetiredForLastOpenTag;
  /** What some elements without attributes come out as, empty for nothing. */
  private final transient Map<String, Optional<String>> plainOutputNames =
      new HashMap<>();
  /** Number of non-void elements currently open in the emitted event stream. */
  private transient int outputNestingDepth;
  /** Innermost non-void element currently open in the emitted event stream. */
  private transient @Nullable String outputContainerElementName;
  /** Output container before each logical entry on {@link #openElementStack}. */
  private final List<String> outputContainerBeforeOpen = new ArrayList<>();
  private transient boolean reopenedTableWasRenamed;
  /** Policy result prepared so output table context can be balanced first. */
  private transient @Nullable String preparedElementName;
  private transient @Nullable List<String> preparedElementAttrs;
  private transient @Nullable ElementAndAttributePolicies preparedPolicies;
  private transient @Nullable String preparedAdjustedElementName;
  private transient boolean preparedSkippedAsAttributeless;
  /**
   * Input-name index of the logical form whose serialized start was popped by
   * the in-table rule in a table the balancer implied, or -1.  This is a real
   * stack entry: the ordinary saved text gate applies in constant time.
   */
  private transient int retiredFormInputIndex = -1;
  /** Whether retained output formatting supplies the current text gate. */
  private transient boolean retiredFormDefersToOutputFormatting;

  ElementAndAttributePolicyBasedSanitizerPolicy(
      HtmlStreamEventReceiver out,
      Map<String, ElementAndAttributePolicies> elAndAttrPolicies,
      Set<String> allowedTextContainers,
      Set<String> disallowedTextContainers,
      HtmlStreamEventProcessor preprocessor) {
    this.out = out;
    this.preprocessor = preprocessor;
    this.elAndAttrPolicies = j8().mapCopyOf(elAndAttrPolicies);
    this.linkGuard = HtmlPolicyBuilder.linkGuard(elAndAttrPolicies);
    this.allowedTextContainers = j8().setCopyOf(allowedTextContainers);
    this.disallowedTextContainers = j8().setCopyOf(disallowedTextContainers);
    HtmlStreamEventReceiver sink = out;
    while (sink instanceof HtmlStreamEventReceiverWrapper) {
      sink = ((HtmlStreamEventReceiverWrapper) sink).underlying;
    }
    this.outIsLibraryRenderer = sink instanceof HtmlStreamRenderer;
  }

  public HtmlStreamEventProcessor preprocessor() {
    return preprocessor;
  }

  /**
   * Elements whose own text the policy does not surface when it drops them:
   * script and style source, and fallback or metadata content that a browser
   * would hide in place.  Children the policy keeps still render.  The tag
   * balancer consults this list too, for start tags it drops at the nesting
   * limit before the policy sees them.
   */
  static final Set<String> SKIPPABLE_ELEMENT_CONTENT
      = j8().setOf(
          "script", "style", "noscript", "nostyle", "noembed", "noframes",
          "iframe", "object", "frame", "frameset", "title");

  /**
   * True after {@link #openTag} allowed the element but emitted no tag
   * because no attribute survived and the element is skipped when it has
   * none.  {@link HtmlChangeReporter} asks, so that it can report the
   * rejected attributes as the policy's doing rather than the element's.
   */
  private transient boolean skippedLastTagAsAttributeless;

  /**
   * Whether the output holds something that can make a browser close a table
   * cell or a table that the output still has open: a template, or a misplaced
   * table part, such as one in an svg in a cell.
   */
  private transient boolean tablesMayNotNest;

  public void openDocument() {
    skipText = false;
    tablesMayNotNest = false;
    inKeptLiteralElement = false;
    suppressOutputAndContent = false;
    inKeptCdataElement = false;
    keptCdataElementName = null;
    inForeignContent = false;
    outputForeignContent = new HtmlSanitizer.ForeignContentContext();
    Arrays.fill(openTextContentElements, 0);
    outputTemplateForeignContents.clear();
    outputTemplateForeignContentDepths.clear();
    literalTextTail = "";
    droppedTextListener = null;
    discardedAttributeListener = null;
    outputElementNameForLastOpenTag = null;
    outputElementForLastOpenTagUsedForeignContentRules = false;
    outputSelectRetiredForLastOpenTag = false;
    inputSelectRetiredForLastOpenTag = false;
    outputNestingDepth = 0;
    outputContainerElementName = null;
    clearPreparedFormStart();
    retiredFormInputIndex = -1;
    retiredFormDefersToOutputFormatting = false;
    skippedLastTagAsAttributeless = false;
    reopenedTableWasRenamed = false;
    openElementStack.clear();
    // Not cleared, which takes as long as the largest it has been.
    openInputNameCounts = new HashMap<>();
    for (IntVector index : outputEntryIndexes) { index.clear(); }
    emittedOutputSerials.clear();
    skipTextBeforeOpen.clear();
    inKeptLiteralBeforeOpen.clear();
    suppressOutputAndContentBeforeOpen.clear();
    inKeptCdataBeforeOpen.clear();
    inForeignContentBeforeOpen.clear();
    outputElementInForeignContent.clear();
    outputElementMayBeForeign.clear();
    outputElementMayBeSvg.clear();
    outputElementMayHoldHtml.clear();
    outputTemplateMayBeClosed.clear();
    outputContainerBeforeOpen.clear();
    keptCdataNameBeforeOpen.clear();
    out.openDocument();
  }

  public void closeDocument() {
    for (int i = openElementStack.size() - 1; i >= 0; i -= 2) {
      String tagNameToClose = openElementStack.get(i);
      if (tagNameToClose != null) {
        closeOutputElement(tagNameToClose, i);
      }
    }
    openElementStack.clear();
    // Not cleared, which takes as long as the largest it has been.
    openInputNameCounts = new HashMap<>();
    for (IntVector index : outputEntryIndexes) { index.clear(); }
    emittedOutputSerials.clear();
    skipTextBeforeOpen.clear();
    inKeptLiteralBeforeOpen.clear();
    suppressOutputAndContentBeforeOpen.clear();
    inKeptCdataBeforeOpen.clear();
    inForeignContentBeforeOpen.clear();
    outputElementInForeignContent.clear();
    outputElementMayBeForeign.clear();
    outputElementMayBeSvg.clear();
    outputElementMayHoldHtml.clear();
    outputTemplateMayBeClosed.clear();
    keptCdataNameBeforeOpen.clear();
    skipText = true;
    inKeptLiteralElement = false;
    suppressOutputAndContent = false;
    inKeptCdataElement = false;
    keptCdataElementName = null;
    inForeignContent = false;
    outputElementNameForLastOpenTag = null;
    outputElementForLastOpenTagUsedForeignContentRules = false;
    outputSelectRetiredForLastOpenTag = false;
    inputSelectRetiredForLastOpenTag = false;
    outputNestingDepth = 0;
    outputContainerElementName = null;
    outputContainerBeforeOpen.clear();
    clearPreparedFormStart();
    retiredFormInputIndex = -1;
    retiredFormDefersToOutputFormatting = false;
    reopenedTableWasRenamed = false;
    outputTemplateForeignContents.clear();
    outputTemplateForeignContentDepths.clear();
    out.closeDocument();
  }

  public void reportDroppedTextTo(
      @Nullable HtmlStreamRenderer.DroppedTextListener listener) {
    this.droppedTextListener = listener;
  }

  public void reportDiscardedAttributesTo(
      @Nullable HtmlChangeReporter.DiscardedAttributeListener listener) {
    this.discardedAttributeListener = listener;
  }

  public @Nullable String outputElementNameForLastOpenTag() {
    return outputElementNameForLastOpenTag;
  }

  public boolean outputElementForLastOpenTagUsedForeignContentRules() {
    return outputElementForLastOpenTagUsedForeignContentRules;
  }

  public boolean outputSelectRetiredForLastOpenTag() {
    return outputSelectRetiredForLastOpenTag;
  }

  public boolean inputSelectRetiredForLastOpenTag() {
    return inputSelectRetiredForLastOpenTag;
  }

  public boolean hasOpenHtmlOutputSelect() {
    // A retained HTML template bounds the scope of the select below it.
    return innermost(htmlSelectOutputEntries)
        > innermost(htmlTemplateOutputEntries);
  }

  public boolean hasOpenHtmlOutputListItem() {
    return hasOpenHtmlOutputElement("li");
  }

  public boolean hasOpenHtmlOutputList() {
    return hasOpenHtmlOutputElement("ol")
        || hasOpenHtmlOutputElement("ul");
  }

  private boolean hasOpenHtmlOutputElement(String elementName) {
    @Nullable String outputContainer = outputContainerElementName;
    for (int k = emittedOutputEntries.size();
         --k >= 0 && outputContainer != null;) {
      int i = emittedOutputEntries.get(k);
      if (!outputContainer.equals(openElementStack.get(i))) { continue; }
      if (!outputElementInForeignContent.get(i / 2)
          && elementName.equals(outputContainer)) {
        return true;
      }
      outputContainer = outputContainerBeforeOpen.get(i / 2);
    }
    return false;
  }

  public int outputNestingDepth() {
    return suppressOutputAndContent
        ? Math.max(outputNestingDepth, openElementStack.size() / 2)
        : outputNestingDepth;
  }

  public @Nullable String outputContainerElementName() {
    return outputContainerElementName;
  }

  public boolean supportsPushedOutTableOperations() { return true; }

  public boolean hasCustomElementPolicy(String elementName) {
    ElementAndAttributePolicies policies = elAndAttrPolicies.get(elementName);
    return policies != null && policies.hasCustomElementPolicy;
  }

  public boolean keepsElementAsItself(String elementName) {
    ElementAndAttributePolicies policies = elAndAttrPolicies.get(elementName);
    return policies != null && !policies.hasCustomElementPolicy
        && policies.elPolicy != ElementPolicy.REJECT_ALL_ELEMENT_POLICY;
  }

  public boolean keepsElementWithoutAttributes(String elementName) {
    return keepsElementAsItself(elementName)
        && !elAndAttrPolicies.get(elementName)
            .htmlTagSkipType.skipAvailability();
  }

  public @Nullable String plainOutputName(String elementName) {
    Optional<String> known = plainOutputNames.get(elementName);
    if (known == null) {
      ElementAndAttributePolicies policies = elAndAttrPolicies.get(elementName);
      List<String> attrs = new ArrayList<>();
      String outputName = policies != null
          ? policies.applyElementPolicy(attrs) : null;
      known = outputName == null
          || attrs.isEmpty() && policies.htmlTagSkipType.skipAvailability()
          ? Optional.empty()
          : Optional.of(HtmlLexer.canonicalElementName(outputName));
      plainOutputNames.put(elementName, known);
    }
    return known.orElse(null);
  }

  public boolean itemCouldEndOneAroundTheOutput() {
    // The item ends the elements of SVG and MathML that it is in, and a p with
    // a noscript in it.
    for (int k = itemScopeOutputEntries.size(); --k >= 0;) {
      int i = itemScopeOutputEntries.get(k);
      if (outputElementMayBeForeign.get(i / 2)
          ? outputElementMayHoldHtml.get(i / 2)
          : !"noscript".equals(openElementStack.get(i))) {
        return false;
      }
    }
    return true;
  }

  public boolean innermostOutputElementMayBeForeign() {
    return !emittedOutputEntries.isEmpty()
        && outputElementMayBeForeign.get(innermost(emittedOutputEntries) / 2);
  }

  public boolean isListClosedOnlyInOutput() {
    if (listOutputEntries.size() != 0) { return false; }
    boolean isInList = false;
    for (String list : new String[] {"ol", "ul"}) {
      int[] count = openInputNameCounts.get(list);
      if (count == null || count[0] == 0) { continue; }
      if (!keepsElementWithoutAttributes(list)) { return false; }
      isInList = true;
    }
    return isInList;
  }

  public boolean hasOpenOutputTablePart() {
    return hasHtmlElementIn(tablePartOutputEntries);
  }

  public boolean isDirectlyInCell() {
    int i = innermost(tableOrCellOutputEntries);
    if (i < 0) { return false; }
    String name = openElementStack.get(i);
    return "td".equals(name) || "th".equals(name) || "caption".equals(name);
  }

  public boolean hasOpenHtmlOutputTemplate() {
    return hasHtmlElementIn(htmlTemplateOutputEntries);
  }

  /** Whether an indexed element is surely open, and none of SVG or MathML. */
  private boolean hasHtmlElementIn(IntVector index) {
    for (int k = index.size(); --k >= 0;) {
      int depth = index.get(k) / 2;
      if (!outputElementInForeignContent.get(depth)
          && !outputElementMayBeForeign.get(depth)
          && !outputTemplateMayBeClosed.get(depth)) {
        return true;
      }
    }
    return false;
  }

  public boolean formStartTagUsesTableRules() {
    // Only the indexed names can decide this; every other entry, dropped or
    // not, is skipped, so the walk is bounded by the emitted depth rather
    // than by the number of elements the policy dropped.
    for (int k = tableScopeOutputEntries.size(); --k >= 0;) {
      int i = tableScopeOutputEntries.get(k);
      String adjustedElementName = openElementStack.get(i);
      if ("table".equals(adjustedElementName)) { return true; }
      if (outputElementInForeignContent.get(i / 2)) { continue; }
      return false;
    }
    return false;
  }

  public boolean outputFormElementPointerIsSet() {
    return outputForeignContent.formElementPointerIsSet();
  }

  public void openRetiredFormTextContext() {
    if (retiredFormInputIndex >= 0
        || !disallowedTextContainers.contains("form")) {
      return;
    }
    deferOpenTag("form");
    retiredFormInputIndex = openElementStack.size() - 2;
    deferRetiredFormToOutputFormatting();
  }

  /** Lets retained formatting around the fostered text apply its own gate. */
  private void deferRetiredFormToOutputFormatting() {
    int inputIndex = retiredFormInputIndex;
    if (inputIndex < 0) { return; }
    int depth = inputIndex / 2;
    @Nullable String outputContainer = outputContainerBeforeOpen.get(depth);
    if (outputContainer == null
        || !METADATA.resumable(METADATA.indexForName(
            HtmlLexer.canonicalElementName(outputContainer)))) {
      retiredFormDefersToOutputFormatting = false;
      return;
    }
    // Formatting that surrounds the implied table also surrounds its
    // foster-parented text in the serialized output.  Its own text policy is
    // therefore nearer than the logical form until that formatting closes.
    skipText = skipTextBeforeOpen.get(depth);
    retiredFormDefersToOutputFormatting = true;
  }

  public boolean pushOutTableAroundRetiredForm() {
    if (retiredFormInputIndex < 0
        || retiredFormInputIndex != openElementStack.size() - 2) {
      return false;
    }
    int tableInputIndex = -1;
    for (int k = tableScopeOutputEntries.size(); --k >= 0;) {
      int adjustedIndex = tableScopeOutputEntries.get(k);
      if (adjustedIndex >= retiredFormInputIndex) { continue; }
      if (outputElementInForeignContent.get(adjustedIndex / 2)) { continue; }
      String adjustedElementName = openElementStack.get(adjustedIndex);
      if ("table".equals(adjustedElementName)) {
        tableInputIndex = adjustedIndex - 1;
      }
      break;
    }
    if (tableInputIndex < 0) { return false; }
    // Closing the synthetic output table is not an input ancestor close: the
    // browser never opened that table.  Move the form's logical entry beside
    // it so the existing stack gate judges the foster-parented content.
    closeStackFromInputIndex(tableInputIndex);
    deferOpenTag("form");
    retiredFormInputIndex = openElementStack.size() - 2;
    deferRetiredFormToOutputFormatting();
    return true;
  }

  public boolean closeRetiredFormTextContext() {
    int inputIndex = retiredFormInputIndex;
    if (inputIndex < 0 || inputIndex + 1 >= openElementStack.size()
        || !"form".equals(openElementStack.get(inputIndex))
        || openElementStack.get(inputIndex + 1) != null) {
      retiredFormInputIndex = -1;
      retiredFormDefersToOutputFormatting = false;
      return false;
    }
    int depth = inputIndex / 2;
    int depthCount = openElementStack.size() / 2;
    boolean outerSkipText = skipTextBeforeOpen.get(depth);
    forgetInputNamesFrom(inputIndex, inputIndex + 2);
    openElementStack.remove(inputIndex + 1);
    openElementStack.remove(inputIndex);
    keptCdataNameBeforeOpen.remove(depth);
    outputContainerBeforeOpen.remove(depth);
    removeBitAt(skipTextBeforeOpen, depth, depthCount);
    removeBitAt(inKeptLiteralBeforeOpen, depth, depthCount);
    removeBitAt(suppressOutputAndContentBeforeOpen, depth, depthCount);
    removeBitAt(inKeptCdataBeforeOpen, depth, depthCount);
    removeBitAt(inForeignContentBeforeOpen, depth, depthCount);
    removeBitAt(outputElementInForeignContent, depth, depthCount);
    removeBitAt(outputElementMayBeForeign, depth, depthCount);
    removeBitAt(outputElementMayBeSvg, depth, depthCount);
    removeBitAt(outputElementMayHoldHtml, depth, depthCount);
    removeBitAt(outputTemplateMayBeClosed, depth, depthCount);
    while (innermost(hiddenTextEntries) > inputIndex) {
      hiddenTextEntries.removeLast();
    }
    for (IntVector index : outputEntryIndexes) {
      shiftIndexedEntriesDown(index, inputIndex);
    }
    if (depth == depthCount - 1) {
      skipText = outerSkipText;
    } else {
      // The direct child's saved parent gate included the form.  It now
      // restores the gate that preceded the form when that child closes.
      skipTextBeforeOpen.set(depth, outerSkipText);
    }
    noteHiddenTextFrom(depth - 1);
    retiredFormInputIndex = -1;
    retiredFormDefersToOutputFormatting = false;
    return true;
  }

  /** Finds again which of the entries from the depth on hide their text. */
  private void noteHiddenTextFrom(int depth) {
    int i = 2 * Math.max(0, depth) + 1;
    while (innermost(hiddenTextEntries) >= i) {
      hiddenTextEntries.removeLast();
    }
    for (int n = openElementStack.size(); i + 2 < n; i += 2) {
      if (openElementStack.get(i) == null
          && skipTextBeforeOpen.get(i / 2 + 1)) {
        hiddenTextEntries.add(i);
      }
    }
  }

  public boolean hasRetiredFormTextContext() {
    return retiredFormInputIndex >= 0;
  }

  public boolean retiredFormTextContextAllowsEndTag() {
    return retiredFormInputIndex < 0 || formScopeOutputEntries.isEmpty()
        || formScopeOutputEntries.getLast() < retiredFormInputIndex;
  }

  /**
   * Adjusts an index of output names for the removal of the entry whose input
   * name was at {@code inputIndex}.  That entry had no output name, so it is
   * not in {@code entries}, which are in ascending order.
   */
  private static void shiftIndexedEntriesDown(
      IntVector entries, int inputIndex) {
    for (int k = entries.size(); --k >= 0;) {
      int adjustedIndex = entries.get(k);
      if (adjustedIndex <= inputIndex) { break; }
      entries.set(k, adjustedIndex - 2);
    }
  }

  /** Removes one logical depth from a parallel stack bit set. */
  private static void removeBitAt(FlagVector bits, int index, int size) {
    for (int i = index; i + 1 < size; ++i) {
      bits.set(i, bits.get(i + 1));
    }
    bits.clear(size - 1);
  }

  public boolean retireOutputSelectForHtmlStart() {
    inputSelectRetiredForLastOpenTag = false;
    if (!hasOpenHtmlOutputSelect()) { return false; }
    int inputNameIndex = innermost(htmlSelectOutputEntries) - 1;
    if ("select".equals(openElementStack.get(inputNameIndex))) {
      closeStackFromInputIndex(inputNameIndex);
      inputSelectRetiredForLastOpenTag = true;
    } else {
      retireOutputSuffixKeepingLogical(inputNameIndex);
    }
    return true;
  }

  public boolean retireOutputTableForForm(boolean allowInputTable) {
    int n = openElementStack.size();
    int tableInputIndex = -1;
    for (int k = emittedOutputEntries.size(); --k >= 0;) {
      int i = emittedOutputEntries.get(k);
      String adjustedElementName = openElementStack.get(i);
      if ("table".equals(adjustedElementName)) {
        if (!allowInputTable
            && "table".equals(openElementStack.get(i - 1))) {
          return false;
        }
        tableInputIndex = i - 1;
        break;
      }
      if (!outputElementInForeignContent.get(i / 2)
          && ("caption".equals(adjustedElementName)
              || "select".equals(adjustedElementName)
              || "td".equals(adjustedElementName)
              || "template".equals(adjustedElementName)
              || "th".equals(adjustedElementName))) {
        return false;
      }
    }
    if (tableInputIndex < 0) { return false; }
    List<String> logicalDescendants = new ArrayList<>();
    List<Boolean> descendantSuppression = new ArrayList<>();
    for (int i = tableInputIndex + 2; i < n; i += 2) {
      logicalDescendants.add(openElementStack.get(i));
      descendantSuppression.add(suppressionAfterOpen(i / 2, n / 2));
    }
    if ("table".equals(openElementStack.get(tableInputIndex))) {
      retireInputTableAtIndex(tableInputIndex);
    } else {
      closeStackFromInputIndex(tableInputIndex);
    }
    for (int i = 0; i < logicalDescendants.size(); ++i) {
      deferOpenTag(logicalDescendants.get(i));
      suppressOutputAndContent = descendantSuppression.get(i);
      if (suppressOutputAndContent) { skipText = true; }
    }
    return true;
  }

  /** Closes an input table's output while keeping a dropped logical entry. */
  private void retireInputTableAtIndex(int tableInputIndex) {
    int n = openElementStack.size();
    int tableDepth = tableInputIndex / 2;
    int descendantDepth = tableDepth + 1;
    boolean hasDescendant = tableInputIndex + 2 < n;
    // The table's output closes here and its entry stays as a dropped
    // element, so text that then arrives inside that entry lands beside the
    // table in the output.  The gate in force before the table decides, as
    // for any dropped element.  The table's own gate, which never admits
    // text, silently deleted that text.
    boolean tableSkipText = skipTextBeforeOpen.get(tableDepth)
        || suppressesTextWhenDropped(openElementStack.get(tableInputIndex));
    boolean tableSuppressOutputAndContent = hasDescendant
        ? suppressOutputAndContentBeforeOpen.get(descendantDepth)
        : suppressOutputAndContent;
    boolean tableInKeptLiteral = hasDescendant
        ? inKeptLiteralBeforeOpen.get(descendantDepth)
        : inKeptLiteralElement;
    boolean tableInKeptCdata = hasDescendant
        ? inKeptCdataBeforeOpen.get(descendantDepth) : inKeptCdataElement;
    boolean tableInForeignContent = hasDescendant
        ? inForeignContentBeforeOpen.get(descendantDepth) : inForeignContent;
    @Nullable String tableKeptCdataName = hasDescendant
        ? keptCdataNameBeforeOpen.get(descendantDepth)
        : keptCdataElementName;
    for (int j = n - 1; j > tableInputIndex; j -= 2) {
      String tagNameToClose = openElementStack.get(j);
      if (tagNameToClose != null) {
        closeOutputElement(tagNameToClose, j);
      }
    }
    forgetInputNamesFrom(tableInputIndex + 2, n);
    openElementStack.subList(tableInputIndex + 2, n).clear();
    openElementStack.set(tableInputIndex + 1, null);
    forgetIndexedOutputEntriesFrom(tableInputIndex + 1);
    outputElementInForeignContent.clear(tableDepth, n / 2);
    outputElementMayBeForeign.clear(tableDepth, n / 2);
    outputElementMayBeSvg.clear(tableDepth, n / 2);
    outputElementMayHoldHtml.clear(tableDepth, n / 2);
    outputTemplateMayBeClosed.clear(tableDepth, n / 2);
    skipText = tableSkipText;
    suppressOutputAndContent = tableSuppressOutputAndContent;
    if (suppressOutputAndContent) { skipText = true; }
    suppressOutputAndContentBeforeOpen.clear(descendantDepth, n / 2);
    inKeptLiteralElement = tableInKeptLiteral;
    inKeptLiteralBeforeOpen.clear(descendantDepth, n / 2);
    inKeptCdataElement = tableInKeptCdata;
    inForeignContent = tableInForeignContent;
    keptCdataElementName = tableKeptCdataName;
    outputContainerElementName = outputContainerBeforeOpen.get(tableDepth);
    outputContainerBeforeOpen.subList(
        descendantDepth, outputContainerBeforeOpen.size()).clear();
    keptCdataNameBeforeOpen.subList(
        descendantDepth, keptCdataNameBeforeOpen.size()).clear();
  }

  public boolean prepareForFormStart(List<String> attrs) {
    prepareForStartTag("form", attrs);
    return preparedFormStartWillEmitAsHtml();
  }

  public boolean isInKeptLiteralElement() {
    return inKeptLiteralElement;
  }

  public boolean preparedFormStartWillEmitAsHtml() {
    return "form".equals(preparedAdjustedElementName)
        && !preparedSkippedAsAttributeless
        && !outputForeignContent.startTagUsesForeignContentRules(
            preparedAdjustedElementName, preparedElementAttrs)
        && !hasOpenOutputTemplateBelow(openElementStack.size());
  }

  public @Nullable String prepareForStartTag(
      String elementName, List<String> attrs) {
    outputSelectRetiredForLastOpenTag = false;
    inputSelectRetiredForLastOpenTag = false;
    if (preparedElementAttrs != null) {
      throw new IllegalStateException("A start tag is already prepared");
    }
    ElementAndAttributePolicies policies = elAndAttrPolicies.get(elementName);
    String adjustedElementName = applyPolicies(elementName, attrs, policies);
    boolean skippedAsAttributeless = adjustedElementName != null
        && attrs.isEmpty()
        && policies.htmlTagSkipType.skipAvailability();
    preparedElementName = elementName;
    preparedElementAttrs = attrs;
    preparedPolicies = policies;
    preparedAdjustedElementName = adjustedElementName;
    preparedSkippedAsAttributeless = skippedAsAttributeless;
    return !skippedAsAttributeless ? adjustedElementName : null;
  }

  public @Nullable String outputNameForStartTag(
      String elementName, List<String> attrs) {
    if (preparedElementAttrs == null) {
      return prepareForStartTag(elementName, attrs);
    }
    return elementName.equals(preparedElementName)
        && attrs == preparedElementAttrs && !preparedSkippedAsAttributeless
        ? preparedAdjustedElementName : null;
  }

  public boolean keepsStartTag(String elementName, List<String> attrs) {
    if (preparedElementAttrs != null && preparedElementAttrs == attrs) {
      return preparedAdjustedElementName != null
          && !preparedSkippedAsAttributeless;
    }
    ElementAndAttributePolicies policies = elAndAttrPolicies.get(elementName);
    if (policies == null || keepsElementWithoutAttributes(elementName)) {
      return policies != null;
    }
    List<String> copy = new ArrayList<>(attrs);
    HtmlChangeReporter.DiscardedAttributeListener listener =
        discardedAttributeListener;
    // The tag itself comes later.
    discardedAttributeListener = null;
    try {
      return applyPolicies(elementName, copy, policies) != null
          && !(copy.isEmpty() && policies.htmlTagSkipType.skipAvailability());
    } finally {
      discardedAttributeListener = listener;
    }
  }

  public void discardPreparedFormStart() {
    clearPreparedFormStart();
  }

  public boolean startTagIsForeignInOutput(
      String elementName, List<String> attrs) {
    return startTagUsesOutputForeignContentRules(elementName, attrs);
  }

  public boolean isOutputInForeignContent() {
    return outputForeignContent.isInForeignContent();
  }

  public @Nullable String outputForeignContentRootName() {
    return outputForeignContent.outermostForeignElementName();
  }

  public boolean outputStartTagUsesForeignContentRules(
      String elementName, List<String> attrs) {
    return outputForeignContent.startTagUsesForeignContentRules(
        elementName, attrs);
  }

  /** Whether this start would be foreign in retained HTML template contents. */
  public boolean outputTemplateStartTagUsesForeignContentRules(
      String elementName, List<String> attrs) {
    HtmlSanitizer.ForeignContentContext context =
        currentOutputTemplateForeignContent();
    return context != null
        && context.startTagUsesForeignContentRules(elementName, attrs);
  }

  private @Nullable HtmlSanitizer.ForeignContentContext
      currentOutputTemplateForeignContent() {
    int n = outputTemplateForeignContents.size();
    return n != 0 ? outputTemplateForeignContents.get(n - 1) : null;
  }

  /** Whether a retained input template starts an actual HTML template. */
  private boolean opensHtmlOutputTemplate(
      String inputElementName, String adjustedElementName,
      List<String> attrs) {
    if (!"template".equals(inputElementName)
        || !"template".equals(adjustedElementName)) {
      return false;
    }
    HtmlSanitizer.ForeignContentContext templateContext =
        currentOutputTemplateForeignContent();
    HtmlSanitizer.ForeignContentContext parent = templateContext != null
        ? templateContext : outputForeignContent;
    return !parent.startTagUsesForeignContentRules(
        adjustedElementName, attrs);
  }

  private void processOutputStartTag(
      String elementName, List<String> attrs, boolean selfClosing) {
    HtmlSanitizer.ForeignContentContext templateContext =
        currentOutputTemplateForeignContent();
    if (!outIsLibraryRenderer) {
      // A receiver the library cannot see through may write the name as it
      // is, or pass it on to the library's renderer, which writes xmp and
      // plaintext as pre.  Inside svg or math a browser keeps the one as
      // SVG or MathML and leaves foreign content at the other, so where the
      // two differ the output context is not known after it.
      String rendered = HtmlStreamRenderer.safeName(elementName);
      if (!rendered.equals(elementName)) {
        outputForeignContent.forgetIfNamespaceDependsOnName(
            elementName, rendered, attrs);
        if (templateContext != null) {
          templateContext.forgetIfNamespaceDependsOnName(
              elementName, rendered, attrs);
        }
      }
    }
    outputForeignContent.processStartTag(elementName, attrs, selfClosing);
    if (templateContext != null) {
      templateContext.processStartTag(elementName, attrs, selfClosing);
    }
  }

  private void processOutputEndTag(String elementName) {
    outputForeignContent.processEndTag(elementName);
    HtmlSanitizer.ForeignContentContext templateContext =
        currentOutputTemplateForeignContent();
    if (templateContext != null) {
      templateContext.processEndTag(elementName);
    }
  }

  private void pushOutputTemplateForeignContent(boolean parentUnknown) {
    HtmlSanitizer.ForeignContentContext context =
        new HtmlSanitizer.ForeignContentContext(true);
    // A template judged HTML only because its parent's context is unknown
    // may be an SVG or MathML template in the browser, whose content is not
    // parsed from an HTML root.  Its content starts unknown too, or an svg
    // root in it would make an image there look like SVG, while under a
    // MathML template a browser makes that svg MathML, and an image in an
    // mtext or other text integration point in it an HTML img.
    if (parentUnknown) { context.forget(); }
    outputTemplateForeignContents.add(context);
    outputTemplateForeignContentDepths.add(outputNestingDepth);
  }

  private boolean closesActiveHtmlOutputTemplate(
      String adjustedElementName, boolean elementIsForeign) {
    return "template".equals(adjustedElementName)
        && !elementIsForeign
        && !outputTemplateForeignContentDepths.isEmpty()
        && outputTemplateForeignContentDepths.getLast() == outputNestingDepth;
  }

  private void popOutputTemplateForeignContent() {
    outputTemplateForeignContents.remove(
        outputTemplateForeignContents.size() - 1);
    outputTemplateForeignContentDepths.removeLast();
  }

  public boolean outputStartTagUsesHtmlIntegrationPointRules(
      String elementName, List<String> attrs) {
    return outputForeignContent.isInForeignContent()
        && !outputForeignContent.startTagUsesForeignContentRules(
            elementName, attrs)
        && outputForeignContent.foreignElementsPoppedByStartTag(
            elementName, attrs) == 0;
  }

  public void text(String textChunk) {
    if (!skipText && !suppressOutputAndContent) {
      // The renderer emits the text of a kept literal-content element as it
      // is, so a tag in it would reach the browser as written.  stripTags
      // says why none may.
      if (inKeptCdataElement && textChunk != null) {
        String elementName = keptCdataElementName;
        if (elementName == null) {
          throw new IllegalStateException("Missing literal-content element");
        }
        String filtered = textChunk.indexOf('<') < 0
            ? textChunk : stripTags(textChunk, elementName);
        rememberLiteralTextTail(filtered);
        out.text(filtered);
      } else {
        out.text(textChunk);
      }
    }
  }

  /**
   * Removes every tag from a chunk of the text of a kept literal-content
   * element such as {@code style}, {@code script} or {@code iframe}.
   * <p>
   * A browser reads such text literally, so a tag in it is at best noise.
   * It is also where the sanitizer and a browser can disagree about which
   * element the text is in: a browser with scripting on reads
   * {@code noscript} as raw text up to the first {@code </noscript>}, and
   * reads {@code noframes} and {@code noembed} that way always, while the
   * sanitizer treats all three as ordinary containers.  A
   * {@code </noscript>} inside a {@code style} nested in a {@code noscript}
   * therefore ends the {@code noscript} for the browser, and whatever
   * follows is parsed as markup (CVE-2025-66021).  So no end tag may
   * survive, whatever element it names, and no start tag is re-emitted:
   * an allowed element's start tag used to be copied through with its
   * attributes unvetted, which put an event handler after the breakout.
   * <p>
   * A tag is {@code <}, optional whitespace, an optional {@code /}, and a
   * well-formed name: an ASCII letter and then letters, digits, {@code -},
   * {@code _}, {@code :} or {@code .} up to whitespace, a {@code /} or the
   * {@code >}.  A {@code <} that opens no tag is text and stays, and the scan
   * resumes right after it rather than at the next {@code >}, which may
   * belong to a tag inside the span, as in {@code < </noscript>}.  Anything a
   * browser would only read as a tag in a markup context, such as the
   * {@code < b) { x(); } if (c >} in ordinary script text, therefore stays:
   * the text reaches a browser inside an element whose content it reads
   * literally, and the cases where it might not are closed elsewhere -- an
   * end tag that would break out of a raw-text element has a well-formed
   * name and goes, the renderer refuses content holding one anyway, text in a
   * literal element under a {@code select} is dropped by the tag balancer
   * (CVE-2021-42575), and in foreign content, where a browser parses
   * everything as markup, the renderer escapes the text instead of emitting
   * it as written.
   * <p>
   * A start tag goes together with everything up to its matching end tag
   * when this chunk has one, so that {@code <script>alert(1)</script>}
   * inside a style block goes entirely; a start tag with no matching end
   * tag goes alone and the text after it stays.  A {@code <} left at the end
   * of the output when a tag is dropped goes with the tag, since it would
   * otherwise meet whatever follows the tag, as {@code <<b>/noscript>} would
   * otherwise yield {@code </noscript>}.  Removing a tag also must not splice
   * a {@code <!--} or {@code -->} together out of the text on either side,
   * nor take one away, since the renderer refuses the whole content of an
   * element whose comments are unbalanced: a space goes in where a join would
   * make one, and a start tag that would take one along with its content is
   * dropped on its own instead.
   * <p>
   * Text arrives in chunks whose boundaries fall anywhere, so each chunk has
   * to be safe on its own.  A {@code <} with no {@code >} after it in the
   * chunk therefore goes, unless HTML whitespace that the renderer keeps
   * follows it: a later chunk
   * could otherwise complete it into an end tag, or into a start tag that
   * the element's own end tag then closes for a browser already reading
   * markup, whereas no browser state starts a tag at {@code <} followed by
   * whitespace.
   * Each exact range removed is also sent to {@link #droppedTextListener}.
   */
  private String stripTags(String text, String elementName) {
    int len = text.length();
    StringBuilder result = new StringBuilder(len);
    int[] starts = unmatchedStarts;
    if (starts == null) {
      starts = unmatchedStarts = new int[MAX_UNMATCHED_STARTS * START_FIELDS];
    }
    // How much of starts holds unmatched start tags, innermost last.
    int nStarts = 0;
    // Where the last comment delimiter in result ends, or 0 for none, so that
    // a start tag that would take one with its content can be spotted.
    int lastDelimiterEnd = 0;
    // Text before this has been appended to result or dropped.
    int pos = 0;
    // Where the text appended since the last removal began, in the chunk and
    // in result, so that a '<' the removal leaves at the end of result can be
    // reported under the range it came from.  Nothing before it can end in
    // one, since every removal takes the one it would have left.
    int runInputStart = 0, runResultStart = 0;
    // Where dropTagStartsLeftAtTheEnd last left off.
    int tagStartsCheckedTo = 0;
    int i = 0;
    while (i < len) {
      int tagStart = text.indexOf('<', i);
      if (tagStart < 0) { break; }
      int p = skipBeforeTagName(text, tagStart + 1, len);
      boolean isEndTag = p < len && text.charAt(p) == '/';
      if (isEndTag) { p = skipBeforeTagName(text, p + 1, len); }
      int nameEnd = tagNameEnd(text, p, len);
      if (nameEnd < 0) {
        // Not a tag: "<!-- -->", "</>", "<3", "< b) {" and the like.  The '<'
        // is text, and the scan resumes right after it: a '>' later in the
        // chunk may end a tag that starts inside the span, as in
        // "< </noscript>".  The name is read before any '>' is looked for, so
        // that a chunk where no '<' opens a tag costs one pass over it and
        // not one pass for each '<'.
        i = tagStart + 1;
        continue;
      }
      int tagEnd = nameEnd < len && text.charAt(nameEnd) == '>'
          ? nameEnd : text.indexOf('>', nameEnd);
      if (tagEnd < 0) { break; }  // No '<' from here on starts a tag.
      // The text before the tag survives.
      if (pos < tagStart) {
        int delimiterEnd = lastCommentDelimiterEnd(text, pos, tagStart);
        runInputStart = pos;
        runResultStart = result.length();
        result.append(text, pos, tagStart);
        if (delimiterEnd >= 0) {
          lastDelimiterEnd = result.length() - (tagStart - delimiterEnd);
        }
      }
      int dropStart = tagStart;
      // Any '<'s that the dropped tag followed would meet what follows the
      // tag.  Take the whole adjacent run, lest "<<<b>img" become "<img".
      int last = result.length() - 1;
      while (last >= 0 && result.charAt(last) == '<') {
        result.setLength(last);
        dropStart -= 1;
        --last;
      }
      // Before the output is noted for an end tag to come back to, so that
      // what it comes back to is output this has already been over.
      tagStartsCheckedTo = dropTagStartsLeftAtTheEnd(
          result, tagStartsCheckedTo, runInputStart, runResultStart);
      int matched = isEndTag
          ? indexOfUnmatchedStart(text, starts, nStarts, p, nameEnd)
          : -1;
      if (matched >= 0
          && lastDelimiterEnd <= starts[matched + START_RESULT_LEN]) {
        // The start tag's content goes with it, and so do the start tags
        // inside, which the text that went took with it.
        result.setLength(starts[matched + START_RESULT_LEN]);
        dropStart = starts[matched + START_TAG_START];
        nStarts = matched;
        tagStartsCheckedTo = Math.min(tagStartsCheckedTo, result.length());
      } else if (!isEndTag && nStarts < starts.length) {
        starts[nStarts + START_TAG_START] = dropStart;
        starts[nStarts + START_NAME_START] = p;
        starts[nStarts + START_NAME_END] = nameEnd;
        starts[nStarts + START_RESULT_LEN] = result.length();
        nStarts += START_FIELDS;
      }
      pos = tagEnd + 1;
      i = pos;
      recordDroppedRange(dropStart, pos);
      appendSpaceIfJoinWouldMakeCommentDelimiter(result, text, pos);
    }
    // The rest holds no tag.  A '<' in it stays if a '>' follows it in this
    // chunk, since it opened no tag and nothing after it can change that,
    // or if HTML whitespace that the output keeps follows it, which starts no
    // tag in any browser state.  A form feed is whitespace too, but the
    // renderer elides it.  Otherwise it is left dangling, and a later chunk
    // could complete it, so it goes.
    int lastGt = text.lastIndexOf('>');
    if (pos < len) {
      runInputStart = pos;
      runResultStart = result.length();
    }
    for (int c = pos; c < len; ++c) {
      char ch = text.charAt(c);
      if (ch != '<' || c < lastGt
          || (c + 1 < len && isKeptHtmlSpace(text.charAt(c + 1)))) {
        result.append(ch);
      } else {
        recordDroppedRange(c, c + 1);
        appendSpaceIfJoinWouldMakeCommentDelimiter(result, text, c + 1);
        runInputStart = c + 1;
        runResultStart = result.length();
      }
    }
    // What the element's own end tag, or a later chunk, would finish into a
    // tag goes too.
    dropTagStartsLeftAtTheEnd(
        result, tagStartsCheckedTo, runInputStart, runResultStart);
    reportDroppedRanges(elementName, text);
    return result.toString();
  }

  /**
   * Scratch for {@link #stripTags}, reused across chunks: the start tags it
   * has not matched an end tag to, as {@link #START_FIELDS} ints each.
   */
  private int[] unmatchedStarts;

  /**
   * How many unmatched start tags one chunk pairs end tags with.  Pairing only
   * keeps a dropped element's content with it, which buys no safety, since
   * whatever survives is tag-free text either way, so the bookkeeping is
   * bounded rather than growing with a count of tags an attacker chooses: the
   * filter's memory stays proportional to its output.  Literal text nested
   * deeper than this drops each tag on its own.
   */
  private static final int MAX_UNMATCHED_STARTS = 64;

  /** The fields {@link #stripTags} keeps for an unmatched start tag. */
  private static final int
      START_TAG_START = 0, START_NAME_START = 1, START_NAME_END = 2,
      START_RESULT_LEN = 3, START_FIELDS = 4;

  /**
   * Where in {@code starts} the innermost unmatched start tag whose name is
   * {@code text.substring(nameStart, nameEnd)} sits, or -1 if there is none.
   * Names are compared where they lie, so that pairing allocates nothing, and
   * case-insensitively, as a browser matches an end tag to a start tag.
   */
  private static int indexOfUnmatchedStart(
      String text, int[] starts, int nStarts, int nameStart, int nameEnd) {
    int nameLen = nameEnd - nameStart;
    for (int k = nStarts - START_FIELDS; k >= 0; k -= START_FIELDS) {
      int start = starts[k + START_NAME_START];
      if (starts[k + START_NAME_END] - start == nameLen
          && Strings.regionMatchesIgnoreCase(
                 text, start, text, nameStart, nameLen)) {
        return k;
      }
    }
    return -1;
  }

  /**
   * Skips what can lie between a tag's {@code <}, or its {@code /}, and its
   * name: HTML whitespace, which a browser tolerates in an end tag, and
   * anything the renderer elides, which would otherwise hide a name behind a
   * character that is not there in the output.
   */
  private static int skipBeforeTagName(String text, int start, int limit) {
    int i = start;
    while (i < limit) {
      char ch = text.charAt(i);
      if (!Strings.isHtmlSpace(ch) && !Encoding.isPossiblyElidedCodeunit(ch)) {
        break;
      }
      ++i;
    }
    return i;
  }

  /**
   * Where the tag name starting at {@code nameStart} ends, or -1 if what is
   * there is not one.  A name is an ASCII letter and then letters, digits,
   * {@code -}, {@code _}, {@code :} or {@code .}, and it ends at HTML
   * whitespace, a {@code /} or a {@code >}; running into any other character
   * the output keeps, or into the end of the chunk, makes it no name.
   * {@link #stripTags} says why that is the right line to draw.
   * <p>
   * A character the renderer elides ends the name instead, since eliding it
   * joins the name to what follows: an end tag spelt {@code </noscript}, a
   * NUL, {@code >} is {@code </noscript>} by the time it is emitted.
   */
  private static int tagNameEnd(String text, int nameStart, int limit) {
    if (nameStart >= limit) { return -1; }
    if (!isTagNameStart(text.charAt(nameStart))) { return -1; }
    for (int p = nameStart + 1; p < limit; ++p) {
      char ch = text.charAt(p);
      if (isTagNameChar(ch)) { continue; }
      return Strings.isHtmlSpace(ch) || ch == '/' || ch == '>'
          || Encoding.isPossiblyElidedCodeunit(ch) ? p : -1;
    }
    return -1;  // The chunk ends inside the name, so no '>' follows it.
  }

  /** True for HTML whitespace that is still there in the output. */
  private static boolean isKeptHtmlSpace(char ch) {
    return Strings.isHtmlSpace(ch) && !Encoding.isPossiblyElidedCodeunit(ch);
  }

  /** True if a tag name can start with {@code ch}. */
  private static boolean isTagNameStart(char ch) {
    return ('a' <= ch && ch <= 'z') || ('A' <= ch && ch <= 'Z');
  }

  /** True if a tag name can go on with {@code ch}. */
  private static boolean isTagNameChar(char ch) {
    return isTagNameStart(ch) || ('0' <= ch && ch <= '9')
        || ch == '-' || ch == '_' || ch == ':' || ch == '.';
  }

  /**
   * Removes the {@code <} of anything that a removal, or the end of the chunk,
   * leaves able to open a tag.  Whatever comes next in the output -- the text
   * that followed a removed tag, the next chunk, or the {@code >} of the
   * element's own end tag -- would otherwise finish a {@code <b} or
   * {@code </b} that the text itself did not hold, and a browser that reads
   * markup here would act on it: {@code <b<svg> onmouseover=1>} must not become
   * {@code <b onmouseover=1>}, nor {@code </<b>noscript>} become
   * {@code </noscript>}.
   * <p>
   * Only the run of name characters, {@code <} and {@code /} that ends the
   * output can hold one, and in it only a {@code <} that a name follows, or
   * that the output ends before the name: a {@code <} before anything else
   * opens no tag however the text goes on, so {@code <3} and {@code < b} stay.
   * A character the renderer elides is no part of the output, so the run goes
   * on across it and what a {@code <} opens is judged without it: the form
   * feed in {@code <}, a form feed, {@code <b>/noscript>} hides nothing.
   * The run is read from the right, since what a {@code <} opens depends on
   * what survives after it, as the second {@code <} of {@code <<b} shows.
   * What follows one never changes once it has been read, so each is read
   * once.
   *
   * @param from where the last look left off, so that what it kept is not
   *     looked at again.
   * @return where this look left off.
   */
  private int dropTagStartsLeftAtTheEnd(
      StringBuilder result, int from, int runInputStart, int runResultStart) {
    int limit = Math.max(from, runResultStart);
    int regionStart = result.length();
    while (regionStart > limit
           && isTagRunChar(result.charAt(regionStart - 1))) {
      --regionStart;
    }
    // What survives is written to the right of a cursor as the run is read, so
    // that the run is rewritten once rather than closed up around each '<'.
    int w = result.length();
    int firstRange = nDroppedRanges;
    char after = NOTHING, afterThat = NOTHING;
    for (int r = result.length() - 1; r >= regionStart; --r) {
      char ch = result.charAt(r);
      if (ch == '<' && startsTagName(after, afterThat)) {
        int lessThan = runInputStart + (r - runResultStart);
        recordDroppedRange(lessThan, lessThan + 1);
      } else {
        result.setCharAt(--w, ch);
        if (!Encoding.isPossiblyElidedCodeunit(ch)) {
          afterThat = after;
          after = ch;
        }
      }
    }
    result.delete(regionStart, w);
    // These were recorded from right to left.  Put them in the order they
    // lay, which keeps all the ranges in order: they are after every range
    // recorded before, and the next one recorded is after them or covers them.
    for (int a = firstRange, z = nDroppedRanges - 2; a < z; a += 2, z -= 2) {
      int start = droppedRanges[a], end = droppedRanges[a + 1];
      droppedRanges[a] = droppedRanges[z];
      droppedRanges[a + 1] = droppedRanges[z + 1];
      droppedRanges[z] = start;
      droppedRanges[z + 1] = end;
    }
    return result.length();
  }

  /**
   * Stands for the end of the output in {@link #startsTagName}.  The renderer
   * elides this character, so it is never one that survives there.
   */
  private static final char NOTHING = '\0';

  /**
   * True if {@code ch} can be part of a tag that the output ends inside, or
   * lie in one without being there once it is rendered.
   */
  private static boolean isTagRunChar(char ch) {
    return ch == '<' || ch == '/' || isTagNameChar(ch)
        || Encoding.isPossiblyElidedCodeunit(ch);
  }

  /**
   * True if a tag name follows a {@code <}, where {@code after} and
   * {@code afterThat} are the first two characters that survive after it and
   * {@link #NOTHING} says the output ends there, which what comes next may
   * continue into a name.
   */
  private static boolean startsTagName(char after, char afterThat) {
    if (after == NOTHING) { return true; }
    if (after == '/') {
      return afterThat == NOTHING || isTagNameStart(afterThat);
    }
    return isTagNameStart(after);
  }

  /**
   * Where the last {@code <!--} or {@code -->} in
   * {@code text.substring(start, end)} ends, or -1 if it holds neither.
   */
  private static int lastCommentDelimiterEnd(String text, int start, int end) {
    for (int i = end - 1; i > start; --i) {
      if (text.charAt(i) == '-' && text.charAt(i - 1) == '-') {
        if (i + 1 < end && text.charAt(i + 1) == '>') { return i + 2; }
        if (i - 3 >= start
            && text.charAt(i - 2) == '!' && text.charAt(i - 3) == '<') {
          return i + 1;
        }
      }
    }
    return -1;
  }

  /**
   * Appends a space to {@code result} if the text from {@code pos} on would
   * otherwise join what a removed range left before it into a {@code <!--} or
   * {@code -->}.  The renderer refuses the whole content of a literal element
   * whose comment delimiters do not balance, so removing a tag must not make
   * one.  What comes before may be in an earlier chunk and what follows may be
   * in a later one, and an unseen character is taken to be the worst one.
   */
  private void appendSpaceIfJoinWouldMakeCommentDelimiter(
      StringBuilder result, String text, int pos) {
    int len = text.length();
    char r0 = pos < len ? text.charAt(pos) : UNSEEN;
    char r1 = pos + 1 < len ? text.charAt(pos + 1) : UNSEEN;
    boolean joins
        // "-->" split by the join, as "--" + ">" or as "-" + "->".
        = (endsWith(result, "--") && (r0 == '>' || r0 == UNSEEN))
        || (endsWith(result, "-")
            && (r0 == '-' || r0 == UNSEEN) && (r1 == '>' || r1 == UNSEEN))
        // "<!--" the same way.  The third split, after the '<', cannot happen:
        // a '<' left before a removed range goes with it.
        || (endsWith(result, "<!")
            && (r0 == '-' || r0 == UNSEEN) && (r1 == '-' || r1 == UNSEEN))
        || (endsWith(result, "<!-") && (r0 == '-' || r0 == UNSEEN));
    if (joins) {
      result.append(' ');
    }
  }

  /** Stands for a character in another chunk, which may be any character. */
  private static final char UNSEEN = '\uFFFF';

  /**
   * True if the text emitted for this literal-content element so far ends with
   * {@code suffix}, looking into {@link #literalTextTail} for what an earlier
   * chunk emitted.
   */
  private boolean endsWith(StringBuilder result, String suffix) {
    int resultLen = result.length();
    for (int k = 0, n = suffix.length(); k < n; ++k) {
      char want = suffix.charAt(n - 1 - k);
      char got;
      if (k < resultLen) {
        got = result.charAt(resultLen - 1 - k);
      } else {
        int t = literalTextTail.length() - (k - resultLen) - 1;
        if (t < 0) { return false; }
        got = literalTextTail.charAt(t);
      }
      if (got != want) { return false; }
    }
    return true;
  }

  /** Keeps the end of a chunk for {@link #endsWith} to look back into. */
  private void rememberLiteralTextTail(String emitted) {
    int n = emitted.length();
    if (n >= LITERAL_TEXT_TAIL_LENGTH) {
      literalTextTail = emitted.substring(n - LITERAL_TEXT_TAIL_LENGTH);
    } else if (n != 0) {
      String tail = literalTextTail + emitted;
      int tailLen = tail.length();
      literalTextTail = tailLen <= LITERAL_TEXT_TAIL_LENGTH
          ? tail : tail.substring(tailLen - LITERAL_TEXT_TAIL_LENGTH);
    }
  }

  /** The longest part of a comment delimiter that can precede a join. */
  private static final int LITERAL_TEXT_TAIL_LENGTH = 3;

  /**
   * Pairs of offsets into the chunk {@link #stripTags} is filtering that it
   * has removed, held until the chunk is done because removing a start tag's
   * content subsumes the ranges recorded inside it.  Empty while nobody is
   * listening, so that a chunk full of tags costs nothing but its output.
   */
  private int[] droppedRanges = NO_RANGES;
  /** How much of {@link #droppedRanges} holds ranges. */
  private int nDroppedRanges;

  private static final int[] NO_RANGES = new int[0];

  /** Records one range removed from a literal-content text chunk. */
  private void recordDroppedRange(int start, int end) {
    if (droppedTextListener == null) { return; }
    int n = nDroppedRanges;
    // A range that covers ones already recorded replaces them: the text they
    // held went with it.
    while (n >= 2 && droppedRanges[n - 2] >= start && droppedRanges[n - 1] <= end) {
      n -= 2;
    }
    if (n + 2 > droppedRanges.length) {
      droppedRanges = Arrays.copyOf(
          droppedRanges, Math.max(16, droppedRanges.length * 2));
    }
    droppedRanges[n] = start;
    droppedRanges[n + 1] = end;
    nDroppedRanges = n + 2;
  }

  /** Reports the ranges removed from one chunk, in the order they lay. */
  private void reportDroppedRanges(String elementName, String text) {
    int n = nDroppedRanges;
    nDroppedRanges = 0;
    for (int k = 0; k < n; k += 2) {
      droppedTextListener.droppedText(
          elementName,
          text.substring(droppedRanges[k], droppedRanges[k + 1]));
    }
  }

  /**
   * True if the text of an element kept as {@code adjustedElementName} reaches
   * a browser as written, so that a tag in it would be a tag to the browser
   * and {@link #stripTags} has to run over it.
   * <p>
   * {@link HtmlStreamRenderer} escapes the text of the elements it renames --
   * {@code xmp}, {@code listing} and {@code plaintext} become {@code pre} --
   * and escapes the content of every element inside {@code svg} or
   * {@code math}, which a browser parses as markup.  Where the output is one
   * of those renderers the filter follows it exactly, so that nothing is
   * stripped from text the renderer escapes anyway.  Any other
   * {@link HtmlStreamEventReceiver} may write the text as it stands, under the
   * name the policy gives it, so for those every element whose content the
   * lexer read as raw text is filtered, wherever it sits.
   */
  private boolean isLiteralContentElement(String adjustedElementName) {
    return outIsLibraryRenderer
        ? HtmlStreamRenderer.emitsContentLiterally(
              HtmlStreamRenderer.safeName(adjustedElementName),
              inForeignContent)
        : HtmlStreamRenderer.emitsContentLiterally(adjustedElementName, false);
  }

  /**
   * Whether an element that the output parser inserts as SVG or MathML holds
   * text although its HTML namesake does not by default.  A tbody there is
   * not a table part whose text a browser foster-parents out but an ordinary
   * foreign element with a text child, so its text stays unless the author
   * disallowed text in that name.  Without this, the text inside such an
   * element under a list was kept only because the list item the balancer
   * implied for it, which a browser never creates, was the container judged
   * (#492).  A name a browser reads literally in HTML, such as style, is not
   * relaxed: its text is a stylesheet or script wherever it is written, and
   * needs allowTextIn on that name.  Inside retained HTML template contents
   * the template's own context answers, as it does for every other output
   * namespace decision here.
   */
  private boolean holdsTextAsForeignElement(
      String elementName, List<String> attrs) {
    if (HtmlStreamRenderer.emitsContentLiterally(elementName, false)) {
      return false;
    }
    return startTagUsesOutputForeignContentRules(elementName, attrs);
  }

  /**
   * Whether a browser would insert the element as SVG or MathML at this point
   * of the output.  False where that is not known.
   */
  private boolean startTagUsesOutputForeignContentRules(
      String elementName, List<String> attrs) {
    HtmlSanitizer.ForeignContentContext templateContext =
        currentOutputTemplateForeignContent();
    HtmlSanitizer.ForeignContentContext context = templateContext != null
        ? templateContext : outputForeignContent;
    return context.startTagUsesForeignContentRules(elementName, attrs);
  }

  public void openTag(String elementName, List<String> attrs) {
    openTag(
        elementName, TagBalancingHtmlStreamEventReceiver.changeable(attrs),
        OpenTagMode.NORMAL);
  }

  public void openTagWithoutOutput(String elementName, List<String> attrs) {
    openTag(elementName, attrs, OpenTagMode.SUPPRESS);
  }

  public void openTagWithoutOutputWithInheritedTextGate(
      String elementName, List<String> attrs) {
    openTag(elementName, attrs, OpenTagMode.SUPPRESS_INHERIT_TEXT_GATE);
  }

  public void openTagWithoutOutputOrContent(
      String elementName, List<String> attrs) {
    openTag(elementName, attrs, OpenTagMode.SUPPRESS_SUBTREE);
  }

  public void openTagWithSuppressedContent(
      String elementName, List<String> attrs) {
    openTag(elementName, attrs, OpenTagMode.EMIT_SUPPRESS_SUBTREE);
  }

  public void openTablePartWithInheritedTextGate(
      String elementName, List<String> attrs) {
    openTag(elementName, attrs, OpenTagMode.INHERIT_TEXT_GATE);
  }

  public boolean isSuppressingOutputAndContent() {
    return suppressOutputAndContent;
  }

  public boolean isSuppressingText() {
    return skipText;
  }

  public boolean isTextDisallowedHere() {
    int n = openElementStack.size();
    if (!skipText || n == 0) { return false; }
    String kept = openElementStack.get(n - 1);
    if (kept != null) { return disallowedTextContainers.contains(kept); }
    for (String elementName : disallowedTextContainers) {
      if (openInputNameCounts.containsKey(elementName)) { return true; }
    }
    return false;
  }

  public boolean endsAnElementWithHiddenText(String elementName) {
    int ended = outputEntryEndedByStartTag(elementName);
    if (ended < 0) { return false; }
    int top = openElementStack.size() - 1;
    if (innermost(hiddenTextEntries) == top) { hiddenTextEntries.removeLast(); }
    return innermost(hiddenTextEntries) > ended
        || (top > ended && skipText && openElementStack.get(top) == null);
  }

  public void openReopenedTable(List<String> attrs) {
    openTag("table", attrs, OpenTagMode.REOPENED_TABLE);
  }

  public boolean reopenedTableWasRenamed() {
    return reopenedTableWasRenamed;
  }

  private void openTag(
      String elementName, List<String> attrs, OpenTagMode mode) {
    boolean usesPreparedStart = mode != OpenTagMode.REOPENED_TABLE
        && elementName.equals(preparedElementName)
        && attrs == preparedElementAttrs;
    outputElementNameForLastOpenTag = null;
    outputElementForLastOpenTagUsedForeignContentRules = false;
    if (!usesPreparedStart) {
      outputSelectRetiredForLastOpenTag = false;
      inputSelectRetiredForLastOpenTag = false;
    }
    reopenedTableWasRenamed = false;
    if (inKeptLiteralElement) {
      skippedLastTagAsAttributeless = false;
      if (usesPreparedStart) { clearPreparedFormStart(); }
      deferOpenTag(elementName);
      return;
    }
    ElementAndAttributePolicies policies;
    String adjustedElementName;
    if (usesPreparedStart) {
      policies = preparedPolicies;
      adjustedElementName = preparedAdjustedElementName;
      skippedLastTagAsAttributeless = preparedSkippedAsAttributeless;
      clearPreparedFormStart();
    } else {
      policies = elAndAttrPolicies.get(elementName);
      adjustedElementName = applyPolicies(elementName, attrs, policies);
      skippedLastTagAsAttributeless = false;
    }
    // HTML tree construction treats image as img, so an image policy alone
    // cannot authorize that spelling outside known foreign content.  Judge
    // the final policy name against the emitted context: input roots may
    // have been dropped, and an ElementPolicy can introduce this alias too.
    // Explicit policies that rename image to img retain their usual behavior.
    // Unknown contexts fail closed; the bounded tracker returns false there.
    // Once unknown (e.g. after a retained template), even a new svg root
    // cannot establish a known context, so its image elements are dropped too.
    if ("image".equals(adjustedElementName)) {
      // Browsers that follow the older rules for select ignore an svg start in
      // one and end the select at a table part or an input, so an image that
      // follows is HTML there.
      if (hasOpenHtmlOutputSelect()
          || !startTagUsesOutputForeignContentRules(
                 adjustedElementName, attrs)) {
        adjustedElementName = null;
      }
    }
    // Inside an HTML title, noscript or other element whose content a
    // browser reads as text, the end tag of an element of the same name, in
    // any namespace, ends that text early.  What followed would reach the
    // browser as markup in a context other than the one modeled here, such
    // as HTML where an image inside an svg was kept as SVG.
    if (adjustedElementName != null) {
      int textContent = textContentElementIndex(adjustedElementName);
      if (textContent >= 0 && openTextContentElements[textContent] != 0) {
        adjustedElementName = null;
      }
    }
    reopenedTableWasRenamed = mode == OpenTagMode.REOPENED_TABLE
        && adjustedElementName != null
        && !"table".equals(adjustedElementName);
    if (suppressOutputAndContent || mode == OpenTagMode.SUPPRESS_SUBTREE) {
      if (!HtmlTextEscapingMode.isVoidElement(elementName)) {
        push(elementName, null);
        suppressOutputAndContent = true;
        skipText = true;
      }
      return;
    }
    if (adjustedElementName != null) {
      if (!skippedLastTagAsAttributeless
          && !(attrs.isEmpty()
               && policies.htmlTagSkipType.skipAvailability())) {
        boolean inheritedTextGate = skipText;
        boolean ignoreNestedSelect = modeEmitsOutput(mode)
            && prepareForSelectExit(adjustedElementName);
        boolean inheritRetiredSelectTextGate =
            inputSelectRetiredForLastOpenTag && skipText;
        if (ignoreNestedSelect) {
          // The browser ignores an actual nested select start after it pops
          // the outer select.  A differently named input element mapped to
          // select still needs a logical entry for its own end tag.
          if (!"select".equals(elementName)) {
            deferOpenTag(elementName);
          }
          return;
        }
        if ((modeEmitsOutput(mode) || mode == OpenTagMode.REOPENED_TABLE)
            && (endTagCouldExposeOpenForm(adjustedElementName, attrs)
                || couldLeaveFormattingMarker(adjustedElementName)
                || isNobrToLeaveOut(adjustedElementName))) {
          deferOpenTag(elementName);
          if (mode == OpenTagMode.EMIT_SUPPRESS_SUBTREE
              && !HtmlTextEscapingMode.isVoidElement(elementName)) {
            suppressOutputAndContent = true;
            skipText = true;
          }
          return;
        }
        if (mode == OpenTagMode.REOPENED_TABLE
            && "table".equals(adjustedElementName)
            && !outputForeignContent.startTagUsesForeignContentRules(
                adjustedElementName, attrs)
            && !(inForeignContent
                 && !outputForeignContent.isInForeignContent())) {
          prepareOutputForHtmlStart(adjustedElementName, attrs);
        }
        if (mode == OpenTagMode.NORMAL
            || mode == OpenTagMode.EMIT_SUPPRESS_SUBTREE
            || mode == OpenTagMode.INHERIT_TEXT_GATE
            || (mode == OpenTagMode.REOPENED_TABLE
                && "table".equals(adjustedElementName))) {
          if (isIgnoredButEndsForeign(adjustedElementName, attrs)) {
            deferOpenTag(elementName);
            return;
          }
          closeOutputEndedByStartTag(adjustedElementName, attrs);
          holdTextToGateOutsidePoppedForeignElements(
              adjustedElementName, attrs);
          if (mode == OpenTagMode.INHERIT_TEXT_GATE) {
            inheritedTextGate = skipText;
          }
          writeOpenTag(policies, adjustedElementName, attrs);
          if (inheritRetiredSelectTextGate) { skipText = true; }
          if (mode == OpenTagMode.INHERIT_TEXT_GATE
              && isHtmlTablePart(adjustedElementName)
              && !outputElementForLastOpenTagUsedForeignContentRules
              && !HtmlTextEscapingMode.isVoidElement(elementName)) {
            // Outside a physical table a browser ignores these start tags, so
            // their ordinary structural text rules do not create containers.
            // Carry the gate from where their text lands, while retaining an
            // explicit rule on the author's current input name.
            skipText = inheritedTextGate
                || disallowedTextContainers.contains(elementName);
          }
          if (mode == OpenTagMode.EMIT_SUPPRESS_SUBTREE) {
            suppressOutputAndContent = true;
            skipText = true;
          }
        } else if (!HtmlTextEscapingMode.isVoidElement(elementName)) {
          push(elementName, null);
          if (mode == OpenTagMode.SUPPRESS_INHERIT_TEXT_GATE) {
            skipText = skipText || suppressesTextWhenDropped(elementName);
          } else {
            skipText = disallowedTextContainers.contains(elementName)
              || (!allowedTextContainers.contains(elementName)
                  && !holdsTextAsForeignElement(elementName, attrs))
              // No tag is written for this element, so its text lands in
              // the nearest emitted element.  Text the policy disallows
              // there stays out: judging only by this element's gate let a
              // suppressed cell admit text into a form the policy disallows
              // text in, which the next pass then removed.
              || (outputContainerElementName != null
                  && disallowedTextContainers.contains(
                      outputContainerElementName))
              // An emitted HTML breakout can leave the renderer's lexical
              // SVG/Math nesting open after the browser context has left it.
              // Text from a suppressed table part cannot be placed safely in
              // that stale lexical context, so fail closed for that text.
              // Inside an integration point the foreign root is still on the
              // browser's stack and HTML rules apply to what is inserted
              // there, so the text goes where it would in any HTML container.
              || (inForeignContent
                  && !outputForeignContent.isInForeignContent()
                  && outputForeignContent.outermostForeignElementName()
                      == null);
          }
        }
        return;
      }
      // The element was allowed; it goes only because no attribute survived.
      skippedLastTagAsAttributeless = true;
    }
    deferOpenTag(elementName);
  }

  /**
   * Closes an output container that a browser would close before inserting
   * {@code adjustedElementName}, while retaining its input names as dropped
   * logical entries for later end tags and text-policy state.
   */
  public void prepareOutputForHtmlStart(
      String adjustedElementName, List<String> attrs) {
    int foreignElementsToClose =
        outputForeignContent.foreignElementsPoppedByStartTag(
            adjustedElementName, attrs);
    if (foreignElementsToClose != 0) {
      int k = emittedOutputEntries.size() - foreignElementsToClose;
      if (k >= 0) {
        retireOutputSuffixKeepingLogical(emittedOutputEntries.get(k) - 1);
      }
    }
    if ("form".equals(adjustedElementName)) {
      for (int k = emittedOutputEntries.size(); --k >= 0;) {
        int i = emittedOutputEntries.get(k);
        if (outputElementInForeignContent.get(i / 2)) { continue; }
        String outputName = openElementStack.get(i);
        if ("p".equals(outputName)) {
          retireOutputSuffixKeepingLogical(i - 1);
          break;
        }
        if (isButtonScopeBoundary(outputName)) { break; }
      }
    }
    int child = METADATA.indexForName(adjustedElementName);
    // Close every output element up to the innermost that can contain the
    // child, in one step: each step rebuilds all the entries above it.
    int outermostToClose = -1;
    for (int k = emittedOutputEntries.size(); --k >= 0;) {
      int parentAdjustedIndex = emittedOutputEntries.get(k);
      int parent = METADATA.indexForName(
          openElementStack.get(parentAdjustedIndex));
      if (METADATA.canContain(parent, child)) { break; }
      outermostToClose = parentAdjustedIndex;
    }
    if (outermostToClose >= 0) {
      retireOutputSuffixKeepingLogical(outermostToClose - 1);
    }
  }

  /**
   * Closes the output elements that a browser pops when it reads this start
   * tag and that the containment rules leave open.
   * <p>
   * Left open here, their end tags would come after the browser had closed
   * them.  Such an end tag, or that of a {@code div} inside such an element,
   * would then close another element of that name: one further out in the
   * output, or one of the page around the output.
   * <p>
   * Not in output that is nested too deeply, where closing each of many would
   * build all the entries above them again each time.
   */
  private void closeOutputEndedByStartTag(
      String adjustedElementName, List<String> attrs) {
    if (emittedOutputEntries.size() > MAX_DEPTH_TO_END_OUTPUT) { return; }
    closeOutputEndedByAnother();
    if (startTagUsesOutputForeignContentRules(adjustedElementName, attrs)) {
      return;
    }
    closeForeignElementsPoppedByStartTag(adjustedElementName, attrs);
    closeParagraph(adjustedElementName);
    int ended = outputEntryEndedByStartTag(adjustedElementName);
    if (ended >= 0) { retireOutputSuffixKeepingLogical(ended - 1); }
    passNoscriptInParagraph(adjustedElementName);
  }

  /**
   * Whether browsers ignore this start tag, but not its end tag: that would
   * close an SVG or MathML element of the same name, with all that is in it.
   */
  private boolean isIgnoredButEndsForeign(String name, List<String> attrs) {
    if (emittedOutputEntries.size() > MAX_DEPTH_TO_END_OUTPUT
        || "svg".equals(name) || "math".equals(name)
        || !(isHtmlTablePart(name) || isOpenOnlyInOutput(name)
             || isNotLeftOpen(name))
        || startTagUsesOutputForeignContentRules(name, attrs)) {
      return false;
    }
    for (int k = emittedOutputEntries.size(); --k >= 0;) {
      int i = emittedOutputEntries.get(k);
      String open = openElementStack.get(i);
      if (outputElementMayBeForeign.get(i / 2)) {
        if (name.equals(open)) { return true; }
      } else if ("table".equals(open) || "template".equals(open)) {
        return false;
      }
    }
    return false;
  }

  /**
   * Whether a browser ignores the HTML start tag, or closes the element at
   * once, but the output has an end tag for it.  A browser ignores a form if
   * the output is in a form of the page.
   */
  private static boolean isNotLeftOpen(String name) {
    return "bgsound".equals(name) || "form".equals(name)
        || "frame".equals(name);
  }

  @Override
  public void closeOutputEndedByAnother() {
    if (emittedOutputEntries.size() > MAX_DEPTH_TO_END_OUTPUT) { return; }
    // The end tags of one can end the next one further out, and so on.
    for (int i; (i = innermost(endedByAnotherOutputEntries)) >= 0;) {
      retireOutputSuffixKeepingLogical(i - 1);
    }
  }

  /**
   * Notes whether the output element just added to the stack may be one of SVG
   * or MathML: an {@code svg} or {@code math}, or an element in one.  Where the
   * context is unknown, that is one with no HTML element or integration point
   * between.
   */
  private void noteForeignByName(String name, List<String> attrs) {
    boolean isRoot = "svg".equals(name) || "math".equals(name);
    boolean isInForeign = false;
    boolean isInSvg = false;
    int k = emittedOutputEntries.size() - 2;
    if (k >= 0) {
      int parent = emittedOutputEntries.get(k);
      isInForeign = outputElementMayBeForeign.get(parent / 2)
          && !outputElementMayHoldHtml.get(parent / 2);
      isInSvg = outputElementMayBeSvg.get(parent / 2);
      if ("svg".equals(name) && !isInSvg
          && "annotation-xml".equals(openElementStack.get(parent))) {
        isInForeign = false;
      }
    }
    boolean isForeign = isRoot
        || outputElementForLastOpenTagUsedForeignContentRules
        || (outputForeignContent.isUnknown() && isInForeign
            && !HtmlSanitizer.breaksOutOfForeignContent(name, attrs));
    boolean isSvg = isForeign && (isInForeign ? isInSvg : "svg".equals(name));
    int depth = openElementStack.size() / 2 - 1;
    outputElementMayBeForeign.set(depth, isForeign);
    outputElementMayBeSvg.set(depth, isSvg);
    outputElementMayHoldHtml.set(
        depth,
        isForeign
            && HtmlSanitizer.isIntegrationPoint(name, isSvg, attrs));
  }

  /**
   * Closes the SVG or MathML elements that a browser breaks out of for an HTML
   * start tag, except the {@code svg} and {@code math} roots around them.  The
   * end tag of a root does nothing in HTML content, but a {@code section} or a
   * {@code button} inside one shares its name with an HTML element.  In an
   * integration point of another root, the end tag would close that one, and
   * leave the end tags of such elements in it to the page.
   */
  private void closeForeignElementsPoppedByStartTag(
      String adjustedElementName, List<String> attrs) {
    int n = emittedOutputEntries.size();
    if (outputForeignContent.isUnknown()) {
      // The elements may be closed in a browser or not.  Closing those that no
      // HTML element is in is right for both.
      if (!HtmlSanitizer.breaksOutOfForeignContent(
              adjustedElementName, attrs)) {
        return;
      }
      int outermost = -1;
      int outermostRoot = -1;
      for (int k = n; --k >= 0;) {
        int i = emittedOutputEntries.get(k);
        if (!outputElementMayBeForeign.get(i / 2)) { break; }
        String openName = openElementStack.get(i);
        if (outputElementMayHoldHtml.get(i / 2)) {
          // An outer root is around it, whose end tag the inner one can be.
          if (outermostRoot >= 0) { outermost = outermostRoot; }
          break;
        }
        // A root or template that was opened while the context was unknown stays
        // open.  Its end tag does nothing in HTML content, and that is where it
        // is now.
        boolean isRoot = "svg".equals(openName) || "math".equals(openName);
        if (isRoot) { outermostRoot = i; }
        if ((isRoot || "template".equals(openName))
            && !outputElementInForeignContent.get(i / 2)) {
          outputElementMayBeForeign.clear(i / 2);
          if (!isRoot) { outputTemplateMayBeClosed.set(i / 2); }
          continue;
        }
        outermost = i;
      }
      if (outermostRoot >= 0 && endTagOfRootCouldEndAnother(outermostRoot)) {
        // The same with HTML elements between.
        outermost = outermostRoot;
      }
      if (outermost >= 0) { retireOutputSuffixKeepingLogical(outermost - 1); }
      return;
    }
    int nPopped = outputForeignContent.foreignElementsPoppedByStartTag(
        adjustedElementName, attrs);
    if (nPopped == 0 || nPopped > n) { return; }
    boolean closesRoots =
        endTagOfRootCouldEndAnother(emittedOutputEntries.get(n - nPopped));
    for (int k = n - nPopped; k < n; ++k) {
      int i = emittedOutputEntries.get(k);
      String openName = openElementStack.get(i);
      if (closesRoots
          || !("svg".equals(openName) || "math".equals(openName))) {
        retireOutputSuffixKeepingLogical(i - 1);
        break;
      }
      outputElementMayBeForeign.clear(i / 2);
    }
  }

  /**
   * Whether a root is open around the one at the stack index, and also another
   * element that would lose its end tag if the one of this root ended the outer
   * root.
   */
  private boolean endTagOfRootCouldEndAnother(int root) {
    return isBefore(foreignRootOutputEntries, root)
        && isBefore(foreignContentOutputEntries, root);
  }

  /**
   * The stack index of the outermost output element that an HTML start tag
   * ends, or -1.  A {@code li}, {@code dt} or {@code dd} ends an open item
   * through an {@code address}, {@code div} or {@code p}, a {@code button}
   * ends an open one, a part of a {@code ruby} ends the
   * elements whose end tags are optional, a heading or {@code option} ends the
   * one directly around it, or around a {@code p} that the heading ends, and a
   * {@code table} ends one that it is in without a cell or caption between.
   */
  private int outputEntryEndedByStartTag(String adjustedElementName) {
    switch (adjustedElementName) {
      case "li":
        return innermostIfNamed(itemScopeOutputEntries, "li", "li");
      case "dt": case "dd":
        return innermostIfNamed(itemScopeOutputEntries, "dt", "dd");
      case "button":
        return innermostIfNamed(buttonScopeOutputEntries, "button", "button");
      case "optgroup": case "option":
        // In a select, browsers differ.
        return htmlSelectOutputEntries.isEmpty()
            ? currentIf("option") : -1;
      case "a":
        return linkEndedByAnother();
      case "nobr":
        return nobrEndedByAnother();
      case "rb": case "rp": case "rt": case "rtc":
        return rubyPartsEndedBy(adjustedElementName);
      case "table":
        return innermostIfNamed(tableOrCellOutputEntries, "table", "table");
      default:
        return isHeading(adjustedElementName)
            ? headingWithNothingButParagraphsIn() : -1;
    }
  }

  /** The same as {@link #nobrEndedByAnother} for a link. */
  private int linkEndedByAnother() {
    // The balancer ends most of them, but not through a cell with no table
    // around it, which is nothing in browsers.
    int link = innermostIfNamed(linkScopeOutputEntries, "a", "a");
    if (link < 0) { return linkInHeadingOutOfScope(); }
    return link == innermost(contentOutputEntries)
            && innermost(partWithoutTableOutputEntries) < link
        || leavesNothingWhenEndedByAnother(link) ? -1 : link;
  }

  /**
   * The stack index of a {@code nobr} that the start tag of another one ends,
   * or -1 if there is none or the output can keep the nesting of the input.
   */
  private int nobrEndedByAnother() {
    int nobr = innermostIfNamed(nobrScopeOutputEntries, "nobr", "nobr");
    return nobr < 0 || (nobr != innermost(contentOutputEntries)
                        && leavesNothingWhenEndedByAnother(nobr))
        ? -1 : nobr;
  }

  /**
   * Whether this is a {@code nobr} in another one with an element between that
   * its start tag would end with the outer one.  Its text is in a {@code nobr}
   * without it, so that all elements between can stay open.  Not if that text
   * would then be left out with that of the element around it.
   */
  private boolean isNobrToLeaveOut(String adjustedElementName) {
    if (!"nobr".equals(adjustedElementName) || skipText
        || !endedByAnotherOutputEntries.isEmpty()) {
      return false;
    }
    int nobr = nobrEndedByAnother();
    return nobr >= 0 && nobr != innermost(contentOutputEntries)
        // It ends the elements of SVG.
        && nobr > innermost(foreignRootOutputEntries);
  }

  /**
   * Whether no end tag is left over if a browser ends the {@code a} or
   * {@code nobr} for another one.  It keeps blocks in it open, and opens
   * formatting again, but the end tag of another element between, such as a
   * {@code span}, could end one of the page.  Nor may the element be all that
   * kept a heading or an {@code option} from being ended by the next one.
   * Of more than three formatting elements in it, it opens some no more.
   */
  private boolean leavesNothingWhenEndedByAnother(int stackIndex) {
    int nFormatting = formattingOutputEntries.size();
    if (innermost(ordinaryOutputEntries) > stackIndex
        || (nFormatting > 3
            && formattingOutputEntries.get(nFormatting - 4) > stackIndex)) {
      return false;
    }
    int k = firstContentEntryAfter(stackIndex - 1);
    if (k == 0) { return true; }
    int around = contentOutputEntries.get(k - 1);
    String name = openElementStack.get(around);
    return outputElementInForeignContent.get(around / 2)
        || !(isHeading(name) || "option".equals(name));
  }

  /**
   * The stack index of a link directly in a heading, with an integration point
   * of SVG or MathML after it, or -1.  A browser leaves such a link in place,
   * but no longer counts it as open, and the next heading then ends the one
   * that it is in.
   */
  private int linkInHeadingOutOfScope() {
    for (int k = linkScopeOutputEntries.size(); --k >= 0;) {
      int i = linkScopeOutputEntries.get(k);
      if (outputElementInForeignContent.get(i / 2)) { continue; }
      if (!"a".equals(openElementStack.get(i))) { return -1; }
      int entry = firstContentEntryAfter(i - 1);
      if (entry == 0) { return -1; }
      int around = contentOutputEntries.get(entry - 1);
      return !outputElementInForeignContent.get(around / 2)
          && isHeading(openElementStack.get(around)) ? i : -1;
    }
    return -1;
  }

  /** Where the first content element after the stack index is indexed. */
  private int firstContentEntryAfter(int stackIndex) {
    int low = 0;
    int high = contentOutputEntries.size();
    while (low < high) {
      int middle = (low + high) >>> 1;
      if (contentOutputEntries.get(middle) <= stackIndex) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    return low;
  }

  /** The last entry of the index if it is an HTML element so named, or -1. */
  private int innermostIfNamed(IntVector index, String a, String b) {
    int i = innermost(index);
    if (i < 0 || outputElementInForeignContent.get(i / 2)) { return -1; }
    String name = openElementStack.get(i);
    return a.equals(name) || b.equals(name) ? i : -1;
  }

  /**
   * The stack index of the outermost of the elements with optional end tags
   * that a part of a ruby ends, or -1 if it is in no ruby.
   */
  private int rubyPartsEndedBy(String adjustedElementName) {
    int ruby = innermostIfNamed(rubyScopeOutputEntries, "ruby", "ruby");
    int ended = -1;
    if (ruby < 0) { return ended; }
    boolean staysInRtc = "rt".equals(adjustedElementName)
        || "rp".equals(adjustedElementName);
    // All that this passes are closed.
    for (int k = contentOutputEntries.size(); --k >= 0;) {
      int i = contentOutputEntries.get(k);
      String openName = openElementStack.get(i);
      if (i <= ruby || !hasOptionalEndTag(openName)
          || (staysInRtc && "rtc".equals(openName))) {
        break;
      }
      ended = i;
    }
    return ended;
  }

  /**
   * The stack index of the heading around the innermost element, with no other
   * element that ends a paragraph between, or -1.
   */
  private int currentHeading() {
    int heading = innermost(headingScopeOutputEntries);
    return heading >= 0 && !outputElementInForeignContent.get(heading / 2)
        && isHeading(openElementStack.get(heading)) ? heading : -1;
  }

  /**
   * The same if it is what a browser has left open after a start tag ended the
   * paragraphs in it.
   */
  private int headingWithNothingButParagraphsIn() {
    int heading = currentHeading();
    if (heading < 0) { return -1; }
    int k = firstContentEntryAfter(heading);
    return k == contentOutputEntries.size()
        || "p".equals(openElementStack.get(contentOutputEntries.get(k)))
        ? heading : -1;
  }

  /**
   * Closes a {@code p} that a browser closes for the start tag of a block, with
   * the formatting between, where the end tags left over could end an element
   * around it.  In SVG or MathML that can be one there, and in a heading it can
   * be all that keeps the next heading from ending it.  In a {@code dialog} it
   * can be one outside of that, such as a {@code span}.  Elsewhere the output
   * keeps the nesting of the input.  Whether a table closes the {@code p}
   * depends on the doctype, and this suits both.
   */
  private void closeParagraph(String adjustedElementName) {
    if (!(endsParagraph(adjustedElementName)
          || "table".equals(adjustedElementName))) {
      return;
    }
    int paragraph = innermostIfNamed(paragraphScopeOutputEntries, "p", "p");
    // A select bounds this search too.
    if (paragraph < 0 || paragraph < innermost(htmlSelectOutputEntries)) {
      return;
    }
    if (paragraph < innermost(foreignContentOutputEntries)
        || isBefore(foreignRootOutputEntries, paragraph)
        || (innermost(ordinaryOutputEntries) > paragraph
            && isInDialogInAnOrdinaryElement(paragraph))
        || (currentHeading() >= 0
            && headingWithNothingButParagraphsIn() < 0)) {
      retireOutputSuffixKeepingLogical(paragraph - 1);
    }
  }

  /**
   * Whether an end tag that does not find its element in the paragraph could
   * reach one outside of a {@code dialog} or {@code search}.  Chrome lets it
   * pass those, unlike other blocks.
   */
  private boolean isInDialogInAnOrdinaryElement(int paragraph) {
    for (int k = dialogOutputEntries.size(); --k >= 0;) {
      int i = dialogOutputEntries.get(k);
      if (i < paragraph) { return isBefore(ordinaryOutputEntries, i); }
    }
    return false;
  }

  /**
   * Without scripting, a browser closes a {@code noscript} in a {@code p} too
   * when the start tag of a block ends the {@code p}.  So it is no longer
   * between two items for the tags after this one.
   */
  private void passNoscriptInParagraph(String adjustedElementName) {
    if (!(endsParagraph(adjustedElementName)
          || "table".equals(adjustedElementName))) {
      return;
    }
    int paragraph = innermostIfNamed(paragraphScopeOutputEntries, "p", "p");
    if (paragraph < 0) { return; }
    for (int i; (i = innermost(itemScopeOutputEntries)) > paragraph
             && "noscript".equals(openElementStack.get(i));) {
      itemScopeOutputEntries.removeLast();
    }
  }

  /** Whether one of the indexed entries is around the one at the index. */
  private static boolean isBefore(IntVector entries, int stackIndex) {
    return !entries.isEmpty() && entries.get(0) < stackIndex;
  }

  /** The stack index of the innermost element if it has the name, or -1. */
  private int currentIf(String name) {
    int current = innermost(contentOutputEntries);
    return current >= 0 && !outputElementInForeignContent.get(current / 2)
        && name.equals(openElementStack.get(current)) ? current : -1;
  }

  /**
   * Whether an HTML start tag finds this emitted element closed.  A browser
   * reads HTML in SVG or MathML only inside an integration point, so between
   * that and the tag, a root is one that it has broken out of already.  Other
   * elements of SVG and MathML are closed in the output then.  It ignores a
   * tag of the document itself inside other content.  Nothing that ends is
   * around one that it does not ignore.
   */
  private static boolean isOpenOnlyInOutput(String name) {
    switch (name) {
      case "body": case "frameset": case "head": case "html":
      case "math": case "svg":
        return true;
      default:
        return false;
    }
  }

  /** Whether the start tag, such as that of a p, closes an open p. */
  private static boolean endsParagraph(String name) {
    switch (name) {
      case "address": case "article": case "aside": case "blockquote":
      case "center": case "dd": case "details": case "dialog": case "dir":
      case "div": case "dl": case "dt": case "fieldset": case "figcaption":
      case "figure": case "footer": case "form": case "header": case "hgroup":
      case "hr": case "li": case "listing": case "main": case "menu":
      case "nav": case "ol": case "p": case "plaintext": case "pre":
      case "search": case "section": case "summary": case "ul": case "xmp":
        return true;
      default:
        return isHeading(name);
    }
  }

  private static boolean isHeading(String name) {
    return name.length() == 2 && name.charAt(0) == 'h'
        && name.charAt(1) >= '1' && name.charAt(1) <= '6';
  }

  /** Whether a browser closes the element by itself to end another. */
  private static boolean hasOptionalEndTag(String name) {
    switch (name) {
      case "dd": case "dt": case "li": case "optgroup": case "option":
      case "p": case "rb": case "rp": case "rt": case "rtc":
        return true;
      default:
        return false;
    }
  }

  /**
   * Applies the text rule around an SVG or MathML root to what follows an
   * HTML start tag that a browser breaks out of the root for.  The root stays
   * open in the output, but the browser has closed it, so text after the new
   * element lands in the container around the root.
   */
  private void holdTextToGateOutsidePoppedForeignElements(
      String adjustedElementName, List<String> attrs) {
    int nPopped = outputForeignContent.foreignElementsPoppedByStartTag(
        adjustedElementName, attrs);
    int k = emittedOutputEntries.size() - nPopped;
    if (nPopped == 0 || k < 0) { return; }
    int depth = emittedOutputEntries.get(k) / 2;
    if (skipTextBeforeOpen.get(depth)) {
      for (int i = depth, n = openElementStack.size() / 2; ++i < n;) {
        skipTextBeforeOpen.set(i, true);
      }
      skipText = true;
      noteHiddenTextFrom(depth);
    }
  }

  /** Whether an HTML element bounds the scope in which a paragraph can end. */
  private static boolean isButtonScopeBoundary(@Nullable String name) {
    return "applet".equals(name)
        || "button".equals(name)
        || "caption".equals(name)
        || "html".equals(name)
        || "marquee".equals(name)
        || "object".equals(name)
        || "table".equals(name)
        || "td".equals(name)
        || "template".equals(name)
        || "th".equals(name);
  }

  /**
   * Retires an output suffix without consuming its logical input entries.  Text
   * in them is kept if it was before, and if it may be in what is around them.
   * That a table holds no text ends with the table: it goes beside it.
   */
  private void retireOutputSuffixKeepingLogical(int inputNameIndex) {
    int n = openElementStack.size();
    int retiredFormOffset = retiredFormInputIndex >= inputNameIndex
        ? (retiredFormInputIndex - inputNameIndex) / 2 : -1;
    List<String> logicalSuffix = new ArrayList<>();
    List<Boolean> suffixSuppression = new ArrayList<>();
    List<Boolean> suffixSkipText = new ArrayList<>();
    boolean onlyTableSkipsText = false;
    for (int i = inputNameIndex; i < n; i += 2) {
      logicalSuffix.add(openElementStack.get(i));
      suffixSuppression.add(suppressionAfterOpen(i / 2, n / 2));
      String outputName = i + 1 < n ? openElementStack.get(i + 1) : null;
      if (suppressesTextWhenDropped(openElementStack.get(i))) {
        onlyTableSkipsText = false;
      } else if (outputName != null) {
        onlyTableSkipsText = isHtmlTablePart(outputName)
            && !outputElementInForeignContent.get(i / 2);
      }
      suffixSkipText.add(
          !onlyTableSkipsText
          && (i + 2 < n ? skipTextBeforeOpen.get(i / 2 + 1) : skipText));
      if (i + 1 < n
          && "select".equals(openElementStack.get(i + 1))
          && !outputElementInForeignContent.get(i / 2)) {
        outputSelectRetiredForLastOpenTag = true;
      }
    }
    closeStackFromInputIndex(inputNameIndex);
    boolean skipTextAround = skipText;
    for (int i = 0; i < logicalSuffix.size(); ++i) {
      deferOpenTag(logicalSuffix.get(i));
      skipText = skipTextAround || suffixSkipText.get(i)
          // What was a style sheet is not text to read.
          || HtmlStreamRenderer.emitsContentLiterally(
                 logicalSuffix.get(i), false);
      if (i == retiredFormOffset) {
        retiredFormInputIndex = openElementStack.size() - 2;
        deferRetiredFormToOutputFormatting();
      }
      suppressOutputAndContent = suffixSuppression.get(i);
      if (suppressOutputAndContent) { skipText = true; }
    }
  }

  /** The suppression state immediately after the open at {@code depth}. */
  private boolean suppressionAfterOpen(int depth, int depthCount) {
    return depth + 1 < depthCount
        ? suppressOutputAndContentBeforeOpen.get(depth + 1)
        : suppressOutputAndContent;
  }

  /**
   * Whether the end tag of this form or template could reach a browser where
   * it clears the pointer to an HTML form that stays open.  That form's own
   * end tag is then ignored, and it takes in whatever follows the sanitized
   * output.  Such an element is dropped and its content kept.
   * <p>
   * While the pointer is set a browser ignores another HTML form start, but
   * not its end tag.  An SVG or MathML form is no better: an HTML start tag,
   * or a stray end tag after one, can make a browser leave the foreign
   * content while the output still has it open, and the browser then reads
   * the end tag under HTML rules.  That of an SVG or MathML template closes
   * an HTML template in the same way, which exposes a form outside it to the
   * next form end tag.
   */
  private boolean endTagCouldExposeOpenForm(
      String adjustedElementName, List<String> attrs) {
    boolean isForm = "form".equals(adjustedElementName);
    if (!isForm && !"template".equals(adjustedElementName)) { return false; }
    if (!hasOpenOutputTemplateBelow(openElementStack.size())) {
      return isForm && outputForeignContent.formElementPointerIsSet();
    }
    // Inside an HTML template there is no form pointer.
    HtmlSanitizer.ForeignContentContext templateContext =
        currentOutputTemplateForeignContent();
    if (templateContext != null
        && templateContext.startTagUsesForeignContentRules(
            adjustedElementName, attrs)) {
      return true;
    }
    // With an svg or math open and the context unknown, as in a template that
    // an element policy made of another element, the template around this
    // element may be SVG or MathML in the browser, and so may a template
    // here.  A form is then not shielded from the ones around it, and the end
    // tag of a template can close the wrong one, which also strands a
    // formatting element open around both.  Where that svg or math is in the
    // innermost template, the end tag can close this template early, and what
    // comes later in it, such as two nested forms, is then outside it.
    return (templateContext == null || templateContext.isUnknown())
        && !foreignRootOutputEntries.isEmpty()
        && (outputForeignContent.formElementPointerIsSet()
            || !formOutputEntries.isEmpty()
            || (!isForm
                && (!formattingOutputEntries.isEmpty()
                    || innermost(foreignRootOutputEntries)
                        > innermost(templateOutputEntries))));
  }

  /**
   * Whether this start tag could make a browser pop an object, applet or
   * marquee without its end tag.  These put a marker on the browser's list of
   * formatting elements, which only their own end tag takes off.  A marker
   * left behind hides the formatting elements before it from their end tags,
   * so that a link or a bold, in the output or around it in the page, is
   * reconstructed around whatever follows.  This is about one in the output,
   * not one that the page may have around the output.
   * <p>
   * Only a table part, or the end tag of a template, pops one of them, and
   * none does while tables nest in a browser as they do in the output.  Once
   * that is in doubt, no table part or template is added inside an object,
   * applet or marquee, whatever else a browser may have open.
   */
  private boolean couldLeaveFormattingMarker(String adjustedElementName) {
    boolean isTemplate = "template".equalsIgnoreCase(adjustedElementName);
    if (!isTemplate && !isHtmlTablePart(adjustedElementName)) { return false; }
    if (!tablesMayNotNest && !isTemplate
        && !isMisplacedTablePart(adjustedElementName)) {
      return false;
    }
    if (!markerOutputEntries.isEmpty()) { return true; }
    // This one is kept, so from here on it can close what is around it.
    tablesMayNotNest = true;
    return false;
  }

  /**
   * Whether a browser could close what is around this table part, or ignore
   * it: a table in a table but in no cell or caption of it, or another part
   * in no table at all, or with no table between it and a cell, caption,
   * object, applet, marquee, svg or math.
   * The balancer supplies what is missing, so this takes a policy that drops
   * or renames elements, or SVG or MathML.  A cell in an svg is not an HTML
   * one, but its end tag is read as one if the browser has left the svg.
   */
  private boolean isMisplacedTablePart(String adjustedElementName) {
    boolean isTable = "table".equalsIgnoreCase(adjustedElementName);
    int tablePart = innermost(tablePartOutputEntries);
    if (!isTable
        && (innermost(markerOutputEntries) > tablePart
            || innermost(foreignRootOutputEntries) > tablePart)) {
      return true;
    }
    if (tablePart < 0) { return !isTable; }
    String openName = openElementStack.get(tablePart);
    boolean inCell = "td".equalsIgnoreCase(openName)
        || "th".equalsIgnoreCase(openName)
        || "caption".equalsIgnoreCase(openName);
    return isTable != inCell;
  }

  private static boolean putsMarkerOnFormattingList(String name) {
    return HtmlSanitizer.ACTIVE_FORMATTING_MARKER_ELEMENT_NAMES
        .contains(name);
  }

  private void clearPreparedFormStart() {
    preparedElementName = null;
    preparedElementAttrs = null;
    preparedPolicies = null;
    preparedAdjustedElementName = null;
    preparedSkippedAsAttributeless = false;
  }

  /** Prepares an emitted start that changes the HTML in-select insertion mode. */
  private boolean prepareForSelectExit(String adjustedElementName) {
    String htmlName = Strings.toLowerCase(adjustedElementName);
    boolean exitsSelect = "input".equals(htmlName)
        || "keygen".equals(htmlName)
        || "select".equals(htmlName)
        || "textarea".equals(htmlName);
    if (!exitsSelect) { return false; }
    // Search the emitted stack for an HTML select instead of trusting the
    // current lexical namespace.  SVG and MathML roots written inside a select
    // are ignored by tree construction, although the lexical tracker enters
    // them, so an input after either root still exits the select.
    outputSelectRetiredForLastOpenTag =
        retireOutputSelectForHtmlStart();
    // A select start seen in the in-select insertion mode closes the open
    // select but is not reprocessed, so it produces no element of its own.
    return outputSelectRetiredForLastOpenTag && "select".equals(htmlName);
  }

  /** Whether this mode may serialize the adjusted start tag. */
  private static boolean modeEmitsOutput(OpenTagMode mode) {
    return mode == OpenTagMode.NORMAL
        || mode == OpenTagMode.EMIT_SUPPRESS_SUBTREE
        || mode == OpenTagMode.INHERIT_TEXT_GATE;
  }

  /** Whether HTML tree construction gives this local name table semantics. */
  private static boolean isHtmlTablePart(String elementName) {
    String htmlName = Strings.toLowerCase(elementName);
    return "caption".equals(htmlName)
        || "col".equals(htmlName)
        || "colgroup".equals(htmlName)
        || "table".equals(htmlName)
        || "tbody".equals(htmlName)
        || "td".equals(htmlName)
        || "tfoot".equals(htmlName)
        || "th".equals(htmlName)
        || "thead".equals(htmlName)
        || "tr".equals(htmlName);
  }

  private enum OpenTagMode {
    NORMAL,
    REOPENED_TABLE,
    SUPPRESS,
    SUPPRESS_INHERIT_TEXT_GATE,
    SUPPRESS_SUBTREE,
    EMIT_SUPPRESS_SUBTREE,
    INHERIT_TEXT_GATE,
  }

  public boolean skippedLastTagAsAttributeless() {
    return skippedLastTagAsAttributeless;
  }

  private @Nullable String applyPolicies(
      String elementName, List<String> attrs,
      ElementAndAttributePolicies policies) {
    String adjustedElementName;
    if (policies != null) {
      // Keep the pairs the policies allow by writing them back over the
      // front of the list, behind the read, and truncating once.  Removing
      // each rejected pair where it stands would shift the rest of an
      // ArrayList, which a preprocessor can pass, and take time quadratic in
      // the tag.  See removeDuplicateAttributes.
      ListIterator<String> write = attrs.listIterator();
      int nKept = 0;
      for (Iterator<String> read = attrs.iterator(); read.hasNext();) {
        String name = read.next();
        String given = read.next();
        // An event caller, such as a preprocessor, can pass null, or
        // characters that the renderer drops.  The policies must judge what it
        // will write.  In a URL attribute the guard percent-encodes them
        // instead.
        String value = given;
        if (given != null) {
          String written = Encoding.stripBannedCodeunits(given);
          if (!written.equals(given)
              && !HtmlPolicyBuilder.isUrlAttribute(name)) {
            value = written;
          }
        }
        AttributePolicy attrPolicy
            = policies.attrPolicies.get(name);
        String adjustedValue;
        try {
          adjustedValue = attrPolicy != null
              ? attrPolicy.apply(elementName, name, value)
              : null;
        } catch (StackOverflowError ex) {
          // A policy of the author's can recurse for each character of the
          // value, as java.util.regex does for each repetition of a group.
          // What a policy did not allow is not allowed.
          adjustedValue = null;
        }
        if (adjustedValue == null) {
          // The listener looks the pair up by the value it was given.
          reportDiscardedAttribute(name, given);
        } else {
          write.next();
          write.set(name);
          write.next();
          write.set(adjustedValue);
          ++nKept;
        }
      }
      truncatePairs(attrs, nKept);

      // Now that we know which attributes are allowed, make sure the names
      // are unique.
      removeDuplicateAttributes(attrs);

      try {
        adjustedElementName = policies.applyElementPolicy(attrs);
      } catch (StackOverflowError ex) {
        // As for an attribute policy.
        adjustedElementName = null;
      }
      if (adjustedElementName != null) {
        // Judge the element under the name the output will carry.  The
        // library's renderer writes xmp, listing and plaintext as pre, and
        // pre, unlike xmp and plaintext, ends SVG and MathML content in a
        // browser.  Tracking the policy's name instead left the output
        // context in foreign content after the browser had left it, so an
        // image start there was kept as SVG and built as an HTML img.
        adjustedElementName = outIsLibraryRenderer
            ? HtmlStreamRenderer.safeName(adjustedElementName)
            : HtmlLexer.canonicalElementName(adjustedElementName);
        if (linkGuard != null
            && "a".equals(adjustedElementName) && !"a".equals(elementName)) {
          linkGuard.apply(adjustedElementName, attrs);
        }
      }
    } else {
      adjustedElementName = null;
    }
    return adjustedElementName;
  }

  /** Reports an attribute-policy rejection without invoking user code. */
  private void reportDiscardedAttribute(String name, String value) {
    if (discardedAttributeListener != null) {
      discardedAttributeListener.discardedAttribute(name, value);
    }
  }

  public void closeTag(String elementName) {
    if (!openInputNameCounts.containsKey(elementName)) { return; }
    int n = openElementStack.size();
    for (int i = n; i > 0;) {
      i -= 2;
      String openElementName = openElementStack.get(i);
      if (elementName.equals(openElementName)) {
        if (retiredFormDefersToOutputFormatting
            && retiredFormInputIndex == n - 2
            && i == retiredFormInputIndex - 2
            && METADATA.resumable(METADATA.indexForName(
                HtmlLexer.canonicalElementName(elementName)))
            && openElementStack.get(i + 1) != null
            && METADATA.resumable(METADATA.indexForName(
                openElementStack.get(i + 1)))) {
          // The serialized formatting element is outside the implied table,
          // but a browser's adoption-agency rules can put its fostered text
          // inside that formatting and its later text directly in the form.
          // Close the output formatting without consuming the logical form,
          // then make the form's own gate current again.
          closeRetiredFormTextContext();
          closeStackFromInputIndex(i);
          openRetiredFormTextContext();
          break;
        }
        closeStackFromInputIndex(i);
        break;
      }
    }
  }

  /** Closes the output suffix for the exact input-name stack entry. */
  private void closeStackFromInputIndex(int inputNameIndex) {
    int n = openElementStack.size();
    for (int j = n - 1; j > inputNameIndex; j -= 2) {
      String tagNameToClose = openElementStack.get(j);
      if (tagNameToClose != null) {
        closeOutputElement(tagNameToClose, j);
      }
    }
    if (retiredFormInputIndex >= inputNameIndex) {
      retiredFormInputIndex = -1;
      retiredFormDefersToOutputFormatting = false;
    }
    forgetInputNamesFrom(inputNameIndex, n);
    openElementStack.subList(inputNameIndex, n).clear();
    forgetIndexedOutputEntriesFrom(inputNameIndex);
    int depth = inputNameIndex / 2;
    outputElementInForeignContent.clear(depth, n / 2);
    outputElementMayBeForeign.clear(depth, n / 2);
    outputElementMayBeSvg.clear(depth, n / 2);
    outputElementMayHoldHtml.clear(depth, n / 2);
    outputTemplateMayBeClosed.clear(depth, n / 2);
    skipText = skipTextBeforeOpen.get(depth);
    suppressOutputAndContent =
        suppressOutputAndContentBeforeOpen.get(depth);
    suppressOutputAndContentBeforeOpen.clear(depth, n / 2);
    inKeptLiteralElement = inKeptLiteralBeforeOpen.get(depth);
    inKeptLiteralBeforeOpen.clear(depth, n / 2);
    inKeptCdataElement = inKeptCdataBeforeOpen.get(depth);
    inForeignContent = inForeignContentBeforeOpen.get(depth);
    keptCdataElementName = keptCdataNameBeforeOpen.get(depth);
    outputContainerElementName = outputContainerBeforeOpen.get(depth);
    outputContainerBeforeOpen.subList(
        depth, outputContainerBeforeOpen.size()).clear();
    keptCdataNameBeforeOpen.subList(
        depth, keptCdataNameBeforeOpen.size()).clear();
  }

  void writeOpenTag(
      ElementAndAttributePolicies policies, String adjustedElementName,
      List<String> attrs) {
    outputElementNameForLastOpenTag = adjustedElementName;
    String elementName = policies.elementName;
    // Whether a close tag will come for this element depends on the name the
    // author wrote, which is the one the lexer and the tag balancer see, not
    // on the name the policy emitted it under.  The stack follows suit, so
    // that every entry on it is one a close tag can pop.
    if (HtmlTextEscapingMode.isVoidElement(elementName)) {
      boolean adjustedIsVoid =
          HtmlTextEscapingMode.isVoidElement(adjustedElementName);
      processOutputStartTag(adjustedElementName, attrs, adjustedIsVoid);
      outputElementForLastOpenTagUsedForeignContentRules =
          outputForeignContent.lastTagUsedForeignContentRules();
      out.openTag(adjustedElementName, attrs);
      if (!adjustedIsVoid) {
        // Renamed to an element that needs closing, which nothing upstream
        // will do: closed at once, so it does not swallow what follows.
        if ("form".equals(adjustedElementName)
            && !outputElementForLastOpenTagUsedForeignContentRules
            && !hasOpenOutputTemplateBelow(openElementStack.size())) {
          outputForeignContent.markFormElementPointerSet();
        }
        processOutputEndTag(adjustedElementName);
        out.closeTag(adjustedElementName);
        if ("form".equals(adjustedElementName)
            && !outputElementForLastOpenTagUsedForeignContentRules
            && !hasOpenOutputTemplateBelow(openElementStack.size())) {
          outputForeignContent.clearFormElementPointer();
        }
      }
      return;
    }
    if (HtmlTextEscapingMode.isVoidElement(adjustedElementName)) {
      // Renamed to a void element.  The close tag that comes for the input
      // name has nothing to close in the output, and the text between is
      // not inside the element there, so the gate stays as it was, as after
      // a dropped element.
      push(elementName, null);
      skipText = skipText || suppressesTextWhenDropped(elementName);
      processOutputStartTag(adjustedElementName, attrs, true);
      outputElementForLastOpenTagUsedForeignContentRules =
          outputForeignContent.lastTagUsedForeignContentRules();
      out.openTag(adjustedElementName, attrs);
      return;
    }
    push(elementName, adjustedElementName);
    // A kept element is the container for the text inside it.  Whether it may
    // hold text was said of the name the author wrote, which is the name the
    // builder's methods take, so that is the name judged.  An element the
    // policy emits under a name a browser reads literally, such as style, is
    // held to the same bar as one written under that name: text in it needs
    // allowTextIn on that name too.
    boolean literal = isLiteralContentElement(adjustedElementName);
    // The renderer escapes text anywhere inside svg or math, but it is still
    // a stylesheet or script there.  A browser reads such an element as HTML
    // in a MathML mi or an SVG foreignObject, and in SVG it applies a style
    // and runs a script as well.
    boolean literalByName = HtmlStreamRenderer.emitsContentLiterally(
        adjustedElementName, false);
    skipText = disallowedTextContainers.contains(elementName)
        || (!allowedTextContainers.contains(elementName)
            && !holdsTextAsForeignElement(adjustedElementName, attrs))
        || (literalByName
            && !allowedTextContainers.contains(adjustedElementName));
    boolean enteringKeptCdata = literal && !skipText;
    if (!inKeptCdataElement && enteringKeptCdata) {
      keptCdataElementName = adjustedElementName;
      literalTextTail = "";
    }
    // Where a browser reads the element's content literally, the tags inside
    // it are text of the element, and so is the text inside those.  Where it
    // does not, the text of a tag that is dropped inside it would still land
    // in it, so nothing inside is kept either if it may not hold text.
    inKeptLiteralElement = inKeptLiteralElement || literal
        || (literalByName
            && (skipText || hasOpenHtmlOutputSelect()
                || !startTagUsesOutputForeignContentRules(
                       adjustedElementName, attrs)));
    inKeptCdataElement = inKeptCdataElement || enteringKeptCdata;
    // Judged before this element is in foreign content itself: a browser
    // parses the content of an svg or math element as markup, but the
    // element's own tag sits in whatever contains it.
    inForeignContent = inForeignContent
        || HtmlStreamRenderer.FOREIGN_CONTENT_ROOT_ELEMENT_NAMES.contains(
               adjustedElementName);
    boolean opensHtmlTemplate = opensHtmlOutputTemplate(
        elementName, adjustedElementName, attrs);
    HtmlSanitizer.ForeignContentContext templateParent =
        currentOutputTemplateForeignContent();
    boolean templateParentUnknown = opensHtmlTemplate
        && (templateParent != null
            ? templateParent : outputForeignContent).isUnknown();
    if (opensHtmlTemplate) {
      // Preserve the legacy conservative tracker at the template boundary,
      // while freezing any parent template context for later restoration.
      outputForeignContent.processStartTag(adjustedElementName, attrs, false);
    } else {
      processOutputStartTag(adjustedElementName, attrs, false);
    }
    outputElementForLastOpenTagUsedForeignContentRules =
        outputForeignContent.lastTagUsedForeignContentRules();
    outputElementInForeignContent.set(
        openElementStack.size() / 2 - 1,
        outputElementForLastOpenTagUsedForeignContentRules);
    emittedOutputSerials.set(
        emittedOutputSerials.size() - 1,
        outputForeignContent.lastStartTagPushedSerial());
    noteForeignByName(adjustedElementName, attrs);
    if (!outputElementForLastOpenTagUsedForeignContentRules
        && "template".equals(adjustedElementName)
        && outputElementMayBeForeign.get(openElementStack.size() / 2 - 1)) {
      // A browser closes it at an HTML tag, so it bounds no search.
      int index = openElementStack.size() - 1;
      for (IntVector scope : searchScopes) {
        if (innermost(scope) == index) { scope.removeLast(); }
      }
    }
    // An HTML element with the name of an integration point can lose its end
    // tag to one, as an SVG or MathML element can to an HTML one.
    int depth = openElementStack.size() / 2 - 1;
    if (!isOpenOnlyInOutput(adjustedElementName)
        && (outputElementMayBeForeign.get(depth)
            ? !outputElementMayHoldHtml.get(depth)
            : HtmlSanitizer.isIntegrationPointName(adjustedElementName))) {
      foreignContentOutputEntries.add(openElementStack.size() - 1);
    }
    if (outputElementForLastOpenTagUsedForeignContentRules
        && HtmlSanitizer.isIntegrationPointName(adjustedElementName)) {
      // It bounds each search.
      int index = openElementStack.size() - 1;
      if (adjustedElementName.equals(openElementStack.get(index))) {
        itemScopeOutputEntries.add(index);
        buttonScopeOutputEntries.add(index);
        linkScopeOutputEntries.add(index);
        nobrScopeOutputEntries.add(index);
        rubyScopeOutputEntries.add(index);
        paragraphScopeOutputEntries.add(index);
        headingScopeOutputEntries.add(index);
      }
    }
    if (!outputElementForLastOpenTagUsedForeignContentRules) {
      int textContent = textContentElementIndex(adjustedElementName);
      if (textContent >= 0) { ++openTextContentElements[textContent]; }
    }
    if (isFormScopeOutputBoundary(
            adjustedElementName,
            outputElementForLastOpenTagUsedForeignContentRules)) {
      formScopeOutputEntries.add(openElementStack.size() - 1);
    }
    if (!outputElementForLastOpenTagUsedForeignContentRules) {
      if ("template".equals(adjustedElementName)) {
        htmlTemplateOutputEntries.add(openElementStack.size() - 1);
      } else if ("select".equals(adjustedElementName)) {
        htmlSelectOutputEntries.add(openElementStack.size() - 1);
      }
      switch (adjustedElementName) {
        case "caption": case "table": case "td": case "template": case "th":
          tableOrCellOutputEntries.add(openElementStack.size() - 1);
          break;
        default:
          break;
      }
    }
    out.openTag(adjustedElementName, attrs);
    ++outputNestingDepth;
    outputContainerElementName = adjustedElementName;
    if (opensHtmlTemplate) {
      pushOutputTemplateForeignContent(templateParentUnknown);
    }
    if ("form".equals(adjustedElementName)
        && !outputElementForLastOpenTagUsedForeignContentRules
        && !hasOpenOutputTemplateBelow(openElementStack.size() - 1)) {
      outputForeignContent.markFormElementPointerSet();
    }
  }

  /**
   * The index in {@link #TEXT_CONTENT_ELEMENT_NAMES} of the name as a browser
   * matches an end tag, ignoring ASCII case, or -1.
   */
  private static int textContentElementIndex(String elementName) {
    int n = elementName.length();
    if (n < 3 || n > 9) { return -1; }
    String lower = Strings.toLowerCase(elementName);
    for (int i = 0; i < TEXT_CONTENT_ELEMENT_NAMES.length; ++i) {
      if (TEXT_CONTENT_ELEMENT_NAMES[i].equals(lower)) { return i; }
    }
    return -1;
  }

  /** Writes an end tag and keeps the modeled output form pointer in sync. */
  private void closeOutputElement(String adjustedElementName, int stackIndex) {
    boolean elementIsForeign =
        outputElementInForeignContent.get(stackIndex / 2);
    if (!elementIsForeign) {
      int textContent = textContentElementIndex(adjustedElementName);
      if (textContent >= 0 && openTextContentElements[textContent] != 0) {
        --openTextContentElements[textContent];
      }
    }
    boolean closesHtmlTemplate = closesActiveHtmlOutputTemplate(
        adjustedElementName, elementIsForeign);
    if (closesHtmlTemplate) {
      outputForeignContent.processEndTag(adjustedElementName);
    } else {
      processOutputEndTag(adjustedElementName);
    }
    noteElementEndedByAnother(stackIndex);
    out.closeTag(adjustedElementName);
    --outputNestingDepth;
    if (closesHtmlTemplate) {
      popOutputTemplateForeignContent();
    }
    if ("form".equals(adjustedElementName)
        && !elementIsForeign
        && !hasOpenOutputTemplateBelow(stackIndex)) {
      outputForeignContent.clearFormElementPointer();
    }
  }

  /**
   * Notes an element around the one at the stack index if a browser ends that
   * one for the end tag just processed.  It does for {@code </svg>} when an
   * HTML tag has ended the {@code svg} already, and another one is around it.
   */
  private void noteElementEndedByAnother(int stackIndex) {
    if (!outputForeignContent.lastTagUsedForeignContentRules()) { return; }
    int nPopped =
        outputForeignContent.foreignElementsPoppedByLastEndTag().size();
    if (nPopped == 0) { return; }
    int serial = outputForeignContent.foreignElementSerialPoppedByLastEndTag(
        nPopped - 1);
    for (int k = emittedOutputEntries.size(); --k >= 0;) {
      int i = emittedOutputEntries.get(k);
      if (i > stackIndex || emittedOutputSerials.get(k) != serial) { continue; }
      if (i != stackIndex) {
        // Any that is already noted is in this one or around it.
        if (endedByAnotherOutputEntries.isEmpty()
            || endedByAnotherOutputEntries.getLast() > i) {
          endedByAnotherOutputEntries.clear();
          endedByAnotherOutputEntries.add(i);
        }
      }
      return;
    }
  }

  /** Whether an emitted HTML template remains below {@code stackIndex}. */
  private boolean hasOpenOutputTemplateBelow(int stackIndex) {
    return !htmlTemplateOutputEntries.isEmpty()
        && htmlTemplateOutputEntries.get(0) < stackIndex;
  }

  public void openDroppedTagAgain(
      String elementName, boolean hideText, boolean suppressContent) {
    deferOpenTag(elementName);
    suppressOutputAndContent |= suppressContent;
    skipText |= hideText || suppressContent;
  }

  void deferOpenTag(String elementName) {
    if (!HtmlTextEscapingMode.isVoidElement(elementName)) {
      push(elementName, null);
      // A dropped element is not a container in the output, so the gate stays
      // as it was -- unless the element's content must not surface as text.
      skipText = skipText || suppressesTextWhenDropped(elementName);
    }
  }

  /**
   * Pushes an element onto {@link #openElementStack}, remembering the gates in
   * effect before it so that {@link #closeTag} can restore them.
   */
  private void push(String elementName, @Nullable String adjustedElementName) {
    int depth = openElementStack.size() / 2;
    int last = openElementStack.size() - 1;
    if (last >= 0) {
      if (innermost(hiddenTextEntries) == last) {
        hiddenTextEntries.removeLast();
      }
      if (skipText && openElementStack.get(last) == null) {
        hiddenTextEntries.add(last);
      }
    }
    skipTextBeforeOpen.set(depth, skipText);
    inKeptLiteralBeforeOpen.set(depth, inKeptLiteralElement);
    suppressOutputAndContentBeforeOpen.set(
        depth, suppressOutputAndContent);
    inKeptCdataBeforeOpen.set(depth, inKeptCdataElement);
    inForeignContentBeforeOpen.set(depth, inForeignContent);
    keptCdataNameBeforeOpen.add(keptCdataElementName);
    outputContainerBeforeOpen.add(outputContainerElementName);
    outputElementInForeignContent.clear(depth);
    outputElementMayBeForeign.clear(depth);
    outputElementMayBeSvg.clear(depth);
    outputElementMayHoldHtml.clear(depth);
    outputTemplateMayBeClosed.clear(depth);
    openElementStack.add(elementName);
    openElementStack.add(adjustedElementName);
    ++openInputNameCounts.computeIfAbsent(elementName, name -> new int[1])[0];
    if (adjustedElementName != null) {
      int index = openElementStack.size() - 1;
      emittedOutputEntries.add(index);
      emittedOutputSerials.add(0);
      int tableScope = innermost(tableScopeOutputEntries);
      boolean isPartWithoutTable = isHtmlTablePart(adjustedElementName)
          && !"table".equals(adjustedElementName)
          && (tableScope < 0
              || innermost(partWithoutTableOutputEntries) >= tableScope);
      if (isPartWithoutTable) { partWithoutTableOutputEntries.add(index); }
      if (isTableScopeOutputName(adjustedElementName)) {
        tableScopeOutputEntries.add(index);
      }
      if (isHtmlTablePart(adjustedElementName)) {
        tablePartOutputEntries.add(index);
      }
      if (putsMarkerOnFormattingList(adjustedElementName)) {
        markerOutputEntries.add(index);
      }
      if ("svg".equals(adjustedElementName)
          || "math".equals(adjustedElementName)) {
        foreignRootOutputEntries.add(index);
      }
      if (HtmlSanitizer.FORMATTING_ELEMENT_NAMES.contains(
              adjustedElementName)) {
        formattingOutputEntries.add(index);
      }
      if (!isOpenOnlyInOutput(adjustedElementName) && !isPartWithoutTable) {
        contentOutputEntries.add(index);
        // This includes li, dt and dd.
        if (HtmlSanitizer.boundsListItemSearch(adjustedElementName)) {
          itemScopeOutputEntries.add(index);
        }
        if (!HtmlSanitizer.isSurelySpecial(adjustedElementName)
            && !HtmlSanitizer.FORMATTING_ELEMENT_NAMES.contains(
                adjustedElementName)) {
          ordinaryOutputEntries.add(index);
          if (HtmlSanitizer.ambiguouslySpecialHtmlElementNames().contains(
                  adjustedElementName)) {
            dialogOutputEntries.add(index);
          }
        }
        if (isFormScopeOutputBoundary(adjustedElementName, false)) {
          buttonScopeOutputEntries.add(index);
          linkScopeOutputEntries.add(index);
          nobrScopeOutputEntries.add(index);
          rubyScopeOutputEntries.add(index);
        } else if ("a".equals(adjustedElementName)) {
          linkScopeOutputEntries.add(index);
        } else if ("nobr".equals(adjustedElementName)) {
          nobrScopeOutputEntries.add(index);
        } else if ("button".equals(adjustedElementName)) {
          buttonScopeOutputEntries.add(index);
        } else if ("ruby".equals(adjustedElementName)) {
          rubyScopeOutputEntries.add(index);
        }
        if (endsParagraph(adjustedElementName)
            || isButtonScopeBoundary(adjustedElementName)) {
          paragraphScopeOutputEntries.add(index);
          if (!"p".equals(adjustedElementName)) {
            headingScopeOutputEntries.add(index);
          }
        }
      }
      if ("form".equals(adjustedElementName)) { formOutputEntries.add(index); }
      if ("ul".equals(adjustedElementName) || "ol".equals(adjustedElementName)
          || "menu".equals(adjustedElementName)
          || "dir".equals(adjustedElementName)) {
        listOutputEntries.add(index);
      }
      if ("template".equals(adjustedElementName)) {
        templateOutputEntries.add(index);
      }
    }
  }

  /** The output names {@link #formStartTagUsesTableRules} decides on. */
  private static boolean isTableScopeOutputName(String adjustedElementName) {
    return "table".equals(adjustedElementName)
        || "caption".equals(adjustedElementName)
        || "select".equals(adjustedElementName)
        || "td".equals(adjustedElementName)
        || "template".equals(adjustedElementName)
        || "th".equals(adjustedElementName);
  }

  /** Whether an emitted element bounds the scope of an HTML form end tag. */
  private static boolean isFormScopeOutputBoundary(
      String adjustedElementName, boolean usesForeignContentRules) {
    return usesForeignContentRules
        || "applet".equals(adjustedElementName)
        || "caption".equals(adjustedElementName)
        || "html".equals(adjustedElementName)
        || "marquee".equals(adjustedElementName)
        || "object".equals(adjustedElementName)
        || "select".equals(adjustedElementName)
        || "table".equals(adjustedElementName)
        || "td".equals(adjustedElementName)
        || "template".equals(adjustedElementName)
        || "th".equals(adjustedElementName);
  }

  /**
   * Uncounts the input names of the entries from {@code start} up to
   * {@code end}, which are about to be removed from the stack.
   */
  private void forgetInputNamesFrom(int start, int end) {
    for (int i = start; i < end; i += 2) {
      String name = openElementStack.get(i);
      if (--openInputNameCounts.get(name)[0] == 0) {
        openInputNameCounts.remove(name);
      }
    }
  }

  /** Drops the indexed output entries at or above {@code stackIndex}. */
  private void forgetIndexedOutputEntriesFrom(int stackIndex) {
    for (IntVector index : outputEntryIndexes) {
      while (innermost(index) >= stackIndex) { index.removeLast(); }
    }
    while (emittedOutputSerials.size() > emittedOutputEntries.size()) {
      emittedOutputSerials.removeLast();
    }
  }

  /** The last of the indexed entries, or -1 if there is none. */
  private static int innermost(IntVector index) {
    return index.isEmpty() ? -1 : index.getLast();
  }

  /**
   * True if text directly inside a dropped {@code elementName} is suppressed
   * rather than emitted where the element was: its content is never meant to
   * be read as text, or the policy disallowed text in it.
   */
  public boolean suppressesTextWhenDropped(String elementName) {
    return SKIPPABLE_ELEMENT_CONTENT.contains(elementName)
        || disallowedTextContainers.contains(elementName);
  }

  /**
   * Remove attributes with the same name.
   * <p>
   * <a href="http://www.w3.org/TR/html5/syntax.html#attributes-0">HTML5</a>
   * says
   * <blockquote>
   * There must never be two or more attributes on the same start tag whose
   * names are an ASCII case-insensitive match for each other.
   * </blockquote>
   * <p>
   * Empirically, given
   * {@code
   * <!doctype html><html><body>
   * <script id="first" id="last">
   * var scriptElement = document.getElementsByTagName('script')[0];
   * document.body.appendChild(
   *   document.createTextNode(scriptElement.getAttribute('id')));
   * </script>}
   * Firefox, Safari and Chrome all show "first" so we eliminate from the right.
   * <p>
   * This runs in one pass, linear in the attributes, whatever kind of list
   * {@code attrs} is.  It reads with one iterator, writes each kept pair
   * back with a second that trails it, and truncates once at the end, so it
   * never reads by index, which walks a {@link java.util.LinkedList} (the
   * kind {@link HtmlSanitizer} passes), and never removes from the middle,
   * which shifts an {@link java.util.ArrayList}.  Either made one tag with
   * thousands of repeated names take time quadratic in the tag.
   */
  private static void removeDuplicateAttributes(List<String> attrs) {
    int firstLetterMask = 0;
    // The names kept so far, made only once a name's first letter has been
    // seen before.  Until then the mask is enough, and most tags never get
    // that far.
    @Nullable Set<String> keptNames = null;
    // The first nKept name/value pairs of attrs are the non-duplicate
    // attributes processed thus far.
    int nKept = 0;
    ListIterator<String> write = attrs.listIterator();
    for (Iterator<String> read = attrs.iterator(); read.hasNext();) {
      String name = read.next();
      String value = read.next();

      if (name.length() == 0) {
        continue;
      }

      boolean firstLetterSeen = true;
      int firstCharIndex = name.charAt(0) - 'a';
      if (0 <= firstCharIndex && firstCharIndex < 26) {
        int firstCharBit = 1 << firstCharIndex;
        firstLetterSeen = (firstLetterMask & firstCharBit) != 0;
        firstLetterMask |= firstCharBit;
      }
      if (firstLetterSeen) {
        if (keptNames == null) {
          keptNames = new HashSet<>();
          // attrs alternates names and values, so take every other one;
          // counting a value as a name would drop an attribute whose name
          // matches an earlier value.
          Iterator<String> kept = attrs.iterator();
          for (int i = 0; i < nKept; ++i) {
            keptNames.add(Strings.toLowerCase(kept.next()));
            kept.next();
          }
        }
      }
      // A name with a colon may have capitals, as in XLINK:HREF.
      if (keptNames != null && !keptNames.add(Strings.toLowerCase(name))) {
        continue;  // A duplicate.
      }

      // Preserve the attribute.  Setting is not a structural change, so the
      // read iterator, which is ahead, stays valid.
      write.next();
      write.set(name);
      write.next();
      write.set(value);
      ++nKept;
    }
    truncatePairs(attrs, nKept);
  }

  /** Drops all but the first nPairs name/value pairs of attrs. */
  private static void truncatePairs(List<String> attrs, int nPairs) {
    int n = attrs.size();
    if (nPairs * 2 != n) {
      attrs.subList(nPairs * 2, n).clear();
    }
  }
}
