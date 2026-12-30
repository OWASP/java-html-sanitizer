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
import java.util.BitSet;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import javax.annotation.Nullable;

import org.owasp.html.TagBalancingHtmlStreamEventReceiver.OpenTagOutputPolicy;
import org.owasp.html.TagBalancingHtmlStreamEventReceiver.PushedOutTablePolicy;
import org.owasp.html.TagBalancingHtmlStreamEventReceiver.FormPointerPolicy;
import org.owasp.html.TagBalancingHtmlStreamEventReceiver.TextSuppressionPolicy;

/**
 * Sits between the HTML parser, the policy, and the renderer so that it
 * can report dropped elements, attributes and text to an
 * {@link HtmlChangeListener}.
 *
 * <pre>
 * HtmlChangeReporter&lt;T&gt; hcr = new HtmlChangeReporter&lt;T&gt;(
 *   renderer, htmlChangeListener, context);
 * hcr.setPolicy(policyFactory.apply(hcr.getWrappedRenderer()));
 * HtmlSanitizer.sanitize(html, hcr.getWrappedPolicy());
 * </pre>
 *
 * The renderer receives events from the policy unchanged, but the reporter
 * notices differences between the events from the lexer and those from the
 * policy, and receives notice of text the policy or renderer drops.
 *
 * @param <T> The type of context value passed to the
 */
public final class HtmlChangeReporter<T> {
  private final OutputChannel output;
  private final InputChannel<T> input;

  /**
   * @param context forwarded to listener along with any reports.
   */
  public HtmlChangeReporter(
      HtmlStreamEventReceiver renderer,
      HtmlChangeListener<? super T> listener, @Nullable T context) {
    this.output = new OutputChannel(renderer);
    this.input = new InputChannel<>(output, listener, context);
  }

  /**
   * Associates an input channel.  {@code this} receives events and forwards
   * them to input.
   */
  public void setPolicy(HtmlSanitizer.Policy policy) {
    this.input.policy = policy;
  }

  /**
   * The underlying renderer.
   */
  public HtmlStreamEventReceiver getWrappedRenderer() { return output; }

  /**
   * The underlying policy.
   */
  public HtmlSanitizer.Policy getWrappedPolicy() { return input; }

  /**
   * Implemented by a policy that can say, after
   * {@link HtmlSanitizer.Policy#openTag}, whether it allowed the element but
   * emitted no tag because every attribute had been rejected and the element
   * is skipped when it has none.  Attributes rejected from such an element
   * are the policy's doing and are reported; attributes on a rejected
   * element go with it and are not.
   */
  interface AttributelessSkipPolicy {
    /**
     * @return true if the most recent start tag was allowed by the element
     *     policy and dropped only for having no attributes left.
     */
    boolean skippedLastTagAsAttributeless();
  }

  /**
   * Implemented by a policy that can report text it drops after keeping the
   * element that contained it.
   */
  interface DroppedTextSource {
    /** Sends dropped text to {@code listener}, or to nobody when null. */
    void reportDroppedTextTo(
        @Nullable HtmlStreamRenderer.DroppedTextListener listener);
  }

  /** Receives exact input attributes rejected by an attribute policy. */
  interface DiscardedAttributeListener {
    void discardedAttribute(String name, String value);
  }

  /** Implemented by a policy that can identify attribute-policy rejections. */
  interface DiscardedAttributeSource {
    /** Sends rejections to {@code listener}, or to nobody when null. */
    void reportDiscardedAttributesTo(
        @Nullable DiscardedAttributeListener listener);
  }

  private static final class InputChannel<T>
      implements HtmlSanitizer.Policy,
                 HtmlSanitizer.PreprocessedPolicy,
                 TagBalancingHtmlStreamEventReceiver.NestingLimitListener,
                 OpenTagOutputPolicy,
                 PushedOutTablePolicy,
                 FormPointerPolicy,
                 TextSuppressionPolicy,
                 HtmlStreamRenderer.DropListener {
    HtmlStreamEventReceiver policy;
    final OutputChannel output;
    final T context;
    final HtmlChangeListener<? super T> listener;
    /** Alternating element names and text, gathered before user callbacks. */
    final List<String> pendingDroppedText = new ArrayList<>();
    /** Output name produced in response to the most recent input start tag. */
    private @Nullable String outputElementNameForLastOpenTag;
    /** Start whose policy result was prepared before balancing output context. */
    private @Nullable String preparedElementName;
    private @Nullable List<String> preparedElementAttrs;

    private enum OpenTagMode {
      NORMAL,
      REOPENED_TABLE,
      SUPPRESS,
      SUPPRESS_INHERIT_TEXT_GATE,
      SUPPRESS_SUBTREE,
      EMIT_SUPPRESS_SUBTREE,
      INHERIT_TEXT_GATE,
    }

    InputChannel(
        OutputChannel output, HtmlChangeListener<? super T> listener,
        @Nullable T context) {
      this.output = output;
      this.context = context;
      this.listener = listener;
    }

    /** The policy sits behind this channel, so this passes its own on. */
    public HtmlStreamEventProcessor preprocessor() {
      return policy instanceof HtmlSanitizer.PreprocessedPolicy
          ? ((HtmlSanitizer.PreprocessedPolicy) policy).preprocessor()
          : HtmlStreamEventProcessor.Processors.IDENTITY;
    }

    /**
     * The tag balancer sits upstream of this channel, so a tag it drops for
     * exceeding the nesting limit never reaches the policy and would otherwise
     * go unreported.  It tells us directly instead, under the canonical name
     * it forwards every start tag under.  The same goes for a form start it
     * ignores because the browser's form element pointer is set.
     */
    public void nestingLimitReached(String canonElementName) {
      listener.discardedTag(context, canonElementName);
    }

    /**
     * For the same reason: before dropping a start tag at the limit, the
     * balancer asks whether the element's text is suppressed, and the policy
     * that knows sits behind this channel.
     */
    public boolean suppressesTextWhenDropped(String canonElementName) {
      return policy instanceof TextSuppressionPolicy
          && ((TextSuppressionPolicy) policy)
              .suppressesTextWhenDropped(canonElementName);
    }

    /**
     * The renderer sits downstream and drops literal content it cannot emit
     * without a browser reading it differently.  It tells us directly, as
     * the balancer does for the nesting limit.
     */
    public void droppedText(String elementName, String text) {
      pendingDroppedText.add(elementName);
      pendingDroppedText.add(text);
    }

    /**
     * The renderer likewise refuses a start tag whose name it cannot write
     * or that arrives inside literal content, after the policy has opened
     * it.  No tag came out, so the input tag was discarded, and the report
     * below says so; the end tag the renderer refuses later is the same loss.
     */
    public void droppedTag(String elementName) {
      output.refusedOpenedTag();
    }

    /**
     * And it leaves an attribute whose name it cannot write off a tag it
     * does write.  The policy's own accounting had counted it as emitted;
     * this returns it to the discarded.
     */
    public void droppedAttribute(
        String elementName, String name, String value) {
      output.attributeLeftOff(name, value);
    }

    /**
     * The balancer mirrors the policy's own stack, so this answers from the
     * policy when it can say, not from what reached the renderer: a
     * postprocessor between them can filter that, and attaching a listener
     * must not change how the output is balanced.
     */
    public @Nullable String outputElementNameForLastOpenTag() {
      return policy instanceof OpenTagOutputPolicy
          ? ((OpenTagOutputPolicy) policy).outputElementNameForLastOpenTag()
          : outputElementNameForLastOpenTag;
    }

    public boolean outputElementForLastOpenTagUsedForeignContentRules() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy)
              .outputElementForLastOpenTagUsedForeignContentRules();
    }

    public boolean outputSelectRetiredForLastOpenTag() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy)
              .outputSelectRetiredForLastOpenTag();
    }

    public boolean inputSelectRetiredForLastOpenTag() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy)
              .inputSelectRetiredForLastOpenTag();
    }

    public boolean hasOpenHtmlOutputSelect() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).hasOpenHtmlOutputSelect();
    }

    public boolean hasOpenHtmlOutputListItem() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).hasOpenHtmlOutputListItem();
    }

    public boolean hasOpenHtmlOutputList() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).hasOpenHtmlOutputList();
    }

    public boolean isTextDisallowedHere() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy)
              .isTextDisallowedHere();
    }

    public boolean endsAnElementWithHiddenText(String elementName) {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy)
              .endsAnElementWithHiddenText(elementName);
    }

    public void openDroppedTagAgain(
        String elementName, boolean hideText, boolean suppressContent) {
      if (policy instanceof OpenTagOutputPolicy) {
        ((OpenTagOutputPolicy) policy).openDroppedTagAgain(
            elementName, hideText, suppressContent);
      }
    }

    public void closeOutputEndedByAnother() {
      if (policy instanceof OpenTagOutputPolicy) {
        ((OpenTagOutputPolicy) policy).closeOutputEndedByAnother();
      }
    }

    public int outputNestingDepth() {
      return policy instanceof OpenTagOutputPolicy
          ? ((OpenTagOutputPolicy) policy).outputNestingDepth() : 0;
    }

    public @Nullable String outputContainerElementName() {
      return policy instanceof OpenTagOutputPolicy
          ? ((OpenTagOutputPolicy) policy).outputContainerElementName() : null;
    }

    public boolean keepsElementAsItself(String elementName) {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).keepsElementAsItself(elementName);
    }

    public boolean keepsElementWithoutAttributes(String elementName) {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).keepsElementWithoutAttributes(
              elementName);
    }

    public @Nullable String plainOutputName(String elementName) {
      return policy instanceof OpenTagOutputPolicy
          ? ((OpenTagOutputPolicy) policy).plainOutputName(elementName) : null;
    }

    public boolean itemCouldEndOneAroundTheOutput() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).itemCouldEndOneAroundTheOutput();
    }

    public boolean innermostOutputElementMayBeForeign() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy)
              .innermostOutputElementMayBeForeign();
    }

    public @Nullable String outputNameForStartTag(
        String elementName, List<String> attrs) {
      return policy instanceof OpenTagOutputPolicy
          ? ((OpenTagOutputPolicy) policy).outputNameForStartTag(
              elementName, attrs)
          : null;
    }

    public boolean startTagIsForeignInOutput(
        String elementName, List<String> attrs) {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).startTagIsForeignInOutput(
              elementName, attrs);
    }

    public boolean keepsStartTag(String elementName, List<String> attrs) {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).keepsStartTag(elementName, attrs);
    }

    public boolean isListClosedOnlyInOutput() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).isListClosedOnlyInOutput();
    }

    public boolean isDirectlyInCell() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).isDirectlyInCell();
    }

    public boolean hasOpenOutputTablePart() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).hasOpenOutputTablePart();
    }

    public boolean hasOpenHtmlOutputTemplate() {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).hasOpenHtmlOutputTemplate();
    }

    public boolean hasCustomElementPolicy(String elementName) {
      return policy instanceof OpenTagOutputPolicy
          && ((OpenTagOutputPolicy) policy).hasCustomElementPolicy(elementName);
    }

    public boolean supportsPushedOutTableOperations() {
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null
          && tablePolicy.supportsPushedOutTableOperations();
    }

    public boolean isOutputInForeignContent() {
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null && tablePolicy.isOutputInForeignContent();
    }

    public @Nullable String outputForeignContentRootName() {
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null
          ? tablePolicy.outputForeignContentRootName() : null;
    }

    public boolean outputStartTagUsesForeignContentRules(
        String elementName, List<String> attrs) {
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null
          && tablePolicy.outputStartTagUsesForeignContentRules(
              elementName, attrs);
    }

    public boolean outputTemplateStartTagUsesForeignContentRules(
        String elementName, List<String> attrs) {
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null
          && tablePolicy.outputTemplateStartTagUsesForeignContentRules(
              elementName, attrs);
    }

    public boolean outputStartTagUsesHtmlIntegrationPointRules(
        String elementName, List<String> attrs) {
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null
          && tablePolicy.outputStartTagUsesHtmlIntegrationPointRules(
              elementName, attrs);
    }

    private @Nullable PushedOutTablePolicy pushedOutTablePolicy() {
      return policy instanceof PushedOutTablePolicy
          ? (PushedOutTablePolicy) policy : null;
    }

    public boolean formStartTagUsesTableRules() {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy).formStartTagUsesTableRules();
    }

    public boolean outputFormElementPointerIsSet() {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy).outputFormElementPointerIsSet();
    }

    public boolean retireOutputSelectForHtmlStart() {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy)
              .retireOutputSelectForHtmlStart();
    }

    public boolean retireOutputTableForForm(boolean allowInputTable) {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy)
              .retireOutputTableForForm(allowInputTable);
    }

    public boolean prepareForFormStart(List<String> attrs) {
      if (!(policy instanceof FormPointerPolicy)) { return false; }
      if (preparedElementAttrs != null) {
        throw new IllegalStateException("A start tag is already prepared");
      }
      output.expectAttributes(attrs);
      preparedElementName = "form";
      preparedElementAttrs = attrs;
      return ((FormPointerPolicy) policy).prepareForFormStart(attrs);
    }

    public @Nullable String prepareForStartTag(
        String elementName, List<String> attrs) {
      if (!(policy instanceof FormPointerPolicy)) { return null; }
      if (preparedElementAttrs != null) {
        throw new IllegalStateException("A start tag is already prepared");
      }
      // Attribute policies run during preparation.  Snapshot first so the
      // later open call reports the attributes they removed exactly once.
      output.expectAttributes(attrs);
      preparedElementName = elementName;
      preparedElementAttrs = attrs;
      return ((FormPointerPolicy) policy)
          .prepareForStartTag(elementName, attrs);
    }

    public boolean isInKeptLiteralElement() {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy).isInKeptLiteralElement();
    }

    public boolean preparedFormStartWillEmitAsHtml() {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy)
              .preparedFormStartWillEmitAsHtml();
    }

    public void discardPreparedFormStart() {
      preparedElementName = null;
      preparedElementAttrs = null;
      if (policy instanceof FormPointerPolicy) {
        ((FormPointerPolicy) policy).discardPreparedFormStart();
      }
    }

    public void openRetiredFormTextContext() {
      if (policy instanceof FormPointerPolicy) {
        ((FormPointerPolicy) policy).openRetiredFormTextContext();
      }
    }

    public boolean pushOutTableAroundRetiredForm() {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy)
              .pushOutTableAroundRetiredForm();
    }

    public boolean closeRetiredFormTextContext() {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy).closeRetiredFormTextContext();
    }

    public boolean hasRetiredFormTextContext() {
      return policy instanceof FormPointerPolicy
          && ((FormPointerPolicy) policy).hasRetiredFormTextContext();
    }

    public boolean retiredFormTextContextAllowsEndTag() {
      return !(policy instanceof FormPointerPolicy)
          || ((FormPointerPolicy) policy)
              .retiredFormTextContextAllowsEndTag();
    }

    public void prepareOutputForHtmlStart(
        String adjustedElementName, List<String> attrs) {
      if (policy instanceof FormPointerPolicy) {
        ((FormPointerPolicy) policy)
            .prepareOutputForHtmlStart(adjustedElementName, attrs);
      }
    }

    public void openDocument() {
      pendingDroppedText.clear();
      outputElementNameForLastOpenTag = null;
      preparedElementName = null;
      preparedElementAttrs = null;
      policy.openDocument();
      if (policy instanceof DroppedTextSource) {
        ((DroppedTextSource) policy).reportDroppedTextTo(this);
      }
      if (policy instanceof DiscardedAttributeSource) {
        ((DiscardedAttributeSource) policy)
            .reportDiscardedAttributesTo(output);
      }
      // The renderer decides on its own to drop literal content it cannot
      // emit, a tag it cannot write and an attribute it cannot write, so it
      // has to tell us; any other receiver keeps that to itself.
      // Bound once the renderer has opened the document, which forgets any
      // earlier listener, and for this document only, so that a renderer
      // reused without this reporter does not go on reporting to it.
      output.listenForDrops(this);
    }

    public void closeDocument() {
      // Closing may flush and drop pending literal content, so listen until
      // the renderer is done.
      policy.closeDocument();
      if (policy instanceof DroppedTextSource) {
        ((DroppedTextSource) policy).reportDroppedTextTo(null);
      }
      if (policy instanceof DiscardedAttributeSource) {
        ((DiscardedAttributeSource) policy)
            .reportDiscardedAttributesTo(null);
      }
      output.listenForDrops(null);
      dispatchDroppedText();
      preparedElementName = null;
      preparedElementAttrs = null;
    }

    public void openTag(String elementName, List<String> attrs) {
      openTag(
          elementName, TagBalancingHtmlStreamEventReceiver.changeable(attrs),
          OpenTagMode.NORMAL);
    }

    public void openTagWithoutOutput(
        String elementName, List<String> attrs) {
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
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null
          && tablePolicy.isSuppressingOutputAndContent();
    }

    public boolean isSuppressingText() {
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null && tablePolicy.isSuppressingText();
    }

    public void openReopenedTable(List<String> attrs) {
      openTag("table", attrs, OpenTagMode.REOPENED_TABLE);
    }

    public boolean reopenedTableWasRenamed() {
      PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
      return tablePolicy != null && tablePolicy.reopenedTableWasRenamed();
    }

    private void openTag(
        String elementName, List<String> attrs, OpenTagMode mode) {
      output.openedElementName = null;
      // Copied before the policy runs: it removes rejected attributes from
      // attrs in place, and their values are wanted for the report.
      boolean usesPreparedStart = mode != OpenTagMode.REOPENED_TABLE
          && elementName.equals(preparedElementName)
          && attrs == preparedElementAttrs;
      // Balancing the prepared output name can insert or reopen elements
      // before the original input start is emitted.  Keep the prepared
      // start's attribute accounting across those nested events.
      @Nullable OutputChannel.AttributeAccounting preparedAccounting =
          preparedElementAttrs != null && !usesPreparedStart
          ? output.saveAttributeAccounting() : null;
      if (!usesPreparedStart) { output.expectAttributes(attrs); }
      if (mode == OpenTagMode.REOPENED_TABLE) {
        PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
        if (tablePolicy == null
            || !tablePolicy.supportsPushedOutTableOperations()) {
          throw new IllegalStateException(
              "Policy cannot safely reopen a table");
        }
        tablePolicy.openReopenedTable(attrs);
      } else if (mode == OpenTagMode.SUPPRESS
          || mode == OpenTagMode.SUPPRESS_INHERIT_TEXT_GATE
          || mode == OpenTagMode.SUPPRESS_SUBTREE
          || mode == OpenTagMode.EMIT_SUPPRESS_SUBTREE
          || mode == OpenTagMode.INHERIT_TEXT_GATE) {
        PushedOutTablePolicy tablePolicy = pushedOutTablePolicy();
        if (tablePolicy == null
            || !tablePolicy.supportsPushedOutTableOperations()) {
          throw new IllegalStateException(
              "Policy cannot suppress a table-structure tag");
        }
        if (mode == OpenTagMode.SUPPRESS_SUBTREE) {
          tablePolicy.openTagWithoutOutputOrContent(elementName, attrs);
        } else if (mode == OpenTagMode.EMIT_SUPPRESS_SUBTREE) {
          tablePolicy.openTagWithSuppressedContent(elementName, attrs);
        } else if (mode == OpenTagMode.INHERIT_TEXT_GATE) {
          tablePolicy.openTablePartWithInheritedTextGate(elementName, attrs);
        } else if (mode == OpenTagMode.SUPPRESS_INHERIT_TEXT_GATE) {
          tablePolicy.openTagWithoutOutputWithInheritedTextGate(
              elementName, attrs);
        } else {
          tablePolicy.openTagWithoutOutput(elementName, attrs);
        }
      } else {
        policy.openTag(elementName, attrs);
      }
      {
        // Gather the notification details to avoid any problems with the
        // listener re-entering the stream event receiver.  This shouldn't
        // occur, but if it does it will be a source of subtle confusing bugs.
        //
        // The tag survived if the policy opened anything in response and
        // the renderer wrote it.  Its name is not compared with the input
        // name: an ElementPolicy may rename an ordinary element, and that
        // renamed element was kept.  A synthetic table reopen is the exception:
        // its policy result is deliberately suppressed unless it remains a
        // table, so it is reported as discarded here.
        boolean discarded = output.openedElementName == null;
        outputElementNameForLastOpenTag = output.openedElementName;
        output.openedElementName = null;
        // Attributes go unreported with a tag the policy rejected: the tag
        // report covers them.  Not so when the policy allowed the element and
        // dropped it only because none of its attributes survived, or when
        // the renderer refused the tag the policy opened: rejecting them was
        // the policy's decision, and the tag went for another reason.
        boolean attrsRejectedOnTheirOwn = !discarded
            || output.tagRefusedByRenderer
            || (policy instanceof AttributelessSkipPolicy
                && ((AttributelessSkipPolicy) policy)
                    .skippedLastTagAsAttributeless());
        String[] discardedAttrs = attrsRejectedOnTheirOwn
            ? output.discardedAttributes()
            : ZERO_STRINGS;
        int nDiscarded = discardedAttrs.length / 2;
        output.clearExpectedAttributes();
        if (usesPreparedStart) {
          preparedElementName = null;
          preparedElementAttrs = null;
        }
        // Dispatch notifications to the listener under the name this channel
        // received, which is the canonical name the tag balancer forwards
        // every start tag under and reports its own drops under.
        if (discarded) {
          listener.discardedTag(context, elementName);
        }
        if (nDiscarded != 0) {
          String[] discardedAttrNames = new String[nDiscarded];
          for (int i = 0; i < nDiscarded; ++i) {
            discardedAttrNames[i] = discardedAttrs[i * 2];
          }
          listener.discardedAttributes(
              context, elementName, discardedAttrNames);
          for (int i = 0; i < nDiscarded; ++i) {
            listener.discardedAttribute(
                context, elementName,
                discardedAttrs[i * 2], discardedAttrs[i * 2 + 1]);
          }
        }
        if (preparedAccounting != null) {
          output.restoreAttributeAccounting(preparedAccounting);
        }
      }
    }

    public void closeTag(String elementName) {
      policy.closeTag(elementName);
      dispatchDroppedText();
    }

    public void text(String textChunk) {
      policy.text(textChunk);
      dispatchDroppedText();
    }

    /** Dispatches outside the policy call that decided to drop the text. */
    private void dispatchDroppedText() {
      if (!pendingDroppedText.isEmpty()) {
        String[] dropped = pendingDroppedText.toArray(
            new String[pendingDroppedText.size()]);
        pendingDroppedText.clear();
        for (int i = 0; i < dropped.length; i += 2) {
          listener.discardedText(context, dropped[i], dropped[i + 1]);
        }
      }
    }

    private static final String[] ZERO_STRINGS = new String[0];
  }

  /**
   * Forwards to the renderer, and is one of the library's own decorators so
   * that the policy can see the renderer behind it and know what it escapes.
   */
  private static final class OutputChannel
      extends HtmlStreamEventReceiverWrapper
      implements DiscardedAttributeListener {
    /**
     * The name of the tag the policy has opened in response to the tag being
     * opened, or null while it has opened none.
     */
    String openedElementName;
    /**
     * The attributes on the tag being opened, as original name and value
     * pairs.  A list rather than a map: a
     * name repeated on one tag is two attributes, and HTML forbids that, so
     * the sanitizer keeps the first and drops the rest.  Collapsing the copies
     * here would leave the surviving one accounting for all of them, and the
     * drops would go unreported.  The values ride along so that the drops can
     * be reported with them.
     */
    final List<String> expectedAttrs = new ArrayList<>();
    /** Input pairs an attribute policy explicitly rejected. */
    final BitSet rejectedAttrs = new BitSet();
    /** Input pairs accounted for by attributes the policy emitted. */
    final BitSet emittedAttrs = new BitSet();
    /**
     * Name and value pairs the policy added to the tag, so that no input
     * pair accounts for them, and the renderer then left off.
     */
    final List<String> addedThenLeftOffAttrs = new ArrayList<>();
    /** True if the renderer refused the tag the policy opened. */
    boolean tagRefusedByRenderer;
    /**
     * For a tag with more than {@link #SCAN_LIMIT} attributes, the input
     * pairs grouped by name and value, so that {@link #discardedAttribute}
     * finds its pair without scanning from the first.  It is called once for
     * each attribute a policy rejects, and that scan made a tag with many
     * rejected attributes take time quadratic in the tag.  Built on first
     * use, and null again whenever the pairs or their accounting change.
     * <p>
     * Keyed by name, then by value, rather than by a pair of the two: the
     * values are the author's, who can choose many with one hash code, and
     * a hash map keeps such a bucket ordered, and fast to search, only when
     * its keys are {@link Comparable}, as strings are and lists are not.
     */
    private @Nullable Map<String, Map<String, PairGroup>> pairsByNameAndValue;
    /**
     * The input pairs grouped by name alone, for {@link #markFirstEmitted} and
     * {@link #attributeLeftOff}, which are called for each attribute that
     * comes out.  Built and dropped as {@link #pairsByNameAndValue} is.
     */
    private @Nullable Map<String, PairGroup> pairsByName;

    /**
     * At or below this many input pairs, a pair is found by scanning rather
     * than by building an index.
     */
    private static final int SCAN_LIMIT = 16;

    /** The indices of the input pairs with one name, or name and value. */
    private static final class PairGroup {
      /** In input order. */
      int[] pairs = new int[2];
      int size;
      /** Every pair before this position is rejected or emitted. */
      int cursor;
      /** No pair before this position is emitted.  Kept by name only. */
      int emittedCursor;

      void add(int pair) {
        if (size == pairs.length) {
          pairs = Arrays.copyOf(pairs, size * 2);
        }
        pairs[size++] = pair;
      }
    }

    /** Attribute-reporting state saved across a nested balancing event. */
    private static final class AttributeAccounting {
      final List<String> expectedAttrs;
      final BitSet rejectedAttrs;
      final BitSet emittedAttrs;
      final List<String> addedThenLeftOffAttrs;
      final boolean tagRefusedByRenderer;

      AttributeAccounting(OutputChannel output) {
        expectedAttrs = new ArrayList<>(output.expectedAttrs);
        rejectedAttrs = (BitSet) output.rejectedAttrs.clone();
        emittedAttrs = (BitSet) output.emittedAttrs.clone();
        addedThenLeftOffAttrs =
            new ArrayList<>(output.addedThenLeftOffAttrs);
        tagRefusedByRenderer = output.tagRefusedByRenderer;
      }
    }

    OutputChannel(HtmlStreamEventReceiver renderer) {
      super(renderer);
    }

    /** Starts accounting for the attributes on one input start tag. */
    void expectAttributes(List<String> attrs) {
      pairsByNameAndValue = null;
      pairsByName = null;
      expectedAttrs.clear();
      expectedAttrs.addAll(attrs);
      rejectedAttrs.clear();
      emittedAttrs.clear();
      addedThenLeftOffAttrs.clear();
      tagRefusedByRenderer = false;
    }

    AttributeAccounting saveAttributeAccounting() {
      return new AttributeAccounting(this);
    }

    void restoreAttributeAccounting(AttributeAccounting saved) {
      pairsByNameAndValue = null;
      pairsByName = null;
      expectedAttrs.clear();
      expectedAttrs.addAll(saved.expectedAttrs);
      rejectedAttrs.clear();
      rejectedAttrs.or(saved.rejectedAttrs);
      emittedAttrs.clear();
      emittedAttrs.or(saved.emittedAttrs);
      addedThenLeftOffAttrs.clear();
      addedThenLeftOffAttrs.addAll(saved.addedThenLeftOffAttrs);
      tagRefusedByRenderer = saved.tagRefusedByRenderer;
    }

    /** Records that the renderer wrote no tag for the one the policy opened. */
    void refusedOpenedTag() {
      openedElementName = null;
      tagRefusedByRenderer = true;
    }

    /**
     * Records that the renderer left an attribute off the tag it wrote.  The
     * input copy that the policy's emitting it accounted for, if any, is
     * discarded after all, with the value the author wrote; a pair the policy
     * added is reported as the renderer received it.
     */
    void attributeLeftOff(String name, String value) {
      int i = clearFirstEmitted(name);
      if (i < 0) {
        addedThenLeftOffAttrs.add(name);
        addedThenLeftOffAttrs.add(value);
      } else if (pairsByNameAndValue != null) {
        // Pair i can be rejected again, so its group's cursor goes back
        // to it.
        PairGroup group = pairsByNameAndValue.get(name)
            .get(expectedAttrs.get(i * 2 + 1));
        int pos = Arrays.binarySearch(group.pairs, 0, group.size, i);
        group.cursor = Math.min(group.cursor, pos);
      }
    }

    /**
     * Marks the first emitted input pair with this name as not emitted.
     *
     * @return the pair, or -1 if there is none.
     */
    private int clearFirstEmitted(String name) {
      int n = expectedAttrs.size() / 2;
      if (n <= SCAN_LIMIT) {
        for (int i = 0; i < n; ++i) {
          if (emittedAttrs.get(i) && name.equals(expectedAttrs.get(i * 2))) {
            emittedAttrs.clear(i);
            return i;
          }
        }
        return -1;
      }
      PairGroup group = pairsNamed(name);
      if (group == null) { return -1; }
      while (group.emittedCursor < group.size) {
        int pos = group.emittedCursor++;
        int i = group.pairs[pos];
        if (emittedAttrs.get(i)) {
          emittedAttrs.clear(i);
          group.cursor = Math.min(group.cursor, pos);
          return i;
        }
      }
      return -1;
    }

    /** The group of {@link #pairsByName} for a name, or null if none. */
    private @Nullable PairGroup pairsNamed(String name) {
      if (pairsByName == null) {
        pairsByName = new HashMap<>();
        for (int i = 0, n = expectedAttrs.size() / 2; i < n; ++i) {
          pairsByName.computeIfAbsent(
              expectedAttrs.get(i * 2), k -> new PairGroup()).add(i);
        }
      }
      return pairsByName.get(name);
    }

    /**
     * Marks as rejected the first input pair with this name and value that
     * is neither rejected nor emitted already.
     */
    public void discardedAttribute(String name, String value) {
      int n = expectedAttrs.size() / 2;
      if (n <= SCAN_LIMIT) {
        for (int i = 0; i < n; ++i) {
          int pair = i * 2;
          if (!rejectedAttrs.get(i) && !emittedAttrs.get(i)
              && name.equals(expectedAttrs.get(pair))
              && value.equals(expectedAttrs.get(pair + 1))) {
            rejectedAttrs.set(i);
            return;
          }
        }
        return;
      }
      if (pairsByNameAndValue == null) {
        pairsByNameAndValue = new HashMap<>();
        for (int i = 0; i < n; ++i) {
          String pairName = expectedAttrs.get(i * 2);
          String pairValue = expectedAttrs.get(i * 2 + 1);
          Map<String, PairGroup> byValue = pairsByNameAndValue.get(pairName);
          if (byValue == null) {
            byValue = new HashMap<>();
            pairsByNameAndValue.put(pairName, byValue);
          }
          PairGroup group = byValue.get(pairValue);
          if (group == null) {
            group = new PairGroup();
            byValue.put(pairValue, group);
          }
          group.add(i);
        }
      }
      Map<String, PairGroup> byValue = pairsByNameAndValue.get(name);
      PairGroup group = byValue != null ? byValue.get(value) : null;
      if (group == null) { return; }
      // While the group exists, rejected marks are only added, and emitted
      // marks are only removed by attributeLeftOff, which moves the cursor
      // back.  So a pair is passed over again only after that, which happens
      // once per attribute the renderer leaves off, after the policy's
      // rejections are done.
      while (group.cursor < group.size) {
        int i = group.pairs[group.cursor++];
        if (!rejectedAttrs.get(i) && !emittedAttrs.get(i)) {
          rejectedAttrs.set(i);
          return;
        }
      }
    }

    /**
     * Returns original pairs not accounted for by emitted attributes, then
     * any pairs the policy added and the renderer left off.
     */
    String[] discardedAttributes() {
      int n = expectedAttrs.size() / 2;
      int nDiscarded = n - emittedAttrs.cardinality()
          + addedThenLeftOffAttrs.size() / 2;
      if (nDiscarded == 0) { return InputChannel.ZERO_STRINGS; }
      String[] discarded = new String[nDiscarded * 2];
      int out = 0;
      for (int i = 0; i < n; ++i) {
        if (!emittedAttrs.get(i)) {
          discarded[out++] = expectedAttrs.get(i * 2);
          discarded[out++] = expectedAttrs.get(i * 2 + 1);
        }
      }
      for (String s : addedThenLeftOffAttrs) {
        discarded[out++] = s;
      }
      return discarded;
    }

    void clearExpectedAttributes() {
      pairsByNameAndValue = null;
      pairsByName = null;
      expectedAttrs.clear();
      rejectedAttrs.clear();
      emittedAttrs.clear();
      addedThenLeftOffAttrs.clear();
      tagRefusedByRenderer = false;
    }

    /**
     * Has the renderer report what it drops to {@code listener}, or to
     * nobody when null, if it is one that can.  The library's own decorator,
     * which a postprocessor or a logging wrapper is likely to extend, is seen
     * through.
     */
    void listenForDrops(
        @Nullable HtmlStreamRenderer.DropListener listener) {
      HtmlStreamEventReceiver r = underlying;
      while (r instanceof HtmlStreamEventReceiverWrapper) {
        r = ((HtmlStreamEventReceiverWrapper) r).underlying;
      }
      if (r instanceof HtmlStreamRenderer) {
        ((HtmlStreamRenderer) r).reportDropsTo(listener);
      }
    }

    @Override
    public void openTag(String elementName, List<String> attrs) {
      openedElementName = elementName;
      for (Iterator<String> it = attrs.iterator(); it.hasNext();) {
        // Accounts for one copy of the name, so repeats the policy dropped
        // stay behind to be reported.
        String name = it.next();
        if (!markFirstEmitted(name)) {
          // An element policy may add a name in upper case.
          String rendered = HtmlLexer.canonicalAttributeName(name);
          if (!rendered.equals(name)
              && HtmlStreamRenderer.isValidHtmlName(rendered)) {
            markFirstEmitted(rendered);
          }
        }
        if (it.hasNext()) { it.next(); }  // Skip the value.
      }
      underlying.openTag(elementName, attrs);
    }

    /**
     * Accounts for the first eligible input copy of an emitted name.
     *
     * @return false if the tag has no attribute of that name.
     */
    private boolean markFirstEmitted(String name) {
      int n = expectedAttrs.size() / 2;
      if (n <= SCAN_LIMIT) {
        boolean named = false;
        for (int i = 0; i < n; ++i) {
          if (name.equals(expectedAttrs.get(i * 2))) {
            named = true;
            if (!rejectedAttrs.get(i) && !emittedAttrs.get(i)) {
              emittedAttrs.set(i);
              break;
            }
          }
        }
        return named;
      }
      PairGroup group = pairsNamed(name);
      if (group == null) { return false; }
      // A cursor goes back only when the renderer leaves an attribute off,
      // which it does after every attribute of the tag was marked here.
      while (group.cursor < group.size) {
        int pos = group.cursor++;
        int i = group.pairs[pos];
        if (!rejectedAttrs.get(i) && !emittedAttrs.get(i)) {
          emittedAttrs.set(i);
          group.emittedCursor = Math.min(group.emittedCursor, pos);
          break;
        }
      }
      return true;
    }
  }
}
