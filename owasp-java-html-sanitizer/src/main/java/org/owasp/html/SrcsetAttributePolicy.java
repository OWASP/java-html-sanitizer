// Copyright (c) 2019, Mike Samuel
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
import java.util.List;

import org.owasp.html.AttributePolicy.JoinableAttributePolicy;

/**
 * Applies a URL policy to all URLs in a srcset attribute value.
 * <p>
 * https://html.spec.whatwg.org/multipage/images.html#srcset-attributes
 * explains srcset for images and other media content.
 * <p>
 * There is a pending draft to use it on <script> to allow loading
 * scripts compatible with different versions of JS.
 * <p>
 * The general form of srcset is
 * <pre>
 * srcset ::== space* srcplus ([,] space* srcplus)*
 * # Additionally, the URL may not start or end with a comma.  In
 * # "a.png, b.png 2x" the comma separates the two URLs.
 * srcplus ::== URL (space+ metadata)?
 * metadata ::== FLOAT [a-z]?
 * </pre>
 * <p>
 * This policy applies the given attribute policy to URLs and emits metadata
 * as given, but normalizing spaces.
 */
final class SrcsetAttributePolicy extends PolicyGuard
    implements JoinableAttributePolicy {

  private final AttributePolicy srcPolicy;

  SrcsetAttributePolicy(AttributePolicy srcPolicy) {
    this.srcPolicy = srcPolicy;
  }

  /** What each URL has to pass. */
  AttributePolicy urlPolicy() { return srcPolicy; }

  public String apply(String elementName, String attributeName, String value) {
    StringBuilder sb = new StringBuilder();

    int i = 0, n = value.length();
    // Skip spaces.
    while (i < n && Strings.isHtmlSpace(value.charAt(i))) {
      ++i;
    }

    while (i < n) {
      // Find URL end.
      int urlStart = i;
      while (i < n && !Strings.isHtmlSpace(value.charAt(i))) {
        ++i;
      }
      int urlEnd = i;
      // Find metadata end.
      while (i < n && Strings.isHtmlSpace(value.charAt(i))) {
        ++i;
      }
      // As in "a.png, b.png 2x": a comma stuck to the end of a URL is not part
      // of it, and what follows is the next URL and not metadata.  A URL that
      // ends with more commas, or with one that nothing follows, is left to
      // the check below.
      boolean commaEndsUrl = i < n && urlStart < urlEnd - 1
          && value.charAt(urlEnd - 1) == ','
          && value.charAt(urlEnd - 2) != ',';
      if (commaEndsUrl) { --urlEnd; }
      int metadataStart = i;
      if (urlEnd < i && !commaEndsUrl) {  // Space required before metadata.
        int floatEnd = Strings.skipValidFloatingPointNumber(value, i);
        if (floatEnd >= 0) {
          i = floatEnd;
          if (i < n) {
            // Skip over width specifier 'w', or pixel density specifier 'x'.
            // We make this optional to support the <script srcset> proposal.
            int ch = value.charAt(i) | 32;
            if ('a' <= ch && ch <= 'z') {
              ++i;
            }
          }
        }
      }
      int metadataEnd = i;

      if (urlStart < urlEnd) {
        if (value.charAt(urlStart) == ',' || value.charAt(urlEnd - 1) == ',') {
          // These introduce lexical ambiguity and are called out in the spec.
          return null;
        }
        String okUrl = srcPolicy.apply(
            elementName, "src", value.substring(urlStart, urlEnd));
        if (okUrl != null && !okUrl.isEmpty()) {
          if (sb.length() != 0) {
            sb.append(" , ");
          }
          // Only a comma at either end is ambiguous.  The first one in a data:
          // URL ends its media type, and it means nothing to a browser encoded.
          boolean isData = Strings.regionMatchesIgnoreCase(
              "data:", 0, okUrl, 0, 5);
          sb.append(isData ? okUrl : okUrl.replace(",", "%2c"));
          if (metadataStart < metadataEnd) {
            sb.append(' ');
            sb.append(value, metadataStart, metadataEnd);
          }
        }
      }
      if (commaEndsUrl) { continue; }  // Already past the comma.
      // Skip space before comma
      while (i < n && Strings.isHtmlSpace(value.charAt(i))) {
        ++i;
      }
      if (i == n || value.charAt(i) != ',') {
        break;
      }
      ++i;
      while (i < n && Strings.isHtmlSpace(value.charAt(i))) {
        ++i;
      }
    }

    if (i < n  // Unexpected trailing content.
        || sb.length() == 0) {  // No URLs found.
      return null;
    }
    return sb.toString();
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof SrcsetAttributePolicy
        && srcPolicy.equals(((SrcsetAttributePolicy) o).srcPolicy);
  }

  @Override
  public int hashCode() {
    return srcPolicy.hashCode();
  }

  public Joinable.JoinStrategy<JoinableAttributePolicy> getJoinStrategy() {
    return SrcsetJoinStrategy.INSTANCE;
  }

  /**
   * Joins srcset policies by joining the policies they apply to each URL, so
   * that the URL protocol guards inside them meet and join as they do on
   * {@code src}: a builder that allowed no protocol yields to one that did,
   * and two allowlists intersect.
   */
  static final class SrcsetJoinStrategy
  implements Joinable.JoinStrategy<JoinableAttributePolicy> {
    static final SrcsetJoinStrategy INSTANCE = new SrcsetJoinStrategy();

    public JoinableAttributePolicy join(
        Iterable<? extends JoinableAttributePolicy> toJoin) {
      List<AttributePolicy> srcPolicies = new ArrayList<>();
      for (JoinableAttributePolicy p : toJoin) {
        srcPolicies.add(((SrcsetAttributePolicy) p).srcPolicy);
      }
      return new SrcsetAttributePolicy(
          AttributePolicy.Util.join(
              srcPolicies.toArray(new AttributePolicy[0])));
    }
  }

}
