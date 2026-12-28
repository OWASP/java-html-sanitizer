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

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import javax.annotation.Nullable;

/**
 * An attribute policy for attributes whose values are URLs that requires that
 * the value have no protocol or have an allowed protocol.
 *
 * <p>
 * URLs with protocols must match the protocol set passed to the constructor.
 * URLs without protocols but which specify an origin different from the
 * containing page (e.g. {@code //example.org}, including the equivalent
 * slash and backslash spellings browsers recognize) are only allowed if the
 * {@link FilterUrlByProtocolAttributePolicy#allowProtocolRelativeUrls policy}
 * allows both {@code http} and {@code https} which are normally used to serve
 * HTML.
 * Same-origin URLs, URLs without any protocol or authority part are always
 * allowed.
 * </p>
 *
 * <p>
 * This class assumes that URLs are either hierarchical, or are opaque, but
 * do not look like they contain an authority portion.
 * </p>
 *
 * @author Mike Samuel (mikesamuel@gmail.com)
 */
@TCB
public class FilterUrlByProtocolAttributePolicy implements AttributePolicy {
  private final Set<String> protocols;

  /**
   * @param protocols lower-case protocol names without any trailing colon (":")
   */
  public FilterUrlByProtocolAttributePolicy(
      Iterable<? extends String> protocols) {
    Set<String> builder = new HashSet<>();
    protocols.forEach(builder::add);
    this.protocols = Collections.unmodifiableSet(builder);
  }

  public @Nullable String apply(
      String elementName, String attributeName, String value) {
    String url = Strings.stripHtmlSpaces(value);
    // When resolving against an HTTP(S) page, browsers treat backslashes as
    // slashes.  Each of these pairs introduces an authority: //, /\, \/, \\.
    if (url.length() >= 2
        && isUrlSlash(url.charAt(0))
        && isUrlSlash(url.charAt(1))
        && !allowProtocolRelativeUrls()) {
      return null;
    }
    protocol_loop:
    for (int i = 0, n = url.length(); i < n; ++i) {
      switch (url.charAt(i)) {
        case '/': case '#': case '?':  // No protocol.
          break protocol_loop;
        case ':':
          String protocol = Strings.toLowerCase(url.substring(0, i));
          if (!protocols.contains(protocol)) { return null; }
          break protocol_loop;
      }
    }
    return normalizeUri(url);
  }

  private static boolean isUrlSlash(char ch) {
    return ch == '/' || ch == '\\';
  }

  protected boolean allowProtocolRelativeUrls() {
    return protocols.contains("http") && protocols.contains("https");
  }

  /**
   * Percent encodes anything that looks like a colon, or a parenthesis, and
   * any character the renderer would drop.
   */
  static String normalizeUri(String s) {
    int n = s.length();
    boolean colonsIrrelevant = false;
    for (int i = 0; i < n; ++i) {
      char ch = s.charAt(i);
      switch (ch) {
        case '/': case '#': case '?': case ':':
          colonsIrrelevant = true;
          break;
        case '(': case ')':
        case '{': case '}':
          return normalizeUriFrom(s, i, colonsIrrelevant);
        case '\u0589':
        case '\u05c3':
        case '\u2236':
        case '\uff1a':
          if (!colonsIrrelevant) {
            return normalizeUriFrom(s, i, false);
          }
          break;
        default:
          if (ch <= 0x20 || Encoding.isPossiblyElidedCodeunit(ch)) {
            return normalizeUriFrom(s, i, colonsIrrelevant);
          }
          break;
      }
    }
    return s;
  }

  private static String normalizeUriFrom(
      String s, int start, boolean colonsIrrelevant) {
    int n = s.length();
    StringBuilder sb = new StringBuilder(n + 16);
    int pos = 0;
    for (int i = start; i < n; ++i) {
      char ch = s.charAt(i);
      String repl = null;
      int end = i + 1;
      switch (ch) {
        case '(': repl = "%28"; break;
        case ')': repl = "%29"; break;
        case '{': repl = "%7b"; break;
        case '}': repl = "%7d"; break;
        default:
          if (ch <= 0x20) {
            repl = CONTROL_REPL[ch];
          } else if (Encoding.isPossiblyElidedCodeunit(ch)) {
            // The renderer would drop this and join the text on either side
            // into syntax, such as an authority, that was never validated.
            int cp = ch;
            if (Character.isHighSurrogate(ch) && end < n
                && Character.isLowSurrogate(s.charAt(end))) {
              cp = Character.toCodePoint(ch, s.charAt(end));
              ++end;
              if (!Encoding.isNoncharacter(cp)) {
                i = end - 1;  // The renderer keeps a well-formed pair.
                break;
              }
            } else if (Character.isSurrogate(ch)) {
              cp = 0xfffd;  // A lone surrogate has no UTF-8 encoding.
            }
            repl = percentEncodeUtf8(cp);
          } else if (ch >= 0x100 && !colonsIrrelevant) {
            // Other colon like characters.
            // TODO: do we need to encode non-colon characters if we're
            // not dealing with URLs that haven't been copy/pasted into
            // the URL bar?
            // Is it safe to assume UTF-8 here?
            switch (ch) {
              case '\u0589': repl = "%d6%89";    break;
              case '\u05c3': repl = "%d7%83";    break;
              case '\u2236': repl = "%e2%88%b6"; break;
              case '\uff1a': repl = "%ef%bc%9a"; break;
            }
          }
          break;
      }
      if (repl != null) {
        sb.append(s, pos, i).append(repl);
        pos = end;
        i = end - 1;
      }
    }
    return sb.append(s, pos, n).toString();
  }

  static String percentEncodeUtf8(int codepoint) {
    byte[] bytes = new String(Character.toChars(codepoint))
        .getBytes(StandardCharsets.UTF_8);
    StringBuilder sb = new StringBuilder(bytes.length * 3);
    for (byte b : bytes) {
      sb.append('%').append(Character.forDigit((b >> 4) & 0xf, 16))
          .append(Character.forDigit(b & 0xf, 16));
    }
    return sb.toString();
  }

  @Override
  public boolean equals(Object o) {
    // Subclasses may impose different checks for the same protocols.
    if (getClass() != FilterUrlByProtocolAttributePolicy.class) {
      return this == o;
    }
    return o != null && getClass() == o.getClass()
        && protocols.equals(((FilterUrlByProtocolAttributePolicy) o).protocols);
  }

  @Override
  public int hashCode() {
    return protocols.hashCode();
  }

  /** Replacements must not delete characters and join URL syntax after validation. */
  private static final String[] CONTROL_REPL = {
      "%00", "%01", "%02", "%03", "%04", "%05", "%06", "%07",
      "%08", "%09", "%0a", "%0b", "%0c", "%0d", "%0e", "%0f",
      "%10", "%11", "%12", "%13", "%14", "%15", "%16", "%17",
      "%18", "%19", "%1a", "%1b", "%1c", "%1d", "%1e", "%1f",
      "%20",
  };
}
