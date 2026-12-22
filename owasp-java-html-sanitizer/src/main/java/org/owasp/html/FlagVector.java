// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.util.Arrays;

/**
 * Flags by index, all initially false, for a stack that input can make deep.
 * <p>
 * {@link java.util.BitSet} keeps track of its highest set bit, so clearing
 * that bit scans down to the next one.  Where the top of a deep stack is
 * pushed and popped again and again, each pop scans the whole stack.  Here no
 * operation but {@link #clear()} touches more than the indices it is given.
 */
final class FlagVector {
  /** Enough for the elements that the nesting limit lets be open. */
  private static final int MAX_WORDS_KEPT = 8;

  private long[] words = new long[1];

  boolean get(int index) {
    int word = index >> 6;
    return word < words.length && (words[word] & (1L << index)) != 0;
  }

  void set(int index) {
    int word = index >> 6;
    if (word >= words.length) {
      words = Arrays.copyOf(words, Math.max(word + 1, words.length * 2));
    }
    words[word] |= 1L << index;
  }

  void set(int index, boolean value) {
    if (value) {
      set(index);
    } else {
      clear(index);
    }
  }

  void clear(int index) {
    int word = index >> 6;
    if (word < words.length) { words[word] &= ~(1L << index); }
  }

  /** Clears the flags from {@code from} up to but not including {@code to}. */
  void clear(int from, int to) {
    for (int i = from; i < to; ++i) { clear(i); }
  }

  /**
   * Clears every flag.  Lets go of what a deep stack needed, so that a policy
   * used for one deep document does not pay for it at each later one.
   */
  void clear() {
    if (words.length > MAX_WORDS_KEPT) {
      words = new long[1];
    } else {
      Arrays.fill(words, 0L);
    }
  }
}
