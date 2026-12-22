// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.BitSet;
import java.util.Random;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class FlagVectorTest {

  @Test
  void testBehavesAsABitSet() {
    Random rnd = new Random(1);
    FlagVector flags = new FlagVector();
    BitSet expected = new BitSet();
    int limit = 300;
    for (int step = 0; step < 20_000; ++step) {
      int i = rnd.nextInt(limit);
      switch (rnd.nextInt(20)) {
        case 0:
          int end = i + rnd.nextInt(limit);
          flags.clear(i, end);
          expected.clear(i, end);
          break;
        case 1:
          if (rnd.nextInt(20) == 0) {
            flags.clear();
            expected.clear();
          }
          break;
        case 2: case 3: case 4: case 5:
          flags.clear(i);
          expected.clear(i);
          break;
        case 6: case 7: case 8: case 9:
          boolean value = rnd.nextBoolean();
          flags.set(i, value);
          expected.set(i, value);
          break;
        default:
          flags.set(i);
          expected.set(i);
          break;
      }
      for (int j = 0; j < 2 * limit; j += 1 + rnd.nextInt(7)) {
        assertEquals(expected.get(j), flags.get(j), "step " + step);
      }
    }
  }

  /**
   * The policy's stacks grow with the input, so none may be a BitSet.  At a
   * size a test can use, the scans are too cheap for a time limit to show.
   */
  @Test
  void testPolicyKeepsNoBitSet() {
    for (Field f : ElementAndAttributePolicyBasedSanitizerPolicy.class
             .getDeclaredFields()) {
      assertNotEquals(BitSet.class, f.getType(), f.getName());
    }
  }

  /**
   * A BitSet scans from the bit cleared here down to zero each time, which
   * takes minutes.  Nothing on a deep stack may cost that for each tag.
   */
  @Test
  void testClearingTheHighestFlagDoesNotScanTheRest() {
    FlagVector flags = new FlagVector();
    int top = 50_000_000;
    assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
      for (int i = 0; i < 1_000_000; ++i) {
        flags.set(top);
        flags.clear(top);
        flags.set(top + 1);
        flags.clear(top + 1, top + 2);
      }
    });
    assertFalse(flags.get(top));
    assertFalse(flags.get(top + 1));
  }

  /** A policy can be used again after one very deep document. */
  @Test
  void testClearingAllForgetsHowManyThereWere() {
    FlagVector flags = new FlagVector();
    int top = 50_000_000;
    flags.set(3);
    flags.set(top);
    assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
      for (int i = 0; i < 1_000_000; ++i) { flags.clear(); }
    });
    assertFalse(flags.get(3));
    assertFalse(flags.get(top));
    flags.set(1000);
    assertTrue(flags.get(1000));
    assertFalse(flags.get(3));
  }
}
