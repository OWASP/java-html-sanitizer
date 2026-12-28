// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Compares random nested joins with a plain statement of the rule.  A value
 * is a digit, and a policy is a table of what it returns for each digit.
 */
class RepeatedPolicyFuzzerTest extends FuzzyTestCase {
  private static final int POLICIES = 7;
  private static final int VALUES = 4;
  private static final int REJECT = -1;

  private final int[][] table = new int[POLICIES][VALUES];
  private final AttributePolicy[] attributes = new AttributePolicy[POLICIES];
  private final ElementPolicy[] elements = new ElementPolicy[POLICIES];

  /**
   * A join by its rule: each policy runs once, in order of first use.  For
   * each place where an operand has it, it also has the set of the policies
   * that may change the value after it without another check.
   */
  private static final class Join {
    final Set<Integer> order = new LinkedHashSet<>();
    final Map<Integer, Set<Set<Integer>>> places = new HashMap<>();
    AttributePolicy attribute;
    ElementPolicy element;
  }

  private Join single(int p) {
    Join join = new Join();
    join.order.add(p);
    join.places.put(p, new HashSet<>(Arrays.asList(new HashSet<>())));
    join.attribute = attributes[p];
    join.element = elements[p];
    return join;
  }

  private static Join join(Join a, Join b) {
    Join join = new Join();
    Set<Integer> added = new HashSet<>(b.order);
    added.removeAll(a.order);
    join.order.addAll(a.order);
    join.order.addAll(b.order);
    for (int p : join.order) {
      Set<Set<Integer>> places = new HashSet<>();
      if (a.order.contains(p)) {
        for (Set<Integer> place : a.places.get(p)) {
          Set<Integer> wider = new HashSet<>(place);
          wider.addAll(added);
          places.add(wider);
        }
      }
      if (b.order.contains(p)) {
        places.addAll(b.places.get(p));
      }
      if (added.contains(p)) {
        // The policies on the left all ran before p.
        for (Set<Integer> place : b.places.get(p)) {
          Set<Integer> narrower = new HashSet<>(place);
          narrower.removeAll(a.order);
          places.add(narrower);
        }
      }
      join.places.put(p, places);
    }
    join.attribute = AttributePolicy.Util.join(a.attribute, b.attribute);
    join.element = ElementPolicy.Util.join(a.element, b.element);
    return join;
  }

  private boolean accepts(int p, int value) {
    int result = table[p][value];
    return result != REJECT
        && (result == value || table[p][result] != result);
  }

  private int expected(Join join, int input) {
    int value = input;
    List<Integer> ran = new ArrayList<>();
    Map<Integer, Set<Set<Integer>>> waiting = new HashMap<>();
    for (int q : join.order) {
      int next = table[q][value];
      if (next == REJECT) { return REJECT; }
      if (next != value) {
        for (int p : ran) {
          Set<Set<Integer>> places
              = waiting.computeIfAbsent(p, k -> new HashSet<>());
          if (places.removeIf(place -> place.contains(q))
              && !accepts(p, value)) {
            return REJECT;
          }
          for (Set<Integer> place : join.places.get(p)) {
            if (!place.contains(q)) { places.add(place); }
          }
        }
        value = next;
      }
      ran.add(q);
    }
    for (int p : ran) {
      if (!waiting.getOrDefault(p, new HashSet<>()).isEmpty()
          && !accepts(p, value)) {
        return REJECT;
      }
    }
    return value;
  }

  /** What the policies return if each runs once and none checks again. */
  private int withoutChecks(Join join, int input) {
    int value = input;
    for (int p : join.order) {
      value = table[p][value];
      if (value == REJECT) { break; }
    }
    return value;
  }

  private Join randomJoin(int size) {
    if (size == 1) { return single(rnd.nextInt(POLICIES)); }
    int left = 1 + rnd.nextInt(size - 1);
    Join a = randomJoin(left);
    return join(a, rnd.nextInt(4) == 0 ? a : randomJoin(size - left));
  }

  private void randomPolicies() {
    for (int p = 0; p < POLICIES; ++p) {
      // Some policies only check, some only rewrite and some do both.
      boolean rewrites = p > 1;
      boolean checks = p < 4;
      for (int value = 0; value < VALUES; ++value) {
        table[p][value] = rnd.nextInt(3) != 0
            ? value : checks && (!rewrites || rnd.nextBoolean())
            ? REJECT : rnd.nextInt(VALUES);
      }
    }
  }

  @Test
  void joinsFollowTheRule() {
    for (int i = 0; i < POLICIES; ++i) {
      int p = i;
      attributes[p] = (element, attribute, value) -> {
        int result = table[p][Integer.parseInt(value)];
        return result == REJECT ? null : Integer.toString(result);
      };
      elements[p] = (name, attrs) -> {
        int result = table[p][Integer.parseInt(attrs.get(1))];
        attrs.set(1, Integer.toString(result));
        return result == REJECT ? null : name;
      };
    }
    int dropped = 0;
    for (int i = 0; i < 40_000; ++i) {
      randomPolicies();
      Join join = randomJoin(1 + rnd.nextInt(9));
      for (int input = 0; input < VALUES; ++input) {
        int expected = expected(join, input);
        int withoutChecks = withoutChecks(join, input);
        assertTrue(expected == withoutChecks || expected == REJECT);
        if (expected != withoutChecks) { ++dropped; }

        String text = Integer.toString(input);
        String value = join.attribute.apply("p", "title", text);
        assertEquals(expected, value == null ? REJECT : Integer.parseInt(value),
            () -> "attribute, places " + join.places + ", order " + join.order);

        List<String> attrs = new ArrayList<>(Arrays.asList("title", text));
        String name = join.element.apply("p", attrs);
        assertEquals(expected,
            name == null ? REJECT : Integer.parseInt(attrs.get(1)),
            () -> "element, places " + join.places + ", order " + join.order);
      }
    }
    assertTrue(dropped > 1000, "Only " + dropped + " values needed a check");
  }
}
