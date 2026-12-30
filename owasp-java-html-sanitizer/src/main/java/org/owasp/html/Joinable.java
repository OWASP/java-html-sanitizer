// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import javax.annotation.Nullable;

/**
 * Something that can request special joining.
 * If two or more things have the same (per equals/hashCode) joinStrategy
 * then {@link JoinHelper} joins them according to that strategy, with
 * built-in guards kept apart from custom policies.
 */
interface Joinable<T> {
  Joinable.JoinStrategy<T> getJoinStrategy();

  /**
   * An n-ary function from T to a joined T.
   */
  interface JoinStrategy<T> {
    /** Joins toJoin into a single T. */
    T join(Iterable<? extends T> toJoin);

    /**
     * Must be hashable so that special joinables can be grouped by strategy.
     */
    boolean equals(Object o);

    /**
     * Must be hashable so that special joinables can be grouped by strategy.
     */
    int hashCode();
  }



  static abstract class JoinHelper<T, SJ extends Joinable<SJ>> {

    final Class<T> baseType;
    final Class<SJ> specialJoinableType;
    final T zeroValue;
    final T identityValue;
    // Keep separate maps even when strategies compare equal.  A custom
    // strategy must never receive a guard among the policies it joins.
    private Map<JoinStrategy<SJ>, Set<SJ>> custom;
    private Map<JoinStrategy<SJ>, Set<SJ>> guards;
    private T trim;
    /** Ordinary policies by the numbers that RecheckTable uses. */
    private final Map<T, Integer> ordinary = new LinkedHashMap<>();
    /** By number, with null or no item for the usual table. */
    private RecheckTable[] tables;

    JoinHelper(
        Class<T> baseType,
        Class<SJ> specialJoinableType,
        T zeroValue,
        T identityValue) {
      this.baseType = baseType;
      this.specialJoinableType = specialJoinableType;
      this.zeroValue = Objects.requireNonNull(zeroValue);
      this.identityValue = Objects.requireNonNull(identityValue);
    }

    abstract @Nullable JoinedPolicies<T> split(T x);

    abstract T rejoin(
        List<T> policies, int ordinaryStart, int ordinaryEnd,
        @Nullable RecheckTable[] tables);

    void unroll(T x) {
      JoinedPolicies<T> right = split(x);
      if (right != null) {
        if (right.ordinaryStart != 0) { trim = right.policies.get(0); }
        merge(right.ordinary(), right);
        for (T last : right.policies.subList(
            right.ordinaryEnd, right.policies.size())) {
          unroll(last);
        }
      } else if (specialJoinableType.isInstance(x)) {
        // We shouldn't implement special joinable for AttributePolicies
        // without implementing the properly parameterized variant.
        SJ sj = specialJoinableType.cast(x);

        Map<JoinStrategy<SJ>, Set<SJ>> groups;
        if (PolicyGuard.mustRunLast(sj)) {
          if (guards == null) { guards = new LinkedHashMap<>(); }
          groups = guards;
        } else {
          if (custom == null) { custom = new LinkedHashMap<>(); }
          groups = custom;
        }
        groups.computeIfAbsent(sj.getJoinStrategy(), k -> new LinkedHashSet<>())
            .add(sj);
      } else if (PolicyGuard.mustRunLast(x)) {
        // It would run among the custom policies.
        throw new IllegalStateException(x.getClass() + " is not joinable");
      } else if (x == JoinedAttributePolicy.TRIM_HTML_SPACES) {
        trim = x;
      } else if (x != identityValue) {
        merge(Collections.singletonList(Objects.requireNonNull(x)), null);
      }
    }

    /**
     * Adds an operand, which keeps its own checks.
     *
     * @param right the operand, or null if it is a single policy.
     */
    private void merge(List<T> parts, @Nullable JoinedPolicies<T> right) {
      int left = ordinary.size();
      int[] numbers = new int[parts.size() + 1];
      int last = 0;
      for (T p : parts) {
        Integer known = ordinary.putIfAbsent(p, ordinary.size() + 1);
        numbers[++last] = known == null ? ordinary.size() : known;
      }
      int n = ordinary.size();
      if (left == 0 && last == n) {
        // The first operand keeps its numbers, so its tables are still right.
        // Renumbering them at each step of a.and(b).and(c)... made joining k
        // factories take time in more than the cube of k.
        for (int i = 1; right != null && i <= n; ++i) {
          RecheckTable own = right.table(i);
          if (own == null) { continue; }
          if (tables == null) { tables = new RecheckTable[n + 1]; }
          tables[i] = own;
        }
        return;
      }
      if (tables != null) {
        tables = Arrays.copyOf(tables, n + 1);
        for (int p = 1; p <= left; ++p) {
          if (tables[p] != null) { tables[p] = tables[p].append(n); }
        }
      }
      // While the operand is what all policies end with, usual tables stay so.
      boolean atEnd = true;
      for (int i = last; i > 0; --i) {
        int p = numbers[i];
        atEnd &= p == n - last + i;
        RecheckTable old = tables == null ? null : tables[p];
        RecheckTable own = right == null ? null : right.table(i);
        if (atEnd && old == null && own == null) { continue; }
        if (own == null) { own = RecheckTable.usual(i, last); }
        own = own.renumber(numbers, n);
        if (p > left) {
          own = own.afterAll(left);
        } else {
          own = (old == null ? RecheckTable.usual(p, n) : old).and(own);
        }
        if (tables == null) { tables = new RecheckTable[n + 1]; }
        tables[p] = own.isUsual(p) ? null : own;
      }
    }

    private void joinGroups(
        Map<JoinStrategy<SJ>, Set<SJ>> groups, Set<? super T> results) {
      if (groups == null) { return; }
      groups.forEach((strategy, policies) -> {
        SJ joined = policies.size() == 1
            ? policies.iterator().next()
            : strategy.join(policies);
        results.add(Objects.requireNonNull(baseType.cast(joined)));
      });
    }

    T join() {
      if (ordinary.containsKey(zeroValue)) {
        return zeroValue;
      }

      Set<T> last = new LinkedHashSet<>();
      joinGroups(custom, last);
      last.removeIf(ordinary::containsKey);
      Set<T> builtIn = new LinkedHashSet<>();
      joinGroups(guards, builtIn);
      for (T guard : builtIn) {
        last.remove(guard);  // A custom policy may equal a guard.
        last.add(guard);
      }
      last.remove(identityValue);

      List<T> all = new ArrayList<>();
      if (trim != null) { all.add(trim); }
      int ordinaryStart = all.size();
      all.addAll(ordinary.keySet());
      int ordinaryEnd = all.size();
      all.addAll(last);
      switch (all.size()) {
        case 0:  return identityValue;
        case 1:  return all.get(0);
        default:
          return rejoin(all, ordinaryStart, ordinaryEnd,
              tables != null && Arrays.stream(tables).anyMatch(Objects::nonNull)
                  ? tables : null);
      }
    }
  }

}
