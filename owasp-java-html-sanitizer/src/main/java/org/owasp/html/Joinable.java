// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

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
    private Set<T> plainGuards;
    private Set<T> uniq = new LinkedHashSet<>();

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

    abstract Optional<? extends Iterable<? extends T>> split(T x);

    abstract T rejoin(Set<? extends T> xs);

    void unroll(T x) {
      Optional<? extends Iterable<? extends T>> splitX = split(x);
      if (splitX.isPresent()) {
        for (T part : splitX.get()) {
          unroll(part);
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
        // A guard with no join strategy.  Hold it back so that it runs after
        // the custom policies.
        if (plainGuards == null) { plainGuards = new LinkedHashSet<>(); }
        plainGuards.add(x);
      } else {
        uniq.add(Objects.requireNonNull(x));
      }
    }

    private void appendJoined(Map<JoinStrategy<SJ>, Set<SJ>> groups) {
      if (groups == null) { return; }
      groups.forEach((strategy, policies) -> {
        SJ joined = policies.size() == 1
            ? policies.iterator().next()
            : strategy.join(policies);
        T result = Objects.requireNonNull(baseType.cast(joined));
        // An earlier strategy may have returned this same policy.  Keep the
        // later place, so that a policy given last still runs last.
        uniq.remove(result);
        uniq.add(result);
      });
    }

    T join() {
      if (uniq.contains(zeroValue)) {
        return zeroValue;
      }

      appendJoined(custom);
      if (plainGuards != null) { uniq.addAll(plainGuards); }
      appendJoined(guards);
      uniq.remove(identityValue);

      switch (uniq.size()) {
        case 0:  return identityValue;
        case 1:  return uniq.iterator().next();
        default: return rejoin(uniq);
      }
    }
  }

}
