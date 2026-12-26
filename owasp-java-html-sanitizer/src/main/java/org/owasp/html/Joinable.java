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
        // It would run among the custom policies.
        throw new IllegalStateException(x.getClass() + " is not joinable");
      } else {
        uniq.add(Objects.requireNonNull(x));
      }
    }

    private Set<T> joinGroups(Map<JoinStrategy<SJ>, Set<SJ>> groups) {
      Set<T> results = new LinkedHashSet<>();
      if (groups != null) {
        groups.forEach((strategy, policies) -> {
          SJ joined = policies.size() == 1
              ? policies.iterator().next()
              : strategy.join(policies);
          results.add(Objects.requireNonNull(baseType.cast(joined)));
        });
      }
      return results;
    }

    T join() {
      if (uniq.contains(zeroValue)) {
        return zeroValue;
      }

      uniq.addAll(joinGroups(custom));
      Set<T> last = joinGroups(guards);
      for (T guard : last) {
        uniq.remove(guard);  // A custom policy may equal a guard.
        uniq.add(guard);
      }
      uniq.remove(identityValue);

      switch (uniq.size()) {
        case 0:  return identityValue;
        case 1:  return uniq.iterator().next();
        default: return rejoin(uniq);
      }
    }
  }

}
