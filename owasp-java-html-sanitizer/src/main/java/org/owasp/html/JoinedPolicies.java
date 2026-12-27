// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.Predicate;

import javax.annotation.Nullable;
import javax.annotation.concurrent.Immutable;

/**
 * An optional trim, then ordinary policies in the order of their first use,
 * then joinable policies and guards.
 */
@Immutable
abstract class JoinedPolicies<T> {
  final List<T> policies;
  /** The index of the first ordinary policy, which has the number 1. */
  final int ordinaryStart;
  /** The index after the last ordinary policy. */
  final int ordinaryEnd;
  final boolean needsRechecks;
  /** By number, with null for the usual table.  Null if all are usual. */
  private final @Nullable RecheckTable[] tables;

  /** @param tables by number, or null.  The caller must not change it. */
  JoinedPolicies(
      List<T> policies, int ordinaryStart, int ordinaryEnd,
      @Nullable RecheckTable[] tables) {
    this.policies = Collections.unmodifiableList(new ArrayList<>(policies));
    this.ordinaryStart = ordinaryStart;
    this.ordinaryEnd = ordinaryEnd;
    this.tables = tables;
    boolean recheck = false;
    for (int p = 1; tables != null && p < tables.length && !recheck; ++p) {
      recheck = tables[p] != null && tables[p].canRecheck(p);
    }
    this.needsRechecks = recheck;
  }

  /** Replacing the last guard leaves the ordinary policies unchanged. */
  JoinedPolicies(List<T> policies, JoinedPolicies<T> original) {
    this.policies = Collections.unmodifiableList(new ArrayList<>(policies));
    this.ordinaryStart = original.ordinaryStart;
    this.ordinaryEnd = original.ordinaryEnd;
    this.tables = original.tables;
    this.needsRechecks = original.needsRechecks;
  }

  final List<T> ordinary() {
    return policies.subList(ordinaryStart, ordinaryEnd);
  }

  /** The table of the policy with number p, or null for the usual one. */
  final @Nullable RecheckTable table(int p) {
    return tables == null ? null : tables[p];
  }

  final boolean sameChecks(JoinedPolicies<T> other) {
    return ordinaryStart == other.ordinaryStart
        && ordinaryEnd == other.ordinaryEnd
        && Arrays.equals(tables, other.tables);
  }

  final int checksHashCode() {
    return 31 * ordinaryEnd + Arrays.hashCode(tables);
  }

  /**
   * Checks a value again with the policies that ask for it.
   *
   * @param lastChange the index of the policy that returned the value.
   * @param nextChange the index of the policy that changed it next, or
   *     ordinaryEnd if none did.
   */
  final boolean recheck(int lastChange, int nextChange, Predicate<T> accepts) {
    int first = ordinaryStart - 1;  // Has the number 0.
    int next = nextChange == ordinaryEnd
        ? RecheckTable.END : nextChange - first;
    for (int i = ordinaryStart; i < lastChange; ++i) {
      RecheckTable table = tables[i - first];
      if (table != null && table.checksBetween(lastChange - first, next)
          && !accepts.test(policies.get(i))) {
        return false;
      }
    }
    return true;
  }
}
