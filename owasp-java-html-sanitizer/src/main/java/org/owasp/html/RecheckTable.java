// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import java.util.Arrays;
import java.util.BitSet;

import javax.annotation.concurrent.Immutable;

/**
 * Says when to check a value again with one policy of a joined policy.
 * <p>
 * The ordinary policies of a joined policy have the numbers 1, 2, ... in the
 * order they run.  If policy x made the last change, row x holds the policies
 * whose next change has to wait for the check.  In a row, {@link #END} stands
 * for the end of the ordinary policies.  As a row, 0 stands for any policy
 * that this joined policy does not have.
 * <p>
 * For example, in the join of a check, a rewrite and the same check, the row
 * of the rewrite in the table of the check holds {@code END}.
 */
@Immutable
final class RecheckTable {
  static final int END = 0;
  private static final BitSet NEVER = new BitSet();

  /** Not modified after construction, since tables share their rows. */
  private final BitSet[] rows;

  private RecheckTable(BitSet[] rows) {
    this.rows = rows;
  }

  /**
   * The usual table, for policy p of n that is not repeated.  Its check
   * comes before the change of any later policy, and those may do as they
   * like after it.
   */
  static RecheckTable usual(int p, int n) {
    BitSet later = new BitSet(n + 1);
    later.set(END);
    later.set(p + 1, n + 1);
    BitSet[] rows = new BitSet[n + 1];
    Arrays.fill(rows, 0, p + 1, later);
    Arrays.fill(rows, p + 1, n + 1, NEVER);
    return new RecheckTable(rows);
  }

  boolean isUsual(int p) {
    return equals(usual(p, rows.length - 1));
  }

  /** Whether policy p has to check again before next changes x's result. */
  boolean checksBetween(int x, int next) {
    return rows[x].get(next);
  }

  /**
   * Whether any run can lead to a check again with policy p.  A row that
   * holds a policy also holds END, since that policy may change nothing.
   */
  boolean canRecheck(int p) {
    for (int x = p + 1; x < rows.length; ++x) {
      if (rows[x].get(END)) { return true; }
    }
    return false;
  }

  /**
   * The table after new policies were added at the end, for n in all.  What
   * this checks at the end, it now checks before a new policy's change.
   */
  RecheckTable append(int n) {
    int old = rows.length;
    if (n + 1 == old) { return this; }
    BitSet[] longer = Arrays.copyOf(rows, n + 1);
    for (int x = 0; x < old; ++x) {
      if (x != 0 && rows[x] == rows[x - 1]) {
        longer[x] = longer[x - 1];
      } else if (rows[x].get(END)) {
        longer[x] = copy(rows[x]);
        longer[x].set(old, n + 1);
      }
    }
    Arrays.fill(longer, old, n + 1, NEVER);
    return new RecheckTable(longer);
  }

  /** The same checks when policy i has the number numbers[i], of n in all. */
  RecheckTable renumber(int[] numbers, int n) {
    BitSet[] renumbered = new BitSet[n + 1];
    Arrays.fill(renumbered, renumber(rows[0], numbers));
    for (int x = 1; x < rows.length; ++x) {
      renumbered[numbers[x]] = rows[x] == rows[0]
          ? renumbered[0] : renumber(rows[x], numbers);
    }
    return new RecheckTable(renumbered);
  }

  private static BitSet renumber(BitSet row, int[] numbers) {
    BitSet renumbered = new BitSet();
    for (int q = row.nextSetBit(0); q >= 0; q = row.nextSetBit(q + 1)) {
      renumbered.set(numbers[q]);
    }
    return renumbered;
  }

  /**
   * For a policy that only the right side of a join has: all policies up to
   * number left ran before it, so also check as if the right side did not
   * have them.
   */
  RecheckTable afterAll(int left) {
    BitSet extra = copy(rows[0]);
    extra.clear(1, left + 1);
    BitSet[] more = rows.clone();
    for (int x = 1; x <= left; ++x) { more[x] = or(rows[x], extra); }
    return new RecheckTable(more);
  }

  /** Checks whenever this or that does. */
  RecheckTable and(RecheckTable that) {
    BitSet[] both = new BitSet[rows.length];
    for (int x = 0; x < both.length; ++x) {
      both[x] = x != 0 && rows[x] == rows[x - 1]
          && that.rows[x] == that.rows[x - 1]
          ? both[x - 1] : or(rows[x], that.rows[x]);
    }
    return new RecheckTable(both);
  }

  private static BitSet or(BitSet a, BitSet b) {
    if (a == b || b.isEmpty()) { return a; }
    BitSet both = copy(a);
    both.or(b);
    return both.equals(a) ? a : both;
  }

  /**
   * Copies a row that other threads may be reading.  BitSet.clone() is not
   * safe for that, since it may trim the original.
   */
  private static BitSet copy(BitSet row) {
    BitSet copy = new BitSet();
    copy.or(row);
    return copy;
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof RecheckTable
        && Arrays.equals(rows, ((RecheckTable) o).rows);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(rows);
  }
}
