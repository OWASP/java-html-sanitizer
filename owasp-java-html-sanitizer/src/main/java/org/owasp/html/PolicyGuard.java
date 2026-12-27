// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

/**
 * A check that a builder installs, which must see the result of all custom
 * policies.  Only classes in this package can extend this one, so
 * implementing a public joinable interface is not enough to run last.
 * Subclasses must be joinable, with a strategy that keeps every restriction of
 * the guards it joins.
 */
abstract class PolicyGuard {
  /**
   * False if an application supplied this policy itself, in which case it
   * runs with the other custom policies.
   */
  boolean isInstalledByBuilder() {
    return true;
  }

  /** True if {@code policy} has to run after all custom policies. */
  static boolean mustRunLast(Object policy) {
    return policy instanceof PolicyGuard
        && ((PolicyGuard) policy).isInstalledByBuilder();
  }
}
