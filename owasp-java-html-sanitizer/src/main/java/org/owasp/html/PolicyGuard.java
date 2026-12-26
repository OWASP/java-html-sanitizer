// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

/**
 * A built-in check that must see the result of all custom policies.
 * Only classes in this package can extend it.  The public joinable policy
 * interfaces alone must never give a policy that privilege.
 */
abstract class PolicyGuard {
}
