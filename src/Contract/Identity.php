<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Contract\Security\Identity as SecurityIdentity;

/**
 * Former home of the principal contract, kept so that 4.x code type-hinting
 * it keeps working.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the principal is the same for every
 * protocol. Spec v4.3.3 §31: shared contracts live in kariricode/contract,
 * which adopted this interface unchanged as `Security\Identity` in 2.11.0
 * (KC Contract ADR-005).
 *
 * Preconditions: none of its own — every member is inherited.
 *
 * Thread-safety: implementations are immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     function audit(\KaririCode\Contract\Security\Identity $identity): void {} // type against this
 *
 * References: ADR-003, ADR-009; kariricode/contract 2.11.0 ADR-005.
 *
 * @deprecated since 4.2.0, removed in 5.0.0 — type against \KaririCode\Contract\Security\Identity.
 *
 * @see https://github.com/KaririCode-Framework/kariricode-contract
 */
interface Identity extends SecurityIdentity {}
