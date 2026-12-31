# To My Agents!

It is my fervent wish that this file guide every AI coding agent working with code in this repository.

## Documentation

Any distilled, agent-facing documentation for this package - how it works
internally and the rationale behind key design decisions - lives in `docs/`.
Consult it before non-trivial changes; it is the source of truth from which the
public manual is distilled.

Almost all the expensive-to-reconstruct knowledge is in one subsystem - the
`Permission` ACL resolution engine - plus a few `User` and storage invariants.
This is security-critical: read `docs/internals.md` before touching
authorization logic.

`docs/upgrading.md` records, per released version, every change visible to
users of the package (renames, removals, deprecations, signatures, behavior,
configuration), each with its commit hash; internal changes are not in it. It
is the place to look up the history of a public symbol. Do not write to it; it
is extended at release time from the git history.

## Project Overview

Nette Security provides authentication (login/logout via pluggable
`Authenticator`s), authorization (`Voter`s, the role-based ACL `Permission` being one of them), and identity
persistence (`UserStorage`: session, cookie or memory). Standalone library. Developers
**implement the interfaces, never extend the concrete classes**.

- **PHP Version**: 8.4 - 8.6
- **Package**: `nette/security`

## Essential Commands

```bash
# Run all tests
vendor/bin/tester tests -s        # or: composer tester
vendor/bin/tester tests/Bridges.DI/ -s

# Static analysis (PHPStan level 8)
composer phpstan
```

## Conventions

- Every file starts with `declare(strict_types=1);`; **tabs**; single quotes unless
  the string has an apostrophe; no `Abstract`/`Interface`/`I` prefixes; Nette Coding
  Standard. Mark password parameters with `#[\SensitiveParameter]`.
- Tests are Nette Tester `.phpt` in folders by topic (`tests/User/`,
  `tests/Permission/` with 40+ ACL scenarios, `tests/Bridges.Http/`, ...) plus
  PHPStan type tests in `tests/types/`.
- Commit messages: lowercase imperative, no trailing period, `component: change`
  (e.g. `User: support for custom authenticators`).

## Working in this repo

- **Voters receive a `Principal`, never the `User`:** an immutable snapshot that may
  stand for someone else and offers a voter no `logout()`. It is created anew for every
  question, never cached. Ownership is `Principal::hasId()` in a voter (false for a
  guest), never a comparison with an ID; `createPrincipal()` takes an identity as it is
  and calls no hook (`getPrincipal()` is built on it). `isLoggedIn()` is `identity !== null`.
  `Principal::isAllowed()` combines the votes: one `Vote::Forbid`
  wins, else one `Vote::Allow` suffices, else not allowed. A voter that does not
  allow abstains (`Vote::allowIf()`); forbidding is always deliberate. `Permission`
  is a voter: its `vote()` ORs the roles, forbids on an explicit deny rule but
  abstains on the default deny-all, and abstains on roles and resources the ACL
  does not know, unlike the throwing `isAllowed()`; only the denials for all roles or
  all resources hold for them too.
- **The privilege reaches voters unchanged** (`string|\UnitEnum|null`): a voter
  checks `instanceof` its own enum, so a case of another enum abstains.
  `Permission::vote()` and the `setAuthorizator()` wrapper reduce a string-backed
  case to its name and abstain on any other privilege that is not a string.
- **`TypedVoter` is a trait, whose `decide()` only the voter declares**, with the types of
  what it decides about; on the rest it abstains. Keep its logic in `Helpers`: a method
  of the voter silently replaces one of the trait with the same name.
- **`Permission` rule types are plain booleans, not an enum:** `Allow = true`,
  `Deny = false`, `All = null` (wildcard), and `getRuleType()` returns `?bool`
  (`null` = no rule). The default state is **deny-all (whitelist)**.
- **`isAllowed()` resolves along three axes:** the role before its ancestors (**a role
  overrides what it inherits**, the **most recently added parent has the highest
  weight**) x walk the resource tree (a more specific resource wins over its parents) x
  privilege (a specific privilege before `allPrivileges`). A rule for all roles wins
  only on a more specific resource. For a whole-resource query (`privilege = All`), **any single
  deny vetoes** the blanket allow.
- **A failed `assert` callback makes the rule *not apply*** (falls through as if
  absent) - except on the ultimate default rule, where a denial returns to the
  default that stood before it and never opens the ACL by itself. Assertions
  receive the role and resource of the matching rule (ancestors under
  inheritance), `getQueriedRole()`/`getQueriedResource()` the queried names; all
  are strings, `Role` objects are refused and a `Resource` object only maps an
  entity to a name. `isAllowed()` saves and restores the
  queried role/resource in a `finally`, so it is re-entrant (an assertion may call
  `isAllowed()` again) and exception-safe.
- **The identity belongs only to a logged-in user:** `isLoggedIn()`,
  `getIdentity() !== null` and `getId() !== null` are one question and nothing may
  separate them, not even an expired login (only `getExpiredId()` tells whose it was).
  A visitor has no identity, only the role `$guestRole`. `isInRole()`/`isAllowed()` need
  no prior `isLoggedIn()` check. The rule for roles lives only in
  `createPrincipal()`; the final `getRoles()` reads the principal, and
  `Permission::isAllowed()` is final because `vote()` does not go through it.
- **Roles are names everywhere inside.** A case of a string-backed enum is accepted
  only on input (`isInRole()`, `SimpleIdentity`, roles given to `Principal`) and becomes
  its value at once; an empty role is dropped, so voters never see it. An identity
  returning an enum is refused: kept in the session, a case removed later would make PHP
  discard the whole session.
- **`loadStoredData()` runs once; `wakeupIdentity()` may return `null` to revoke
  auth** on a request (the per-request role-refresh/token seam); `sleepIdentity()`
  is its `login()`-time counterpart. The state is assigned only after the hook
  returned, so a throwing hook leaves nothing cached. A `TokenIdentity` (what the
  cookie storage returns) **never becomes the user's identity**: unless
  `wakeupIdentity()` exchanges it, `User` throws. **The state belongs to the namespace of
  the storage**, `User` reads it again after a switch.
- User-facing how-to (fluent ACL API, `IdentityHandler`, password
  hashing, NEON config, presenter integration, multiple authenticators) is manual
  material and lives in the public web docs, not here.
