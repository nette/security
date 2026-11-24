# Security internals

How `nette/security` works underneath, for agents editing it. Almost all the
expensive-to-reconstruct knowledge lives in one subsystem — the `Permission` ACL
resolution engine — so this is one file, weighted heavily toward it. `User`,
`Authenticator`, `Identity`, and `UserStorage` are mostly readable from their
signatures; only a few of their invariants are captured here.

## Rule encoding: booleans and null, not an enum

Three constants (`Authorizator`) permeate every branch and are easy to
misread:

- `All = null` — the "any role / any resource / any privilege" wildcard.
- `Allow = true`, `Deny = false` — rule **types are plain booleans**.

Consequently the internal `getRuleType()` returns **`?bool`**: `null` = "no rule
found", `true` = allow, `false` = deny. The **default state is deny-all**: the
root rule (`$rules['allResources']['allRoles']['allPrivileges']`) is seeded to
`Deny`, so an ACL with no rules denies everything (whitelist model).

## `$rules`: a three-axis nested map with string keys

The entire ACL state is one nested array (`Permission::$rules`) indexed on
three specificity axes:

```
byResource[<res>] | allResources        (resource axis)
  → byRole[<role>] | allRoles           (role axis)
    → byPrivilege[<priv>] | allPrivileges   (privilege axis)
      → { type: Allow|Deny, assert: ?callable }
```

`getRules($resource, $role, $create)` navigates the first two axes **by
reference** (so callers mutate in place). The `all*` string keys are magic
sentinels that cannot collide with user IDs: user-supplied names live one level
deeper, under the sibling `byResource`/`byRole`/`byPrivilege` subarrays, so even
a role literally named `allRoles` lands in `byRole['allRoles']`. Roles and
resources are **names**: a role is a string everywhere (the deprecated `Role`
objects are refused, see User below), and a `Resource` object is only a mapping
of an entity to a resource name, reduced to it immediately.

## `isAllowed()`: the resolution algorithm (the emergent model)

This is what you can only get by tracing. `isAllowed()` resolves a
`(role, resource, privilege)` query by two nested traversals:

1. **Role axis, the outer one — the role, then its ancestors** (`getRoleLine()`).
   **A role overrides whatever it inherits**, on any resource: `deny('admin')`
   beats an inherited `allow('client', 'article')`, and `allow('admin')` an
   inherited deny. Every role comes before all its ancestors, even in a diamond,
   where a plain depth-first search would reach a shared ancestor before a
   lower-weight parent that overrides it. Between unrelated parents, **the most
   recently added one has the highest weight** (`addRole('x', ['a','b'])` → `b`
   wins conflicts). The line of a role keeps the order of the lines of all its
   parents (the C3 linearization), so **a role without rules of its own always
   answers like one of its parents**; an order invented for the child alone could
   allow it what all of them are denied. Where the parents contradict each other,
   the one with the highest weight prevails.
2. **Resource axis, the inner one — walk up the resource tree.** For one role,
   start at the queried resource and go through its parents up to `allResources`.
   **More specific resources win over their parents**, regardless of the order in
   which the rules were added: `deny('admin')` does not cancel
   `allow('admin', 'article')`.
3. **Privilege axis — specific before general.** For any (resource, role) pair,
   a rule on the exact `$privilege` is consulted before the `allPrivileges` rule.

**Deny wins for whole-resource queries.** When the privilege is `All` (asking
"may this role do *anything* here"), the search scans every `byPrivilege` rule
and returns `Deny` if **any** of them denies, before falling back to the
`allPrivileges` rule. A single specific deny vetoes the blanket allow. An allow is
then confirmed privilege by privilege (`getEffectiveType()`), because the rule that
decides about one privilege may lie on another role or resource than the blanket one.

**Rules for all roles are not an ancestor of every role.** They are searched
separately and win when their resource is more specific than that of the rule
found for the role; on the same resource the role wins. So "nobody, not even the
administrator" can be said: `allow('admin')` with `deny(null, 'article')` denies.

For a single privilege the first definitive `Allow`/`Deny` found in this order is
returned; if the whole traversal finds nothing, the deny-all root answers.

## Assertions: conditional rules, an inverted default, and queried-state lifetime

A rule may carry an `assert` callback. In `getRuleType()`:

- If the assertion returns **false, the rule does not apply** — it yields `null`
  and resolution falls through to the next candidate, exactly as if the rule were
  absent. This is the trap for anyone reading only static rules: a present rule
  can be silently skipped at query time.
- **The one exception is the ultimate default rule** (all resources, all roles,
  all privileges). A failed assertion there has nothing left to fall back to, so
  it returns the **inverted** type (`Allow`→`Deny`, `Deny`→`Allow`) to force a
  definite answer. What holds in 4.0 then is kept in `otherwise` of that rule, only
  to report a difference.
- Assertions receive the role and resource **of the matching rule**, which under
  inheritance are ancestors of the queried ones; `getQueriedRole()` /
  `getQueriedResource()` return the names that were queried. Both are strings
  only.
- `isAllowed()` stores the queried role/resource in object state and **saves and
  restores the previous values in a `finally`**. The method is therefore
  re-entrant (an assertion may call `isAllowed()` again and the outer queried
  state survives) and exception-safe (an unknown role/resource mid-query leaves
  no stale values behind).

## User: the identity belongs only to a logged-in user

`User` is a thin facade over `UserStorage` + an `Authenticator`/`Authorizator`.
The few non-obvious invariants:

- **`isLoggedIn()`, `getIdentity() !== null` and `getId() !== null` are one
  question**, whatever the configuration, the storage and the authenticator.
  The identity of an expired login, which stays in the storage and only
  `getExpiredId()` tells whose it is, never passes for the user's. Handlers of
  `$onLoggedOut` are the one exception: they still read the identity being logged
  out, while the role already is that of a guest.
- **Effective roles** (`getRoles()`). Logged in → the identity's roles (or
  `authenticatedRole`); **not** logged in → `[guestRole]`. So
  `isInRole()`/`isAllowed()` need no prior `isLoggedIn()` check.
- **Roles read from an identity must be strings** (`User::getIdentityRoles()`). A `Role`
  object throws `InvalidStateException` instead of flowing on, because the
  `list<string>` of `IIdentity::getRoles()` is only phpDoc; the rest of the core
  relies on it.
- **State is loaded lazily once, and can be vetoed on load.**
  `loadStoredData()` runs a single time (guarded by `$loaded`),
  reads the storage state, and — if the authenticator is an `IdentityHandler` —
  passes the stored identity through **`wakeupIdentity()`, which may return
  `null` to revoke authentication** on this request. `wakeupIdentity` is the
  per-request role-refresh / token-revalidation seam; `sleepIdentity` is its
  counterpart at `login()` time (e.g. storing only a token for cookie storage).
  The properties are assigned only after the hook returned, so a hook that
  throws leaves nothing cached and the next call loads (and asks the hook)
  again. Only `logout()` clears the storage all the same and then lets the
  exception through. An identity still
  a `TokenIdentity` after this step throws `InvalidStateException`: a token
  from the client never becomes the user's identity unverified. `login()` refuses
  one as well; only `sleepIdentity()` may give it to the storage.
- **The state belongs to the namespace of the storage it was read from.** After a
  switch (multiple independent logins per session) `loadStoredData()` notices it by
  the method `getNamespace()`, which `UserStorage` does not have, and reads the state
  again: the former one would let a user of the website into the administration.
  `refreshStorage()` discards it by hand, and so does `setAuthenticator()`,
  as an identity loaded earlier has not passed the `wakeupIdentity()` of the new
  authenticator.
- **A visitor has no identity of any kind.** An application that keeps data about
  one, such as the permissions of the group of guests, reads them from where it
  has them.
- **`User::isAllowed()` is a disjunction over effective roles**: the user
  is allowed if **any single** of their roles is allowed — a deny resolved for
  one role never vetoes another role's allow. Single-role resolution lives in
  `Permission`; the multi-role OR lives only here. This is the opposite polarity
  of the deny-veto inside a whole-resource query, which applies per role.

## Storages: session and cookie are not interchangeable

`UserStorage::getState()` returns the tuple `[authenticated, identity,
logoutReason]`; everything else differs between the two implementations:

- **`SessionStorage` checks expiration lazily and it slides.** The check runs in
  `getSessionSection()` on first access: expired → `LogoutInactivity` (and the
  identity is dropped only if `expireIdentity` was set); not expired →
  `expireTime` is pushed forward by `expireDelta` (sliding window). Both
  `saveAuthentication()` **and** `clearAuthentication()` regenerate the session
  ID (session-fixation defence) — login/logout mutate the whole session, not just
  the `Nette.Http.UserStorage/<namespace>` section. The order in
  `saveAuthentication()` matters: the ID first, `authenticated` last, so a failure
  in between leaves nobody logged in. A session opened with `readAndClose` drops
  every change silently, so both throw in it. `setNamespace()` drops the
  cached section, and the `User` notices the switch.
- **`CookieStorage` stores only `$identity->getId()`** and requires it to be at
  least 13 chars — i.e. a random token, never a database ID. `getState()`
  returns the cookie value as a `TokenIdentity` (reading its roles or data throws), which
  `User` refuses to accept as an identity, so cookie storage is usable only with
  an `IdentityHandler`: `sleepIdentity()` returns the token identity,
  `wakeupIdentity()` verifies it and returns the real one.
  There is no expiration to tell from a missing cookie, so `getLogoutReason()`
  and `getExpiredId()` know nothing with cookie storage.
  The state is kept for each name of the cookie, but unlike a namespace the `User`
  does not notice a changed one, `refreshStorage()` has to follow.
- In the DI bridge (`SecurityExtension`), `cookieDomain: 'domain'` is a magic
  literal resolved at runtime to the request's second-level domain.

## Legacy seams and BC constraints

- `compatibility-intf.php` `class_alias`es the old names `IAuthorizator`/`IResource`/`IRole`
  and `compatibility.php` the old `Identity` to `SimpleIdentity`; both are
  excluded from PHPStan analysis.
- **`Identity` is an alias kept so identities serialized in existing sessions
  keep unserializing.** A type check does not autoload, so each file of
  a renamed class ends by loading its alias (`class_exists(Identity::class)`);
  without it `instanceof Identity` is false until something asks for the name.
- `SimpleIdentity::setId()` normalizes numeric strings to int only when the round-trip
  is lossless (`'123'` → `123`; `'0123'` stays a string).
- **`SimpleIdentity` serializes as `id`, `roles`, `data` plus the public and
  protected properties of a subclass**, these under `"\0*\0name"`, so a subclass
  may even have its own `$id`, `$roles` or `$data`. They are read and restored raw:
  hooks do not run, virtual properties are left out and `private(set)` is no obstacle.
  Private properties of a subclass are out of reach of the parent: a subclass
  that has them extends `__serialize()`/`__unserialize()` itself, and the
  parent skips private keys. `__unserialize()` also reads the 3.x default
  format (core values under the private keys of `Nette\Security\Identity`,
  public properties of a subclass under plain names). A payload without an ID throws; a key
  naming no property of the object is ignored, so a property removed from
  a subclass does not break stored sessions.

## Navigation map

| Concern | Where |
|---|---|
| Rule constants, `?bool` typing | `Authorizator`, `Permission::getRuleType` |
| ACL state shape | `Permission::$rules`, `getRules` |
| Resolution order (resource × role × privilege) | `Permission::isAllowed`, `getRoleLine`, `findRules` |
| Assertions, queried role/resource | `Permission::getRuleType`, `getQueriedRole`/`getQueriedResource` |
| Effective roles, login state, multi-role OR | `User::getRoles`, `isInRole`, `isAllowed` |
| Identity lifecycle, veto, seams | `User::loadStoredData`, `login`/`logout`, `IdentityHandler` |
| Sliding expiration, fixation defence, namespaces | `SessionStorage` |
| Token-only persistence | `CookieStorage`, `TokenIdentity` |
| BC aliases, serialized identities | `compatibility.php`, `compatibility-intf.php`, `SimpleIdentity::__unserialize` |
