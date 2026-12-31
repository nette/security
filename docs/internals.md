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

`setRule()` normalizes `null` privileges to `[]`, so an empty list from the caller
has to be refused before that: it would mean all privileges, whereas an empty list
of roles or resources means none.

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

## Assertions: conditional rules, the default behind them, and queried-state lifetime

A rule may carry an `assert` callback. In `getRuleType()`:

- If the assertion returns **false, the rule does not apply** — it yields `null`
  and resolution falls through to the next candidate, exactly as if the rule were
  absent. This is the trap for anyone reading only static rules: a present rule
  can be silently skipped at query time.
- **The one exception is the ultimate default rule** (all resources, all roles,
  all privileges), answered by `getDefaultType()`. A failed assertion there has
  nothing left to fall back to, so the cell remembers in `otherwise` what holds
  then: after a conditional `allow()` a denial, after a conditional `deny()`
  whatever was the default before. So `deny()` on a condition never opens an ACL
  that nobody opened by `allow()`, and `removeAllow()` closes it also under such a
  denial.
- Assertions receive the role and resource **of the matching rule**, which under
  inheritance are ancestors of the queried ones; `getQueriedRole()` /
  `getQueriedResource()` return the names that were queried. The privilege is that
  of the rule too, `null` for all of them, so `getQueriedPrivilege()` is the only
  way to learn what is asked. All are strings only: deciding by the data of a user
  or an entity is a voter's job, not an assertion's.
- `isAllowed()` stores the queried role, resource and privilege in object state and
  **saves and restores the previous values in a `finally`**. The method is therefore
  re-entrant (an assertion may call `isAllowed()` again and the outer queried
  state survives) and exception-safe (an unknown role/resource mid-query leaves
  no stale values behind).

## User: the identity belongs only to a logged-in user

`User` is a thin facade over `UserStorage` + an `Authenticator` and voters.
The few non-obvious invariants:

- **`isLoggedIn()`, `getIdentity() !== null` and `getId() !== null` are one
  question**, whatever the configuration, the storage and the authenticator.
  The identity of an expired login, which stays in the storage and only
  `getExpiredId()` tells whose it is, never passes for the user's. Handlers of
  `$onLoggedOut` are the one exception: they still read the identity being logged
  out, while the role already is that of a guest.
- **Effective roles.** Logged in → the identity's roles; **not** logged in →
  `[guestRole]`. The rule lives only in `createPrincipal()`; the final `getRoles()`
  and `isInRole()` read the principal. So `isInRole()`/`isAllowed()` need no prior
  `isLoggedIn()` check.
- **A visitor has no identity of any kind.** An application that keeps data about
  one, such as the permissions of the group of guests, gives them to its voters
  through their constructor.
- **Roles are names; the conversion happens on input** (`Helpers::getRoleNames()`,
  called by `SimpleIdentity::setRoles()` and by the constructor of `Principal`,
  which every role passes through). A case of a string-backed enum becomes its
  value, an empty role (what `explode()` makes of an empty string) is dropped, and
  anything else throws `InvalidArgumentException`.
- **Roles read from an identity must already be names**
  (`Principal::getIdentityRoles()`), anything else, an enum included, throws
  `InvalidStateException`: the `list<string>` of `IIdentity::getRoles()` is only
  phpDoc. An enum kept in an identity gets into the session, and when its case is
  renamed or removed, PHP fails to unserialize the session and discards all of it.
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

## Voters decide about a `Principal`, never about the `User`

- **`User::isAllowed()` is `getPrincipal()->isAllowed()`,** and so are
  `getRoles()` and `isInRole()`. The principal is an **immutable snapshot** of the
  one being decided about. It answers the same questions as `User`, yet it is not a
  copy of it: it may stand for somebody who does not sit at the browser, needs no
  storage in a test, and offers a voter no `login()` or `logout()`. Don't hand
  voters the `User`. The principal is created anew for every question and never
  cached, a cached one would outlive the next login. `isLoggedIn()` is exactly
  `getIdentity() !== null`, so it is also true for a principal of someone else from
  `createPrincipal()`.
- **Ownership is `Principal::hasId($id)`, and there is deliberately no `getId()`**:
  `$resource->authorId === $principal->getId()` would be `null === null` for a
  guest and a record without an owner. `hasId()` is false for a guest whatever
  it is given, and compares strictly, so an ID of another type (`'1'` against
  `1`) does not match. `User` has no `hasId()` on purpose: ownership is the
  business of a voter, a presenter asks `isAllowed($article, 'edit')`.
- **`createPrincipal(?IIdentity)` is the primitive, `getPrincipal()` is
  `createPrincipal()` of the effective identity.** It decides about someone else
  (CLI, queues, notifications; `null` asks about a visitor) with the same voters
  and the same role rule, and takes the identity **as it is**, like
  `login(IIdentity)`: no `IdentityHandler` hook is called, because
  `wakeupIdentity()` belongs to the current request and may have side effects.
  Such an identity usually comes fresh from the database, so it is not stale; a
  ban that must hold everywhere is a voter returning `Vote::Forbid`, as
  `wakeupIdentity()` covers only the session. The method is `final`, so an
  optional parameter can be added later without a BC break.
- **`Principal::isAllowed()` is the only place combining votes**, by one fixed
  rule: a single `Vote::Forbid` wins, otherwise a single `Vote::Allow` suffices,
  otherwise not allowed (also when every voter abstains). The order of voters
  does not change the result: an allow never ends the loop, as a later voter
  may forbid, and the first forbid ends it, so voters after it are not asked. A voter
  that merely does not allow must **abstain, never forbid**; `Vote::allowIf()` is
  the form for that, so a forbid is always written on purpose. Voters delegate
  through `$principal->isAllowed()`, which is why the principal carries the
  voters: injecting the user or an engine would make a DI cycle. With no voter,
  it throws rather than denying silently.
- **The privilege reaches the voters unchanged**, a name or a case of any
  enum, as does the resource. A voter checks `instanceof` its own enum, so a
  case of another enum with the same value abstains instead of passing, and a
  name and a case are different privileges for it. Only the name-based voters
  reduce it: `Permission::vote()` and the wrapper of a deprecated
  `Authorizator` turn a case of a string-backed enum into its value, the name
  their rules are keyed by, and abstain on any other privilege that is not a
  string (a pure or int-backed case), as on a resource they do not know; the ACL
  forbids it where all privileges are denied.
- **`TypedVoter` declares what it decides about by the parameter types of
  `decide()`** and abstains on the rest without calling it. It cannot be an ancestor,
  as a `readonly` class must not extend an ordinary one, and nothing can demand
  `decide()` from the voter: the narrower types would break the signature of an
  abstract method. A missing or untyped `decide()` therefore throws on the first
  question. The work is done by `Helpers::isDecidedBy()`, because a helper in the
  trait would be silently replaced by a method of the voter with the same name. The
  types are those of the class asked, so a common ancestor of voters may use the trait.
  Every value is tested against the types by `instanceof`, never by the name of its
  type: an anonymous class is named after its parent or first interface only, and a
  voter that skipped it would skip its `Forbid`. For the same reason a type that
  can never match (a class that does not exist, `callable`) throws.
  A `decide()` without a privilege decides only when none is asked about; it never
  sees the privilege, so allowing one it ignores would be a hole.
- **`Permission` is one of the voters; an explicit deny forbids, the default
  deny-all abstains.** Its `vote()` allows if any of the principal's roles is
  allowed (so a deny resolved for one role never vetoes another role's allow
  within the ACL, the opposite polarity of the deny-veto inside a whole-resource
  query, which applies per role). Otherwise it returns `Vote::Forbid` when an
  explicit deny rule stopped some role, and `Vote::Abstain` when only the default
  rule did: a forbidding default would override every other voter. A principal
  without any role the ACL knows is asked about as "all roles", but only for a
  denial: `deny(null, 'article')` must hold for everybody, while `allow(null, …)`
  is a permission for the roles of the ACL, as in 3.x. The default
  rule is the one cell all resources × all roles × all privileges, so a
  `deny()` with no arguments, which writes that cell, abstains as well, and so
  does a denial left after a failed assertion on it. Only a denial of everything
  whose assertion is met is explicit and forbids. `Permission::getDefaultType()`
  returns `null` for the default deny; `isAllowed()` maps that to `false`. It is
  `final`: `vote()` does not call it, so
  an override would be bypassed by `User::isAllowed()`. Unlike its
  role-based `isAllowed()` it is **lenient**: a role or resource the ACL does not
  know (an object that is not a `Resource`, a class name, a role used only by
  other voters) makes it abstain instead of throwing. So a rule on `'article'`
  does not apply to an `Article` entity unless the entity implements `Resource`.
  Only the denials for all resources do: `deny('banned')` must hold for an object
  too, or any other voter would lift it. An `Allow` for all resources never reaches
  beyond those the ACL knows. Asked without a privilege, an unknown resource is
  subject only to the denial of all of them; one of `delete` says nothing about it.
  An assertion of such a rule learns `null` from `getQueriedResource()`.
- The deprecated `setAuthorizator()` keeps the old per-role path with its strict
  exceptions, wrapped by `User` into a voter that allows or abstains. It replaces
  the `Permission` among the voters: the authorizator may be a stricter layer over
  that very ACL, whose `Allow` would otherwise bypass it. The
  wrapper asks the authorizator only about a name or `null`: a `Resource` is
  reduced to its name, any other object makes it abstain, as the
  `?string $resource` of the interface would throw a `TypeError`.
  `SecurityExtension` hands every service implementing `Voter` to `addVoter()`,
  except for a `Permission` that is not autowired as `Authorizator`, for the same
  reason, and an autowired `Authorizator` that is not a voter to `setAuthorizator()`,
  with a deprecation at compile time naming the service. Voter services are made
  lazy (a ghost until the first `vote()`), unless their configuration says
  otherwise, so a voter may depend on a service that needs `User` without a
  circular reference; a voter created by a factory instead of `new` stays eager.
- `Principal::isAllowed()` reports each decision with the votes cast to its
  observer, which `User` passes only while `$onDecided` has listeners; the Tracy
  `UserPanel` is one, which is why the panel shows even without a session.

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
| Resolution order (resource × role × privilege) | `Permission::decide`, `getEffectiveType`, `getRoleLine`, `findRules` |
| Assertions, queried role/resource | `Permission::getRuleType`, `getDefaultType`, `getQueriedRole`/`getQueriedResource`/`getQueriedPrivilege` |
| Effective roles, login state | `User::createPrincipal`, `getPrincipal` |
| Voters, the principal, combining votes, the ACL as a voter | `Voter`, `TypedVoter`, `Vote`, `Principal::isAllowed`, `User::getPrincipal`, `Permission::vote`, `SecurityExtension::beforeCompile` |
| Identity lifecycle, veto, seams | `User::loadStoredData`, `login`/`logout`, `IdentityHandler` |
| Sliding expiration, fixation defence, namespaces | `SessionStorage` |
| Token-only persistence | `CookieStorage`, `TokenIdentity` |
| BC aliases, serialized identities | `compatibility.php`, `compatibility-intf.php`, `SimpleIdentity::__unserialize` |
