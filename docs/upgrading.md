# Upgrading nette/security

## 4.0.0

- **Removed** `Nette\Security\IAuthenticator` (deprecated since 3.1.0): implement `Nette\Security\Authenticator`, whose `authenticate()` takes the user name and the password as two arguments instead of an array (719dcf4d)
- **Removed** `Nette\Security\IAuthenticator::USERNAME`, also available as `Nette\Security\Authenticator::USERNAME`: there is no replacement, the user name is the first argument of `Nette\Security\Authenticator::authenticate()` (719dcf4d)
- **Removed** `Nette\Security\IAuthenticator::PASSWORD`, also available as `Nette\Security\Authenticator::PASSWORD`: there is no replacement, the password is the second argument of `Nette\Security\Authenticator::authenticate()` (719dcf4d)
- **Removed** `Nette\Security\User::$persistIdentity`: there is no replacement, the identity is available only while the user is logged in; writing to it throws `Nette\MemberAccessException`; use `Nette\Security\User::getExpiredId()` to learn whose login has expired (992a2a16)
- **Removed** `Nette\Security\IdentityHandler::getGuestIdentity()` (deprecated since 3.2.10): there is no replacement, the method is not called any more; the role of a visitor is set by `Nette\Security\User::$guestRole` (deec5bb8)
- **Renamed** `Nette\Security\IAuthenticator::IDENTITY_NOT_FOUND` → `Nette\Security\Authenticator::IdentityNotFound`; the old name was removed (719dcf4d)
- **Renamed** `Nette\Security\IAuthenticator::INVALID_CREDENTIAL` → `Nette\Security\Authenticator::InvalidCredential`; the old name was removed (719dcf4d)
- **Renamed** `Nette\Security\IAuthenticator::FAILURE` → `Nette\Security\Authenticator::Failure`; the old name was removed (719dcf4d)
- **Renamed** `Nette\Security\IAuthenticator::NOT_APPROVED` → `Nette\Security\Authenticator::NotApproved`; the old name was removed (719dcf4d)
- **Renamed** `Nette\Security\User::MANUAL` → `Nette\Security\User::LogoutManual` (deprecated since 3.1.4); the old name was removed (7180b59c)
- **Renamed** `Nette\Security\User::INACTIVITY` → `Nette\Security\User::LogoutInactivity` (deprecated since 3.1.4); the old name was removed (7180b59c)
- **Renamed** `Nette\Security\Identity` → `Nette\Security\SimpleIdentity`, which no longer extends it (deprecated since 3.1.0); the old name still works as an alias (e6a4cf31)
- **Deprecated** `Nette\Security\Authenticator::IDENTITY_NOT_FOUND` (deprecated since 3.2.0): use `Nette\Security\Authenticator::IdentityNotFound`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\Authenticator::INVALID_CREDENTIAL` (deprecated since 3.2.0): use `Nette\Security\Authenticator::InvalidCredential`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\Authenticator::FAILURE` (deprecated since 3.2.0): use `Nette\Security\Authenticator::Failure`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\Authenticator::NOT_APPROVED` (deprecated since 3.2.0): use `Nette\Security\Authenticator::NotApproved`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\Authorizator::ALL` (deprecated since 3.2.0): use `Nette\Security\Authorizator::All`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\Authorizator::ALLOW` (deprecated since 3.2.0): use `Nette\Security\Authorizator::Allow`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\Authorizator::DENY` (deprecated since 3.2.0): use `Nette\Security\Authorizator::Deny`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\User::LOGOUT_MANUAL` (deprecated since 3.2.0): use `Nette\Security\User::LogoutManual`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\User::LOGOUT_INACTIVITY` (deprecated since 3.2.0): use `Nette\Security\User::LogoutInactivity`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\UserStorage::LOGOUT_MANUAL` (deprecated since 3.2.0): use `Nette\Security\User::LogoutManual`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\UserStorage::LOGOUT_INACTIVITY` (deprecated since 3.2.0): use `Nette\Security\User::LogoutInactivity`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\User::hasAuthenticator()` (deprecated since 3.0.2): use `Nette\Security\User::getAuthenticatorIfExists() !== null`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\User::hasAuthorizator()` (deprecated since 3.0.2): implement `Nette\Security\Voter` instead of `Nette\Security\Authorizator`; using the old name triggers E_USER_DEPRECATED (bd690f8e)
- **Deprecated** `Nette\Security\User::setAuthorizator()`: implement `Nette\Security\Voter` and add it with `Nette\Security\User::addVoter()` or register it as a service; using the old name triggers E_USER_DEPRECATED (b23bdbab)
- **Deprecated** `Nette\Security\User::getAuthorizator()`: implement `Nette\Security\Voter` instead of `Nette\Security\Authorizator`, or get the ACL as the service `Nette\Security\Permission`; using the old name triggers E_USER_DEPRECATED (b23bdbab)
- **Deprecated** `Nette\Security\User::getAuthorizatorIfExists()`: implement `Nette\Security\Voter` instead of `Nette\Security\Authorizator`, or get the ACL as the service `Nette\Security\Permission`; using the old name triggers E_USER_DEPRECATED (b23bdbab)
- **Deprecated** `Nette\Security\User::$id`: use `Nette\Security\User::getId()`; using the old name triggers E_USER_DEPRECATED (5feebae1)
- **Deprecated** `Nette\Security\User::$roles`: use `Nette\Security\User::getRoles()`; using the old name triggers E_USER_DEPRECATED (5feebae1)
- **Deprecated** `Nette\Security\User::$logoutReason`: use `Nette\Security\User::getLogoutReason()`; using the old name triggers E_USER_DEPRECATED (5feebae1)
- **Deprecated** `Nette\Security\User::$authenticator`: use `Nette\Security\User::getAuthenticator()` and `Nette\Security\User::setAuthenticator()`; using the old name triggers E_USER_DEPRECATED (5feebae1)
- **Deprecated** `Nette\Security\User::$authorizator`: implement `Nette\Security\Voter` and add it with `Nette\Security\User::addVoter()`; using the old name triggers E_USER_DEPRECATED (5feebae1)
- **Deprecated** `Nette\Security\User::$authenticatedRole`: there is no replacement, a logged-in user always has an identity, so the role is never used; the old name is silently deprecated (b23bdbab)
- **Deprecated** `$clearIdentity` of `Nette\Security\User::logout()`: call the method without it, the identity is always discarded; passing `false` triggers E_USER_DEPRECATED (992a2a16)
- **Deprecated** `Nette\Security\Role`: roles are plain string names and a voter reaches the user through `Nette\Security\Principal`; the old name is silently deprecated (fa97206d)
- **Deprecated** `Nette\Security\Authorizator` as the type of an application service: implement `Nette\Security\Voter` instead, or declare the return type `Nette\Security\Permission` when a factory method creates one; using it triggers E_USER_DEPRECATED when the container is compiled and when the `Nette\Security\User` service is created (b23bdbab)
- **Signature** `Nette\Security\User::__construct()`: the third parameter `?Nette\Security\Authorizator $authorizator` was replaced by a variadic `Nette\Security\Voter ...$voters`; `null` or an authorizator that is not a voter throws `TypeError`; `Nette\Security\Permission` is a voter (b23bdbab)
- **Signature** `Nette\Security\User::isAllowed()` is now `final` and `$privilege` is typed `string|\UnitEnum|null`; previously it was `mixed`; affects subclasses overriding it, which should become a `Nette\Security\Voter`, and callers passing another type (b23bdbab, 05286a9f)
- **Signature** `Nette\Security\User::getRoles()` is now `final`; affects subclasses overriding it; supply the roles through the identity (b23bdbab)
- **Signature** `Nette\Security\User::setAuthenticator()`: `$handler` is typed `Nette\Security\Authenticator` instead of `Nette\Security\IAuthenticator`; affects subclasses overriding it (719dcf4d)
- **Signature** `Nette\Security\IIdentity::getId()` now declares the return type `string|int`; affects every implementation (35e46aad)
- **Signature** `Nette\Security\IIdentity::getData()` is now a regular interface method returning `array` instead of a `@method` annotation; affects every implementation, which must declare it (e00a477a)
- **Signature** `Nette\Security\Permission::isAllowed()` is now `final` and `$role` is typed `?string`; a `Nette\Security\Role` object throws `TypeError`, pass its name; affects also subclasses overriding it, which should become a `Nette\Security\Voter` (fa97206d, b23bdbab)
- **Signature** `Nette\Security\Permission::getQueriedRole()` now declares the return type `?string`; previously it returned the `Nette\Security\Role` object passed to `Nette\Security\Permission::isAllowed()` (fa97206d)
- **Signature** `Nette\Security\Permission::getQueriedResource()` now declares the return type `?string` and returns the name of the resource; previously it returned the `Nette\Security\Resource` object passed to `Nette\Security\Permission::isAllowed()`; an assertion that reads data of the object should become a `Nette\Security\Voter` (fa97206d)
- **Changed** `Nette\Security\User::getIdentity()` now returns `null` whenever the user is not logged in, except in the handlers of `Nette\Security\User::$onLoggedOut`; previously it returned the identity also after logout or expiration and the guest identity to a visitor; use `Nette\Security\User::getExpiredId()` for an expired login (992a2a16)
- **Changed** `Nette\Security\User::getId()` now returns `null` whenever the user is not logged in, except in the handlers of `Nette\Security\User::$onLoggedOut`; previously it returned the ID also after logout or expiration and the ID of the guest identity to a visitor; a comparison with an ID that may be `null` then matches for a visitor, check `Nette\Security\User::isLoggedIn()` first or use `Nette\Security\Principal::hasId()` in a voter (992a2a16)
- **Changed** `Nette\Security\User::logout()` now always discards the identity and passes `true` to `Nette\Security\UserStorage::clearAuthentication()`; previously it did so only with `$clearIdentity` or when `Nette\Security\User::$persistIdentity` was disabled (992a2a16)
- **Changed** `Nette\Security\User::login()` now throws `Nette\InvalidStateException` for a `Nette\Security\TokenIdentity`, passed to it or returned by the authenticator; previously the token became the identity for the rest of the request; log in with the real identity and return the token from `Nette\Security\IdentityHandler::sleepIdentity()` (c709e1de)
- **Changed** `Nette\Security\User::getRoles()` now throws `Nette\InvalidStateException` when the identity returns a role that is not a string, e.g. a `Nette\Security\Role` object, and leaves out an empty string; previously the roles were returned as they were; also affects `Nette\Security\User::isInRole()` and `Nette\Security\User::isAllowed()` (fa97206d, 79e7a67d)
- **Changed** `Nette\Security\User::isAllowed()` now returns `false` for a role or a resource that the `Nette\Security\Permission` added as a voter does not know, unless another voter allows it; its denials for all roles hold for an unknown role too, and those for all resources for an unknown resource; previously it threw `Nette\InvalidStateException`, or `TypeError` for an object that is not a `Nette\Security\Resource`; `Nette\Security\Permission::isAllowed()` still throws (b23bdbab)
- **Changed** `Nette\Security\User::getAuthorizator()` now throws `Nette\InvalidStateException` and `Nette\Security\User::getAuthorizatorIfExists()` returns `null` when the ACL is a `Nette\Security\Permission` service, including the one configured in the section `security`, because it is added as a voter; previously they returned it; get `Nette\Security\Permission` from the container (b23bdbab)
- **Changed** `Nette\Security\Authorizator::isAllowed()` called by `Nette\Security\User::isAllowed()` now receives the name of the resource instead of the `Nette\Security\Resource` object, and for any other object it is not called and the access is not allowed; previously it received the object; affects implementations accepting objects, which should become a `Nette\Security\Voter` (b23bdbab)
- **Changed** `Nette\Security\Permission::isAllowed()` now gives a rule of the role itself precedence over the rules it inherits, on any resource, and any role precedence over all its ancestors; previously an inherited rule for a more specific resource won; a rule for all roles still wins on a more specific resource; affects ACLs combining inheritance of roles with `Nette\Security\Permission::deny()`; the queries answered differently trigger E_USER_DEPRECATED since 3.2.9 (a1afd4fc)
- **Changed** `Nette\Security\Permission::removeDeny()` called without arguments now keeps the privileges allowed to all roles on all resources; previously it removed them as well; remove them with `Nette\Security\Permission::removeAllow()` called with the privilege, as in `removeAllow(null, null, 'view')` (87e484f6)
- **Changed** `Nette\Security\Permission::removeAllow()` called without arguments now keeps the privileges denied to all roles on all resources, so they stay denied after another `Nette\Security\Permission::allow()`; previously, when everything had been allowed, it removed them as well; remove them with `Nette\Security\Permission::removeDeny()` called with the privilege, as in `removeDeny(null, null, 'edit')` (87e484f6)
- **Changed** `Nette\Security\Permission::allow()` now throws `Nette\InvalidArgumentException` for an empty array of privileges; previously it meant all privileges; also affects `Nette\Security\Permission::deny()`, `Nette\Security\Permission::removeAllow()` and `Nette\Security\Permission::removeDeny()`; pass `null` for all privileges, or do not call the method when there is none; reported by E_USER_DEPRECATED since 3.2.10 (05842c37)
- **Changed** `Nette\Security\Permission::deny()` called with only `$assertion` now leaves the default as it was when the assertion fails, so everything stays denied unless `Nette\Security\Permission::allow()` was called without arguments before; previously it allowed everything to everyone, also after `Nette\Security\Permission::removeAllow()` called without arguments; reported by E_USER_DEPRECATED since 3.2.10 (e72e2f74)
- **Changed** `Nette\Security\User::setAuthenticator()` now discards the identity loaded before, so the next read passes it through `Nette\Security\IdentityHandler::wakeupIdentity()` of the new authenticator; previously the loaded identity was kept until the end of the request (4aa3a211)
- **Changed** `Nette\Security\SimpleIdentity::__get()` now throws `Nette\MemberAccessException` when reading a data key that is not set; previously it returned `null` and silently created the key, so `$identity->items[] = $item` on an unset key no longer works; use `??` for a key that may be missing (e7107916)
- **Changed** `Nette\Security\SimpleIdentity::setRoles()` now throws `Nette\InvalidArgumentException` for a role that is neither a string nor a case of a string-backed enum, leaves out empty strings and reindexes the array; previously the roles were stored as they were; also affects `Nette\Security\SimpleIdentity::__construct()` (79e7a67d)
- **Changed** `Nette\Security\SimpleIdentity` now serializes through `__serialize()`, which leaves out private properties of a subclass; previously they were stored in the session; affects subclasses with private properties, which must extend `__serialize()` and `__unserialize()` or make the properties protected; identities stored by 3.x are still restored (6767b317)
- **Changed** `Nette\Security\SimpleIdentity` now defines `__serialize()` and `__unserialize()`, so PHP no longer calls `__sleep()` and `__wakeup()` of a subclass; previously it called them; affects subclasses defining them (6767b317)
- **Changed** `Nette\Bridges\SecurityHttp\CookieStorage::setCookieParameters()` now throws `ValueError` when `$sameSite` is a string other than `'Lax'`, `'Strict'` or `'None'`, e.g. `'lax'`; previously any string was accepted (5cd365c8)
- **Config** `security.authentication.persistIdentity` now accepts only `false`; previously the identity was kept unless it was disabled, and `true` now throws `Nette\DI\InvalidConfigurationException`; delete the key (992a2a16)
- **Config** `security.rules` now refuses an empty array inside a rule and a rule without any item; previously an empty array of privileges and a rule without items meant all of them; write `null`, or leave the item out (05842c37)
- **Config** `@nette.authenticator`: the service alias was removed; use `@security.authenticator` (dd882fff)
- **Config** `@nette.authorizator`: the service alias was removed; use `@security.authorizator` (dd882fff)
- **Config** `@nette.userStorage`: the service alias was removed; use `@security.userStorage` (dd882fff)
- **Config** `@user`: the service alias was removed; use `@security.user` (dd882fff)

## 3.2.10

- **Deprecated** `Nette\Security\IdentityHandler::getGuestIdentity()`: there is no replacement, the role of a visitor is set by `Nette\Security\User::$guestRole`; returning an identity from it triggers E_USER_DEPRECATED (7d85da87)
- **Signature** `Nette\Security\User::$persistIdentity` is now typed `?bool` and its default value is `null`; previously `bool` and `true`; `null` keeps the identity as `true` does and reports where it is read; affects code reading the property and subclasses redeclaring it (e0ce8ec0)
- **Changed** `Nette\Security\User::getIdentity()` now triggers `E_USER_DEPRECATED`, once for each place in the application, when it returns the identity of a user who is no longer logged in and `Nette\Security\User::$persistIdentity` is not set; version 4.0 returns `null` there; previously nothing was reported; the returned value is unchanged; also affects `Nette\Security\User::getId()`; set `security: authentication: persistIdentity: false` to get `null` now, or `true` to keep the identity without the notice (e0ce8ec0)
- **Changed** `Nette\Security\User::setExpiration()` now passes to `Nette\Security\UserStorage::setExpiration()` only its own `$clearIdentity` argument; previously it passed `true` also when `Nette\Security\User::$persistIdentity` had been disabled before the call; the identity of an expired login then stays in the storage and `Nette\Security\User::getIdentity()` only hides it; pass `clearIdentity: true` to have it deleted (047c1bf1)
- **Changed** `Nette\Security\User::getLogoutReason()` with `Nette\Bridges\SecurityHttp\SessionStorage` now returns the reason until the next login even when the identity was deleted on logout or expiration; previously it returned `null` from the next request on; affects code that relies on it to report the logout only once (974c2316)
- **Changed** `Nette\Security\Permission::allow()` now triggers `E_USER_DEPRECATED` for an empty array of privileges, which means all privileges; previously nothing was reported; the added rule is unchanged; version 4.0 throws an exception; also affects `Nette\Security\Permission::deny()`, `Nette\Security\Permission::removeAllow()` and `Nette\Security\Permission::removeDeny()`; pass `null` for all privileges, or do not call the method when there is none (e4571f5f)
- **Changed** `Nette\Security\Permission::deny()` called with only `$assertion` now triggers `E_USER_DEPRECATED` unless `Nette\Security\Permission::allow()` was called without arguments before; such a rule allows everything to everyone when the assertion fails, version 4.0 keeps it denied; previously nothing was reported; the returned answers are unchanged; also affects `Nette\Security\Permission::removeAllow()` called without arguments after both of them (9516b931)
- **Changed** `Nette\Bridges\SecurityHttp\SessionStorage::saveAuthentication()` now throws `Nette\InvalidStateException` in a session opened with the option `readAndClose`; previously the login was lost silently; also affects `Nette\Bridges\SecurityHttp\SessionStorage::clearAuthentication()`, after which the user stayed logged in, and thus `Nette\Security\User::login()` and `Nette\Security\User::logout()`; turn the option off where users log in and out (7f563ecb)
- **Changed** `Nette\Bridges\SecurityHttp\SessionStorage::getState()` now returns a logged-out user when the expiration set by `Nette\Security\User::setExpiration()` was over already at login, e.g. `'midnight'`; previously such a login never expired; pass a time in the future (bfe13dba)
- **Changed** `Nette\Security\User` now reads the state again after `Nette\Bridges\SecurityHttp\SessionStorage::setNamespace()`, or after the same method of a custom storage that has also `getNamespace()`; previously, when the state had been read before the switch, the user of the former namespace stayed logged in until `Nette\Security\User::refreshStorage()` was called, which is no longer needed; affects code that checks the login before the switch and relies on it afterwards; switch the namespace first (06f4cc5a)

## 3.2.9

- **Changed** `Nette\Security\Permission::isAllowed()` now triggers `E_USER_DEPRECATED`, once for each role, resource and privilege, when a rule inherited from a parent role decides the query and version 4.0, where a rule of the role itself takes precedence over the inherited ones on any resource, answers it differently; previously nothing was reported; the returned value is unchanged; add an explicit `Nette\Security\Permission::allow()` or `Nette\Security\Permission::deny()` for that role, resource and privilege to get the same answer in both versions (a525a201)
- **Changed** `Nette\Security\Permission::getRoles()` now returns a role with an integer-like name such as `'123'` as a string; previously it returned it as an int; affects strict comparison (405c103c)
- **Changed** `Nette\Security\Permission::getRoleParents()` now returns a role with an integer-like name such as `'123'` as a string; previously it returned it as an int; affects strict comparison (405c103c)
- **Changed** `Nette\Security\Permission::getResources()` now returns a resource with an integer-like name such as `'123'` as a string; previously it returned it as an int; affects strict comparison (405c103c)

## 3.2.8

- **Changed** `Nette\Bridges\SecurityHttp\CookieStorage::getState()` now returns the cookie token as a `Nette\Security\TokenIdentity`, which has no roles and no data and throws `Nette\NotSupportedException` when they are read; previously it returned a `Nette\Security\SimpleIdentity` with the token as its id; exchange the token for the real identity in `Nette\Security\IdentityHandler::wakeupIdentity()` (3d2c6747)
- **Changed** `Nette\Security\User` now throws `Nette\InvalidStateException` when it loads the stored state and the identity is still a `Nette\Security\TokenIdentity`, i.e. the authenticator does not implement `Nette\Security\IdentityHandler` or its `wakeupIdentity()` does not exchange the token; previously the token became the identity of the logged-in user; affects applications using `Nette\Bridges\SecurityHttp\CookieStorage` (3d2c6747)

## 3.2.6

- **Changed** `Nette\Security\Permission::getQueriedRole()` now returns `null` when called before the first `Nette\Security\Permission::isAllowed()` call; previously it threw an `Error` about an uninitialized property (676e4c0d)
- **Changed** `Nette\Security\Permission::getQueriedResource()` now returns `null` when called before the first `Nette\Security\Permission::isAllowed()` call; previously it threw an `Error` about an uninitialized property (676e4c0d)
- **Changed** `Nette\Security\SimpleAuthenticator::verifyPassword()` now verifies a stored password that matches the crypt format (`$ident$` followed by 20 or more characters) with `password_verify()`; previously every stored password was compared literally, so a plain-text password of that shape no longer authenticates (6cad44db)

## 3.2.5

- **Changed** `Nette\Security\Identity::setId()` now converts to int only a string of plain digits without a leading zero; a numeric string with a sign, decimal point, whitespace or exponent stays a string; also affects `Nette\Security\SimpleIdentity`, which inherits the method (50ce3c4b)

## 3.2.4

- **Signature** `Nette\Security\User::setExpiration()` now declares the return type `static`; affects subclasses overriding it (25091e96)
- **Signature** `Nette\Security\Identity::__construct()`: `$id` is now typed `string|int` and `$roles` `string|array|null`; another type throws `TypeError` (25091e96, bf1170e7)
- **Changed** `Nette\Security\User::getRoles()` now returns an empty array when the identity returns no roles; previously it fell back to `Nette\Security\User::$authenticatedRole` (25091e96)

## 3.2.1

- **Renamed** `$user` → `$username` of `Nette\Security\Authenticator::authenticate()`; the old name was removed; affects named arguments and implementations (6e19bf60)
- **Renamed** `$user` → `$username` of `Nette\Security\User::login()`; the old name was removed; affects named arguments (6e19bf60)

## 3.2.0

- **Removed** `Nette\Security\IUserStorage` (deprecated since 3.1.0): implement `Nette\Security\UserStorage`; the old name was removed (590b965c)
- **Removed** `Nette\Security\IUserStorage::CLEAR_IDENTITY`: pass `true` as the second argument of `Nette\Security\User::setExpiration()` (590b965c)
- **Replaced** `Nette\Security\IUserStorage::isAuthenticated()` with `Nette\Security\UserStorage::getState()`, which returns `[bool $authenticated, ?Nette\Security\IIdentity $identity, ?int $logoutReason]` (590b965c)
- **Replaced** `Nette\Security\IUserStorage::getIdentity()` with `Nette\Security\UserStorage::getState()`, which returns `[bool $authenticated, ?Nette\Security\IIdentity $identity, ?int $logoutReason]` (590b965c)
- **Replaced** `Nette\Security\IUserStorage::getLogoutReason()` with `Nette\Security\UserStorage::getState()`, which returns `[bool $authenticated, ?Nette\Security\IIdentity $identity, ?int $logoutReason]` (590b965c)
- **Replaced** `Nette\Security\IUserStorage::setAuthenticated()` with `Nette\Security\UserStorage::saveAuthentication()` and `Nette\Security\UserStorage::clearAuthentication()`, which store the identity and the authenticated flag in one call (590b965c)
- **Replaced** `Nette\Security\IUserStorage::setIdentity()` with `Nette\Security\UserStorage::saveAuthentication()`, which stores the identity and the authenticated flag in one call (590b965c)
- **Replaced** `Nette\Security\IUserStorage::setExpiration()` with `Nette\Security\UserStorage::setExpiration()`, whose second parameter is a plain `bool $clearIdentity` instead of a bit flag (590b965c)
- **Renamed** `Nette\Security\IUserStorage::MANUAL` → `Nette\Security\User::LogoutManual`; the old name was removed (590b965c)
- **Renamed** `Nette\Security\IUserStorage::INACTIVITY` → `Nette\Security\User::LogoutInactivity`; the old name was removed (590b965c)
- **Renamed** `Nette\Security\UserStorage::LogoutManual` → `Nette\Security\User::LogoutManual`; the old name was removed (151890b8)
- **Renamed** `Nette\Security\UserStorage::LogoutInactivity` → `Nette\Security\User::LogoutInactivity`; the old name was removed (151890b8)
- **Deprecated** `Nette\Security\Authenticator::IDENTITY_NOT_FOUND`: use `Nette\Security\Authenticator::IdentityNotFound` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\Authenticator::INVALID_CREDENTIAL`: use `Nette\Security\Authenticator::InvalidCredential` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\Authenticator::FAILURE`: use `Nette\Security\Authenticator::Failure` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\Authenticator::NOT_APPROVED`: use `Nette\Security\Authenticator::NotApproved` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\Authorizator::ALL`: use `Nette\Security\Authorizator::All` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\Authorizator::ALLOW`: use `Nette\Security\Authorizator::Allow` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\Authorizator::DENY`: use `Nette\Security\Authorizator::Deny` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\User::LOGOUT_MANUAL`: use `Nette\Security\User::LogoutManual` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\User::LOGOUT_INACTIVITY`: use `Nette\Security\User::LogoutInactivity` (alias since 3.1.8); the old name is silently deprecated (fe89d526)
- **Deprecated** `Nette\Security\UserStorage::LOGOUT_MANUAL`: use `Nette\Security\User::LogoutManual`; the old name is silently deprecated (151890b8)
- **Deprecated** `Nette\Security\UserStorage::LOGOUT_INACTIVITY`: use `Nette\Security\User::LogoutInactivity`; the old name is silently deprecated (151890b8)
- **Signature** `Nette\Security\User::getAuthenticator()`: the deprecated `$throw` parameter was removed and the return type is no longer nullable, so the method always throws when no authenticator is set; use `Nette\Security\User::getAuthenticatorIfExists()` to get `null` (b87b3e7c)
- **Signature** `Nette\Security\User::getAuthorizator()`: the deprecated `$throw` parameter was removed and the return type is no longer nullable, so the method always throws when no authorizator is set; use `Nette\Security\User::getAuthorizatorIfExists()` to get `null` (b87b3e7c)
- **Signature** `Nette\Security\User::__construct()`: the first parameter is now a required `Nette\Security\UserStorage $storage`; the former `$legacyStorage` and the former fourth parameter `$storage` are gone (590b965c)
- **Signature** `Nette\Security\User::getStorage()` now declares the return type `Nette\Security\UserStorage`; previously it declared none and could return an `Nette\Security\IUserStorage` (590b965c)
- **Signature** `Nette\Security\User::setExpiration()`: `$expire` is typed `?string` and `$clearIdentity` is a `bool` defaulting to `false`; previously it also accepted an int flag and `null` (590b965c)
- **Signature** `Nette\Security\Authorizator::isAllowed()`: all three parameters are now typed `?string`; affects every implementation of the interface (e843379f)
- **Signature** `Nette\Security\Permission::setRule()` now returns `void`; previously it returned `$this` and could be chained; affects subclasses overriding it (e843379f)
- **Signature** native PHP 8 types were added throughout the package; affects implementations, subclasses overriding a member and callers passing `null`: `Nette\Security\Passwords::__construct()`, `Nette\Security\Permission::addRole()`, `Nette\Security\Permission::addResource()`, `Nette\Security\Permission::allow()`, `Nette\Security\Permission::deny()`, `Nette\Security\Permission::removeAllow()`, `Nette\Security\Permission::removeDeny()`, `Nette\Security\Permission::isAllowed()`, `Nette\Security\User::login()`, `Nette\Security\User::setAuthenticator()`, `Nette\Security\User::setAuthorizator()`, `Nette\Security\User::$guestRole`, `Nette\Security\User::$authenticatedRole`, `Nette\Security\User::$onLoggedIn`, `Nette\Security\User::$onLoggedOut`, `Nette\Security\Identity::setId()`, `Nette\Security\Identity::setRoles()` (e843379f, dc329d35)
- **Changed** `Nette\Security\User::setExpiration()` now silently ignores a third argument; previously it was merged into `$clearIdentity` and triggered `E_USER_DEPRECATED` (b87b3e7c)
- **Changed** `Nette\Security\User::setExpiration()` now throws `TypeError` when `$expire` is neither a string nor `null`; previously it only triggered `E_USER_DEPRECATED` (e843379f)
- **Changed** `Nette\Security\Passwords`, `Nette\Security\Permission`, `Nette\Security\SimpleAuthenticator`, `Nette\Security\Identity`, `Nette\Bridges\SecurityHttp\SessionStorage`, `Nette\Bridges\SecurityHttp\CookieStorage` and `Nette\Bridges\SecurityTracy\UserPanel` no longer use `Nette\SmartObject`; access to an undefined member raises a plain PHP error instead of `Nette\MemberAccessException` (0e93577e)

## 3.1.8

- **Renamed** `Nette\Security\Authenticator::IDENTITY_NOT_FOUND` → `Nette\Security\Authenticator::IdentityNotFound`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\Authenticator::INVALID_CREDENTIAL` → `Nette\Security\Authenticator::InvalidCredential`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\Authenticator::FAILURE` → `Nette\Security\Authenticator::Failure`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\Authenticator::NOT_APPROVED` → `Nette\Security\Authenticator::NotApproved`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\Authorizator::ALL` → `Nette\Security\Authorizator::All`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\Authorizator::ALLOW` → `Nette\Security\Authorizator::Allow`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\Authorizator::DENY` → `Nette\Security\Authorizator::Deny`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\User::LOGOUT_MANUAL` → `Nette\Security\User::LogoutManual`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\User::LOGOUT_INACTIVITY` → `Nette\Security\User::LogoutInactivity`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\UserStorage::LOGOUT_MANUAL` → `Nette\Security\UserStorage::LogoutManual`; the old name still works as an alias (caadca87)
- **Renamed** `Nette\Security\UserStorage::LOGOUT_INACTIVITY` → `Nette\Security\UserStorage::LogoutInactivity`; the old name still works as an alias (caadca87)

## 3.1.6

- **Renamed** `$userlist` → `$passwords` of `Nette\Security\SimpleAuthenticator::__construct()`; the old name was removed; affects named arguments (3562c803)
- **Renamed** `$usersRoles` → `$roles` of `Nette\Security\SimpleAuthenticator::__construct()`; the old name was removed; affects named arguments (3562c803)
- **Renamed** `$usersData` → `$data` of `Nette\Security\SimpleAuthenticator::__construct()`; the old name was removed; affects named arguments (3562c803)
- **Signature** `Nette\Security\SimpleAuthenticator::authenticate()`: `$username` is typed `string` and `$password` is required; the `array $credentials` call form was removed and no longer triggers `E_USER_DEPRECATED`, it throws `TypeError` (ec010e7d)

## 3.1.4

- **Renamed** `Nette\Security\User::MANUAL` → `Nette\Security\User::LOGOUT_MANUAL`; the old name is silently deprecated (9127bfef)
- **Renamed** `Nette\Security\User::INACTIVITY` → `Nette\Security\User::LOGOUT_INACTIVITY`; the old name is silently deprecated (9127bfef)
- **Signature** `Nette\Security\User::setExpiration()`: the second parameter is now `$clearIdentity` and takes a bool; pass `true` instead of `Nette\Security\IUserStorage::CLEAR_IDENTITY`; the named argument `flags:` no longer exists (6e23b318)

## 3.1.3

- **Changed** `Nette\Bridges\SecurityHttp\CookieStorage::saveAuthentication()` now throws `LogicException` when the identity id is shorter than 13 characters; previously it stored the cookie (d7d9beec)
- **Changed** `Nette\Bridges\SecurityHttp\CookieStorage::getState()` now reports an unauthenticated state for a cookie shorter than 13 characters; previously it restored the identity (d7d9beec)
- **Changed** `Nette\Security\User::$onLoggedOut` handlers are invoked after the state is cleared, so `Nette\Security\User::isLoggedIn()` returns `false` inside them; previously it returned `true` (817ee98a)
- **Changed** `Nette\Security\User::login()` now forwards all its arguments to `Nette\Security\Authenticator::authenticate()`; previously only the user name and the password were passed (5d68727d)
- **Changed** `Nette\Security\User::$onLoggedIn` now defaults to `[]` and is invoked through `Nette\Utils\Arrays::invoke()`; assigning `null` to it previously did nothing and now throws `TypeError` when the event fires (12df4f17)
- **Changed** `Nette\Security\User::$onLoggedOut` now defaults to `[]` and is invoked through `Nette\Utils\Arrays::invoke()`; assigning `null` to it previously did nothing and now throws `TypeError` when the event fires (12df4f17)

## 3.1.2

- **Config** `security.userStorage` is now a `Nette\Security\UserStorage` service created by `Nette\Bridges\SecurityHttp\SessionStorage`; the previous service of type `Nette\Security\IUserStorage` backed by `Nette\Http\UserStorage` moved to `security.legacyUserStorage` (3537b70e)

## 3.1.0

- **Removed** `Nette\Security\IAuthenticator::authenticate()`: implement `Nette\Security\Authenticator::authenticate()`; the declaration remains on the old interface only as a `@method` annotation (5db5f804)
- **Removed** `Nette\Security\Passwords::hash()` in its static v2.x call form taking `$options`: create an instance and pass the algorithm and the options to the constructor (a602c887)
- **Removed** `Nette\Security\Passwords::needsRehash()` in its static v2.x call form taking `$options`: create an instance and pass the algorithm and the options to the constructor (a602c887)
- **Replaced** `Nette\Security\IAuthenticator` with `Nette\Security\Authenticator`: implement `authenticate(string $user, string $password)` instead of `authenticate(array $credentials)`; the old interface is silently deprecated (5db5f804)
- **Replaced** `Nette\Security\IUserStorage` with `Nette\Security\UserStorage`: implement `saveAuthentication()`, `clearAuthentication()`, `getState()` and `setExpiration()` instead of `setIdentity()`, `getIdentity()`, `setAuthenticated()`, `isAuthenticated()` and `getLogoutReason()`; the old interface is silently deprecated (9986f15d)
- **Renamed** `Nette\Security\IAuthorizator` → `Nette\Security\Authorizator`; the old name still works as an alias (3f209f10)
- **Renamed** `Nette\Security\IResource` → `Nette\Security\Resource`; the old name still works as an alias (3f209f10)
- **Renamed** `Nette\Security\IRole` → `Nette\Security\Role`; the old name still works as an alias (3f209f10)
- **Renamed** `Nette\Security\Identity` → `Nette\Security\SimpleIdentity`; the old name is silently deprecated (e13731cc)
- **Deprecated** `security.roles`: build the `Nette\Security\Authorizator` service yourself; using the key triggers `E_USER_DEPRECATED` (cbd4e8c3)
- **Deprecated** `security.resources`: build the `Nette\Security\Authorizator` service yourself; using the key triggers `E_USER_DEPRECATED` (cbd4e8c3)
- **Signature** `Nette\Security\SimpleAuthenticator::authenticate()` takes `string $username, string $password` instead of `array $credentials`; the array form still works but triggers `E_USER_DEPRECATED` (7491dd1e)
- **Signature** `Nette\Security\User::__construct()`: the first parameter is now the optional `$legacyStorage` for a legacy `Nette\Security\IUserStorage` and a `Nette\Security\UserStorage` is passed as the fourth parameter `$storage`; with neither the constructor throws `Nette\InvalidStateException` (9986f15d)
- **Signature** `Nette\Security\User::getStorage()` no longer declares a return type; it returns a `Nette\Security\UserStorage` or an `Nette\Security\IUserStorage` depending on the configured storage (9986f15d)
- **Changed** `Nette\Security\Identity::setId()` now throws `Nette\InvalidArgumentException` when the id is neither a string nor an int; previously any type was accepted (ff9770d8)

## 3.0.5

- **Config** `security.debugger`: when the key is not set, the panel is registered according to the presence of a `Tracy\Bar` service in the container; previously it followed whether `Tracy\IBarPanel` was available (248ac3a6)

## 3.0.2

- **Deprecated** `Nette\Security\User::hasAuthenticator()`: use `Nette\Security\User::getAuthenticatorIfExists() !== null`; the old name is silently deprecated (f18cf84a)
- **Deprecated** `Nette\Security\User::hasAuthorizator()`: use `Nette\Security\User::getAuthorizatorIfExists() !== null`; the old name is silently deprecated (f18cf84a)

## 3.0.1

- **Removed** `Nette\Security\IUserStorage::BROWSER_CLOSED`: there is no replacement (0cab335e)
- **Removed** `Nette\Security\User::BROWSER_CLOSED`: there is no replacement (0cab335e)
- **Removed** `Nette\Security\Passwords::BCRYPT_COST`: pass the cost in the constructor options (0cab335e)
- **Replaced** `Nette\Security\Passwords::hash()` with an instance method: construct `Nette\Security\Passwords` with the algorithm and the options and call `hash($password)`; the method is no longer static and no longer takes `$options` (e0da0108)
- **Replaced** `Nette\Security\Passwords::needsRehash()` with an instance method: construct `Nette\Security\Passwords` with the algorithm and the options and call `needsRehash($hash)`; the method is no longer static and no longer takes `$options` (e0da0108)
- **Replaced** `Nette\Security\Passwords::verify()` with an instance method: construct `Nette\Security\Passwords` and call `verify($password, $hash)`; the method is no longer static (e0da0108)
- **Signature** `Nette\Security\IAuthenticator::authenticate()` now declares the return type `Nette\Security\IIdentity`; affects every implementation, which may no longer return `null` (84024f61)
- **Signature** `Nette\Security\IUserStorage::setExpiration()`: the first parameter was renamed from `$time` to `$expire` and is typed `?string`; affects implementations and named arguments (1d69f824)
- **Signature** `Nette\Security\IUserStorage::setIdentity()`: `$identity` is typed `?Nette\Security\IIdentity` and lost its default value; affects implementations (84024f61)
- **Signature** `Nette\Security\Identity::__construct()`: `$data` is typed `iterable`; another type throws `TypeError` (84024f61)
- **Signature** `Nette\Security\User::login()`: the first parameter is required and `$password` is typed `string`; previously both defaulted to `null` (5c4065cb)
- **Signature** `Nette\Security\User::getAuthenticator()`: the `$throw` parameter was removed and the return type is `?Nette\Security\IAuthenticator`; passing an argument triggers `E_USER_DEPRECATED`; use `Nette\Security\User::hasAuthenticator()` to test for a handler (e041dca8)
- **Signature** `Nette\Security\User::getAuthorizator()`: the `$throw` parameter was removed and the return type is `?Nette\Security\IAuthorizator`; passing an argument triggers `E_USER_DEPRECATED`; use `Nette\Security\User::hasAuthorizator()` to test for a handler (e041dca8)
- **Signature** `Nette\Security\User::setExpiration()`: the third parameter `$clearIdentity` was removed and the second parameter `$flags` must be an int; pass `Nette\Security\IUserStorage::CLEAR_IDENTITY` instead of `true` (84ada184)
- **Signature** `Nette\Security\User::getAuthenticator()`, `Nette\Security\User::getAuthorizator()`, `Nette\Security\User::getIdentity()`, `Nette\Security\User::getLogoutReason()`, `Nette\Security\User::getStorage()`, `Nette\Security\User::isInRole()`, `Nette\Security\User::isLoggedIn()` and `Nette\Security\User::logout()` are now `final`; affects subclasses overriding them (c7cc80bb)
- **Signature** native PHP 7.1 scalar and return types were added throughout the package; affects implementations, subclasses overriding a member and callers passing `null`: `Nette\Security\IAuthorizator::isAllowed()`, `Nette\Security\IIdentity::getRoles()`, `Nette\Security\IResource::getResourceId()`, `Nette\Security\IRole::getRoleId()`, `Nette\Security\IUserStorage::getIdentity()`, `Nette\Security\IUserStorage::isAuthenticated()`, `Nette\Security\IUserStorage::setAuthenticated()`, `Nette\Security\IUserStorage::getLogoutReason()`, `Nette\Security\Identity::__get()`, `Nette\Security\Identity::__set()`, `Nette\Security\Identity::__isset()`, `Nette\Security\Permission::addRole()`, `Nette\Security\Permission::addResource()`, `Nette\Security\Permission::allow()`, `Nette\Security\Permission::deny()`, `Nette\Security\Permission::setRule()`, `Nette\Security\Permission::roleInheritsFrom()`, `Nette\Security\Permission::resourceInheritsFrom()`, `Nette\Security\User::isInRole()`, `Nette\Bridges\SecurityTracy\UserPanel::getTab()`, `Nette\Bridges\SecurityTracy\UserPanel::getPanel()` (84024f61)
- **Changed** `Nette\Security\User::setExpiration()` triggers `E_USER_DEPRECATED` when `$expire` is neither a string nor `null`; previously any type was accepted (5c4065cb)
- **Changed** `Nette\Security\Passwords` now hashes with `PASSWORD_DEFAULT`; previously it always used bcrypt, so the resulting hash may be longer than 60 characters and the database column may need widening; pass `PASSWORD_BCRYPT` to the constructor to keep the previous algorithm (7c6b5d71)
- **Changed** `Nette\Security\Passwords::hash()` reports an out-of-range `cost` option with the `Nette\InvalidStateException` raised from `password_hash()`; previously it checked the range itself and threw `Nette\InvalidArgumentException` (e0da0108)
- **Config** `security.debugger` defaults to whether `Tracy\IBarPanel` is available; previously it defaulted to `true`, so without Tracy installed the panel is no longer registered (a07f0133)
