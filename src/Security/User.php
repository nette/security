<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use Nette;
use Nette\Utils\Arrays;
use function func_get_args, is_string, sprintf;


/**
 * User authentication and authorization.
 * @property-read bool $loggedIn
 * @property-read ?IIdentity $identity
 * @property-deprecated string|int|null $id
 * @property-deprecated list<string> $roles
 * @property-deprecated ?int $logoutReason
 * @property-deprecated Authenticator $authenticator
 * @property-deprecated Authorizator $authorizator
 */
class User
{
	use Nette\SmartObject;

	/** Log-out reason */
	public const
		LogoutManual = 1,
		LogoutInactivity = 2;

	#[\Deprecated('use User::LogoutManual', since: '3.2')]
	public const LOGOUT_MANUAL = self::LogoutManual;

	#[\Deprecated('use User::LogoutInactivity', since: '3.2')]
	public const LOGOUT_INACTIVITY = self::LogoutInactivity;

	/** role of a user who is not logged in */
	public string $guestRole = 'guest';

	/** default role for authenticated user without own identity */
	public string $authenticatedRole = 'authenticated';

	/** @var array<callable(static): void>  Occurs when the user is successfully logged in */
	public array $onLoggedIn = [];

	/** @var array<callable(static): void>  Occurs when the user is logged out */
	public array $onLoggedOut = [];

	private ?IIdentity $identity = null;

	/** namespace of the storage the state was read from, null when it has not been read */
	private ?string $loaded = null;

	/** the one being logged out, for the handlers of $onLoggedOut */
	private ?IIdentity $leavingIdentity = null;
	private ?int $logoutReason = null;


	public function __construct(
		private readonly UserStorage $storage,
		private ?Authenticator $authenticator = null,
		private ?Authorizator $authorizator = null,
	) {
	}


	final public function getStorage(): UserStorage
	{
		return $this->storage;
	}


	/********************* Authentication ****************d*g**/


	/**
	 * Authenticates the user. Accepts username and password, or an IIdentity directly.
	 * @param  string|IIdentity  $username  username or identity
	 * @throws AuthenticationException if authentication was not successful
	 */
	public function login(
		string|IIdentity $username,
		#[\SensitiveParameter]
		?string $password = null,
	): void
	{
		$this->logout();
		$identity = $username instanceof IIdentity
			? $username
			: $this->getAuthenticator()->authenticate(...func_get_args());
		if ($identity instanceof TokenIdentity) {
			throw new Nette\InvalidStateException('TokenIdentity is only for the user storage, log in with the identity the token belongs to.');
		}

		$this->storage->saveAuthentication($this->authenticator instanceof IdentityHandler
			? $this->authenticator->sleepIdentity($identity)
			: $identity);
		$this->identity = $identity;
		$this->logoutReason = null;
		Arrays::invoke($this->onLoggedIn, $this);
	}


	/**
	 * Logs out the user from the current session and discards the identity.
	 * @param  bool  $clearIdentity  deprecated, the identity is always discarded
	 */
	final public function logout(bool $clearIdentity = true): void
	{
		if (!$clearIdentity) {
			trigger_error('User::logout() always discards the identity, parameter $clearIdentity is deprecated.', E_USER_DEPRECATED);
		}

		try {
			$this->loadStoredData();
		} finally { // even when wakeupIdentity() fails
			$leaving = $this->identity;
			$this->identity = null;
			[$authenticated, $identity] = $this->storage->getState();
			// the storage may also hold an authentication vetoed by wakeupIdentity() or the identity of an expired login
			if ($leaving || $authenticated || $identity) {
				$this->storage->clearAuthentication(true);
				$this->logoutReason = self::LogoutManual;
			}
		}

		if ($leaving) {
			$this->leavingIdentity = $leaving;
			try {
				Arrays::invoke($this->onLoggedOut, $this);
			} finally {
				$this->leavingIdentity = null;
			}
		}
	}


	/**
	 * Checks whether the user is authenticated.
	 */
	final public function isLoggedIn(): bool
	{
		$this->loadStoredData();
		return $this->identity !== null;
	}


	/**
	 * Returns the identity of the logged-in user, or null. The handlers of $onLoggedOut still get the one being logged out.
	 */
	final public function getIdentity(): ?IIdentity
	{
		$this->loadStoredData();
		return $this->identity ?? $this->leavingIdentity;
	}


	private function loadStoredData(): void
	{
		$namespace = method_exists($this->storage, 'getNamespace') ? (string) $this->storage->getNamespace() : '';
		if ($namespace === $this->loaded) {
			return;
		}

		$this->refreshStorage(); // the state may belong to another login
		[$authenticated, $identity, $logoutReason] = $this->storage->getState();

		$this->identity = $authenticated ? $this->wakeupIdentity($identity) : null;
		$this->logoutReason = $logoutReason;
		$this->loaded = $namespace;
	}


	private function wakeupIdentity(?IIdentity $identity): ?IIdentity
	{
		$identity = $identity && $this->authenticator instanceof IdentityHandler
			? $this->authenticator->wakeupIdentity($identity)
			: $identity;
		if ($identity instanceof TokenIdentity) {
			throw new Nette\InvalidStateException('The user storage provides only a token, the authenticator must implement Nette\Security\IdentityHandler and exchange the token for the identity in wakeupIdentity().');
		}

		return $identity;
	}


	/**
	 * Returns the ID of the logged-in user, or null. Do not compare it with an ID that may be missing.
	 */
	public function getId(): string|int|null
	{
		$identity = $this->getIdentity();
		return $identity?->getId();
	}


	/**
	 * Discards the cached authentication state and identity, forcing a reload on next access.
	 */
	final public function refreshStorage(): void
	{
		$this->identity = $this->logoutReason = null;
		$this->loaded = null;
	}


	/**
	 * Sets authentication handler.
	 */
	public function setAuthenticator(Authenticator $handler): static
	{
		$this->authenticator = $handler;
		$this->refreshStorage(); // the identity has to pass its wakeupIdentity()
		return $this;
	}


	/**
	 * Returns authentication handler.
	 */
	final public function getAuthenticator(): Authenticator
	{
		if (!$this->authenticator) {
			throw new Nette\InvalidStateException('Authenticator has not been set.');
		}

		return $this->authenticator;
	}


	/**
	 * Returns authentication handler, or null if none is set.
	 */
	final public function getAuthenticatorIfExists(): ?Authenticator
	{
		return $this->authenticator;
	}


	#[\Deprecated(since: '3.0.2')]
	final public function hasAuthenticator(): bool
	{
		return (bool) $this->authenticator;
	}


	/**
	 * Enables log out after inactivity (like '20 minutes'). With $clearIdentity, not even getExpiredId() can tell
	 * whose login has expired.
	 */
	public function setExpiration(?string $expire, bool $clearIdentity = false): static
	{
		$this->storage->setExpiration($expire, $clearIdentity);
		return $this;
	}


	/**
	 * Returns the logout reason: LogoutManual or LogoutInactivity, or null if not applicable.
	 */
	final public function getLogoutReason(): ?int
	{
		$this->loadStoredData();
		return $this->logoutReason;
	}


	/**
	 * Returns the ID of the user whose login has expired, null for anyone else.
	 */
	final public function getExpiredId(): string|int|null
	{
		return $this->getLogoutReason() === self::LogoutInactivity
			? $this->wakeupIdentity($this->storage->getState()[1])?->getId()
			: null;
	}


	/********************* Authorization ****************d*g**/


	/**
	 * Returns effective roles. Logged in: the identity's roles, or authenticatedRole. Otherwise: guestRole.
	 * @return list<string>
	 */
	public function getRoles(): array
	{
		if (!$this->isLoggedIn()) {
			return [$this->guestRole];
		}

		$identity = $this->getIdentity();
		return $identity ? $this->getIdentityRoles($identity) : [$this->authenticatedRole];
	}


	/**
	 * Checks whether the user has the specified effective role.
	 */
	final public function isInRole(string $role): bool
	{
		return in_array($role, $this->getRoles(), true);
	}


	/**
	 * Checks whether the user has access to the given resource and privilege.
	 * Null means all resources or all privileges.
	 */
	public function isAllowed(mixed $resource = Authorizator::All, mixed $privilege = Authorizator::All): bool
	{
		return array_any($this->getRoles(), fn($role) => $this->getAuthorizator()->isAllowed($role, $resource, $privilege));
	}


	/**
	 * Returns the roles of the identity, which must be names.
	 * @return list<string>
	 */
	private function getIdentityRoles(IIdentity $identity): array
	{
		$roles = $identity->getRoles();
		foreach ($roles as $role) {
			if (!is_string($role)) {
				throw new Nette\InvalidStateException(sprintf(
					'Roles of %s must be names, %s given. Role objects are no longer supported.',
					$identity::class,
					get_debug_type($role),
				));
			}
		}

		return $roles;
	}


	/**
	 * Sets authorization handler.
	 */
	public function setAuthorizator(Authorizator $handler): static
	{
		$this->authorizator = $handler;
		return $this;
	}


	/**
	 * Returns current authorization handler.
	 */
	final public function getAuthorizator(): Authorizator
	{
		if (!$this->authorizator) {
			throw new Nette\InvalidStateException('Authorizator has not been set.');
		}

		return $this->authorizator;
	}


	/**
	 * Returns authorization handler, or null if none is set.
	 */
	final public function getAuthorizatorIfExists(): ?Authorizator
	{
		return $this->authorizator;
	}


	#[\Deprecated(since: '3.0.2')]
	final public function hasAuthorizator(): bool
	{
		return (bool) $this->authorizator;
	}
}
