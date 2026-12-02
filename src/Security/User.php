<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use Nette;
use Nette\Utils\Arrays;
use function func_get_args, is_string;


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

	/** @deprecated an authenticated user always has an identity, so the role is never used */
	public string $authenticatedRole = 'authenticated';

	/** @var array<callable(static): void>  Occurs when the user is successfully logged in */
	public array $onLoggedIn = [];

	/** @var array<callable(static): void>  Occurs when the user is logged out */
	public array $onLoggedOut = [];

	/**
	 * Occurs when access is decided, with the votes cast
	 * @var array<callable(Principal, mixed, string|\UnitEnum|null, list<array{Voter, Vote}>, bool): void>
	 */
	public array $onDecided = [];

	private ?IIdentity $identity = null;

	/** namespace of the storage the state was read from, null when it has not been read */
	private ?string $loaded = null;

	/** the one being logged out, for the handlers of $onLoggedOut */
	private ?IIdentity $leavingIdentity = null;
	private ?int $logoutReason = null;

	/** @var list<Voter> */
	private array $voters;
	private ?Authorizator $authorizator = null;
	private ?Voter $authorizatorVoter = null;


	public function __construct(
		private readonly UserStorage $storage,
		private ?Authenticator $authenticator = null,
		Voter ...$voters,
	) {
		$this->voters = array_values($voters);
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
	 * Returns the ID of the logged-in user, or null. Ownership is decided by a voter, see Principal::hasId().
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
	 * Returns effective roles. Logged in: the identity's roles. Otherwise: guestRole.
	 * @return list<string>
	 */
	final public function getRoles(): array
	{
		return $this->getPrincipal()->getRoles();
	}


	/**
	 * Checks whether the user has the effective role given as a name or a case of a string-backed enum.
	 */
	final public function isInRole(string|\BackedEnum $role): bool
	{
		return $this->getPrincipal()->isInRole($role);
	}


	/**
	 * Checks whether a voter allows the user access to the given resource (a name, an object or a class name)
	 * and privilege (a name or a case of an enum) and none forbids it. Null means no particular resource
	 * or privilege is asked about; what that means is up to the voters (for the ACL all resources
	 * or all privileges).
	 */
	final public function isAllowed(mixed $resource = null, string|\UnitEnum|null $privilege = null): bool
	{
		return $this->getPrincipal()->isAllowed($resource, $privilege);
	}


	/**
	 * Returns the user as the voters see them: the identity only while logged in, and the effective roles.
	 */
	public function getPrincipal(): Principal
	{
		return $this->createPrincipal($this->isLoggedIn() ? $this->getIdentity() : null);
	}


	/**
	 * Returns the principal of the given identity as if it were logged in, or of a guest for null, to decide about
	 * someone else than the current user. The identity is taken as it is; nothing is called or stored.
	 */
	final public function createPrincipal(?IIdentity $identity): Principal
	{
		return new Principal(
			$identity,
			$identity ? null : [$this->guestRole],
			$this->getVoters(),
			$this->onDecided ? $this->reportDecision(...) : null,
		);
	}


	/** @param  list<array{Voter, Vote}>  $votes */
	private function reportDecision(
		Principal $principal,
		mixed $resource,
		string|\UnitEnum|null $privilege,
		array $votes,
		bool $allowed,
	): void
	{
		Arrays::invoke($this->onDecided, $principal, $resource, $privilege, $votes, $allowed);
	}


	/** @return list<Voter> */
	private function getVoters(): array
	{
		return $this->authorizatorVoter ? [...$this->voters, $this->authorizatorVoter] : $this->voters;
	}


	/**
	 * Adds a voter deciding on authorization.
	 */
	public function addVoter(Voter $voter): static
	{
		$this->voters[] = $voter;
		return $this;
	}


	/**
	 * Sets the role-based authorization handler, asked for each effective role. It replaces the ACL.
	 */
	#[\Deprecated('implement Nette\Security\Voter and add it with User::addVoter()', since: '4.0')]
	public function setAuthorizator(Authorizator $handler): static
	{
		$this->voters = array_values(array_filter($this->voters, fn(Voter $voter): bool => !$voter instanceof Permission));
		$this->authorizator = $handler;
		$this->authorizatorVoter = new readonly class ($handler) implements Voter {
			public function __construct(
				private Authorizator $authorizator,
			) {
			}


			public function vote(Principal $principal, mixed $resource, string|\UnitEnum|null $privilege): Vote
			{
				$resource = $resource instanceof Resource ? $resource->getResourceId() : $resource;
				$privilege = $privilege instanceof \BackedEnum ? $privilege->value : $privilege;
				if (($resource !== null && !is_string($resource)) || ($privilege !== null && !is_string($privilege))) {
					return Vote::Abstain;
				}

				foreach ($principal->getRoles() as $role) {
					if ($this->authorizator->isAllowed($role, $resource, $privilege)) {
						return Vote::Allow;
					}
				}

				return Vote::Abstain;
			}
		};
		return $this;
	}


	/**
	 * Returns the role-based authorization handler.
	 */
	#[\Deprecated(since: '4.0')]
	final public function getAuthorizator(): Authorizator
	{
		if (!$this->authorizator) {
			throw new Nette\InvalidStateException('Authorizator has not been set.');
		}

		return $this->authorizator;
	}


	/**
	 * Returns the role-based authorization handler, or null if none is set.
	 */
	#[\Deprecated(since: '4.0')]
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
