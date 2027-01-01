<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use Nette;
use Nette\Utils\Arrays;
use function func_get_args, in_array;


/**
 * User authentication and authorization.
 * @property-read bool $loggedIn
 * @property-read ?IIdentity $identity
 * @property-read string|int|null $id
 * @property-read list<string> $roles
 * @property-read ?int $logoutReason
 * @property   IAuthenticator $authenticator
 * @property   Authorizator $authorizator
 */
class User
{
	use Nette\SmartObject;

	/** Log-out reason */
	public const
		LogoutManual = 1,
		LogoutInactivity = 2;

	/** @deprecated use User::LogoutManual */
	public const LOGOUT_MANUAL = self::LogoutManual;

	/** @deprecated use User::LogoutManual */
	public const MANUAL = self::LogoutManual;

	/** @deprecated use User::LogoutInactivity */
	public const LOGOUT_INACTIVITY = self::LogoutInactivity;

	/** @deprecated use User::LogoutInactivity */
	public const INACTIVITY = self::LogoutInactivity;

	/** role for an unauthenticated user, unless a guest identity provides its own roles */
	public string $guestRole = 'guest';

	/** default role for authenticated user without own identity */
	public string $authenticatedRole = 'authenticated';

	/** keep identity available after logout or expiration (depends on the storage); null keeps it and reports each place that reads it */
	public ?bool $persistIdentity = null;

	/** @var array<callable(static): void>  Occurs when the user is successfully logged in */
	public array $onLoggedIn = [];

	/** @var array<callable(static): void>  Occurs when the user is logged out */
	public array $onLoggedOut = [];

	private ?IIdentity $identity = null;
	private ?bool $authenticated = null;
	private ?int $logoutReason = null;
	private ?IIdentity $guestIdentity = null;
	private bool $guestIdentityResolved = false;

	/** the one the state was read from, null for a storage without namespaces */
	private ?string $namespace = null;
	private bool $loggingOut = false;

	/** @var array<string, true>  places already reported by reportRetainedIdentity() */
	private array $reported = [];


	public function __construct(
		private readonly UserStorage $storage,
		private ?IAuthenticator $authenticator = null,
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
		$this->logout(clearIdentity: true);
		if ($username instanceof IIdentity) {
			$identity = $username;
		} else {
			$authenticator = $this->getAuthenticator();
			$identity = $authenticator instanceof Authenticator
				? $authenticator->authenticate(...func_get_args())
				: $authenticator->authenticate(func_get_args());
		}

		$this->storage->saveAuthentication($this->authenticator instanceof IdentityHandler
			? $this->authenticator->sleepIdentity($identity)
			: $identity);
		$this->identity = $identity;
		$this->authenticated = true;
		$this->logoutReason = null;
		Arrays::invoke($this->onLoggedIn, $this);
	}


	/**
	 * Logs out the user from the current session. The identity is kept available afterwards,
	 * unless $clearIdentity is set or the $persistIdentity property is disabled.
	 */
	final public function logout(bool $clearIdentity = false): void
	{
		$clearIdentity = $clearIdentity || $this->persistIdentity === false;
		$logged = false;
		$error = null;
		try {
			$logged = $this->isLoggedIn();
		} catch (\Throwable $error) { // wakeupIdentity() has failed, the authentication is discarded all the same
		}

		$this->authenticated = false;
		try {
			[$authenticated, $identity] = $this->storage->getState();
			// the storage may also hold an authentication vetoed by wakeupIdentity(); otherwise there is nothing to change
			if ($logged || $authenticated || ($clearIdentity && $identity)) {
				$this->storage->clearAuthentication($clearIdentity);
				$this->logoutReason = self::LogoutManual;
			}

			if ($logged) {
				$this->loggingOut = true;
				Arrays::invoke($this->onLoggedOut, $this);
			}
		} finally {
			$this->loggingOut = false;
			if ($clearIdentity && !$this->isLoggedIn()) { // unless a handler has logged in somebody else
				$this->identity = null;
			}
		}

		if ($error) {
			throw $error;
		}
	}


	/**
	 * Checks whether the user is authenticated.
	 */
	final public function isLoggedIn(): bool
	{
		$this->loadStoredData();
		return (bool) $this->authenticated;
	}


	/**
	 * Returns the user identity. It outlives logout and expiration (unless $persistIdentity is disabled), so always
	 * check isLoggedIn() too. When there is none, returns a guest identity if the authenticator provides one, or null.
	 */
	final public function getIdentity(): ?IIdentity
	{
		$this->loadStoredData();
		if ($this->identity && !$this->authenticated && $this->persistIdentity === null && !$this->loggingOut) {
			$this->reportRetainedIdentity();
		}

		return $this->identity ?? $this->resolveGuestIdentity();
	}


	/**
	 * Tells where the application reads the identity that version 4.0 will not return, once for each place.
	 */
	private function reportRetainedIdentity(): void
	{
		$trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS);
		do {
			$call = array_shift($trace);
		} while (($trace[0]['class'] ?? null) === self::class);
		$call += ($trace[0] ?? []) + ['file' => 'unknown', 'line' => 0]; // called by an internal function, such as array_map()

		while (in_array($trace[0]['function'] ?? null, ['include', 'include_once', 'require', 'require_once'], true)) {
			array_shift($trace);
		}
		$place = "$call[file]:$call[line]";
		if (isset($this->reported[$place]) || str_starts_with($trace[0]['class'] ?? '', 'Nette\\')) { // Nette is ready for 4.0
			return;
		}

		$this->reported[$place] = true;
		trigger_error(
			"The identity of a user who is no longer logged in was read in $place, nette/security 4.0 will return null there."
			. " Check isLoggedIn() too and set 'persistIdentity: false' to get null now, or 'persistIdentity: true' to keep the identity on purpose."
			. ' See https://doc.nette.org/security/upgrading#toc-identity',
			E_USER_DEPRECATED,
		);
	}


	private function loadStoredData(): void
	{
		$namespace = method_exists($this->storage, 'getNamespace') ? (string) $this->storage->getNamespace() : null;
		if ($namespace !== $this->namespace) { // the state belongs to another login
			$this->refreshStorage();
			$this->namespace = $namespace;
		}

		if ($this->authenticated !== null) {
			return;
		}

		[$authenticated, $identity, $logoutReason] = $this->storage->getState();

		$identity = $this->wakeupIdentity($identity);
		if ($identity instanceof TokenIdentity) {
			throw new Nette\InvalidStateException('The user storage provides only a token, the authenticator must implement Nette\Security\IdentityHandler and exchange the token for the identity in wakeupIdentity().');
		}

		$this->authenticated = $authenticated && $identity !== null;
		$this->logoutReason = $logoutReason;
		$this->identity = !$this->authenticated && $this->persistIdentity === false ? null : $identity;
	}


	private function wakeupIdentity(?IIdentity $identity): ?IIdentity
	{
		return $identity && $this->authenticator instanceof IdentityHandler
			? $this->authenticator->wakeupIdentity($identity)
			: $identity;
	}


	/** Returns the guest identity provided by the IdentityHandler authenticator, or null. */
	private function resolveGuestIdentity(): ?IIdentity
	{
		if (!$this->guestIdentityResolved) {
			$this->guestIdentity = $this->authenticator instanceof IdentityHandler
				&& method_exists($this->authenticator, 'getGuestIdentity')
				? $this->authenticator->getGuestIdentity()
				: null;
			$this->guestIdentityResolved = true;
			if ($this->guestIdentity) {
				trigger_error(
					'Guest identity is deprecated and nette/security 4.0 does not support it, remove the method '
					. get_debug_type($this->authenticator) . '::getGuestIdentity(). The role of a visitor is set by User::$guestRole.',
					E_USER_DEPRECATED,
				);
			}
		}

		return $this->guestIdentity;
	}


	/**
	 * Returns the ID of the identity returned by getIdentity(), so always check isLoggedIn() too; null if there is
	 * no identity.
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
		$this->identity = $this->authenticated = $this->logoutReason = null;
		$this->guestIdentity = null;
		$this->guestIdentityResolved = false;
	}


	/**
	 * Sets authentication handler.
	 */
	public function setAuthenticator(IAuthenticator $handler): static
	{
		$this->authenticator = $handler;
		$this->guestIdentityResolved = false;
		return $this;
	}


	/**
	 * Returns authentication handler.
	 */
	final public function getAuthenticator(): IAuthenticator
	{
		if (!$this->authenticator) {
			throw new Nette\InvalidStateException('Authenticator has not been set.');
		}

		return $this->authenticator;
	}


	/**
	 * Returns authentication handler, or null if none is set.
	 */
	final public function getAuthenticatorIfExists(): ?IAuthenticator
	{
		return $this->authenticator;
	}


	/** @deprecated */
	final public function hasAuthenticator(): bool
	{
		return (bool) $this->authenticator;
	}


	/**
	 * Enables log out after inactivity (like '20 minutes'). The identity is kept available afterwards, unless
	 * the $persistIdentity property is disabled; with $clearIdentity it is deleted, so even getExpiredId() returns null.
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
	 * Returns the ID of the user whose login has expired, regardless of $persistIdentity; null for anyone else.
	 */
	final public function getExpiredId(): string|int|null
	{
		return $this->getLogoutReason() === self::LogoutInactivity
			? $this->wakeupIdentity($this->storage->getState()[1])?->getId()
			: null;
	}


	/********************* Authorization ****************d*g**/


	/**
	 * Returns effective roles derived from the login state, not from the (possibly retained) identity.
	 * Logged in: the identity's roles, or authenticatedRole. Otherwise: the guest identity's roles, or guestRole.
	 * @return list<string>
	 */
	public function getRoles(): array
	{
		if (!$this->isLoggedIn()) {
			return $this->resolveGuestIdentity()?->getRoles() ?? [$this->guestRole];
		}

		$identity = $this->getIdentity();
		return $identity?->getRoles() ?? [$this->authenticatedRole];
	}


	/**
	 * Checks whether the user has the specified effective role.
	 */
	final public function isInRole(string $role): bool
	{
		foreach ($this->getRoles() as $r) {
			if ($role === ($r instanceof Role ? $r->getRoleId() : $r)) {
				return true;
			}
		}

		return false;
	}


	/**
	 * Checks whether the user has access to the given resource and privilege.
	 * Null means all resources or all privileges.
	 */
	public function isAllowed(mixed $resource = Authorizator::All, mixed $privilege = Authorizator::All): bool
	{
		foreach ($this->getRoles() as $role) {
			if ($this->getAuthorizator()->isAllowed($role, $resource, $privilege)) {
				return true;
			}
		}

		return false;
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


	/** @deprecated */
	final public function hasAuthorizator(): bool
	{
		return (bool) $this->authorizator;
	}
}
