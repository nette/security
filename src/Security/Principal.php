<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use Nette;
use function is_string, sprintf;


/**
 * The one whose access is decided: the identity of a logged-in user (null for a guest), the effective roles
 * and the voters deciding on them.
 */
final readonly class Principal
{
	private string|int|null $id;

	/** @var list<string> */
	private array $roles;


	/**
	 * Without roles, those of the identity are used, or 'guest' when there is none.
	 * The observer is told every decision with the votes cast, as the Tracy panel shows them.
	 * @param  ?array<string|\BackedEnum>  $roles
	 */
	public function __construct(
		private ?IIdentity $identity,
		?array $roles = null,
		/** @var list<Voter> */
		private array $voters = [],
		/** @var ?\Closure(self, mixed, string|\UnitEnum|null, list<array{Voter, Vote}>, bool): void */
		private ?\Closure $observer = null,
	) {
		$this->id = $identity?->getId();
		$this->roles = Helpers::getRoleNames($roles ?? ($identity ? self::getIdentityRoles($identity) : ['guest']));
	}


	/**
	 * Returns the roles of the identity, which must be names, as the identity may be stored in the session.
	 * @return list<string>
	 */
	private static function getIdentityRoles(IIdentity $identity): array
	{
		$roles = $identity->getRoles();
		foreach ($roles as $role) {
			if (!is_string($role)) {
				throw new Nette\InvalidStateException(sprintf(
					'Roles of %s must be names, %s given.',
					$identity::class,
					get_debug_type($role),
				));
			}
		}

		return $roles;
	}


	/**
	 * Returns the identity of a logged-in user, null for a guest.
	 */
	public function getIdentity(): ?IIdentity
	{
		return $this->identity;
	}


	/**
	 * Checks whether this is a logged-in user, or an identity given to User::createPrincipal().
	 */
	public function isLoggedIn(): bool
	{
		return $this->identity !== null;
	}


	/**
	 * Checks whether this is the logged-in user with the given ID, so a guest never matches a missing one.
	 */
	public function hasId(string|int|null $id): bool
	{
		return $this->id !== null && $this->id === $id;
	}


	/**
	 * @return list<string>
	 */
	public function getRoles(): array
	{
		return $this->roles;
	}


	/**
	 * Checks whether the principal has the role given as a name or a case of a string-backed enum.
	 */
	public function isInRole(string|\BackedEnum $role): bool
	{
		return in_array(Helpers::getRoleName($role), $this->roles, true);
	}


	/**
	 * Checks whether a voter allows access to the given resource (a name, an object or a class name)
	 * and privilege (a name or a case of an enum, which voters receive as it is) and none forbids it. Null means
	 * no particular resource or privilege is asked about; what that means is up to the voters (for the ACL
	 * all resources or all privileges).
	 */
	public function isAllowed(mixed $resource = null, string|\UnitEnum|null $privilege = null): bool
	{
		if (!$this->voters) {
			throw new Nette\InvalidStateException('No voter has been added. Register a service implementing Nette\Security\Voter, or call User::addVoter().');
		}

		$allowed = false;
		$votes = [];
		foreach ($this->voters as $voter) {
			$vote = $voter->vote($this, $resource, $privilege);
			$votes[] = [$voter, $vote];
			if ($vote === Vote::Forbid) {
				$allowed = false;
				break;
			}

			$allowed = $allowed || $vote === Vote::Allow;
		}

		if ($this->observer) {
			($this->observer)($this, $resource, $privilege, $votes, $allowed);
		}

		return $allowed;
	}
}
