<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use Nette;
use function is_array, is_string;


/**
 * Access control list (ACL) functionality and privileges management.
 *
 * This solution is mostly based on Zend_Acl (c) Zend Technologies USA Inc. (https://www.zend.com), new BSD license
 */
class Permission implements Authorizator
{
	/** @var array<string, array{parents: array<string, true>, children: array<string, true>}> */
	private array $roles = [];

	/** @var array<string, list<string>>  results of getRoleLine() */
	private array $roleLines = [];

	/** @var array<string, array{parent: ?string, children: array<string, true>}> */
	private array $resources = [];

	/** @var array<string, mixed> Access Control List rules; whitelist (deny everything to all) by default */
	private array $rules = [
		'allResources' => [
			'allRoles' => [
				'allPrivileges' => [
					'type' => self::Deny,
					'assert' => null,
				],
				'byPrivilege' => [],
			],
			'byRole' => [],
		],
		'byResource' => [],
	];

	/** @var array<string, true>  queries already reported by warnAboutPrecedence() */
	private array $reported = [];

	/** Is there a deny rule other than the default one? */
	private bool $denying = false;

	private string|Role|null $queriedRole = null;
	private string|Resource|null $queriedResource = null;


	/********************* roles ****************d*g**/


	/**
	 * Adds a Role to the list. The most recently added parent
	 * takes precedence over parents that were previously added.
	 * @param  string|list<string>|null  $parents
	 * @throws Nette\InvalidArgumentException
	 * @throws Nette\InvalidStateException
	 */
	public function addRole(string $role, string|array|null $parents = null): static
	{
		$this->checkRole($role, exists: false);
		if (isset($this->roles[$role])) {
			throw new Nette\InvalidStateException("Role '$role' already exists in the list.");
		}

		$roleParents = [];

		if ($parents !== null) {
			if (!is_array($parents)) {
				$parents = [$parents];
			}

			foreach ($parents as $parent) {
				$this->checkRole($parent);
				$roleParents[$parent] = true;
				$this->roles[$parent]['children'][$role] = true;
			}
		}

		$this->roles[$role] = [
			'parents' => $roleParents,
			'children' => [],
		];

		return $this;
	}


	/**
	 * Checks whether the Role exists in the list.
	 */
	public function hasRole(string $role): bool
	{
		$this->checkRole($role, exists: false);
		return isset($this->roles[$role]);
	}


	/**
	 * Checks whether Role is valid and exists in the list.
	 * @throws Nette\InvalidStateException
	 */
	private function checkRole(string $role, bool $exists = true): void
	{
		if ($role === '') {
			throw new Nette\InvalidArgumentException('Role must be a non-empty string.');

		} elseif ($exists && !isset($this->roles[$role])) {
			throw new Nette\InvalidStateException("Role '$role' does not exist.");
		}
	}


	/**
	 * Returns all Roles.
	 * @return list<string>
	 */
	public function getRoles(): array
	{
		return array_map(strval(...), array_keys($this->roles));
	}


	/**
	 * Returns existing Role's parents ordered by ascending priority.
	 * @return list<string>
	 */
	public function getRoleParents(string $role): array
	{
		$this->checkRole($role);
		return array_map(strval(...), array_keys($this->roles[$role]['parents']));
	}


	/**
	 * Returns true if $role inherits from $inherit. If $onlyParents is true,
	 * then $role must inherit directly from $inherit.
	 * @throws Nette\InvalidStateException
	 */
	public function roleInheritsFrom(string $role, string $inherit, bool $onlyParents = false): bool
	{
		$this->checkRole($role);
		$this->checkRole($inherit);

		$inherits = isset($this->roles[$role]['parents'][$inherit]);

		if ($inherits || $onlyParents) {
			return $inherits;
		}

		foreach ($this->roles[$role]['parents'] as $parent => $foo) {
			if ($this->roleInheritsFrom((string) $parent, $inherit)) {
				return true;
			}
		}

		return false;
	}


	/**
	 * Removes the Role from the list.
	 * @throws Nette\InvalidStateException
	 */
	public function removeRole(string $role): static
	{
		$this->checkRole($role);

		$this->roleLines = [];
		foreach ($this->roles[$role]['children'] as $child => $foo) {
			unset($this->roles[$child]['parents'][$role]);
		}

		foreach ($this->roles[$role]['parents'] as $parent => $foo) {
			unset($this->roles[$parent]['children'][$role]);
		}

		unset($this->roles[$role], $this->rules['allResources']['byRole'][$role]);

		foreach (array_keys($this->rules['byResource']) as $resource) {
			unset($this->rules['byResource'][$resource]['byRole'][$role]);
		}

		return $this;
	}


	/**
	 * Removes all Roles from the list.
	 */
	public function removeAllRoles(): static
	{
		$this->roles = $this->roleLines = [];
		$this->rules['allResources']['byRole'] = [];

		foreach (array_keys($this->rules['byResource']) as $resource) {
			$this->rules['byResource'][$resource]['byRole'] = [];
		}

		return $this;
	}


	/********************* resources ****************d*g**/


	/**
	 * Adds a Resource to the list.
	 * @throws Nette\InvalidArgumentException
	 * @throws Nette\InvalidStateException
	 */
	public function addResource(string $resource, ?string $parent = null): static
	{
		$this->checkResource($resource, exists: false);

		if (isset($this->resources[$resource])) {
			throw new Nette\InvalidStateException("Resource '$resource' already exists in the list.");
		}

		if ($parent !== null) {
			$this->checkResource($parent);
			$this->resources[$parent]['children'][$resource] = true;
		}

		$this->resources[$resource] = [
			'parent' => $parent,
			'children' => [],
		];

		return $this;
	}


	/**
	 * Checks whether the Resource exists in the list.
	 */
	public function hasResource(string $resource): bool
	{
		$this->checkResource($resource, exists: false);
		return isset($this->resources[$resource]);
	}


	/**
	 * Checks whether Resource is valid and exists in the list.
	 * @throws Nette\InvalidStateException
	 */
	private function checkResource(string $resource, bool $exists = true): void
	{
		if ($resource === '') {
			throw new Nette\InvalidArgumentException('Resource must be a non-empty string.');

		} elseif ($exists && !isset($this->resources[$resource])) {
			throw new Nette\InvalidStateException("Resource '$resource' does not exist.");
		}
	}


	/**
	 * Returns all Resources.
	 * @return list<string>
	 */
	public function getResources(): array
	{
		return array_map(strval(...), array_keys($this->resources));
	}


	/**
	 * Returns true if $resource inherits from $inherit. If $onlyParent is true,
	 * then $resource must inherit directly from $inherit.
	 * @throws Nette\InvalidStateException
	 */
	public function resourceInheritsFrom(string $resource, string $inherit, bool $onlyParent = false): bool
	{
		$this->checkResource($resource);
		$this->checkResource($inherit);

		if ($this->resources[$resource]['parent'] === null) {
			return false;
		}

		$parent = $this->resources[$resource]['parent'];
		if ($inherit === $parent) {
			return true;

		} elseif ($onlyParent) {
			return false;
		}

		while ($this->resources[$parent]['parent'] !== null) {
			$parent = $this->resources[$parent]['parent'];
			if ($inherit === $parent) {
				return true;
			}
		}

		return false;
	}


	/**
	 * Removes a Resource and all of its children.
	 * @throws Nette\InvalidStateException
	 */
	public function removeResource(string $resource): static
	{
		$this->checkResource($resource);

		$parent = $this->resources[$resource]['parent'];
		if ($parent !== null) {
			unset($this->resources[$parent]['children'][$resource]);
		}

		foreach ($this->resources[$resource]['children'] as $child => $foo) {
			$this->removeResource((string) $child);
		}

		unset($this->resources[$resource], $this->rules['byResource'][$resource]);
		return $this;
	}


	/**
	 * Removes all Resources.
	 */
	public function removeAllResources(): static
	{
		$this->resources = [];
		$this->rules['byResource'] = [];
		return $this;
	}


	/********************* defining rules ****************d*g**/


	/**
	 * Allows one or more Roles access to [certain $privileges upon] the specified Resource(s).
	 * If $assertion is provided, then it must return true in order for rule to apply.
	 * @param  string|list<string>|null  $roles
	 * @param  string|list<string>|null  $resources
	 * @param  string|list<string>|null  $privileges
	 * @param  callable(self, ?string, ?string, ?string): bool  $assertion
	 */
	public function allow(
		string|array|null $roles = self::All,
		string|array|null $resources = self::All,
		string|array|null $privileges = self::All,
		?callable $assertion = null,
	): static
	{
		$this->setRule(true, self::Allow, $roles, $resources, $privileges, $assertion);
		return $this;
	}


	/**
	 * Denies one or more Roles access to [certain $privileges upon] the specified Resource(s).
	 * If $assertion is provided, then it must return true in order for rule to apply.
	 * @param  string|list<string>|null  $roles
	 * @param  string|list<string>|null  $resources
	 * @param  string|list<string>|null  $privileges
	 * @param  callable(self, ?string, ?string, ?string): bool  $assertion
	 */
	public function deny(
		string|array|null $roles = self::All,
		string|array|null $resources = self::All,
		string|array|null $privileges = self::All,
		?callable $assertion = null,
	): static
	{
		$this->setRule(true, self::Deny, $roles, $resources, $privileges, $assertion);
		return $this;
	}


	/**
	 * Removes "allow" permissions from the list in the context of the given Roles, Resources, and privileges.
	 * @param  string|list<string>|null  $roles
	 * @param  string|list<string>|null  $resources
	 * @param  string|list<string>|null  $privileges
	 */
	public function removeAllow(
		string|array|null $roles = self::All,
		string|array|null $resources = self::All,
		string|array|null $privileges = self::All,
	): static
	{
		$this->setRule(false, self::Allow, $roles, $resources, $privileges);
		return $this;
	}


	/**
	 * Removes "deny" restrictions from the list in the context of the given Roles, Resources, and privileges.
	 * @param  string|list<string>|null  $roles
	 * @param  string|list<string>|null  $resources
	 * @param  string|list<string>|null  $privileges
	 */
	public function removeDeny(
		string|array|null $roles = self::All,
		string|array|null $resources = self::All,
		string|array|null $privileges = self::All,
	): static
	{
		$this->setRule(false, self::Deny, $roles, $resources, $privileges);
		return $this;
	}


	/**
	 * Performs operations on Access Control List rules.
	 * @param  string|list<string>|null  $roles
	 * @param  string|list<string>|null  $resources
	 * @param  string|list<string>|null  $privileges
	 * @param  callable(self, ?string, ?string, ?string): bool  $assertion
	 * @throws Nette\InvalidStateException
	 */
	protected function setRule(
		bool $toAdd,
		bool $type,
		string|array|null $roles,
		string|array|null $resources,
		string|array|null $privileges,
		?callable $assertion = null,
	): void
	{
		// ensure that all specified Roles exist; normalize input to array of Roles or null
		if ($roles === self::All) {
			$roles = [self::All];

		} else {
			if (!is_array($roles)) {
				$roles = [$roles];
			}

			foreach ($roles as $role) {
				$this->checkRole($role);
			}
		}

		// ensure that all specified Resources exist; normalize input to array of Resources or null
		if ($resources === self::All) {
			$resources = [self::All];

		} else {
			if (!is_array($resources)) {
				$resources = [$resources];
			}

			foreach ($resources as $resource) {
				$this->checkResource($resource);
			}
		}

		// normalize privileges to array
		if ($privileges === self::All) {
			$privileges = [];

		} elseif ($privileges === []) {
			trigger_error(
				'Empty list of privileges means all of them, nette/security 4.0 will throw an exception. Pass null for all privileges, or leave the rule out.',
				E_USER_DEPRECATED,
			);

		} elseif (!is_array($privileges)) {
			$privileges = [$privileges];
		}

		if ($toAdd) { // add to the rules
			$this->denying = $this->denying || $type === self::Deny;
			foreach ($resources as $resource) {
				foreach ($roles as $role) {
					$rules = &$this->getRules($resource, $role, create: true);
					if ($privileges === []) {
						$otherwise = match (true) { // what holds in 4.0 when the assertion fails on the default rule
							!$assertion => $type,
							$type === self::Allow => self::Deny,
							default => $rules['allPrivileges']['otherwise'] ?? self::Deny,
						};
						if ($role === self::All && $resource === self::All && $assertion && $type === $otherwise) {
							trigger_error(
								'Denying everything on a condition allows everything to everyone when the condition is not met, nette/security 4.0 will keep it denied. Call allow() first if that is the intention.',
								E_USER_DEPRECATED,
							);
						}

						$rules['allPrivileges'] = ['type' => $type, 'assert' => $assertion, 'otherwise' => $otherwise];
						if (!isset($rules['byPrivilege'])) {
							$rules['byPrivilege'] = [];
						}
					} else {
						foreach ($privileges as $privilege) {
							$rules['byPrivilege'][$privilege]['type'] = $type;
							$rules['byPrivilege'][$privilege]['assert'] = $assertion;
						}
					}
				}
			}
		} else { // remove from the rules
			foreach ($resources as $resource) {
				foreach ($roles as $role) {
					$rules = &$this->getRules($resource, $role);
					if ($rules === null) {
						continue;
					}

					if ($privileges === []) {
						if ($resource === self::All && $role === self::All) {
							if ($type === $rules['allPrivileges']['type']) {
								$rules = [
									'allPrivileges' => [
										'type' => self::Deny,
										'assert' => null,
									],
									'byPrivilege' => [],
								];

							} elseif ($type === self::Allow && ($rules['allPrivileges']['otherwise'] ?? self::Deny) === self::Allow) {
								$rules['allPrivileges']['otherwise'] = self::Deny;
								trigger_error(
									'Everything stays allowed when the condition of deny() is not met, nette/security 4.0 will deny it after removeAllow(). Leave removeAllow() out to keep it allowed.',
									E_USER_DEPRECATED,
								);
							}

							continue;
						}

						if ($type === ($rules['allPrivileges']['type'] ?? null)) {
							unset($rules['allPrivileges']);
						}
					} else {
						foreach ($privileges as $privilege) {
							if (isset($rules['byPrivilege'][$privilege])
								&& $type === $rules['byPrivilege'][$privilege]['type']
							) {
								unset($rules['byPrivilege'][$privilege]);
							}
						}
					}
				}
			}
		}
	}


	/********************* querying the ACL ****************d*g**/


	/**
	 * Returns true if and only if the Role has access to [certain $privileges upon] the Resource.
	 *
	 * This method checks Role inheritance using a depth-first traversal of the Role list.
	 * The highest priority parent (i.e., the parent most recently added) is checked first,
	 * and its respective parents are checked similarly before the lower-priority parents of
	 * the Role are checked.
	 * @throws Nette\InvalidStateException
	 */
	public function isAllowed(
		string|Role|null $role = self::All,
		string|Resource|null $resource = self::All,
		?string $privilege = self::All,
	): bool
	{
		$prevQueriedRole = $this->queriedRole;
		$prevQueriedResource = $this->queriedResource;

		try {
			$this->queriedRole = $role;
			if ($role !== self::All) {
				if ($role instanceof Role) {
					$role = $role->getRoleId();
				}

				$this->checkRole($role);
			}

			$this->queriedResource = $resource;
			if ($resource !== self::All) {
				if ($resource instanceof Resource) {
					$resource = $resource->getResourceId();
				}

				$this->checkResource($resource);
			}

			$resourceId = $resource;
			do {
				// depth-first search on $role if it is not 'allRoles' pseudo-parent
				if (
					$role !== null
					&& ($result = $this->searchRolePrivileges($privilege === self::All, $role, $resource, $privilege)) !== null
				) {
					break;
				}

				if ($privilege === self::All) {
					if ($rules = $this->getRules($resource, self::All)) { // look for rule on 'allRoles' psuedo-parent
						foreach ($rules['byPrivilege'] as $privilege2 => $rule) {
							if (($result = $this->getRuleType($resource, null, (string) $privilege2)) === self::Deny) {
								break 2;
							}
						}

						if (($result = $this->getRuleType($resource, null, null)) !== null) {
							break;
						}
					}
				} elseif (($result = $this->getRuleType($resource, null, $privilege)) !== null) { // look for rule on 'allRoles' pseudo-parent
					break;
				} elseif (($result = $this->getRuleType($resource, null, null)) !== null) {
					break;
				}

				assert(is_string($resource));
				$resource = $this->resources[$resource]['parent']; // try next Resource
			} while (true);

			if ($this->denying && $role !== null && $this->roles[$role]['parents']) {
				$this->warnAboutPrecedence($role, $resourceId, $privilege, $result);
			}

			return $result;

		} finally {
			// restores previous values to keep the method re-entrant (assertions may call isAllowed() again)
			$this->queriedRole = $prevQueriedRole;
			$this->queriedResource = $prevQueriedResource;
		}
	}


	/**
	 * Returns the role currently being queried. Used by assertion callbacks.
	 */
	public function getQueriedRole(): string|Role|null
	{
		return $this->queriedRole;
	}


	/**
	 * Returns the resource currently being queried. Used by assertion callbacks.
	 */
	public function getQueriedResource(): string|Resource|null
	{
		return $this->queriedResource;
	}


	/********************* internals ****************d*g**/


	/**
	 * Performs a depth-first search of the Role DAG, starting at $role, in order to find a rule
	 * allowing/denying $role access to a/all $privilege upon $resource.
	 * @param  bool  $all  match a rule covering all privileges (true) or the given $privilege (false)
	 */
	private function searchRolePrivileges(bool $all, ?string $role, ?string $resource, ?string $privilege): ?bool
	{
		$visited = [];
		$stack = [$role];

		while (($role = array_pop($stack)) !== null) {
			if (isset($visited[$role])) {
				continue;
			}

			if ($all) {
				if ($rules = $this->getRules($resource, $role)) {
					foreach ($rules['byPrivilege'] as $privilege2 => $rule) {
						if ($this->getRuleType($resource, $role, (string) $privilege2) === self::Deny) {
							return self::Deny;
						}
					}

					if (($type = $this->getRuleType($resource, $role, null)) !== null) {
						return $type;
					}
				}
			} else {
				if (($type = $this->getRuleType($resource, $role, $privilege)) !== null) {
					return $type;

				} elseif (($type = $this->getRuleType($resource, $role, null)) !== null) {
					return $type;
				}
			}

			$visited[$role] = true;
			foreach ($this->roles[$role]['parents'] as $parent => $foo) {
				$stack[] = (string) $parent;
			}
		}

		return null;
	}


	/**
	 * Warns once when nette/security 4.0, where a rule of a role takes precedence over those it inherits, answers differently.
	 */
	private function warnAboutPrecedence(string $role, ?string $resource, ?string $privilege, bool $result): void
	{
		$args = implode(', ', array_map(fn($name) => $name === null ? 'null' : "'$name'", [$role, $resource, $privilege]));
		if (isset($this->reported[$args])) {
			return;
		}

		$resources = [$parent = $resource];
		while ($parent !== null) {
			$resources[] = $parent = $this->resources[$parent]['parent'];
		}

		try {
			$type = $this->getEffectiveType($this->getRoleLine($role), $resources, $privilege);
		} catch (\Throwable) { // an assertion that has not been called so far may fail
			return;
		}

		if ($type !== $result) {
			$this->reported[$args] = true;
			[$now, $then, $state] = $result ? ['allow', 'deny', 'allowed'] : ['deny', 'allow', 'denied'];
			trigger_error(
				"Role '$role' is $state " . ($privilege === null ? 'all privileges' : "'$privilege'")
				. ' on ' . ($resource === null ? 'all resources' : "'$resource'")
				. " by an inherited rule, but nette/security 4.0 will $then it."
				. " Add \$acl->$then($args) to $then it now, or \$acl->$now($args) to keep it $state."
				. ' See https://doc.nette.org/security/upgrading#toc-acl',
				E_USER_DEPRECATED,
			);
		}
	}


	/**
	 * Returns the Role followed by its ancestors, ordered as in the line of each of its parents, the parent most
	 * recently added first. A Role without rules of its own thus always follows one of its parents.
	 * @return list<string>
	 */
	private function getRoleLine(string $role): array
	{
		if (isset($this->roleLines[$role])) {
			return $this->roleLines[$role];
		}

		$res = [$role];
		$lines = array_map($this->getRoleLine(...), array_reverse($this->getRoleParents($role)));
		while ($lines) {
			$heads = array_column($lines, 0);
			$tails = array_merge(...array_map(fn(array $line): array => array_slice($line, 1), array_values($lines)));
			// a role waits for those that precede it in another line, unless the lines contradict each other
			$next = array_values(array_diff($heads, $tails))[0] ?? $heads[0];
			$res[] = $next;
			$lines = array_filter(array_map(fn(array $line): array => array_values(array_diff($line, [$next])), $lines));
		}

		return $this->roleLines[$role] = $res;
	}


	/**
	 * Returns the type of the rule that decides: the first one of the Roles, unless a rule for all Roles has a more
	 * specific Resource. All privileges are allowed only when each of them is, as another rule may decide about it.
	 * @param  list<string>  $roles
	 * @param  list<?string>  $resources
	 */
	private function getEffectiveType(array $roles, array $resources, ?string $privilege): ?bool
	{
		$own = $this->findRules($roles, $resources, $privilege);
		$decided = $own && end($own)['privilege'] === self::All;
		$common = $this->findRules(
			[self::All],
			$decided ? array_slice($resources, 0, max(array_column($own, 'level'))) : $resources,
			$privilege,
		);

		$decide = function (\Closure $applies) use ($own, $common): ?bool {
			$rule = array_values(array_filter($own, $applies))[0] ?? null;
			$stronger = array_filter($common, fn(array $item): bool => $applies($item) && (!$rule || $item['level'] < $rule['level']));
			return (array_values($stronger)[0] ?? $rule)['type'] ?? null;
		};

		foreach ([...$own, ...$common] as ['privilege' => $name]) {
			if ($decide(fn(array $rule): bool => in_array($rule['privilege'], [self::All, $name], true)) === self::Deny) {
				return self::Deny;
			}
		}

		return $decide(fn(array $rule): bool => $rule['privilege'] === self::All || $rule['type'] === self::Deny);
	}


	/**
	 * Finds the rules of the Roles, each searched on all the Resources, up to the first one that covers the whole
	 * query.
	 * @param  list<?string>  $roles
	 * @param  list<?string>  $resources
	 * @return list<array{privilege: ?string, type: bool, level: int}>  level is the index of the Resource
	 */
	private function findRules(array $roles, array $resources, ?string $privilege): array
	{
		$res = [];
		foreach ($roles as $role) {
			foreach ($resources as $level => $resource) {
				$type = null;
				if ($privilege !== self::All) {
					$type = $this->getRuleType($resource, $role, $privilege);
				} else {
					foreach ($this->getRules($resource, $role)['byPrivilege'] ?? [] as $name => $foo) {
						$item = $this->getRuleType($resource, $role, (string) $name);
						if ($item !== null) {
							$res[] = ['privilege' => (string) $name, 'type' => $item, 'level' => $level];
						}
					}
				}

				$type ??= $this->getRuleType($resource, $role, self::All);
				if ($type !== null) {
					$res[] = ['privilege' => self::All, 'type' => $type, 'level' => $level];
					return $res;
				}
			}
		}

		return $res;
	}


	/**
	 * Returns the rule type associated with the specified Resource, Role, and privilege.
	 */
	private function getRuleType(?string $resource, ?string $role, ?string $privilege): ?bool
	{
		if (!$rules = $this->getRules($resource, $role)) {
			return null;
		}

		if ($privilege === self::All) {
			if (isset($rules['allPrivileges'])) {
				$rule = $rules['allPrivileges'];
			} else {
				return null;
			}
		} elseif (!isset($rules['byPrivilege'][$privilege])) {
			return null;

		} else {
			$rule = $rules['byPrivilege'][$privilege];
		}

		if ($rule['assert'] === null || $rule['assert']($this, $role, $resource, $privilege)) {
			return $rule['type'];

		} elseif ($resource !== self::All || $role !== self::All || $privilege !== self::All) {
			return null;

		} elseif ($rule['type'] === self::Allow) {
			// failed assertion on the ultimate default rule (all roles, all resources, all privileges):
			// there is nothing left to fall back to, so the inverted type is returned to give a definite answer
			return self::Deny;

		} else {
			return self::Allow;
		}
	}


	/**
	 * Returns the rules associated with a Resource and a Role, or null if no such rules exist.
	 * If the $create parameter is true, then a rule set is first created and then returned to the caller.
	 * @return array<string, mixed>|null
	 */
	private function &getRules(?string $resource, ?string $role, bool $create = false): ?array
	{
		$null = null;
		if ($resource === self::All) {
			$visitor = &$this->rules['allResources'];
		} else {
			if (!isset($this->rules['byResource'][$resource])) {
				if (!$create) {
					return $null;
				}

				$this->rules['byResource'][$resource] = [];
			}

			$visitor = &$this->rules['byResource'][$resource];
		}

		if ($role === self::All) {
			if (!isset($visitor['allRoles'])) {
				if (!$create) {
					return $null;
				}

				$visitor['allRoles']['byPrivilege'] = [];
			}

			return $visitor['allRoles'];
		}

		if (!isset($visitor['byRole'][$role])) {
			if (!$create) {
				return $null;
			}

			$visitor['byRole'][$role]['byPrivilege'] = [];
		}

		return $visitor['byRole'][$role];
	}
}
