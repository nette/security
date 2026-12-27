<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use Nette;
use function array_key_exists, in_array, is_array, is_string;


/**
 * Default implementation of IIdentity.
 * @property   string|int $id
 * @property   list<string> $roles
 * @property   array<string,mixed> $data
 */
class SimpleIdentity implements IIdentity
{
	private string|int $id;

	/** @var list<string> */
	private array $roles;

	/** @var array<string, mixed> */
	private array $data;


	/**
	 * @param  string|\BackedEnum|array<string|\BackedEnum>|null  $roles
	 * @param  ?iterable<string, mixed>  $data
	 */
	public function __construct(string|int $id, string|\BackedEnum|array|null $roles = null, ?iterable $data = null)
	{
		$this->setId($id);
		$roles ??= [];
		$this->setRoles(is_array($roles) ? $roles : [$roles]);
		$this->data = iterator_to_array($data ?? []);
	}


	/**
	 * Sets the ID of user.
	 */
	public function setId(string|int $id): static
	{
		$this->id = is_string($id) && ctype_digit($id) && (string) ($tmp = (int) $id) === $id ? $tmp : $id;
		return $this;
	}


	/**
	 * Returns the ID of user.
	 */
	public function getId(): string|int
	{
		return $this->id;
	}


	/**
	 * Sets a list of roles that the user is a member of, given as names or cases of a string-backed enum.
	 * @param  array<string|\BackedEnum>  $roles
	 */
	public function setRoles(array $roles): static
	{
		$this->roles = Helpers::getRoleNames($roles);
		return $this;
	}


	/**
	 * Returns a list of roles that the user is a member of.
	 * @return list<string>
	 */
	public function getRoles(): array
	{
		return $this->roles;
	}


	/**
	 * Returns user data.
	 * @return array<string, mixed>
	 */
	public function getData(): array
	{
		return $this->data;
	}


	/**
	 * Sets user data value.
	 */
	public function __set(string $key, mixed $value): void
	{
		match ($key) {
			'id' => $this->setId($value),
			'roles' => $this->setRoles($value),
			'data' => $this->data = $value,
			default => $this->data[$key] = $value,
		};
	}


	/**
	 * Returns user data value.
	 */
	public function &__get(string $key): mixed
	{
		if (in_array($key, ['id', 'roles', 'data'], true)) {
			$res = $this->{'get' . ucfirst($key)}();
			return $res;

		} elseif (array_key_exists($key, $this->data)) {
			return $this->data[$key];

		} else {
			$hint = Nette\Utils\Helpers::getSuggestion(array_map(strval(...), array_keys($this->data)), $key);
			throw new Nette\MemberAccessException("Identity has no data '$key'" . ($hint ? ", did you mean '$hint'?" : '.'));
		}
	}


	public function __isset(string $key): bool
	{
		return isset($this->data[$key]) || in_array($key, ['id', 'roles', 'data'], true);
	}


	/**
	 * Returns id, roles, data and the public and protected properties of a subclass, which may have the same names.
	 * @return array<string, mixed>
	 */
	public function __serialize(): array
	{
		$res = ['id' => $this->id, 'roles' => $this->roles, 'data' => $this->data];
		foreach (get_mangled_object_vars($this) as $key => $value) {
			if ($key[0] !== "\0" || $key[1] === '*') { // private properties are left to the subclass
				$res["\0*\0" . ltrim($key, "\0*")] = $value;
			}
		}

		return $res;
	}


	/**
	 * Restores also the format of 3.x. Private properties of a subclass are left to the subclass.
	 * @param  array<string, mixed>  $data
	 */
	public function __unserialize(array $data): void
	{
		$old = "\0Nette\\Security\\Identity\0";
		$prefix = isset($data[$old . 'id']) ? $old : '';
		$this->id = $data[$prefix . 'id'] ?? throw new Nette\InvalidStateException('The serialized identity has no ID.');
		$this->roles = $data[$prefix . 'roles'] ?? [];
		$this->data = $data[$prefix . 'data'] ?? [];
		unset($data[$prefix . 'id'], $data[$prefix . 'roles'], $data[$prefix . 'data']);

		foreach ($data as $key => $value) {
			$name = str_starts_with($key, "\0*\0") ? substr($key, 3) : $key;
			$property = property_exists($this, $name) ? new \ReflectionProperty($this, $name) : null;
			if ($property && !$property->isPrivate() && !$property->isVirtual()) {
				$property->setRawValue($this, $value);
			}
		}
	}
}


class_exists(Identity::class);
