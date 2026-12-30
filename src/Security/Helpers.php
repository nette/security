<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use Nette;
use Nette\Utils\Type;
use function in_array, is_object, is_string;


/**
 * @internal
 */
final class Helpers
{
	/**
	 * Converts roles to their names and leaves out empty ones, which explode() makes of an empty string.
	 * @param  array<mixed>  $roles
	 * @return list<string>
	 */
	public static function getRoleNames(array $roles): array
	{
		return array_values(array_filter(
			array_map(self::getRoleName(...), $roles),
			fn(string $name) => $name !== '',
		));
	}


	/**
	 * Returns the name of a role given as a name or a case of a string-backed enum.
	 */
	public static function getRoleName(mixed $role): string
	{
		$name = $role instanceof \BackedEnum ? $role->value : $role;
		return is_string($name)
			? $name
			: throw new Nette\InvalidArgumentException('Role must be a name or a case of a string-backed enum, ' . get_debug_type($role) . ' given.');
	}


	/**
	 * Checks whether the method decide() of a TypedVoter accepts the resource and the privilege.
	 * @param  class-string  $voter
	 */
	public static function isDecidedBy(string $voter, mixed $resource, string|\UnitEnum|null $privilege): bool
	{
		static $cache = [];
		[$resourceTypes, $privilegeTypes] = $cache[$voter] ??= self::getDecidedTypes($voter);
		return self::isOfType($resource, $resourceTypes) && self::isOfType($privilege, $privilegeTypes);
	}


	/**
	 * Returns the types of the resource and of the privilege as alternatives, each a list of types to be met at once.
	 * @param  class-string  $voter
	 * @return array{list<list<string>>, list<list<string>>}
	 */
	private static function getDecidedTypes(string $voter): array
	{
		foreach ([$voter, ...array_values(class_parents($voter))] as $class) {
			if (method_exists($class, 'decide') && new \ReflectionMethod($class, 'decide')->isPrivate()) {
				throw new Nette\InvalidStateException("Method $class::decide() must not be private, PHP would call it instead of the one in a descendant.");
			}
		}

		$params = method_exists($voter, 'decide')
			? new \ReflectionMethod($voter, 'decide')->getParameters()
			: [];
		[$principal, $resource, $privilege] = array_map(Type::fromReflection(...), $params) + [null, null, Type::fromString('null')];
		if (!$principal?->allows(Principal::class) || !$resource || !$privilege) {
			throw new Nette\InvalidStateException("$voter must have method decide(Principal \$principal, <type> \$resource, <type> \$privilege): bool with the types it decides about.");
		}

		return array_map(function (Type $type) use ($voter): array {
			$alternatives = array_map(
				fn(Type $item): array => array_map(strval(...), $item->getTypes()),
				$type->isIntersection() ? [$type] : $type->getTypes(),
			);
			foreach (array_merge(...$alternatives) as $name) {
				if (!in_array($name, ['object', 'string', 'mixed', 'null'], true) && !class_exists($name) && !interface_exists($name)) {
					throw new Nette\InvalidStateException("$voter::decide() cannot decide about '$name', it must be an existing class, interface or enum, or object, string, mixed or null.");
				}
			}

			return $alternatives;
		}, [$resource, $privilege]);
	}


	/** @param  list<list<string>>  $alternatives */
	private static function isOfType(mixed $value, array $alternatives): bool
	{
		return array_any($alternatives, fn(array $types) => array_all($types, fn(string $type) => match ($type) {
			'object' => is_object($value),
			'string' => is_string($value),
			'mixed' => true,
			'null' => $value === null,
			default => $value instanceof $type,
		}));
	}
}
