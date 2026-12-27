<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use Nette;
use function is_string;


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
}
