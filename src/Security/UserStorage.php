<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;


/**
 * Persistent storage for user authentication state and identity. One that holds several logins tells the current one
 * by the method getNamespace(), so that the User notices a switch.
 */
interface UserStorage
{
	#[\Deprecated('use User::LogoutManual', since: '3.2')]
	public const LOGOUT_MANUAL = 1;

	#[\Deprecated('use User::LogoutInactivity', since: '3.2')]
	public const LOGOUT_INACTIVITY = 2;

	/**
	 * Saves authenticated identity to storage.
	 */
	function saveAuthentication(IIdentity $identity): void;

	/**
	 * Removes authenticated state from storage.
	 */
	function clearAuthentication(bool $clearIdentity): void;

	/**
	 * Returns user authenticated state, identity and logout reason.
	 * @return array{bool, ?IIdentity, ?int}
	 */
	function getState(): array;

	/**
	 * Enables log out from the persistent storage after inactivity (like '20 minutes').
	 */
	function setExpiration(?string $expire, bool $clearIdentity): void;
}
