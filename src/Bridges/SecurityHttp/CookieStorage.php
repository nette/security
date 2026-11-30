<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Bridges\SecurityHttp;

use Nette;
use Nette\Http;
use Nette\Security\IIdentity;
use function is_string, strlen;


/**
 * Cookie storage for Nette\Security\User object.
 */
final class CookieStorage implements Nette\Security\UserStorage
{
	private const MinLength = 13;

	/** @var array<string, string>  by the name of the cookie, empty for a user who is not logged in */
	private array $uids = [];
	private string $cookieName = 'userid';
	private ?string $cookieDomain = null;
	private Http\SameSite $cookieSameSite = Http\SameSite::Lax;
	private ?string $cookieExpiration = null;


	public function __construct(
		private readonly Http\IRequest $request,
		private readonly Http\IResponse $response,
	) {
	}


	public function saveAuthentication(IIdentity $identity): void
	{
		$uid = (string) $identity->getId();
		if (strlen($uid) < self::MinLength) {
			throw new \LogicException('UID is too short, it must have at least ' . self::MinLength . ' characters.');
		}

		$this->sendCookie($uid, $this->cookieExpiration);
		$this->uids[$this->cookieName] = $uid;
	}


	public function clearAuthentication(bool $clearIdentity): void
	{
		$this->uids[$this->cookieName] = '';
		$this->sendCookie('', -1);
	}


	public function getState(): array
	{
		if (!isset($this->uids[$this->cookieName])) {
			$uid = $this->request->getCookie($this->cookieName);
			$this->uids[$this->cookieName] = is_string($uid) && strlen($uid) >= self::MinLength ? $uid : '';
		}

		$uid = $this->uids[$this->cookieName];
		return $uid
			? [true, new Nette\Security\TokenIdentity($uid), null]
			: [false, null, null];
	}


	public function setExpiration(?string $expire, bool $clearIdentity): void
	{
		$this->cookieExpiration = $expire;
	}


	/** @param  Http\SameSite|'Lax'|'Strict'|'None'|null  $sameSite */
	public function setCookieParameters(
		?string $name = null,
		?string $domain = null,
		Http\SameSite|string|null $sameSite = null,
	): void
	{
		$this->cookieName = $name ?? $this->cookieName;
		$this->cookieDomain = $domain ?? $this->cookieDomain;
		$this->cookieSameSite = is_string($sameSite) ? Http\SameSite::from($sameSite) : $sameSite ?? $this->cookieSameSite;
	}


	private function sendCookie(string $value, string|int|null $expire): void
	{
		$this->response->setCookie($this->cookieName, $value, $expire, null, $this->cookieDomain, null, true, $this->cookieSameSite);
	}
}
