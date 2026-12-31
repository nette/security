<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Bridges\SecurityHttp;

use Nette;
use Nette\Http\{Session, SessionSection};
use Nette\Security\{IIdentity, User};
use function is_bool;


/**
 * Session storage for Nette\Security\User object.
 */
final class SessionStorage implements Nette\Security\UserStorage
{
	private string $namespace = '';
	private ?SessionSection $sessionSection = null;
	private ?int $expireTime = null;
	private bool $expireIdentity = false;


	public function __construct(
		private readonly Session $sessionHandler,
	) {
	}


	public function saveAuthentication(IIdentity $identity): void
	{
		$section = $this->getSessionSection();
		$this->openForWriting();

		// Session Fixation defence
		$this->sessionHandler->regenerateId();

		$this->setupExpiration();
		$section->set('reason', null);
		$section->set('authTime', time()); // informative value
		$section->set('identity', $identity);
		$section->set('authenticated', true); // last, so that a failure leaves nobody logged in
	}


	public function clearAuthentication(bool $clearIdentity): void
	{
		$section = $this->getSessionSection();
		$this->openForWriting();
		$section->set('authenticated', false);
		$section->set('reason', User::LogoutManual);
		$section->set('authTime', null);
		if ($clearIdentity === true) {
			$section->set('identity', null);
		}

		// Session Fixation defence
		$this->sessionHandler->regenerateId();
	}


	public function getState(): array
	{
		$section = $this->getSessionSection();
		return [(bool) $section->get('authenticated'), $section->get('identity'), $section->get('reason')];
	}


	public function setExpiration(?string $expire, bool $clearIdentity = false): void
	{
		$this->expireTime = $expire ? (int) Nette\Utils\DateTime::from($expire)->format('U') : null;
		$this->expireIdentity = $clearIdentity;

		if ($this->sessionSection && $this->sessionSection->get('authenticated')) {
			$this->setupExpiration();
		}
	}


	/**
	 * Starts the session. One opened with the option readAndClose would silently drop the changes.
	 */
	private function openForWriting(): void
	{
		$this->sessionHandler->autoStart(forWrite: true);
		if (!$this->sessionHandler->isStarted()) {
			throw new Nette\InvalidStateException('Cannot log in or out, nothing can be written to the session. Check its options readAndClose and autoStart.');
		}
	}


	private function setupExpiration(): void
	{
		assert($this->sessionSection !== null);
		$section = $this->sessionSection;
		if ($this->expireTime) {
			$section->set('expireTime', $this->expireTime);
			$section->set('expireDelta', $this->expireTime - time());
		} else {
			$section->remove(['expireTime', 'expireDelta']);
		}

		$section->set('expireIdentity', $this->expireIdentity);
		// expiration is bound to a dummy variable 'foo', so nette/http checks the time against session.gc_maxlifetime
		// but never wipes the section itself; expiration is handled manually in getSessionSection()
		$section->setExpiration($this->expireTime === null ? null : '@' . $this->expireTime, 'foo');
	}


	/**
	 * Changes namespace; allows more users to share a session.
	 */
	public function setNamespace(string $namespace): static
	{
		if ($this->namespace !== $namespace) {
			$this->namespace = $namespace;
			$this->sessionSection = null;
		}

		return $this;
	}


	/**
	 * Returns current namespace.
	 */
	public function getNamespace(): string
	{
		return $this->namespace;
	}


	/**
	 * Returns and initializes $this->sessionSection.
	 */
	private function getSessionSection(): SessionSection
	{
		if ($this->sessionSection !== null) {
			return $this->sessionSection;
		}

		$section = $this->sessionHandler->getSection('Nette.Http.UserStorage/' . $this->namespace);

		$authenticated = $section->get('authenticated');
		$identity = $section->get('identity');
		if (!is_bool($authenticated) || !($identity instanceof IIdentity || (!$authenticated && $identity === null))) {
			$section->remove();
		}

		if ($section->get('authenticated') && $section->get('expireDelta') !== null) { // check time expiration
			if ($section->get('expireTime') < time()) {
				$section->set('reason', User::LogoutInactivity);
				$section->set('authenticated', false);
				if ($section->get('expireIdentity')) {
					$section->remove('identity');
				}
			} else {
				$section->set('expireTime', time() + $section->get('expireDelta')); // sliding expiration
			}
		}

		if (!$section->get('authenticated')) {
			$section->remove(['expireTime', 'expireDelta', 'expireIdentity', 'authTime']);
		}

		return $this->sessionSection = $section; // only when checked, a failure must not leave an expired login
	}
}
