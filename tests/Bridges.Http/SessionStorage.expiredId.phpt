<?php declare(strict_types=1);

/**
 * Test: Nette\Security\User::getExpiredId() with SessionStorage
 */

use Nette\Bridges\SecurityHttp\SessionStorage;
use Nette\Http\Session;
use Nette\Security\{Authenticator, IdentityHandler, IIdentity, SimpleIdentity, User};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


// Setup environment for session
ob_start();


/** The token in the session is exchanged for the identity. */
class TokenHandler implements Authenticator, IdentityHandler
{
	public int $wakeups = 0;
	public bool $revoked = false;


	public function authenticate(string $username, string $password): IIdentity
	{
		return new SimpleIdentity(123);
	}


	public function sleepIdentity(IIdentity $identity): IIdentity
	{
		return new SimpleIdentity('token');
	}


	public function wakeupIdentity(IIdentity $identity): ?IIdentity
	{
		$this->wakeups++;
		return $this->revoked ? null : new SimpleIdentity(123);
	}


	public function getGuestIdentity(): ?IIdentity
	{
		return null;
	}
}


function createSession(): Session
{
	return new Session(new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost')), new Nette\Http\Response);
}


function expire(Session $session): void
{
	$session->getSection('Nette.Http.UserStorage/')->set('expireTime', time() - 1);
}


test('only an expired login has the ID', function () {
	foreach ([true, false] as $persistIdentity) {
		$session = createSession();
		$create = function () use ($session, $persistIdentity): User {
			$user = new User(new SessionStorage($session));
			$user->persistIdentity = $persistIdentity;
			$user->setExpiration('1 minute');
			return $user;
		};
		Assert::null($create()->getExpiredId());

		$user = $create();
		$user->login(new SimpleIdentity(123));
		Assert::null($user->getExpiredId());
		Assert::null($create()->getExpiredId());

		expire($session);
		$user = $create();
		Assert::same(123, $user->getExpiredId());
		Assert::same($persistIdentity ? 123 : null, $user->getId());
		Assert::same(123, $create()->getExpiredId()); // also in the next request

		$user->logout(clearIdentity: true);
		Assert::null($user->getExpiredId());
		Assert::null($create()->getExpiredId());

		$user->login(new SimpleIdentity(456));
		$user->logout();
		Assert::null($create()->getExpiredId());
	}
});


test('a new login forgets it', function () {
	$session = createSession();
	$user = new User(new SessionStorage($session));
	$user->setExpiration('1 minute');
	$user->login(new SimpleIdentity(123));
	expire($session);

	$user = new User(new SessionStorage($session));
	Assert::same(123, $user->getExpiredId());
	$user->login(new SimpleIdentity(456));
	Assert::null($user->getExpiredId());
});


test('expiration deleting the identity', function () {
	$session = createSession();
	$user = new User(new SessionStorage($session));
	$user->setExpiration('1 minute', clearIdentity: true);
	$user->login(new SimpleIdentity(123));
	expire($session);

	$user = new User(new SessionStorage($session));
	Assert::null($user->getExpiredId());
	Assert::same(User::LogoutInactivity, $user->getLogoutReason());
});


test('the stored token is exchanged for the identity', function () {
	$session = createSession();
	$user = new User(new SessionStorage($session), $handler = new TokenHandler);
	$user->setExpiration('1 minute');
	$user->login('john', 'xxx');
	expire($session);

	$user = new User(new SessionStorage($session), $handler);
	Assert::same(123, $user->getExpiredId());

	$handler->revoked = true;
	Assert::null($user->getExpiredId());
});
