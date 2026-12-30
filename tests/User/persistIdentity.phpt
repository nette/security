<?php declare(strict_types=1);

/**
 * Test: Nette\Security\User persistIdentity.
 */

use Nette\Security\{Authenticator, IdentityHandler, IIdentity, SimpleIdentity, User};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';
require __DIR__ . '/MockUserStorage.php';


test('identity is kept after logout when persistIdentity is on', function () {
	$user = new User(new MockUserStorage);
	$user->persistIdentity = true;
	$user->login(new SimpleIdentity('John Doe', 'admin'));

	$user->logout();

	Assert::false($user->isLoggedIn());
	Assert::equal(new SimpleIdentity('John Doe', 'admin'), $user->getIdentity());
	Assert::same('John Doe', $user->getId());
});


test('identity is discarded after logout when persistIdentity is off', function () {
	$user = new User(new MockUserStorage);
	$user->persistIdentity = false;
	$user->login(new SimpleIdentity('John Doe', 'admin'));

	$user->logout();

	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
	Assert::null($user->getId());
});


test('identity already stored without authentication is not exposed when persistIdentity is off', function () {
	$storage = new MockUserStorage;
	$user = new User($storage);
	$user->login(new SimpleIdentity('John Doe', 'admin'));
	$user->logout(); // identity stays in storage, not authenticated

	// fresh User over the same storage with persistIdentity off (e.g. after disabling it in config)
	$user = new User($storage);
	$user->persistIdentity = false;

	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
	Assert::null($user->getId());
});


test('failed login logs out the previous user', function () {
	$user = new User(new MockUserStorage, new Nette\Security\SimpleAuthenticator(['john' => 'xxx']));
	$user->onLoggedOut[] = function () use (&$count) { $count++; };
	$user->login('john', 'xxx');
	Assert::null($user->getLogoutReason());

	Assert::exception(fn() => $user->login('john', 'wrong'), Nette\Security\AuthenticationException::class);
	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
	Assert::same(User::LogoutManual, $user->getLogoutReason());
	Assert::same(1, $count);

	$user->login('john', 'xxx');
	Assert::null($user->getLogoutReason());
});


test('failed login leaves no identity', function () {
	$handler = new class implements Authenticator, IdentityHandler {
		public function authenticate(string $username, string $password): IIdentity
		{
			return new SimpleIdentity($username);
		}


		public function sleepIdentity(IIdentity $identity): IIdentity
		{
			throw new RuntimeException;
		}


		public function wakeupIdentity(IIdentity $identity): ?IIdentity
		{
			return $identity;
		}


		public function getGuestIdentity(): ?IIdentity
		{
			return null;
		}
	};
	$user = new User(new MockUserStorage, $handler);
	Assert::exception(fn() => $user->login('john', 'xxx'), RuntimeException::class);
	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
});


test('failed handler of $onLoggedOut leaves no identity when persistIdentity is off', function () {
	$user = new User(new MockUserStorage);
	$user->persistIdentity = false;
	$user->onLoggedOut[] = fn() => throw new RuntimeException;
	$user->login(new SimpleIdentity('John Doe'));
	Assert::exception(fn() => $user->logout(), RuntimeException::class);
	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
});


test('handler of $onLoggedOut may log in somebody else when persistIdentity is off', function () {
	$user = new User(new MockUserStorage);
	$user->persistIdentity = false;
	$user->onLoggedOut[] = fn(User $user) => $user->login(new SimpleIdentity('Jack'));
	$user->login(new SimpleIdentity('John Doe'));
	$user->logout();
	Assert::true($user->isLoggedIn());
	Assert::same('Jack', $user->getId());
});
