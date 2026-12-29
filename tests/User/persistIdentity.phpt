<?php declare(strict_types=1);

/**
 * Test: Nette\Security\User: the identity belongs only to a logged-in user.
 */

use Nette\Security\{Authenticator, IdentityHandler, IIdentity, SimpleIdentity, User, UserStorage};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';
require __DIR__ . '/MockUserStorage.php';


test('identity is discarded on logout', function () {
	$storage = new MockUserStorage;
	$user = new User($storage);
	$user->login(new SimpleIdentity('John Doe', 'admin'));

	$user->logout();

	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
	Assert::null($user->getId());
	Assert::same([false, null, null], $storage->getState());
});


test('handlers of $onLoggedOut still get the identity, but not its rights', function () {
	$user = new User(new MockUserStorage);
	$user->onLoggedOut[] = function (User $user) use (&$seen) {
		$seen = [$user->getId(), $user->isLoggedIn(), $user->getRoles()];
	};
	$user->login(new SimpleIdentity('John Doe', 'admin'));
	$user->logout();

	Assert::same(['John Doe', false, ['guest']], $seen);
});


test('identity stored without authentication is ignored', function () {
	$storage = new MockUserStorage;
	$storage->saveAuthentication(new SimpleIdentity('John Doe', 'admin'));
	$storage->clearAuthentication(clearIdentity: false);
	$user = new User($storage);

	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
	Assert::null($user->getId());

	$user->logout(); // removes it from the storage
	Assert::null($storage->getState()[1]);
});


test('logout of a guest does not touch the storage', function () {
	$storage = new class extends MockUserStorage {
		public int $cleared = 0;


		public function clearAuthentication(bool $clearIdentity): void
		{
			$this->cleared++;
			parent::clearAuthentication($clearIdentity);
		}
	};
	$user = new User($storage);
	$user->logout();
	Assert::same(0, $storage->cleared);
	Assert::null($user->getLogoutReason());

	$user->login(new SimpleIdentity('John Doe'));
	$user->logout();
	Assert::same(1, $storage->cleared);
	Assert::same(User::LogoutManual, $user->getLogoutReason());
});


test('identity cannot be kept', function () {
	$user = new User(new MockUserStorage);
	$user->login(new SimpleIdentity('John Doe'));
	Assert::error(
		fn() => $user->logout(clearIdentity: false),
		E_USER_DEPRECATED,
		'User::logout() always discards the identity, parameter $clearIdentity is deprecated.',
	);
	Assert::null($user->getIdentity());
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
	};
	$user = new User(new MockUserStorage, $handler);
	Assert::exception(fn() => $user->login('john', 'xxx'), RuntimeException::class);
	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
});


test('failed handler of $onLoggedOut leaves no identity', function () {
	$user = new User(new MockUserStorage);
	$user->onLoggedOut[] = fn() => throw new RuntimeException;
	$user->login(new SimpleIdentity('John Doe'));
	Assert::exception(fn() => $user->logout(), RuntimeException::class);
	Assert::false($user->isLoggedIn());
	Assert::null($user->getIdentity());
});


test('handler of $onLoggedOut may log in somebody else', function () {
	$user = new User(new MockUserStorage);
	$user->onLoggedOut[] = fn(User $user) => $user->login(new SimpleIdentity('Jack'));
	$user->login(new SimpleIdentity('John Doe'));
	$user->logout();
	Assert::true($user->isLoggedIn());
	Assert::same('Jack', $user->getId());
});


test('storage may name its parameters differently', function () {
	$storage = new class implements UserStorage {
		public ?IIdentity $identity = null;


		public function saveAuthentication(IIdentity $identity): void
		{
			$this->identity = $identity;
		}


		public function clearAuthentication(bool $clear): void
		{
			$this->identity = null;
		}


		public function getState(): array
		{
			return [(bool) $this->identity, $this->identity, null];
		}


		public function setExpiration(?string $expire, bool $clear): void
		{
		}
	};
	$user = new User($storage);
	$user->login(new SimpleIdentity('John Doe'));
	$user->logout();
	Assert::null($storage->identity);
});
