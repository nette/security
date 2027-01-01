<?php declare(strict_types=1);

/**
 * Test: Nette\Security\User reports where the identity of a user who is no longer logged in is read.
 */

namespace Nette\Foo
{
	use Nette\Security\User;
	use Tester\FileMock;


	/** Nette is ready for 4.0, so what it reads itself is not reported. */
	class Component
	{
		public static function read(User $user): mixed
		{
			return $user->getId();
		}


		public static function render(User $user): mixed
		{
			return require FileMock::create('<?php return $user->getIdentity()?->getId();', 'php');
		}
	}
}

namespace
{
	use Nette\Security\{IdentityHandler, IIdentity, SimpleIdentity, User};
	use Tester\Assert;

	require __DIR__ . '/../bootstrap.php';
	require __DIR__ . '/MockUserStorage.php';


	function createLoggedOutUser(?bool $persistIdentity = null): User
	{
		$user = new User(new MockUserStorage);
		$user->persistIdentity = $persistIdentity;
		$user->login(new SimpleIdentity('john'));
		$user->logout();
		return $user;
	}


	/** @return list<string> */
	function getNotices(callable $function): array
	{
		$notices = [];
		set_error_handler(function (int $severity, string $message) use (&$notices): bool {
			Assert::same(E_USER_DEPRECATED, $severity);
			$notices[] = $message;
			return true;
		});
		try {
			$function();
		} finally {
			restore_error_handler();
		}
		return $notices;
	}


	function describe(int $line): string
	{
		return 'The identity of a user who is no longer logged in was read in ' . __FILE__ . ":$line, nette/security 4.0 will return null there."
			. " Check isLoggedIn() too and set 'persistIdentity: false' to get null now, or 'persistIdentity: true' to keep the identity on purpose."
			. ' See https://doc.nette.org/security/upgrading#toc-identity';
	}


	test('the notice names the place, once for each', function () {
		$user = createLoggedOutUser();
		$notices = getNotices(function () use ($user) {
			for ($i = 0; $i < 2; $i++) {
				Assert::same('john', $user->getId());
			}
			Assert::same('john', $user->getIdentity()->getId());
			Assert::same('john', $user->id);
			Assert::same(['john'], array_map([$user, 'getId'], [1])); // called by an internal function
		});
		$line = __LINE__ - 6;
		Assert::same(array_map(describe(...), [$line, $line + 2, $line + 3, $line + 4]), $notices);
	});


	test('an explicit setting reports nothing', function () {
		Assert::same([], getNotices(fn() => Assert::same('john', createLoggedOutUser(persistIdentity: true)->getId())));
		Assert::same([], getNotices(fn() => Assert::null(createLoggedOutUser(persistIdentity: false)->getId())));
	});


	test('nothing is reported where 4.0 answers the same', function () {
		$user = new User(new MockUserStorage);
		$user->onLoggedOut[] = fn(User $user) => Assert::same('john', $user->getId());
		Assert::same([], getNotices(function () use ($user) {
			Assert::null($user->getId()); // visitor
			$user->login(new SimpleIdentity('john'));
			Assert::same('john', $user->getId());
			$user->logout(); // $onLoggedOut gets the one being logged out
			Assert::false($user->isLoggedIn());
			Assert::same(['guest'], $user->getRoles());
		}));
	});


	test('reading after a failed handler of $onLoggedOut is reported', function () {
		$user = new User(new MockUserStorage);
		$user->onLoggedOut[] = fn() => throw new RuntimeException;
		$user->login(new SimpleIdentity('john'));
		Assert::exception(fn() => $user->logout(), RuntimeException::class);
		Assert::count(1, getNotices(fn() => $user->getId()));
	});


	test('what Nette reads itself is not reported', function () {
		$user = createLoggedOutUser();
		Assert::same([], getNotices(function () use ($user) {
			Assert::same('john', Nette\Foo\Component::read($user));
			Assert::same('john', Nette\Foo\Component::render($user));
		}));
	});


	test('the guest identity is reported as deprecated', function () {
		$handler = new class extends Nette\Security\SimpleAuthenticator implements IdentityHandler {
			public function __construct()
			{
				parent::__construct([]);
			}


			public function sleepIdentity(IIdentity $identity): IIdentity
			{
				return $identity;
			}


			public function wakeupIdentity(IIdentity $identity): ?IIdentity
			{
				return $identity;
			}


			public function getGuestIdentity(): ?IIdentity
			{
				return new SimpleIdentity('visitor');
			}
		};
		$user = new User(new MockUserStorage, $handler);
		$notices = getNotices(function () use ($user) {
			Assert::same('visitor', $user->getId());
			Assert::same([], $user->getRoles());
		});
		Assert::same([
			'Guest identity is deprecated and nette/security 4.0 does not support it, remove the method'
			. ' Nette\Security\SimpleAuthenticator@anonymous::getGuestIdentity(). The role of a visitor is set by User::$guestRole.',
		], $notices);
	});
}
