<?php declare(strict_types=1);

/**
 * Test: Nette\Bridges\SecurityHttp\SessionStorage: who is logged in in the next request.
 */

use Nette\Bridges\SecurityHttp\SessionStorage;
use Nette\Http\{Request, Response, Session, UrlScript};
use Nette\Security\{SimpleIdentity, User};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


// Setup environment for session
ob_start();


/** Fails to change the session ID, as when the output has been sent already. */
class BrokenSession extends Session
{
	public bool $broken = true;


	public function regenerateId(): void
	{
		$this->broken ? throw new Nette\InvalidStateException : parent::regenerateId();
	}
}


/** Starts another request, with the given session ID in the cookie. */
function startRequest(?string $id = null, string $class = Session::class): Session
{
	session_write_close();
	session_id('');
	$_SESSION = [];
	$cookies = $id === null ? [] : [session_name() => $id];
	return new $class(new Request(new UrlScript('http://localhost'), cookies: $cookies), new Response);
}


function createUser(Session $session, string $namespace = ''): User
{
	return new User((new SessionStorage($session))->setNamespace($namespace));
}


test('login changes the session ID and keeps the other data', function () {
	$session = startRequest();
	$session->getSection('cart')->set('items', 3);
	$before = $session->getId();

	$session = startRequest($before);
	createUser($session)->login(new SimpleIdentity('john'));
	$after = $session->getId();
	Assert::notSame($before, $after);

	$session = startRequest($after);
	Assert::true(createUser($session)->isLoggedIn());
	Assert::same('john', createUser($session)->getId());
	Assert::same(3, $session->getSection('cart')->get('items'));

	Assert::false(createUser(startRequest($before))->isLoggedIn());
});


test('logout changes the session ID and keeps the other data', function () {
	$session = startRequest();
	$session->getSection('cart')->set('items', 3);
	createUser($session)->login(new SimpleIdentity('john'));
	$before = $session->getId();

	$session = startRequest($before);
	$user = createUser($session);
	$user->onLoggedOut[] = function (User $user) use (&$id) { $id = $user->getId(); };
	$user->logout();
	Assert::same('john', $id);
	$after = $session->getId();
	Assert::notSame($before, $after);

	$session = startRequest($after);
	Assert::false(createUser($session)->isLoggedIn());
	Assert::same(3, $session->getSection('cart')->get('items'));

	Assert::false(createUser(startRequest($before))->isLoggedIn());
});


test('login in one namespace is not a login in another', function () {
	$session = startRequest();
	createUser($session)->login(new SimpleIdentity('customer'));

	$session = startRequest($session->getId());
	Assert::false(createUser($session, 'admin')->isLoggedIn());

	$user = createUser($session);
	Assert::true($user->isLoggedIn());
	$user->getStorage()->setNamespace('admin');
	$user->refreshStorage();
	Assert::false($user->isLoggedIn());

	$user->getStorage()->setNamespace('');
	$user->refreshStorage();
	Assert::same('customer', $user->getId());
});


test('login that fails while being saved leaves nobody logged in', function () {
	$session = startRequest(class: BrokenSession::class);
	$user = createUser($session);
	Assert::exception(fn() => $user->login(new SimpleIdentity('john')), Nette\InvalidStateException::class);
	Assert::false($user->isLoggedIn());
	Assert::false(createUser($session)->isLoggedIn());
});


test('login that fails because of the expiration leaves nobody logged in', function () {
	$session = startRequest();
	$user = createUser($session);
	$user->setExpiration('10 days'); // more than the session lasts
	set_error_handler(fn(int $severity, string $message) => throw new ErrorException($message));
	Assert::exception(fn() => $user->login(new SimpleIdentity('john')), ErrorException::class);
	restore_error_handler();
	Assert::false($user->isLoggedIn());
	Assert::false(createUser($session)->isLoggedIn());
});


test('logout that fails while being saved is effective', function () {
	$session = startRequest(class: BrokenSession::class);
	$session->broken = false;
	$user = createUser($session);
	$user->login(new SimpleIdentity('john'));
	$session->broken = true;
	Assert::exception(fn() => $user->logout(), Nette\InvalidStateException::class);
	Assert::false($user->isLoggedIn());
	Assert::false(createUser($session)->isLoggedIn());
});


test('session opened with readAndClose refuses to log in or out', function () {
	$user = createUser(startRequest()->setOptions(['readAndClose' => true]));
	Assert::exception(fn() => $user->login(new SimpleIdentity('john')), Nette\InvalidStateException::class, 'Cannot log in or out, %a%');
	Assert::false($user->isLoggedIn());

	$session = startRequest();
	createUser($session)->login(new SimpleIdentity('john'));
	$session = startRequest($session->getId())->setOptions(['readAndClose' => true]);
	$user = createUser($session);
	$user->onLoggedOut[] = fn() => Assert::fail('must not be called');
	Assert::true($user->isLoggedIn());
	Assert::exception(fn() => $user->logout(), Nette\InvalidStateException::class, 'Cannot log in or out, %a%');
	Assert::false($user->isLoggedIn());
});
