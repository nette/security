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


/** Starts another request, with the given session ID in the cookie. */
function startRequest(?string $id = null): Session
{
	session_write_close();
	session_id('');
	$_SESSION = [];
	$cookies = $id === null ? [] : [session_name() => $id];
	return new Session(new Request(new UrlScript('http://localhost'), cookies: $cookies), new Response);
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
