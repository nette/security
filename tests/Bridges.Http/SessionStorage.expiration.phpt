<?php declare(strict_types=1);

/**
 * Test: Nette\Bridges\SecurityHttp\SessionStorage expiration and sliding expiration.
 */

use Nette\Bridges\SecurityHttp\SessionStorage;
use Nette\Http\Session;
use Nette\Security\{SimpleIdentity, User};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


// Setup environment for session
ob_start();


test('Session stays authenticated without expiration set', function () {
	$request = new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost'));
	$response = new Nette\Http\Response;
	$session = new Session($request, $response);
	$storage = new SessionStorage($session);

	$storage->saveAuthentication(new SimpleIdentity('john'));
	Assert::equal([true, new SimpleIdentity('john'), null], $storage->getState());

	// Create new storage instance (simulates new request)
	$storage2 = new SessionStorage($session);
	Assert::equal([true, new SimpleIdentity('john'), null], $storage2->getState());
});


test('Expiration with clearIdentity removes identity on timeout', function () {
	$request = new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost'));
	$response = new Nette\Http\Response;
	$session = new Session($request, $response);
	$storage = new SessionStorage($session);

	$storage->setExpiration('1 second', true);
	$storage->saveAuthentication(new SimpleIdentity('john'));

	Assert::true($storage->getState()[0]);
	Assert::notNull($storage->getState()[1]);

	// Wait for expiration
	sleep(2);

	// Create new storage (simulates new request after expiration)
	$storage2 = new SessionStorage($session);
	[$authenticated, $identity, $reason] = $storage2->getState();

	Assert::false($authenticated);
	Assert::null($identity); // Identity cleared
	Assert::same(User::LogoutInactivity, $reason);
});


test('Expiration without clearIdentity keeps identity on timeout', function () {
	$request = new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost'));
	$response = new Nette\Http\Response;
	$session = new Session($request, $response);
	$storage = new SessionStorage($session);

	$storage->setExpiration('1 second');
	$storage->saveAuthentication(new SimpleIdentity('john'));

	Assert::equal([true, new SimpleIdentity('john'), null], $storage->getState());

	// Wait for expiration
	sleep(2);

	// Create new storage (simulates new request after expiration)
	$storage2 = new SessionStorage($session);
	[$authenticated, $identity, $reason] = $storage2->getState();

	Assert::false($authenticated);
	Assert::equal(new SimpleIdentity('john'), $identity); // Identity still available
	Assert::same(User::LogoutInactivity, $reason);
});


test('Sliding expiration extends session on activity', function () {
	$request = new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost'));
	$response = new Nette\Http\Response;
	$session = new Session($request, $response);
	$storage = new SessionStorage($session);

	$storage->setExpiration('10 minutes');
	$storage->saveAuthentication(new SimpleIdentity('john'));

	// Activity a minute before the expiration
	$section = $session->getSection('Nette.Http.UserStorage/');
	$section->set('expireTime', time() + 60);
	$storage2 = new SessionStorage($session);
	Assert::true($storage2->getState()[0]); // Still authenticated
	Assert::true($section->get('expireTime') >= time() + 599); // The whole window again

	// No activity for longer than the window
	$section->set('expireTime', time() - 1);
	$storage3 = new SessionStorage($session);
	[$authenticated, $identity, $reason] = $storage3->getState();

	Assert::false($authenticated);
	Assert::same(User::LogoutInactivity, $reason);
});


test('setExpiration(null) disables expiration', function () {
	$request = new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost'));
	$response = new Nette\Http\Response;
	$session = new Session($request, $response);
	$storage = new SessionStorage($session);

	$storage->setExpiration('1 second');
	$storage->saveAuthentication(new SimpleIdentity('john'));

	// Disable expiration
	$storage->setExpiration(null);

	// Wait beyond original limit
	sleep(2);

	// Still authenticated
	$storage2 = new SessionStorage($session);
	Assert::true($storage2->getState()[0]);
});


test('Expiration in the past ends the login with the next request', function () {
	$request = new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost'));
	$session = new Session($request, new Nette\Http\Response);
	$storage = new SessionStorage($session);
	$storage->setExpiration('-1 hour');
	$storage->saveAuthentication(new SimpleIdentity('john'));

	$storage2 = new SessionStorage($session);
	Assert::equal([false, new SimpleIdentity('john'), User::LogoutInactivity], $storage2->getState());
});


test('Expired login is not revived when the first access to the session fails', function () {
	$url = new Nette\Http\UrlScript('http://localhost');
	$session = new Session(new Nette\Http\Request($url), new Nette\Http\Response);
	$storage = new SessionStorage($session);
	$storage->setExpiration('-1 hour');
	$storage->saveAuthentication(new SimpleIdentity('john'));
	$id = $session->getId();
	$session->close();
	session_id('');

	$session = new Session(new Nette\Http\Request($url, cookies: [session_name() => $id]), new Nette\Http\Response);
	$session->onStart[] = fn() => throw new RuntimeException('failure');
	$user = new User(new SessionStorage($session));
	Assert::exception(fn() => $user->isLoggedIn(), RuntimeException::class, 'failure');
	Assert::false($user->isLoggedIn());
	Assert::same(User::LogoutInactivity, $user->getLogoutReason());
});
