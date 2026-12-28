<?php declare(strict_types=1);

/**
 * Test: Nette\Bridges\SecurityHttp\SessionStorage keeps the reason of the logout for the next requests.
 */

use Nette\Bridges\SecurityHttp\SessionStorage;
use Nette\Http\Session;
use Nette\Security\{SimpleIdentity, User};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


// Setup environment for session
ob_start();


function createSession(): Session
{
	return new Session(new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost')), new Nette\Http\Response);
}


test('manual logout', function () {
	$session = createSession();
	$storage = new SessionStorage($session);
	$storage->saveAuthentication(new SimpleIdentity('john'));

	$storage->clearAuthentication(clearIdentity: true);
	Assert::same([false, null, User::LogoutManual], $storage->getState());
	Assert::same([false, null, User::LogoutManual], (new SessionStorage($session))->getState());

	$storage = new SessionStorage($session);
	$storage->saveAuthentication(new SimpleIdentity('john'));
	Assert::equal([true, new SimpleIdentity('john'), null], (new SessionStorage($session))->getState());
});


test('inactivity', function () {
	$session = createSession();
	$storage = new SessionStorage($session);
	$storage->setExpiration('1 minute', clearIdentity: true);
	$storage->saveAuthentication(new SimpleIdentity('john'));
	$session->getSection('Nette.Http.UserStorage/')->set('expireTime', time() - 1);

	Assert::same([false, null, User::LogoutInactivity], (new SessionStorage($session))->getState());
	Assert::same([false, null, User::LogoutInactivity], (new SessionStorage($session))->getState());
});


test('invalid state is dropped', function () {
	$session = createSession();
	$section = $session->getSection('Nette.Http.UserStorage/');
	foreach ([
		[true, null],
		[true, new stdClass],
		[false, new stdClass],
		[null, new SimpleIdentity('john')],
	] as [$authenticated, $identity]) {
		$section->set('authenticated', $authenticated);
		$section->set('identity', $identity);
		$section->set('reason', User::LogoutManual);
		Assert::same([false, null, null], (new SessionStorage($session))->getState());
	}
});


test('visitor has not been logged out', function () {
	$session = createSession();
	$create = fn(): User => new User(new SessionStorage($session), new Nette\Security\SimpleAuthenticator([]));

	Assert::exception(
		fn() => $create()->login('john', 'xxx'),
		Nette\Security\AuthenticationException::class,
	);
	Assert::null($create()->getLogoutReason());

	$create()->logout(clearIdentity: true);
	Assert::null($create()->getLogoutReason());
});
