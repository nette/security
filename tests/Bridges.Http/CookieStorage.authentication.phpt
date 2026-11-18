<?php declare(strict_types=1);

use Nette\Bridges\SecurityHttp\CookieStorage;
use Nette\Security\{SimpleIdentity, TokenIdentity};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';

// short id
$request = new Nette\Http\Request(new Nette\Http\UrlScript);
$response = Mockery::mock(Nette\Http\IResponse::class);
$storage = new CookieStorage($request, $response);
Assert::exception(
	fn() => $storage->saveAuthentication(new SimpleIdentity('short')),
	LogicException::class,
);

// correct id
$id = '123456789123456';
$response->expects()->setCookie('userid', $id, null, null, null, false, true, Nette\Http\SameSite::Lax);
$storage->saveAuthentication(new SimpleIdentity($id));
Assert::equal([true, new TokenIdentity($id), null], $storage->getState());
Mockery::close();

// clear id
$response = Mockery::mock(Nette\Http\IResponse::class);
$storage = new CookieStorage(new Nette\Http\Request(new Nette\Http\UrlScript, cookies: ['userid' => $id]), $response);
Assert::true($storage->getState()[0]);
$response->expects()->setCookie('userid', '', -1, null, null, null, true, Nette\Http\SameSite::Lax);
$storage->clearAuthentication(clearIdentity: true);
Assert::same([false, null, null], $storage->getState());
Mockery::close();


// the cookie is deleted with the parameters it was set with
$response = Mockery::mock(Nette\Http\IResponse::class);
$storage = new CookieStorage(new Nette\Http\Request(new Nette\Http\UrlScript), $response);
$storage->setCookieParameters('foo', 'example.com', 'None');
$response->expects()->setCookie('foo', $id, null, null, 'example.com', null, true, Nette\Http\SameSite::None);
$storage->saveAuthentication(new SimpleIdentity($id));
$response->expects()->setCookie('foo', '', -1, null, 'example.com', null, true, Nette\Http\SameSite::None);
$storage->clearAuthentication(clearIdentity: true);
Mockery::close();
