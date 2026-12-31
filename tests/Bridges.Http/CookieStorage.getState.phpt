<?php declare(strict_types=1);

use Nette\Bridges\SecurityHttp\CookieStorage;
use Nette\Security\TokenIdentity;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';

// missing id
$response = new Nette\Http\Response;
$request = new Nette\Http\Request(new Nette\Http\UrlScript);
$storage = new CookieStorage($request, $response);
Assert::same([false, null, null], $storage->getState());

// short id
$request = new Nette\Http\Request(new Nette\Http\UrlScript, cookies: ['userid' => 'short']);
$storage = new CookieStorage($request, $response);
Assert::same([false, null, null], $storage->getState());

// correct id
$id = '123456789123456';
$request = new Nette\Http\Request(new Nette\Http\UrlScript, cookies: ['userid' => $id]);
$storage = new CookieStorage($request, $response);
Assert::equal([true, new TokenIdentity($id), null], $storage->getState());

// custom cookie
$request = new Nette\Http\Request(new Nette\Http\UrlScript, cookies: ['foo' => $id]);
$storage = new CookieStorage($request, $response);
$storage->setCookieParameters('foo');
Assert::equal([true, new TokenIdentity($id), null], $storage->getState());

// each cookie has a login of its own
$id2 = '654321987654321';
$request = new Nette\Http\Request(new Nette\Http\UrlScript, cookies: ['front' => $id, 'back' => $id2]);
$storage = new CookieStorage($request, $response);
$storage->setCookieParameters('front');
Assert::equal([true, new TokenIdentity($id), null], $storage->getState());
$storage->setCookieParameters('back');
Assert::equal([true, new TokenIdentity($id2), null], $storage->getState());
$storage->setCookieParameters('missing');
Assert::same([false, null, null], $storage->getState());
