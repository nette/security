<?php declare(strict_types=1);

/**
 * Test: SecurityExtension persistIdentity
 */

use Nette\Bridges\HttpDI\{HttpExtension, SessionExtension};
use Nette\Bridges\SecurityDI\SecurityExtension;
use Nette\DI;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


function createUser(string $class, ?bool $persistIdentity = null): Nette\Security\User
{
	$compiler = new DI\Compiler;
	$compiler->addExtension('foo', new HttpExtension);
	$compiler->addExtension('bar', new SessionExtension);
	$compiler->addExtension('security', new SecurityExtension);
	$compiler->setClassName($class);
	if ($persistIdentity !== null) {
		$compiler->addConfig(['security' => ['authentication' => ['persistIdentity' => $persistIdentity]]]);
	}

	eval($compiler->compile());
	return (new $class)->getService('security.user');
}


test('unset by default, so the user reports where the identity is read after logout', function () {
	Assert::null(createUser('ContainerDefault')->persistIdentity);
});


test('set explicitly', function () {
	Assert::true(createUser('ContainerEnabled', persistIdentity: true)->persistIdentity);
	Assert::false(createUser('ContainerDisabled', persistIdentity: false)->persistIdentity);
});
