<?php declare(strict_types=1);

/**
 * Test: SecurityExtension persistIdentity
 */

use Nette\Bridges\HttpDI\{HttpExtension, SessionExtension};
use Nette\Bridges\SecurityDI\SecurityExtension;
use Nette\DI;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


function compile(bool $persistIdentity): string
{
	$compiler = new DI\Compiler;
	$compiler->addExtension('foo', new HttpExtension);
	$compiler->addExtension('bar', new SessionExtension);
	$compiler->addExtension('security', new SecurityExtension);
	return $compiler
		->addConfig(['security' => ['authentication' => ['persistIdentity' => $persistIdentity]]])
		->compile();
}


test('false is accepted, as version 3.2 recommends it', function () {
	Assert::contains(Nette\Security\User::class, compile(persistIdentity: false));
});


test('true is refused', function () {
	Assert::exception(
		fn() => compile(persistIdentity: true),
		DI\InvalidConfigurationException::class,
		"Failed assertion 'can only be false, see https://doc.nette.org/en/security/upgrading' for item 'security\u{a0}›\u{a0}authentication\u{a0}›\u{a0}persistIdentity' with value true.",
	);
});
