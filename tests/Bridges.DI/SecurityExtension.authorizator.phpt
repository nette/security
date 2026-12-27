<?php declare(strict_types=1);

/**
 * Test: SecurityExtension
 */

use Nette\Bridges\HttpDI\{HttpExtension, SessionExtension};
use Nette\Bridges\SecurityDI\SecurityExtension;
use Nette\DI;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


$compiler = new DI\Compiler;
$compiler->addExtension('foo', new HttpExtension);
$compiler->addExtension('bar', new SessionExtension);
$compiler->addExtension('security', new SecurityExtension);

$loader = new Nette\DI\Config\Loader;
$config = $loader->load(Tester\FileMock::create(<<<'XX'

	security:
		roles:
			guest:
			member: [guest]
			123: [member]
		resources:
			item:
			article: item
			456:

	XX, 'neon'));

eval($compiler->addConfig($config)->compile());
$container = new Container;

$authorizator = $container->getService('security.authorizator');
Assert::type(Nette\Security\Permission::class, $authorizator);
Assert::same($authorizator, $container->getService('nette.authorizator'));

Assert::same(['guest', 'member', '123'], $authorizator->getRoles());
Assert::same([], $authorizator->getRoleParents('guest'));
Assert::same(['guest'], $authorizator->getRoleParents('member'));

Assert::same(['item', 'article', '456'], $authorizator->getResources());
Assert::false($authorizator->resourceInheritsFrom('item', 'article'));
Assert::true($authorizator->resourceInheritsFrom('article', 'item'));
