<?php declare(strict_types=1);

/**
 * Test: Nette\Security\Permission An empty list of privileges is refused, as it would stand for all of them.
 */

use Nette\Security\Permission;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


foreach ([true, false] as $default) {
	$acl = new Permission;
	$acl->addRole('guest');
	$acl->addResource('article');
	$default ? $acl->allow() : $acl->deny();
	$acl->allow('guest', 'article', 'view');
	$acl->deny('guest', 'article', 'edit');

	foreach (['allow', 'deny', 'removeAllow', 'removeDeny'] as $method) {
		Assert::exception(
			fn() => $acl->$method('guest', 'article', []),
			Nette\InvalidArgumentException::class,
			'List of privileges must not be empty, null stands for all privileges.',
		);
		Assert::true($acl->isAllowed('guest', 'article', 'view'));
		Assert::false($acl->isAllowed('guest', 'article', 'edit'));
		Assert::same($default, $acl->isAllowed('guest', 'article', 'delete'));
	}

	$acl->allow('guest', 'article');
	Assert::true($acl->isAllowed('guest', 'article', 'delete'));
}
