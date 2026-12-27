<?php declare(strict_types=1);

/**
 * Test: Nette\Security\Permission Names of roles, resources and privileges may be numeric.
 */

use Nette\Security\Permission;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


$acl = new Permission;
$acl->addRole('1');
$acl->addRole('2', '1');
$acl->addRole('3', ['2']);
$acl->addResource('10');
$acl->addResource('20', '10');
$acl->allow('1', '10', ['100', '200']);
$acl->deny('1', '10', '300', function (Permission $acl, ?string $role, ?string $resource, ?string $privilege) use (&$args) {
	$args = [$role, $resource, $privilege];
	return true;
});

Assert::same(['1', '2', '3'], $acl->getRoles());
Assert::same(['2'], $acl->getRoleParents('3'));
Assert::same(['10', '20'], $acl->getResources());
Assert::true($acl->roleInheritsFrom('3', '1'));
Assert::false($acl->roleInheritsFrom('1', '3'));

Assert::true($acl->isAllowed('3', '20', '100'));
Assert::false($acl->isAllowed('3', '20'));
Assert::same(['1', '10', '300'], $args);

$acl->deny(null, '20', '100');
Assert::false($acl->isAllowed('3', '20'));

$acl->removeResource('10');
Assert::same([], $acl->getResources());
